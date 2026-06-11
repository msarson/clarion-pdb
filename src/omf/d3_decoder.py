"""
Decode the per-module type/member information carried in the OMF `0xD3` COMENT
records (Clarion/TopSpeed HLL debug). Produces a language-neutral type model:
primitives, strings/arrays, references, and aggregates (GROUP/QUEUE/CLASS) with
byte-exact member offsets.

This is the v2 (types) front-end. It feeds the Clarion Debug Model / CodeView IR
(src/cdm/ir.py), which the C++ PDBFileBuilder emitter turns into TPI records
(LF_STRUCTURE/LF_FIELDLIST/LF_MEMBER/LF_ARRAY/LF_POINTER).

Grammar (reverse-engineered & byte-validated — see analysis doc §6.5):

  type-descriptor (self-delimiting, recursive):
    scalar          : 06 <token:1> <size:LE32>
    packed decimal  : 07 <token:1> <size:LE32> <places:1>
    string/array    : 06 18 <size:LE32>  +  array-descriptor
    array-descriptor: 0e 0f <idxsize:LE32> <count:LE32> <lobound:LE32>
                         <indextype:desc> <elemtype:desc>     (elemtype recurses)

  member record   : 0c <offset:LE32> <NAME\0> <type-descriptor>
  aggregate leaf  : 0a 08 <total-size:LE32> <ptr:LE32>   (members follow it)
    named GROUP   : <NAME\0> 06 16 04 00 00 00 <aggregate leaf>
    anon ,TYPE Q  : <aggregate leaf> with no preceding name string

Type tokens (analysis §5.6): 0x11 signed int, 0x12 unsigned int, 0x13 IEEE float,
0x14 char (size 1), 0x16 reference (4), 0x18 string/char-array, 0x23 DECIMAL,
0x24 PDECIMAL, 0x25 MS-binary float, 0x08 aggregate.
"""
from __future__ import annotations
from dataclasses import dataclass, field
import struct
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from omf.omf_reader import read_module  # noqa: E402

# ---- type model ------------------------------------------------------------

@dataclass
class CType:
    """A decoded Clarion type leaf."""
    kind: str                      # 'scalar'|'decimal'|'string'|'array'|'ref'|'agg'
    token: int = 0
    size: int = 0                  # byte size
    places: int = 0                # decimal scale
    count: int = 0                 # array element count
    elem: "CType | None" = None    # array element type
    agg_name: str = ""             # aggregate name (synthetic if anonymous)


@dataclass
class Member:
    name: str
    offset: int
    type: CType


@dataclass
class Aggregate:
    name: str
    size: int
    members: list = field(default_factory=list)   # list[Member]
    anonymous: bool = False


# ---- low-level cursor helpers ----------------------------------------------

def _u32(b: bytes, p: int) -> int:
    return struct.unpack_from("<I", b, p)[0]


def _cstr(b: bytes, p: int):
    e = b.index(0, p)
    return b[p:e].decode("latin1"), e + 1


def _is_name(b: bytes, p: int) -> bool:
    """A plausible identifier starts here (printable run ending in NUL)."""
    if p >= len(b) or not (0x21 <= b[p] < 0x7F):
        return False
    q = p
    while q < len(b) and 0x20 <= b[q] < 0x7F:
        q += 1
    return q < len(b) and b[q] == 0 and (q - p) >= 1


# ---- type-descriptor parser (returns CType, next-pos) ----------------------

def parse_type(b: bytes, p: int):
    tag = b[p]
    if tag == 0x06:
        token = b[p + 1]
        size = _u32(b, p + 2)
        p += 6
        if token == 0x18:                      # string/char-array
            t = CType("string", token=token, size=size)
            if p < len(b) and b[p] == 0x0E:    # array descriptor follows
                arr, p = _parse_array(b, p)
                arr_inner = arr
                # the outer string IS the array; carry total size from member
                arr_inner.size = size
                return arr_inner, p
            return t, p
        if token == 0x16:
            return CType("ref", token=token, size=size), p
        return CType("scalar", token=token, size=size), p
    if tag == 0x07:                            # packed decimal
        token = b[p + 1]
        size = _u32(b, p + 2)
        places = b[p + 6]
        return CType("decimal", token=token, size=size, places=places), p + 7
    if tag == 0x0E:                            # bare array descriptor
        return _parse_array(b, p)
    raise ValueError(f"unknown type tag 0x{tag:02x} @ {p:#x}")


def _parse_array(b: bytes, p: int):
    assert b[p] == 0x0E
    assert b[p + 1] == 0x0F
    # 0e 0f <idxsize:LE32> <count:LE32> <lobound:LE32> <indextype> <elemtype>
    count = _u32(b, p + 6)
    p += 14
    _idxtype, p = parse_type(b, p)             # index type (LONG) — discard
    elem, p = parse_type(b, p)
    total = count * (elem.size if elem else 1)
    return CType("array", count=count, elem=elem, size=total), p


# ---- module-level decode ---------------------------------------------------

_ANON = 0

def decode_module(path: str):
    """Return (aggregates, blob) for one .obj. aggregates: list[Aggregate]."""
    global _ANON
    mod = read_module(path)
    d3 = [c for c in mod.coments if c.cclass == 0xD3]
    b = b"".join(c.data for c in d3)
    aggs: list[Aggregate] = []

    i = 0
    n = len(b)
    while i < n:
        # aggregate leaf: 0a 08 <size:LE32> <ptr:LE32>
        if b[i] == 0x0A and i + 2 < n and b[i + 1] == 0x08:
            size = _u32(b, i + 2)
            # name: scan back for "<NAME>\0 06 16 04 00 00 00" right before the 0a
            name = ""
            anon = True
            # named GROUP: <NAME\0> 06 16 04 00 00 00 0a 08 ...
            nul = i - 7
            if (i >= 7 and b[i - 6:i] == b"\x06\x16\x04\x00\x00\x00"
                    and b[nul] == 0):
                ns = nul
                while ns > 0 and 0x20 <= b[ns - 1] < 0x7F:
                    ns -= 1
                if ns < nul:
                    name = b[ns:nul].decode("latin1")
                    anon = False
            if not name:
                _ANON += 1
                name = f"__anon{_ANON}"
            agg = Aggregate(name=name, size=size, anonymous=anon)
            i += 10                            # past: 0a 08 <size> <ptr>
            # Members follow, each preceded by a short discriminator run. Walk to
            # the next `0c <off> <name>`, stopping at the next aggregate leaf
            # (0a 08) or the queue internal-field trailer (02 09 02 09).
            while i < n:
                k = i
                while (k < n and k - i < 16
                       and not (b[k] == 0x0C and _is_name(b, k + 5))):
                    if b[k:k + 2] == b"\x0a\x08" or b[k:k + 4] == b"\x02\x09\x02\x09":
                        break
                    k += 1
                if k < n and b[k] == 0x0C and _is_name(b, k + 5):
                    off = _u32(b, k + 1)
                    nm, j = _cstr(b, k + 5)
                    try:
                        t, j = parse_type(b, j)
                    except (ValueError, IndexError):
                        i = k
                        break
                    agg.members.append(Member(nm, off, t))
                    i = j
                else:
                    i = k
                    break
            if agg.members:
                aggs.append(agg)
            continue
        i += 1
    return aggs, b


# ---- CType -> CodeView IR type-ref (the JSON the C++ emitter consumes) ------
# Type-ref forms:
#   {"prim": <name>}                 builtin: char,i1,i2,i4,byte,u2,u4,r4,r8
#   {"array": {"count": N, "elem": <ref>}}
#   {"ptr": <ref or null>}           null target -> void*
#   {"struct": <name>}               reference a named aggregate

def _prim_name(token: int, size: int) -> str:
    if token == 0x14:                                 # char (string element)
        return "char"
    if token == 0x11:                                 # signed int
        return {1: "i1", 2: "i2", 4: "i4"}.get(size, "i4")
    if token == 0x12:                                 # unsigned int / BYTE
        return {1: "byte", 2: "u2", 4: "u4"}.get(size, "u4")
    if token in (0x13, 0x25):                          # IEEE / MS-binary float
        return "r4" if size == 4 else "r8"
    return "u4"


def typeref(t: "CType | None"):
    if t is None:
        return {"ptr": None}
    if t.kind == "array":
        return {"array": {"count": t.count, "elem": typeref(t.elem)}}
    if t.kind == "ref":
        return {"ptr": None}                           # target not recoverable from .obj
    if t.kind == "decimal":
        # layout-faithful: packed BCD occupies `size` bytes; pretty-print via
        # NatVis is a later (v5) polish per the plan.
        return {"array": {"count": t.size, "elem": {"prim": "byte"}}}
    if t.kind == "string":                             # bare string w/o array desc
        return {"array": {"count": t.size, "elem": {"prim": "char"}}}
    if t.kind == "scalar":
        return {"prim": _prim_name(t.token, t.size)}
    return {"prim": "u4"}


def struct_ir(agg: Aggregate, name: str | None = None) -> dict:
    """Convert an Aggregate to a CodeView-IR struct type dict."""
    return {
        "name": name or agg.name,
        "kind": "struct",
        "size": agg.size,
        "members": [{"name": m.name, "offset": m.offset, "type": typeref(m.type)}
                    for m in agg.members],
    }


if __name__ == "__main__":
    obj = sys.argv[1] if len(sys.argv) > 1 else \
        r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard/obj/debug/TestDashboard001.obj"
    aggs, _ = decode_module(obj)
    print(f"{obj}\n decoded aggregates: {len(aggs)}\n")
    show = [a for a in aggs if a.name in ("BARWRAP", "PIEWRAP")] + \
           [a for a in aggs if a.anonymous and 40 <= a.size <= 50][:2]
    for a in show:
        kind = "anon" if a.anonymous else "named"
        print(f"  {a.name} ({kind}, size={a.size}, {len(a.members)} members)")
        for m in a.members:
            t = m.type
            desc = {"scalar": f"tok{t.token:#x}/{t.size}", "decimal": f"DEC({t.size}b,{t.places})",
                    "string": f"STRING({t.size})", "ref": "&ref",
                    "array": f"ARRAY[{t.count}] of {t.elem.kind if t.elem else '?'} ={t.size}b"}.get(t.kind, t.kind)
            print(f"     +{m.offset:<4} {m.name:<16} {desc}")
        print()
