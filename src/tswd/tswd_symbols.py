"""
Decode static-data globals from the TSWD `+0x2C` typed-symbol tree in a linked
Clarion PE.

The +0x2C region is a tree of symbol records (CA-Debugger calls it the typed
symbol tree). Each record opens with a tag byte then a u32 `link`:

  tag 0x04 — top-level definition (proc OR static data):
      04 | u32 link | u32 nameRef | u32 rva | u32 backref | <type info @+17>
  tag 0x0C — member/child (record field, class property, local):
      0C | u32 link | u32 nameRef | i32 offset | u32 parent | <type info @+17>

`nameRef` indexes the +0x20 symbol-name pool. A record is self-consistent iff
`recOff - link == linkBase` (a constant ~= tbl2C - 0x12); we recover linkBase as
the mode of `recOff - link` over plausible records, then walk by it.

A tag-04 record whose `rva` lands in an initialized-data section (.data/.cwtls/
.rdata — NOT .text) is a **static global**; `rva` is its image-relative address.
(Verified: `VMT$ERRORCLASS -> rva 0x8BEFC` == the MAP public VA 0x48BEFC.)

Type info starts at +17. For aggregates it is `00 <kind> <u32 size> <u32 count>
<u32 childptr...>` (kind 0x08 = GROUP/RECORD); for scalars `<typecode> <u32 size>`.
We extract the byte `size` (enough to emit a faithfully-sized S_GDATA32). The
GROUP child-pointer tree (member breakdown) is not yet decoded — its base
convention is unsolved (open in CA-Debugger too); globals are emitted with their
size, members deferred.

Reference: analysis doc §3 (+0x2C); F:/Playground/CA-Debugger/docs/TSWD-format.md.
"""
from __future__ import annotations
from dataclasses import dataclass
from collections import Counter
import os
import sys
import struct

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tswd.tswd_lines import _find_blob   # noqa: E402


@dataclass
class Member:
    name: str
    offset: int
    code: int          # Clarion type-code byte (0x11 signed, 0x18 string, ...)
    size: int          # byte size (derived from the offset gap to the next field)


@dataclass
class GlobalSym:
    name: str
    rva: int
    size: int
    kind: int          # type-code byte from the +0x2C type info
    members: list       # list[Member] for GROUP/RECORD globals (kind 0x08), else []


def _toc(blob: bytes):
    hdr = struct.unpack_from("<" + "I" * 14, blob, 4)
    # +0x20 sym pool, +0x28 backref array (bounds pool), +0x2C tree, +0x34 end
    return {"symPool": hdr[7], "backref": hdr[9], "tbl2C": hdr[10], "tbl34": hdr[12]}


def read_globals(exe_path: str) -> list[GlobalSym]:
    """All tag-04 records carrying a (name, rva, size). The caller filters by
    section to keep the data globals (rva not in .text)."""
    data = open(exe_path, "rb").read()
    blob = data[_find_blob(data):]
    t = _toc(blob)
    symPool, backref, tbl2C, tbl34 = t["symPool"], t["backref"], t["tbl2C"], t["tbl34"]
    poolLen = backref - symPool
    n = len(blob)

    def u32(o): return struct.unpack_from("<I", blob, o)[0]
    def i32(o): return struct.unpack_from("<i", blob, o)[0]

    def name_of(rel):
        if not (1 <= rel < poolLen):
            return None
        s = symPool + rel
        e = blob.index(0, s)
        nm = blob[s:e].decode("latin1", "replace")
        return nm if nm and all(0x20 <= ord(c) < 0x7F for c in nm) else None

    def code_at(t):
        # type info @+17: aggregate '00 <kind> ...' else '<kind> ...'
        return blob[t + 18] if blob[t + 17] == 0x00 else blob[t + 17]

    def group_members(o, gsize):
        """Walk a GROUP's tag-0C children: child_abs = tbl2C + childptr (declaration
        order). Field byte size derived from the offset gap to the next field."""
        count = u32(o + 23)
        raw = []                                   # (name, offset, code)
        for k in range(count):
            t = tbl2C + u32(o + 27 + 4 * k)
            if not (tbl2C <= t < tbl34) or blob[t] != 0x0C:
                continue
            nm = name_of(u32(t + 5))
            if nm is None:
                continue
            raw.append((nm, i32(t + 9), code_at(t)))
        # only trust a fully-resolved flat group (every claimed child decoded to a
        # named tag-0C field); partial/DIM'd aggregates fall back to a byte blob.
        if len(raw) != count or count == 0:
            return []
        raw.sort(key=lambda r: r[1])               # by offset
        members = []
        for i, (nm, off, code) in enumerate(raw):
            nxt = raw[i + 1][1] if i + 1 < len(raw) else gsize
            members.append(Member(nm, off, code, max(1, nxt - off)))
        return members

    # recover linkBase = mode of (off - link) over plausible tag-04/0C records
    votes = Counter()
    o = tbl2C
    while o < tbl34 - 17:
        if blob[o] in (0x04, 0x0C) and name_of(u32(o + 5)):
            votes[(o - u32(o + 1)) & 0xFFFFFFFF] += 1
        o += 1
    if not votes:
        return []
    link_base = votes.most_common(1)[0][0]

    out = []
    o = tbl2C
    while o < tbl34 - 21:
        if (blob[o] == 0x04 and ((o - u32(o + 1)) & 0xFFFFFFFF) == link_base
                and name_of(u32(o + 5))):
            name = name_of(u32(o + 5))
            rva = u32(o + 9)
            # type info @+17: aggregate '00 <kind> <u32 size>' else '<kind> <u32 size>'
            if blob[o + 17] == 0x00:
                kind = blob[o + 18]
                size = u32(o + 19)
            else:
                kind = blob[o + 17]
                size = u32(o + 18)
            members = group_members(o, size) if (blob[o+17] == 0x00 and kind == 0x08) else []
            out.append(GlobalSym(name, rva, size, kind, members))
        o += 1
    return out


def read_procs(exe_path: str, text_lo: int, text_hi: int) -> list:
    """Every proc/method/routine DEFINITION from the +0x2C tree, including local
    (non-public) methods — the data the MAP lacks. A definition is a 12-byte
    `{u32 nameRef, u32 entryRVA, u32 moduleBackref}` (the tail of a tag-04 record)
    where moduleBackref is one of the +0x28 array values, entryRVA is in .text,
    and nameRef points at a NUL-preceded name in the +0x20 pool. (CA-Debugger
    filter.) Returns [(name, rva)] deduped by name; module attribution is done by
    the caller via the +0x1C line ranges — the +0x28 backref index does NOT match
    the +0x1C moduleIdx in all builds.
    """
    data = open(exe_path, "rb").read()
    blob = data[_find_blob(data):]
    t = _toc(blob)
    symPool, backref, tbl2C, tbl34 = t["symPool"], t["backref"], t["tbl2C"], t["tbl34"]
    hdr = struct.unpack_from("<" + "I" * 14, blob, 4)
    modcount = hdr[8]
    poolLen = backref - symPool

    def u32(o): return struct.unpack_from("<I", blob, o)[0]
    backset = {u32(backref + 4 * i) for i in range(modcount)}

    def name_of(rel):
        if not (1 <= rel < poolLen) or blob[symPool + rel - 1] != 0:
            return None                          # defs are NUL-preceded in the pool
        s = symPool + rel
        e = blob.index(0, s)
        nm = blob[s:e].decode("latin1", "replace")
        return nm if nm and all(0x20 <= ord(c) < 0x7F for c in nm) else None

    out = {}
    i = tbl2C
    while i + 12 <= tbl34:
        if u32(i + 8) in backset:
            rva = u32(i + 4)
            if text_lo <= rva < text_hi:
                nm = name_of(u32(i))
                if nm:
                    out.setdefault(nm, rva)
        i += 1
    return sorted(out.items(), key=lambda kv: kv[1])


@dataclass
class Local:
    name: str
    frame_off: int     # frame-pointer-relative offset (negative = below the frame ptr)
    code: int          # Clarion type-code byte (0x11 int, 0x18 string, 0x16 ref, ...)
    target: int = 0    # for a reference (code 0x16): the referent's type code (0x18 STRING, 0x08 group, ...)
    size: int = 0      # char count for a STRING referent / byte size for a DECIMAL
    places: int = 0    # DECIMAL/PDECIMAL scale (digits after the decimal point)


def read_locals(exe_path: str, text_lo: int, text_hi: int) -> dict:
    """Local variables + parameters per procedure, from the +0x2C tree.

    A local is a tag-04 record whose 2nd field is a NEGATIVE frame offset (vs a
    proc's .text entry RVA or a global's data RVA). After the frame offset and a
    link field comes `<storage:1><typecode:1>` (storage 0x02 = by-ref/param,
    0x04 = auto local; typecode is the usual Clarion vocabulary). Locals are
    scoped lexically: each belongs to the most recent preceding proc record (one
    whose 2nd field is a .text entry RVA). Returns {proc_entry_rva: [Local,...]}.
    """
    data = open(exe_path, "rb").read()
    blob = data[_find_blob(data):]
    t = _toc(blob)
    symPool, backref, tbl2C, tbl34 = t["symPool"], t["backref"], t["tbl2C"], t["tbl34"]
    poolLen = backref - symPool

    def u32(o): return struct.unpack_from("<I", blob, o)[0]
    def i32(o): return struct.unpack_from("<i", blob, o)[0]

    def name_of(rel):
        if not (1 <= rel < poolLen) or blob[symPool + rel - 1] != 0:
            return None
        s = symPool + rel
        e = blob.index(0, s)
        nm = blob[s:e].decode("latin1", "replace")
        return nm if nm and all(0x20 <= ord(c) < 0x7F for c in nm) else None

    out = {}
    cur = None                                   # current proc entry RVA
    p = tbl2C
    while p + 19 <= tbl34:
        if blob[p] == 0x04 or blob[p] == 0x05:
            nm = name_of(u32(p + 5))
            if nm:
                f3 = u32(p + 9)
                if text_lo <= f3 < text_hi:       # proc: entry RVA in .text
                    cur = f3
                    out.setdefault(cur, [])
                elif (f3 & 0x80000000) and cur is not None:   # negative -> local
                    code = blob[p + 18]           # typecode (after storage byte @+17)
                    target = size = places = 0
                    if code == 0x16:                       # reference
                        if p + 23 < tbl34:
                            target = blob[p + 23]
                        # &STRING char count lives in the string leaf; the ref
                        # indirection puts it 5 bytes past the inline-string slot.
                        if target == 0x18 and p + 50 <= tbl34:
                            size = u32(p + 46)
                    elif code == 0x18 and p + 45 <= tbl34:  # inline STRING/CSTRING/PSTRING
                        # leaf: 18 pA pB | 14 01 00 00 00 (char) | 0f pC 01 00 00 00
                        #       <count u32 @+41>
                        size = u32(p + 41)
                    elif code in (0x11, 0x12, 0x13, 0x25) and p + 23 <= tbl34:
                        size = u32(p + 19)                 # scalar byte width (SHORT=2,LONG=4,SREAL=4,...)
                    elif code in (0x23, 0x24) and p + 24 <= tbl34:
                        # DECIMAL/PDECIMAL: byte size u32 @+19, scale @+23
                        # (e.g. DECIMAL(7,2) -> ...23 04 00 00 00 02 05: size=4 scale=2)
                        size = u32(p + 19)
                        places = blob[p + 23]
                    out[cur].append(Local(nm, i32(p + 9), code, target, size, places))
        p += 1
    return out


if __name__ == "__main__":
    import sys
    sys.path.insert(0, ".")
    from pe.pe_sections import read_pe
    exe = sys.argv[1] if len(sys.argv) > 1 else \
        r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard/TestDashboard.exe"
    pe = read_pe(exe)
    gs = read_globals(exe)
    data_g = []
    for g in gs:
        so = pe.rva_to_seg_off(g.rva)
        if so and not pe.sections[so[0] - 1].is_code:
            data_g.append((g, so))
    print(f"tag-04 records: {len(gs)}   data globals: {len(data_g)}")
    groups = [g for g, _ in data_g if g.members]
    print(f"group globals with members: {len(groups)}")
    for g, so in data_g[:16]:
        print(f"  {g.name:32} {pe.sections[so[0]-1].name:8} +{so[1]:#08x} "
              f"size={g.size} kind=0x{g.kind:02x} members={len(g.members)}")
    for g in groups[:3]:
        print(f"\n  {g.name} (size={g.size}):")
        for m in g.members:
            print(f"     +{m.offset:<5} {m.name:24} code=0x{m.code:02x} size={m.size}")
