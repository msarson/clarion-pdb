"""
OMF (Relocatable Object Module Format, 32-bit / OMF-386) reader.

Parses the TopSpeed/Clarion `.obj` files into structured records. Surfaces the
records the PDB front-end needs: module name (THEADR), the LNAMES name table,
segment definitions (SEGDEF32), groups (GRPDEF), public symbols (PUBDEF32),
externals (EXTDEF), line numbers (LINNUM32), and raw COMENT records (the debug
info — incl. the proprietary 0xD3 type/symbol records, decoded separately).

Reference: analysis docs/TestDashboard-DebugInfo-Analysis.md §6.
Record framing: [type:u8][reclen:u16][data: reclen-1][checksum:u8].
Indices: 1 byte if high bit clear, else ((b&0x7f)<<8)|next.
"""
from __future__ import annotations
from dataclasses import dataclass, field
import struct

# OMF record type bytes we care about
T_THEADR   = 0x80
T_COMENT   = 0x88
T_MODEND   = 0x8A
T_MODEND32 = 0x8B
T_EXTDEF   = 0x8C
T_PUBDEF   = 0x90
T_PUBDEF32 = 0x91
T_LINNUM   = 0x94
T_LINNUM32 = 0x95
T_LNAMES   = 0x96
T_SEGDEF   = 0x98
T_SEGDEF32 = 0x99
T_GRPDEF   = 0x9A
T_FIXUPP   = 0x9C
T_FIXUPP32 = 0x9D
T_LEDATA   = 0xA0
T_LEDATA32 = 0xA1
T_LIDATA   = 0xA2
T_LIDATA32 = 0xA3

RECORD_NAMES = {
    0x80: "THEADR", 0x82: "LHEADR", 0x88: "COMENT", 0x8A: "MODEND", 0x8B: "MODEND32",
    0x8C: "EXTDEF", 0x90: "PUBDEF", 0x91: "PUBDEF32", 0x94: "LINNUM", 0x95: "LINNUM32",
    0x96: "LNAMES", 0x98: "SEGDEF", 0x99: "SEGDEF32", 0x9A: "GRPDEF", 0x9C: "FIXUPP",
    0x9D: "FIXUPP32", 0xA0: "LEDATA", 0xA1: "LEDATA32", 0xA2: "LIDATA", 0xA3: "LIDATA32",
    0xB0: "COMDEF", 0xB6: "BAKPAT",
}


@dataclass
class SegDef:
    index: int            # 1-based segment index (order of SEGDEF records)
    name_idx: int         # LNAMES index of segment name
    class_idx: int        # LNAMES index of class name
    length: int
    name: str = ""
    cls: str = ""


@dataclass
class Public:
    name: str
    offset: int
    seg_idx: int          # SEGDEF index this public is relative to
    group_idx: int
    type_idx: int


@dataclass
class LineNumbers:
    seg_idx: int
    group_idx: int
    entries: list          # list[(line:int, offset:int)]


@dataclass
class Coment:
    cclass: int           # comment class byte
    attr: int
    data: bytes           # bytes after the class byte


@dataclass
class OmfModule:
    path: str
    name: str = ""
    lnames: list = field(default_factory=list)          # 1-based: lnames[0] is placeholder
    segdefs: list = field(default_factory=list)         # list[SegDef]
    publics: list = field(default_factory=list)         # list[Public]
    externals: list = field(default_factory=list)       # list[str]
    linenums: list = field(default_factory=list)        # list[LineNumbers]
    coments: list = field(default_factory=list)         # list[Coment]
    record_hist: dict = field(default_factory=dict)

    def seg_name(self, idx: int) -> str:
        for s in self.segdefs:
            if s.index == idx:
                return s.name
        return f"<seg#{idx}>"

    def coments_of_class(self, cclass: int):
        return [c for c in self.coments if c.cclass == cclass]


def _read_index(buf: bytes, pos: int):
    b = buf[pos]
    if b & 0x80:
        return ((b & 0x7F) << 8) | buf[pos + 1], pos + 2
    return b, pos + 1


def _read_cstr_counted(buf: bytes, pos: int):
    """OMF length-prefixed (counted) string: [len:u8][bytes]."""
    n = buf[pos]
    s = buf[pos + 1: pos + 1 + n].decode("latin1")
    return s, pos + 1 + n


def read_module(path: str) -> OmfModule:
    data = open(path, "rb").read()
    mod = OmfModule(path=path, lnames=[""])  # index 0 reserved
    off = 0
    n = len(data)
    while off + 3 <= n:
        rtype = data[off]
        rlen = data[off + 1] | (data[off + 2] << 8)
        body = data[off + 3: off + 3 + rlen - 1]   # excl. checksum
        nm = RECORD_NAMES.get(rtype, f"0x{rtype:02X}")
        mod.record_hist[nm] = mod.record_hist.get(nm, 0) + 1

        if rtype == T_THEADR:
            mod.name, _ = _read_cstr_counted(body, 0)

        elif rtype == T_LNAMES:
            p = 0
            while p < len(body):
                s, p = _read_cstr_counted(body, p)
                mod.lnames.append(s)

        elif rtype in (T_SEGDEF32, T_SEGDEF):
            p = 0
            acbp = body[p]; p += 1
            align = (acbp >> 5) & 7
            if align == 0:               # absolute: frame(2)+offset(1)
                p += 3
            if rtype == T_SEGDEF32:
                length = struct.unpack_from("<I", body, p)[0]; p += 4
            else:
                length = struct.unpack_from("<H", body, p)[0]; p += 2
            name_idx, p = _read_index(body, p)
            class_idx, p = _read_index(body, p)
            idx = len(mod.segdefs) + 1
            sd = SegDef(index=idx, name_idx=name_idx, class_idx=class_idx, length=length)
            mod.segdefs.append(sd)

        elif rtype in (T_PUBDEF32, T_PUBDEF):
            p = 0
            grp, p = _read_index(body, p)
            seg, p = _read_index(body, p)
            if seg == 0:                 # base frame present
                p += 2
            while p < len(body):
                name, p = _read_cstr_counted(body, p)
                if rtype == T_PUBDEF32:
                    puboff = struct.unpack_from("<I", body, p)[0]; p += 4
                else:
                    puboff = struct.unpack_from("<H", body, p)[0]; p += 2
                tidx, p = _read_index(body, p)
                mod.publics.append(Public(name, puboff, seg, grp, tidx))

        elif rtype == T_EXTDEF:
            p = 0
            while p < len(body):
                name, p = _read_cstr_counted(body, p)
                _tidx, p = _read_index(body, p)
                mod.externals.append(name)

        elif rtype in (T_LINNUM32, T_LINNUM):
            p = 0
            grp, p = _read_index(body, p)
            seg, p = _read_index(body, p)
            entries = []
            rec_sz = 6 if rtype == T_LINNUM32 else 4
            while p + rec_sz <= len(body):
                line = struct.unpack_from("<H", body, p)[0]
                if rtype == T_LINNUM32:
                    lineoff = struct.unpack_from("<I", body, p + 2)[0]
                else:
                    lineoff = struct.unpack_from("<H", body, p + 2)[0]
                entries.append((line, lineoff))
                p += rec_sz
            mod.linenums.append(LineNumbers(seg, grp, entries))

        elif rtype == T_COMENT:
            if len(body) >= 2:
                mod.coments.append(Coment(cclass=body[1], attr=body[0], data=body[2:]))

        off += 3 + rlen
        if rtype in (T_MODEND, T_MODEND32):
            break

    # resolve segdef names
    for s in mod.segdefs:
        if s.name_idx < len(mod.lnames):
            s.name = mod.lnames[s.name_idx]
        if s.class_idx < len(mod.lnames):
            s.cls = mod.lnames[s.class_idx]
    return mod


if __name__ == "__main__":
    import sys
    p = sys.argv[1] if len(sys.argv) > 1 else \
        r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard/obj/debug/ABERROR.obj"
    m = read_module(p)
    print(f"module : {m.name}  ({p})")
    print(f"records: {dict(sorted(m.record_hist.items(), key=lambda x:-x[1]))}")
    print(f"lnames : {len(m.lnames)-1}   segdefs: {len(m.segdefs)}   "
          f"publics: {len(m.publics)}   externals: {len(m.externals)}")
    nlines = sum(len(l.entries) for l in m.linenums)
    print(f"linnum : {len(m.linenums)} records, {nlines} line entries")
    cc = {}
    for c in m.coments:
        cc[c.cclass] = cc.get(c.cclass, 0) + 1
    print(f"coment classes: {{ " + ", ".join(f'0x{k:02X}:{v}' for k, v in sorted(cc.items())) + " }")
    print("\nfirst 6 code segdefs:")
    for s in m.segdefs[:6]:
        print(f"   #{s.index:<3} {s.name:<24} class={s.cls:<8} len=0x{s.length:X}")
    print("\nfirst 6 publics:")
    for pub in m.publics[:6]:
        print(f"   {pub.name:<40} seg#{pub.seg_idx} +0x{pub.offset:X}")
