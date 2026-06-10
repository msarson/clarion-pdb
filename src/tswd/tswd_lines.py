"""
Decode the (already-relocated) line tables from the appended TSWD debug blob
in a linked Clarion PE.

The blob holds two `[line:u16][RVA:u32]` tables (stream dir entries 4 and 5),
plus a source-file name table (dir entry 2). Unlike the OMF `LINNUM` records,
these addresses are final image RVAs, so no per-segment relocation is needed
(the linker already placed everything). Source-file association is recovered
separately by mapping each entry's RVA to the owning module via the linker MAP
segment table (see map_reader / the lines generator).

Reference: analysis docs §3.2 / §6.
"""
from __future__ import annotations
from dataclasses import dataclass
import struct


@dataclass
class LineEntry:
    line: int
    rva: int


def _find_blob(data: bytes) -> int:
    """Locate the appended TSWD blob: a 'TSWD' whose stream dir[2] == 0xC8."""
    start = 0
    while True:
        i = data.find(b"TSWD", start)
        if i < 0:
            raise ValueError("TSWD blob not found")
        # dir dwords begin at +4; dir[2] (source-file table) is 0xC8 in known builds
        if struct.unpack_from("<I", data, i + 4 + 2 * 4)[0] == 0xC8:
            return i
        start = i + 1


def read_tswd(exe_path: str):
    data = open(exe_path, "rb").read()
    blob_off = _find_blob(data)
    blob = data[blob_off:]
    hdr = struct.unpack_from("<" + "I" * 14, blob, 4)
    src_off, _d3, lt1, lt2, types_sub = hdr[2], hdr[3], hdr[4], hdr[5], hdr[6]

    # source-file names: null-terminated strings from dir[2] up to dir[3]
    src_region = blob[src_off:_d3]
    source_files = [s.decode("latin1") for s in src_region.split(b"\0") if s]

    # line table: [line:u16][rva:u32] in dir[4]..dir[5]. (dir[5]..dir[6] is a
    # different structure — NOT a line table; decoding it yields garbage RVAs.)
    entries = []
    p = lt1
    while p + 6 <= lt2:
        line = blob[p] | (blob[p + 1] << 8)
        rva = struct.unpack_from("<I", blob, p + 2)[0]
        if line:
            entries.append(LineEntry(line, rva))
        p += 6
    return source_files, entries


if __name__ == "__main__":
    import sys
    exe = sys.argv[1] if len(sys.argv) > 1 else \
        r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard/TestDashboard.exe"
    files, ents = read_tswd(exe)
    print(f"source files: {len(files)}")
    for f in files[:8]:
        print("   ", f)
    print(f"line entries: {len(ents)}")
    rmin = min(e.rva for e in ents); rmax = max(e.rva for e in ents)
    print(f"rva range: 0x{rmin:X}..0x{rmax:X}")
    print("sample:", [(e.line, hex(e.rva)) for e in ents[:6]])
