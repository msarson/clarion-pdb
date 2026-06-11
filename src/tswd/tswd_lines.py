"""
Decode the source-line table from the appended TSWD debug blob in a linked
Clarion PE.

We read the **`+0x1C` address->line table** — the clean, complete, module-tagged
line index (8-byte `{u32 rva, u16 line, u16 moduleIdx}`, RVA-ascending, 100% in
`.text`). Each record carries the owning module index directly, so source-file
attribution is exact (`names[moduleIdx]`) — no linker-MAP guessing, and immune to
the template-similarity trap (different generated .clw files are line-for-line
identical, so binding by source content mis-attributes).

This supersedes the earlier read of the `+0x14` line-major "Table A" (which only
covered the 8 modules whose runs we could segment, ~3411 entries). The `+0x1C`
table gives every module (~21k entries here). The `+0x18` "Table B" decodes to
out-of-.text RVAs and is unused. Line numbers are per-file (verified exact:
TestDashboard.clw max line 96 == file length; TestDashboard001.clw 770 == length).

TOC (blob-relative u32 at blob+0x04+4k; see analysis doc §3 and the cross-decode
in F:/Playground/CA-Debugger/docs/TSWD-format.md):
  hdr[1] +0x08  module-name offset array (u32 offsets into the name pool)
  hdr[2] +0x0C  module-name string pool (null-terminated .clw/.c names)
  hdr[4] +0x14  Table A (line-major 6-byte; cross-check/fallback only)
  hdr[6] +0x1C  ADDRESS->LINE table (the one used here)
  hdr[7] +0x20  symbol-name string pool (bounds the +0x1C table)
  hdr[8] +0x24  module count

Reference: analysis docs §3 / §6.
"""
from __future__ import annotations
from dataclasses import dataclass
import struct


@dataclass
class LineEntry:
    rva: int
    line: int
    module_idx: int            # index into the module-name array (read_tswd names[])


def _find_blob(data: bytes) -> int:
    """Locate the appended TSWD blob (the TOC). There are two 'TSWD' tags: the
    28-byte PE debug-directory descriptor (its TOC offset fields are zero, and it
    points at the real blob) and the real TOC. Identify the TOC structurally:
    the stream offsets +0x08 < +0x0C < +0x14 < +0x1C < +0x20 must be strictly
    ascending and non-zero, with a sane module count at +0x24. Build-agnostic
    (header-size and individual offsets vary per build)."""
    start = 0
    while True:
        i = data.find(b"TSWD", start)
        if i < 0:
            raise ValueError("TSWD blob not found")
        if i + 4 + 14 * 4 <= len(data):
            h = struct.unpack_from("<14I", data, i + 4)
            name_arr, name_pool, tableA, addrline, sympool, modcount = \
                h[1], h[2], h[4], h[6], h[7], h[8]
            if (0 < name_arr < name_pool < tableA < addrline < sympool
                    and 0 < modcount < 0x10000):
                return i
        start = i + 1


def _module_names(blob: bytes, name_arr: int, name_pool: int, count: int) -> list[str]:
    names = []
    for i in range(count):
        off = struct.unpack_from("<I", blob, name_arr + 4 * i)[0]
        end = blob.index(0, name_pool + off)
        names.append(blob[name_pool + off:end].decode("latin1"))
    return names


def read_tswd(exe_path: str):
    """Return (module_names, line_entries).

    module_names[module_idx] -> source .clw/.c name (canonical module ordering).
    line_entries: list[LineEntry(rva, line, module_idx)] from the +0x1C table.
    """
    data = open(exe_path, "rb").read()
    blob = data[_find_blob(data):]
    hdr = struct.unpack_from("<" + "I" * 14, blob, 4)
    name_arr, name_pool = hdr[1], hdr[2]
    addrline, sympool, modcount = hdr[6], hdr[7], hdr[8]

    names = _module_names(blob, name_arr, name_pool, modcount)

    entries = []
    p = addrline
    while p + 8 <= sympool:
        rva, line, mod = struct.unpack_from("<IHH", blob, p)
        if line:
            entries.append(LineEntry(rva, line, mod))
        p += 8
    return names, entries


if __name__ == "__main__":
    import sys
    exe = sys.argv[1] if len(sys.argv) > 1 else \
        r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard/TestDashboard.exe"
    names, ents = read_tswd(exe)
    print(f"modules: {len(names)}   line entries: {len(ents)}")
    rmin = min(e.rva for e in ents); rmax = max(e.rva for e in ents)
    print(f"rva range: 0x{rmin:X}..0x{rmax:X}")
    used = sorted({e.module_idx for e in ents})
    print(f"modules with code: {len(used)}")
    for e in ents[:4]:
        print(f"   0x{e.rva:X}  {names[e.module_idx]} line {e.line}")
