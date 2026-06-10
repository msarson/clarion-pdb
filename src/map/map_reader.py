"""
Reader for the TopSpeed/Clarion linker MAP file.

Two useful sections:
  * the segment table (top): `VA  length  class  segname`  (class = Code / Initialized Data / ...)
  * the by-address publics list: `VA  symbolname`  (one token name, no spaces)

For v1 (publics) we use the by-address list directly: it already gives the
final virtual address of every public symbol, including procedures, methods
(mangled `@F..`), and data (`VMT$..`, `$..`).
"""
from __future__ import annotations
from dataclasses import dataclass
import re

# public line: VA then a single non-space token (the symbol), to end of line.
_PUBLIC = re.compile(r"^\s*([0-9A-Fa-f]{4,8})\s+(\S+)\s*$")
# segment line: VA  length(hex)  class-phrase  segname
_SEGMENT = re.compile(r"^\s*([0-9A-Fa-f]{4,8})\s+([0-9A-Fa-f]+)\s+"
                      r"(Code|Initialized Data|Uninitialized Data|[A-Za-z ]+?)\s{2,}(\S+)\s*$")


@dataclass
class Public:
    va: int
    name: str


@dataclass
class Segment:
    va: int
    length: int
    cls: str
    name: str


def read_map(path: str):
    publics, segments = [], []
    seen = set()
    for line in open(path, encoding="latin1"):
        ms = _SEGMENT.match(line)
        if ms:
            segments.append(Segment(int(ms.group(1), 16), int(ms.group(2), 16),
                                    ms.group(3).strip(), ms.group(4)))
            continue
        mp = _PUBLIC.match(line)
        if mp:
            name = mp.group(2)
            # skip import-thunk style names (contain ':' or ',') — already excluded by \S+ if they have commas? keep guard
            if ":" in name or "," in name:
                continue
            va = int(mp.group(1), 16)
            key = (va, name)
            if key in seen:
                continue
            seen.add(key)
            publics.append(Public(va, name))
    return publics, segments


if __name__ == "__main__":
    import sys
    p = sys.argv[1] if len(sys.argv) > 1 else \
        r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard/map/debug/TestDashboard.MAP"
    pubs, segs = read_map(p)
    print(f"publics: {len(pubs)}   segments: {len(segs)}")
    print("sample publics:")
    for pub in pubs[:6]:
        print(f"   0x{pub.va:X}  {pub.name}")
    meth = [x for x in pubs if "@F" in x.name]
    vmt = [x for x in pubs if x.name.startswith("VMT")]
    print(f"methods(@F): {len(meth)}   VMT*: {len(vmt)}")
