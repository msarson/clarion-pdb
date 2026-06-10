"""
Clarion Debug Model -> CodeView IR (the front-end / back-end contract).

This is the stable, emitter-agnostic intermediate the production back-end
(LLVM PDBFileBuilder, phase 2) consumes. The Python front-end (OMF/PE/MAP/TSWD
readers) produces it; the C++ emitter reads the JSON and writes a real PDB with
section contributions + TPI hashes (which the yaml2pdb spike cannot do).

IR shape (JSON):
{
  "machine": "x86",
  "image_base": 4194304,
  "sections": [ {"name": ".text", "rva": 4096, "vsize": ..., "rawsize": ...,
                 "rawptr": ..., "characteristics": ..., "code": true}, ... ],
  "publics":  [ {"seg": 1, "off": 5812, "name": "...", "code": true}, ... ],
  "modules":  [ {"file": "StringTheory.clw",
                 "procs": [ {"seg":1, "off":..., "size":..., "name":"..."} ],
                 "lines": [ {"seg":1, "off":..., "line":161} ] }, ... ]
}
All addresses are section-relative (seg = 1-based PE section, off = offset in it).
"""
from __future__ import annotations
import os
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ))
from pe.pe_sections import read_pe              # noqa: E402
from map.map_reader import read_map              # noqa: E402
from tswd.tswd_lines import read_tswd            # noqa: E402


def _seg_to_source(name: str, source_files: list) -> str:
    stem = (name[:-5] if name.upper().endswith("_TEXT") else name).upper()
    for sf in source_files:
        if os.path.splitext(sf)[0].upper() == stem:
            return sf
    return name


def build_ir(exe: str, mapf: str) -> dict:
    pe = read_pe(exe)
    pubs, segs = read_map(mapf)
    source_files, entries = read_tswd(exe)
    code_segs = sorted([s for s in segs if "Code" in s.cls], key=lambda s: s.va)

    def seg_for_va(va):
        for s in code_segs:
            if s.va <= va < s.va + s.length:
                return s
        return None

    ir = {
        "machine": "x86" if pe.machine == 0x14C else "x64",
        "image_base": pe.image_base,
        "sections": [{"name": s.name, "rva": s.vaddr, "vsize": s.vsize,
                      "rawsize": s.rawsize, "rawptr": s.rawptr,
                      "characteristics": s.characteristics, "code": s.is_code}
                     for s in pe.sections],
        "publics": [], "modules": [],
    }

    for p in pubs:
        so = pe.va_to_seg_off(p.va)
        if so is None:
            continue
        seg, off = so
        ir["publics"].append({"seg": seg, "off": off, "name": p.name,
                              "code": pe.sections[seg - 1].is_code})

    mods: dict[str, dict] = {}

    # procedures from code publics (grouped by module, sized by gap)
    by_seg = {}
    for p in pubs:
        so = pe.va_to_seg_off(p.va)
        if so is None or not pe.sections[so[0] - 1].is_code:
            continue
        s = seg_for_va(p.va)
        if s:
            by_seg.setdefault(id(s), (s, []))[1].append((p.va, p.name))
    for _k, (s, lst) in by_seg.items():
        lst.sort()
        m = mods.setdefault(_seg_to_source(s.name, source_files),
                            {"procs": [], "lines": []})
        end = s.va + s.length
        for i, (va, name) in enumerate(lst):
            nxt = lst[i + 1][0] if i + 1 < len(lst) else end
            m["procs"].append({"seg": 1, "off": pe.va_to_seg_off(va)[1],
                               "size": max(1, nxt - va), "name": name})

    # source lines (TSWD LT1)
    seen = {}
    for e in entries:
        va = pe.image_base + e.rva
        s = seg_for_va(va)
        so = pe.rva_to_seg_off(e.rva)
        if not s or so is None or so[0] != 1:
            continue
        f = _seg_to_source(s.name, source_files)
        seen.setdefault(f, {})[so[1]] = e.line
    for f, offmap in seen.items():
        mods.setdefault(f, {"procs": [], "lines": []})
        mods[f]["lines"] = [{"seg": 1, "off": o, "line": ln}
                            for o, ln in sorted(offmap.items())]

    for f, m in sorted(mods.items()):
        ir["modules"].append({"file": f, "procs": sorted(m["procs"], key=lambda x: x["off"]),
                              "lines": m["lines"]})
    return ir


if __name__ == "__main__":
    base = r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard"
    exe = sys.argv[1] if len(sys.argv) > 1 else f"{base}/TestDashboard.exe"
    mapf = sys.argv[2] if len(sys.argv) > 2 else f"{base}/map/debug/TestDashboard.MAP"
    out = sys.argv[3] if len(sys.argv) > 3 else \
        r"F:/Playground/DiscoverClarion/clarion-pdb/tests/spike/testdashboard.ir.json"
    ir = build_ir(exe, mapf)
    json.dump(ir, open(out, "w"), indent=1)
    print("wrote", out)
    print(f"sections={len(ir['sections'])} publics={len(ir['publics'])} "
          f"modules={len(ir['modules'])} "
          f"procs={sum(len(m['procs']) for m in ir['modules'])} "
          f"lines={sum(len(m['lines']) for m in ir['modules'])}")
