"""
v3 generator: publics + per-module procedures (S_GPROC32) + source lines.

Procedures come from the MAP code publics, grouped into modules by
address -> MAP code-segment -> source file (the same mapping used for lines).
Emitting S_GPROC32 in each module's symbol stream gives yaml2pdb the
address->module association it needs, which makes BOTH function names and the
(v1b) source lines resolve in a debugger/symbolizer.

Each proc's size is the gap to the next proc in the same segment (last proc
runs to the segment end). FunctionType is 0 (untyped) for v3; v2 will supply
real LF_PROCEDURE types.
"""
from __future__ import annotations
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from pe.pe_sections import read_pe              # noqa: E402
from map.map_reader import read_map              # noqa: E402
from tswd.tswd_lines import read_tswd            # noqa: E402


def yq(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def seg_to_source(name: str, source_files: list) -> str:
    stem = (name[:-5] if name.upper().endswith("_TEXT") else name).upper()
    for sf in source_files:
        if os.path.splitext(sf)[0].upper() == stem:
            return sf
    return name


def build(exe: str, mapf: str) -> tuple[str, dict]:
    pe = read_pe(exe)
    pubs, segs = read_map(mapf)
    source_files, entries = read_tswd(exe)

    code_segs = sorted([s for s in segs if "Code" in s.cls], key=lambda s: s.va)

    def seg_for_va(va: int):
        for s in code_segs:
            if s.va <= va < s.va + s.length:
                return s
        return None

    # modules: file -> {procs:[(off,size,name)], lines:{off:line}}
    mods: dict[str, dict] = {}

    # ---- procedures from code publics --------------------------------------
    pub_by_seg = {}  # seg -> sorted list of (va, name)
    for p in pubs:
        so = pe.va_to_seg_off(p.va)
        if so is None or not pe.sections[so[0] - 1].is_code:
            continue
        s = seg_for_va(p.va)
        if s is None:
            continue
        pub_by_seg.setdefault(id(s), (s, []))[1].append((p.va, p.name))
    nproc = 0
    for _sid, (s, lst) in pub_by_seg.items():
        lst.sort()
        file = seg_to_source(s.name, source_files)
        m = mods.setdefault(file, {"procs": [], "lines": {}})
        seg_end = s.va + s.length
        for i, (va, name) in enumerate(lst):
            nxt = lst[i + 1][0] if i + 1 < len(lst) else seg_end
            size = max(1, nxt - va)
            off = pe.va_to_seg_off(va)[1]
            m["procs"].append((off, size, name))
            nproc += 1

    # ---- source lines (v1b) ------------------------------------------------
    nline = 0
    for e in entries:
        va = pe.image_base + e.rva
        s = seg_for_va(va)
        so = pe.rva_to_seg_off(e.rva)
        if s is None or so is None or so[0] != 1:
            continue
        file = seg_to_source(s.name, source_files)
        mods.setdefault(file, {"procs": [], "lines": {}})["lines"][so[1]] = e.line
        nline += 1

    # ---- emit YAML ---------------------------------------------------------
    o = ["---", "MSF:", "  SuperBlock:", "    BlockSize:       4096",
         "PdbStream:", "  Age:             1",
         "  Guid:            '{A11C0000-C1A1-40DB-9C1A-000000000004}'",
         "  Features:        [ VC140 ]", "  Version:         VC70",
         "DbiStream:", "  VerHeader:       V70", "  Age:             1",
         f"  MachineType:     {'x86' if pe.machine == 0x14C else 'Amd64'}",
         "  Modules:"]

    for file, m in sorted(mods.items()):
        procs = sorted(m["procs"])
        lines = sorted(m["lines"].items())
        o += [f"    - Module:          {yq(file)}", "      ObjFile:         ''"]
        if lines:
            o += ["      SourceFiles:", f"        - {yq(file)}"]
        if lines:
            base = lines[0][0]
            codesize = lines[-1][0] - base + 1
            o += ["      Subsections:",
                  "        - !FileChecksums", "          Checksums:",
                  f"            - FileName:        {yq(file)}",
                  "              Kind:            None", "              Checksum:        ''",
                  "        - !Lines", f"          CodeSize:        {codesize}",
                  "          Flags:           [  ]", f"          RelocOffset:     {base}",
                  "          RelocSegment:    1", "          Blocks:",
                  f"            - FileName:        {yq(file)}", "              Lines:"]
            for off, line in lines:
                o += [f"                - Offset:          {off - base}",
                      f"                  LineStart:       {line}",
                      "                  IsStatement:     true",
                      "                  EndDelta:        0"]
            o += ["              Columns:         []"]
        o += ["      Modi:", "        Signature:       4", "        Records:"]
        if not procs:
            o[-1] = "        Records:         []"
        for off, size, name in procs:
            o += ["          - Kind:            S_GPROC32", "            ProcSym:",
                  "              PtrParent:       0", "              PtrEnd:          0",
                  "              PtrNext:         0", f"              CodeSize:        {size}",
                  "              DbgStart:        0", "              DbgEnd:          0",
                  "              FunctionType:    0", f"              Offset:          {off}",
                  "              Segment:         1", "              Flags:           [  ]",
                  f"              DisplayName:     {yq(name)}",
                  "          - Kind:            S_END", "            ScopeEndSym:     {}"]

    o.append("  SectionHeaders:")
    for s in pe.sections:
        o += [f"    - Name:            {yq(s.name)}", f"      VirtualSize:     {s.vsize}",
              f"      VirtualAddress:  {s.vaddr}", f"      SizeOfRawData:   {s.rawsize}",
              f"      PointerToRawData: {s.rawptr}", f"      Characteristics: {s.characteristics}"]

    o += ["PublicsStream:", "  Records:"]
    npub = 0
    for p in pubs:
        so = pe.va_to_seg_off(p.va)
        if so is None:
            continue
        seg, off = so
        flag = "[ Function ]" if pe.sections[seg - 1].is_code else "[  ]"
        o += ["    - Kind:            S_PUB32", "      PublicSym32:",
              f"        Flags:           {flag}", f"        Offset:          {off}",
              f"        Segment:         {seg}", f"        Name:            {yq(p.name)}"]
        npub += 1
    o.append("...")
    return "\n".join(o) + "\n", {"modules": len(mods), "procs": nproc,
                                 "lines": nline, "publics": npub}


if __name__ == "__main__":
    base = r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard"
    exe = sys.argv[1] if len(sys.argv) > 1 else f"{base}/TestDashboard.exe"
    mapf = sys.argv[2] if len(sys.argv) > 2 else f"{base}/map/debug/TestDashboard.MAP"
    out = sys.argv[3] if len(sys.argv) > 3 else \
        r"F:/Playground/DiscoverClarion/clarion-pdb/tests/spike/testdashboard.full.yaml"
    text, stats = build(exe, mapf)
    open(out, "w", encoding="utf-8").write(text)
    print("wrote", out)
    print("stats:", stats)
