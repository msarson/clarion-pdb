"""
v1b generator: publics + source lines for a linked Clarion PE.

Lines come from the (pre-relocated) TSWD line tables; each entry's RVA is mapped
to a source file via the linker MAP segment ranges (RVA -> module _TEXT segment
-> .clw). Emits a PDB-YAML with one module per source file carrying a !Lines
subsection, plus the v1a publics. Run llvm-pdbutil yaml2pdb on the result.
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
    """Map a MAP code-segment name (e.g. TESTDASHBOARD001_TEXT) to a .clw."""
    stem = name[:-5] if name.upper().endswith("_TEXT") else name
    stem = stem.upper()
    for sf in source_files:
        if os.path.splitext(sf)[0].upper() == stem:
            return sf
    return name  # fall back to the segment name as a pseudo-file


def build(exe: str, mapf: str) -> tuple[str, dict]:
    pe = read_pe(exe)
    pubs, segs = read_map(mapf)
    source_files, entries = read_tswd(exe)

    # code-segment ranges -> source file
    code_ranges = []  # (va_start, va_end, file)
    for s in segs:
        if "Code" in s.cls:
            code_ranges.append((s.va, s.va + s.length, seg_to_source(s.name, source_files)))
    code_ranges.sort()

    def file_for_va(va: int):
        for a, b, f in code_ranges:
            if a <= va < b:
                return f
        return None

    # group line entries by file -> sorted (offset_in_text, line); .text == seg 1
    per_file = {}
    stats = {"entries": len(entries), "mapped": 0, "unmapped": 0}
    for e in entries:
        va = pe.image_base + e.rva
        f = file_for_va(va)
        so = pe.rva_to_seg_off(e.rva)
        if f is None or so is None or so[0] != 1:
            stats["unmapped"] += 1
            continue
        per_file.setdefault(f, {})[so[1]] = e.line  # dedupe by offset
        stats["mapped"] += 1
    stats["files"] = len(per_file)

    out = ["---", "MSF:", "  SuperBlock:", "    BlockSize:       4096",
           "PdbStream:", "  Age:             1",
           "  Guid:            '{A11C0000-C1A1-40DB-9C1A-000000000003}'",
           "  Features:        [ VC140 ]", "  Version:         VC70",
           "DbiStream:", "  VerHeader:       V70", "  Age:             1",
           f"  MachineType:     {'x86' if pe.machine == 0x14C else 'Amd64'}",
           "  Modules:"]

    for f, offmap in sorted(per_file.items()):
        items = sorted(offmap.items())            # [(offset, line), ...]
        base = items[0][0]
        codesize = items[-1][0] - base + 1
        out += [f"    - Module:          {yq(f)}",
                "      ObjFile:         ''",
                "      SourceFiles:", f"        - {yq(f)}",
                "      Subsections:",
                "        - !FileChecksums",
                "          Checksums:",
                f"            - FileName:        {yq(f)}",
                "              Kind:            None",
                "              Checksum:        ''",
                "        - !Lines",
                f"          CodeSize:        {codesize}",
                "          Flags:           [  ]",
                f"          RelocOffset:     {base}",
                "          RelocSegment:    1",
                "          Blocks:",
                f"            - FileName:        {yq(f)}",
                "              Lines:"]
        for off, line in items:
            out += [f"                - Offset:          {off - base}",
                    f"                  LineStart:       {line}",
                    "                  IsStatement:     true",
                    "                  EndDelta:        0"]
        out += ["              Columns:         []"]   # sibling of Lines:, once per block
        out += ["      Modi:", "        Signature:       4", "        Records:         []"]

    # section headers
    out.append("  SectionHeaders:")
    for s in pe.sections:
        out += [f"    - Name:            {yq(s.name)}",
                f"      VirtualSize:     {s.vsize}",
                f"      VirtualAddress:  {s.vaddr}",
                f"      SizeOfRawData:   {s.rawsize}",
                f"      PointerToRawData: {s.rawptr}",
                f"      Characteristics: {s.characteristics}"]

    # publics
    out += ["PublicsStream:", "  Records:"]
    npub = 0
    for p in pubs:
        so = pe.va_to_seg_off(p.va)
        if so is None:
            continue
        seg, off = so
        flag = "[ Function ]" if pe.sections[seg - 1].is_code else "[  ]"
        out += ["    - Kind:            S_PUB32", "      PublicSym32:",
                f"        Flags:           {flag}",
                f"        Offset:          {off}", f"        Segment:         {seg}",
                f"        Name:            {yq(p.name)}"]
        npub += 1
    out.append("...")
    stats["publics"] = npub
    return "\n".join(out) + "\n", stats


if __name__ == "__main__":
    base = r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard"
    exe = sys.argv[1] if len(sys.argv) > 1 else f"{base}/TestDashboard.exe"
    mapf = sys.argv[2] if len(sys.argv) > 2 else f"{base}/map/debug/TestDashboard.MAP"
    out = sys.argv[3] if len(sys.argv) > 3 else \
        r"F:/Playground/DiscoverClarion/clarion-pdb/tests/spike/testdashboard.lines.yaml"
    text, stats = build(exe, mapf)
    open(out, "w", encoding="utf-8").write(text)
    print("wrote", out)
    print("stats:", stats)
