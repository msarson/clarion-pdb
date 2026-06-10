"""
v1a generator: emit a publics-only PDB-YAML for a linked Clarion PE, using the
linker MAP (by-address publics) + the PE section table. Run llvm-pdbutil
yaml2pdb on the result to get a loadable PDB.

Usage:
    python gen_publics_pdb.py <exe> <map> <out.yaml>
"""
from __future__ import annotations
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from pe.pe_sections import read_pe          # noqa: E402
from map.map_reader import read_map          # noqa: E402


def yq(name: str) -> str:
    """YAML single-quoted scalar with '' escaping."""
    return "'" + name.replace("'", "''") + "'"


def generate(exe: str, mapf: str) -> tuple[str, dict]:
    pe = read_pe(exe)
    pubs, _segs = read_map(mapf)

    lines = []
    lines.append("---")
    lines.append("MSF:")
    lines.append("  SuperBlock:")
    lines.append("    BlockSize:       4096")
    lines.append("PdbStream:")
    lines.append("  Age:             1")
    lines.append("  Guid:            '{A11C0000-C1A1-40DB-9C1A-000000000001}'")
    lines.append("  Features:        [ VC140 ]")
    lines.append("  Version:         VC70")
    lines.append("DbiStream:")
    lines.append("  VerHeader:       V70")
    lines.append("  Age:             1")
    machine = "x86" if pe.machine == 0x14C else "Amd64"
    lines.append(f"  MachineType:     {machine}")
    lines.append("  SectionHeaders:")
    for s in pe.sections:
        lines.append(f"    - Name:            {yq(s.name)}")
        lines.append(f"      VirtualSize:     {s.vsize}")
        lines.append(f"      VirtualAddress:  {s.vaddr}")
        lines.append(f"      SizeOfRawData:   {s.rawsize}")
        lines.append(f"      PointerToRawData: {s.rawptr}")
        lines.append(f"      Characteristics: {s.characteristics}")
    lines.append("PublicsStream:")
    lines.append("  Records:")

    stats = {"total": len(pubs), "emitted": 0, "code": 0, "data": 0, "skipped": 0}
    for pub in pubs:
        so = pe.va_to_seg_off(pub.va)
        if so is None:
            stats["skipped"] += 1
            continue
        seg, off = so
        sec = pe.sections[seg - 1]
        flag = "[ Function ]" if sec.is_code else "[  ]"
        if sec.is_code:
            stats["code"] += 1
        else:
            stats["data"] += 1
        lines.append("    - Kind:            S_PUB32")
        lines.append("      PublicSym32:")
        lines.append(f"        Flags:           {flag}")
        lines.append(f"        Offset:          {off}")
        lines.append(f"        Segment:         {seg}")
        lines.append(f"        Name:            {yq(pub.name)}")
        stats["emitted"] += 1
    lines.append("...")
    return "\n".join(lines) + "\n", stats


if __name__ == "__main__":
    base = r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard"
    exe = sys.argv[1] if len(sys.argv) > 1 else f"{base}/TestDashboard.exe"
    mapf = sys.argv[2] if len(sys.argv) > 2 else f"{base}/map/debug/TestDashboard.MAP"
    out = sys.argv[3] if len(sys.argv) > 3 else \
        r"F:/Playground/DiscoverClarion/clarion-pdb/tests/spike/testdashboard.pub.yaml"
    yaml, stats = generate(exe, mapf)
    open(out, "w", encoding="utf-8").write(yaml)
    print(f"wrote {out}")
    print(f"stats: {stats}")
