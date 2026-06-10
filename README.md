# clarion-pdb

Generate Microsoft **PDB** files for **Clarion** (TopSpeed) binaries so they can be
debugged in modern Windows debuggers — WinDbg (+ Time-Travel), Visual Studio,
VS Code — and used for crash-dump / ETW symbolication. Clarion ships its own
proprietary `TSWD` debug info (no CodeView/PDB); this project translates it.

> Full reverse-engineering analysis: **`docs/TestDashboard-DebugInfo-Analysis.md`**
> Plan, decisions, progress: **`PDB-Generation-Plan.md`**
> Research: **`docs/research/`**

## Status

**Phase 1 (proof + data extraction) — DONE & tested (6/6).**
- Reads Clarion's debug data from the linked PE: publics (linker MAP), source
  lines (TSWD line table, pre-relocated), procedures, and the type/method/VMT
  info (decoded in the analysis).
- Emits a PDB via the `llvm-pdbutil yaml2pdb` **spike** and patches an RSDS
  entry into a copy of the EXE so a debugger binds it.
- **Proven:** `llvm-symbolizer` resolves function names from a Clarion EXE that
  had no MS debug info (e.g. `0x4026B4 → VIEWHISTORY@F10ERRORCLASS`). Source
  lines are correct *in* the PDB (`dump -l` shows `StringTheory.clw:161`).

**Known ceiling:** `yaml2pdb` cannot emit DBI **section contributions**, so
lines/procedures don't *resolve* in a debugger (publics do, via the GSI hash).
→ Phase 2 swaps the spike for the real LLVM `PDBFileBuilder`, which builds
contributions automatically. All the *data* is already correct and validated.

## Layout

```
src/
  omf/omf_reader.py      OMF object reader (records + 0xD3 debug COMENTs)
  pe/pe_sections.py      PE32 section table + RVA->(seg,off)
  pe/rsds_patch.py       add an RSDS/CodeView debug entry to a PE copy
  map/map_reader.py      linker MAP: by-address publics + segments
  tswd/tswd_lines.py     decode the TSWD line table ([line][RVA], relocated)
  cdm/ir.py              CodeView IR (JSON) — the back-end contract
tests/
  test_pipeline.py       regression suite (6 tests)
  gen_publics_pdb.py     v1a generator (publics)
  gen_lines_pdb.py       v1b generator (+ source lines)
  gen_full_pdb.py        v3 generator (+ S_GPROC32 procedures)
docs/                    analysis, plan, research
```

## Run

Requires Python 3 and LLVM tools (scoop: `scoop install llvm`; the tools are
called by full path from `~/scoop/apps/llvm/current/bin`).

```powershell
# regression tests (data correctness + e2e publics resolution)
python tests/test_pipeline.py

# produce the CodeView IR for a binary (front-end -> back-end contract)
python src/cdm/ir.py <exe> <map> out.ir.json
```

## Phase 2 (next)

Build a small C++ emitter that reads `ir.json` and writes a PDB via LLVM
`PDBFileBuilder` (the LLD pattern; builds section contributions + TPI hashes).
Needs LLVM **dev libraries** (scoop's LLVM is tools-only):

```powershell
# one-time, heavy (multi-hour source build) — using the vcpkg bundled with VS
& "C:\Program Files\Microsoft Visual Studio\18\Community\VC\vcpkg\vcpkg.exe" install llvm:x64-windows
```

Then re-run the symbolize tests — lines and procedures are expected to resolve.
The shipped tool is intended to be a single self-contained exe (LLVM linked in;
no dependencies for the Clarion developer using it).
