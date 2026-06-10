# Research: PDB Emission Toolchain

> **Provenance caveat:** produced by a research agent whose live web tools (WebSearch/WebFetch) were **denied**; findings are from model training knowledge (cutoff ~Aug 2025). Treat version-specific claims (LLVM 18 API surface, `yaml2pdb` schema coverage, `mspdb140` interface) as **to-be-verified against the actual installed tooling** before committing code. Directionally consistent with independently known facts.

## Options evaluated

### 1. `llvm-pdbutil yaml2pdb`
- Reads a YAML PDB representation, writes a binary PDB via the same `llvm::pdb::PDBFileBuilder` used by LLD — **not** a test-only path.
- YAML schema (LLVM 17–19) supports: PDB info stream, DBI header + module list, **section contributions**, section map, full TPI leaves (LF_POINTER/ARRAY/FIELDLIST/STRUCTURE/UNION/ENUM/BITFIELD/PROCEDURE/MFUNCTION/ARGLIST/MODIFIER/VTSHAPE/VFTABLE/(I)VBCLASS), IPI id records, module symbols (S_PUB32, S_GPROC32/LPROC32, S_REGREL32, S_LOCAL + S_DEFRANGE_FRAMEPOINTER_REL, S_COMPILE3/OBJNAME), DEBUG_S_LINES, file checksum table, GSI (derived from S_PUB32), named streams.
- Not supported: FPO/old frame data, S_HEAPALLOCSITE, S_CALLSITEINFO.
- **Verdict:** great for MVP/prototyping; tedious to hand-author correct type indices + TPI hashes; "not recommended beyond prototype."

### 2. LLVM `DebugInfo/PDB` + `DebugInfo/CodeView` C++ libraries (`PDBFileBuilder`)
- Builders: `PDBFileBuilder`, `TpiStreamBuilder`, `DbiStreamBuilder`, `GSIStreamBuilder`, `TypeTableBuilder`/`ContinuationRecordBuilder`, `SymbolSerializer`.
- Reference implementation: **`lld/COFF/PDB.cpp`** (~2,500 lines) — a near-complete working example to adapt.
- API is **not stable** across LLVM majors (breaking changes 13/14/15/17) → **pin a version (LLVM 18.1.x)**, build/static-link.
- Effort: MVP (publics+lines) ~500–800 lines C++, 2–4 weeks; full types+locals 6–12 weeks. **C++ only** (no stable C/.NET binding).

### 3. cv2pdb (Rainer Schuetze) / `mspdb140.dll`
- Drives Microsoft's own `mspdb140.dll`/`mspdbcore.dll` via the undocumented COM-style `PDB.H` interface (published, archived 2015, in `microsoft/microsoft-pdb`). PDB written by MS code → maximal VS compatibility.
- Windows-only; needs VS runtime/DLLs; fragile, frozen at VS2015-era interface.
- cv2pdb's input is a PE already containing CodeView `.debug$S/$T` — it does **not** decode HLL/OMF; reuse would require re-encoding our decoded data back into CodeView just for it to re-read. Awkward.
- Modern Delphi (10.4+) uses this same `mspdb` path.

### 4. Microsoft DIA SDK (`msdia140.dll`)
- **Read-only.** No writer interface. Dead end for emission.

### 5. Prior art
- LLD, clang-cl, Rust, Zig (0.12+) all converge on the **LLD pattern**: emit CodeView → `PDBFileBuilder`. Go: no PDB. Delphi/DMD: `mspdb`/cv2pdb.

## Recommendation
| Goal | Tool | Version | Effort | Language |
|---|---|---|---|---|
| MVP prototype (publics+lines) | `yaml2pdb` via emitter | LLVM 18 `llvm-pdbutil` | 1–2 wk | Python/C# |
| MVP production | `PDBFileBuilder` lib | LLVM 18.1.x | 2–4 wk | C++ emit + C# decode |
| Full (types+locals) | `PDBFileBuilder` + `TypeTableBuilder` | LLVM 18.1.x | 6–12 wk | C++ emit + C# decode |
| Full, Windows-only shortcut | `mspdb140.dll` (cv2pdb pattern) | VS2019/22 | 4–8 wk | C++ or C# P/Invoke |

**Definitive recommendation:** LLVM 18 `PDBFileBuilder` as a pinned static lib; decode in C#, serialize to an intermediate (JSON/binary), drive a thin C++ emitter. Mirrors LLD/Rust/Zig, cross-platform, no proprietary-DLL dependency, with `lld/COFF/PDB.cpp` as the worked example. Use `yaml2pdb` only for the throwaway spike.

## Top 3 risks
1. **TPI hash stream correctness** — the TPI parallel hash stream must use `llvm::pdb::hashTypeRecord`; wrong hashes → silent type-resolution failure. Use `TypeTableBuilder`, never hand-roll TPI binary.
2. **Section-contribution accuracy** — DBI `(module, section, offset, length)` must exactly match the linked PE's section layout or source-line stepping lands on wrong addresses. Parse the PE section table and emit matching contributions.
3. **LLVM API churn** — pin LLVM 18.1.x; don't rely on a dev machine's installed LLVM.

## Language guidance
- LLVM path = C++ emitter mandatory; keep the Clarion decoder in C#/Python and hand off via an intermediate format (clean separation, no decoder rewrite).
- yaml2pdb path = front-end in any language, shell out to `llvm-pdbutil`.
- mspdb path = callable from C# via COM interop if we accept Windows+VS dependency.

## References (to verify live)
- https://llvm.org/docs/PDB/
- `llvm-project/lld/COFF/PDB.cpp`
- https://github.com/microsoft/microsoft-pdb
- https://github.com/rainers/cv2pdb
- `llvm-project/llvm/test/DebugInfo/PDB/` (YAML examples)
