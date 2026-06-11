# Clarion → Microsoft PDB Generator — Plan

**Project:** `clarion-pdb`
**Goal:** Produce valid Microsoft PDB files for Clarion-built binaries so they can be debugged and post-mortem-analysed with the standard Windows toolchain (WinDbg + Time-Travel Debugging, Visual Studio, VS Code, x64dbg, Ghidra/IDA, WPA/ETW symbolication, `!analyze` on crash dumps).
**Status:** Plan complete; back-end and record mapping decided. Research captured in `docs/research/` (both threads done — see the provenance caveats; a live verification pass against the actual LLVM build + `cvinfo.h` is the first coding-phase task). Ready to start the v1 spike.
**Background:** see `docs/TestDashboard-DebugInfo-Analysis.md` — the full reverse-engineering of Clarion's debug info (`TSWD` blob in the EXE; OMF `0xD3`/`0xCB`/`LINNUM32`/`PUBDEF32` records in `.obj`; the type-token vocabulary; member offsets; methods; VMT/VMTP/TYPE).

---

## 1. Objective and scope

- **In scope:** 32-bit (PE32 / x86) Clarion executables and DLLs built with the TopSpeed toolchain, where matching `.obj` files and/or the EXE `TSWD` blob are available. Emit a `.pdb` plus, if needed, a patched debug directory so the OS symbol loader finds it.
- **Out of scope (initially):** x64 (verify whether modern Clarion targets it), edit-and-continue, optimised-frame edge cases, source-server/symbol-server packaging (later).
- **Definition of done (MVP):** WinDbg/VS loads the PDB for `TestDashboard.exe`, resolves function names in call stacks, and steps by Clarion source line.

- **Design tenet — low friction for end users.** The shipped tool must be effectively **dependency-free for the Clarion developer** using it — ideally a **single self-contained executable** (e.g. `clarion-pdb.exe input.exe → input.pdb`). Heavy dependencies (LLVM) are *our* build-time concern and must be **statically linked / bundled at our build time**, never required on the user's machine. This is a deciding factor:
  - **Favours** static-linking LLVM `PDBFileBuilder` into one exe (user installs nothing).
  - **Argues against** the `mspdb*.dll` route (would force VS / redistributable DLLs onto every user) and against a runtime that needs Python/LLVM present.
  - The C#/Python decoder + C++ emitter split is fine *internally*, but the deliverable should be packaged as a single native exe (or a .NET single-file self-contained publish that bundles the native emitter). Confirm packaging form with the user before v2.

## 2. Source-data decision: prefer the OMF objects over the `TSWD` blob

Two equivalent sources exist (analysis §6.4). **Drive the converter from the per-module OMF `.obj` files**, not the linked `TSWD` blob:

| Aspect | OMF `.obj` (preferred) | `TSWD` blob (fallback) |
|---|---|---|
| Publics | `PUBDEF32` — standard OMF | proprietary symbol stream |
| Line numbers | `LINNUM32` — standard OMF | proprietary line tables |
| Types/members/methods | `0xD3` COMENT records (local offsets) | proprietary, relocated |
| Offsets | local, un-relocated (simpler) | already linked (need RVA math) |
| Parsing | half is standard OMF | fully bespoke |

The objects give standard OMF for the two hardest-to-fake streams (lines, publics) and local offsets that are easier to reason about. The linker MAP supplies segment→RVA so we can relocate to final addresses. Keep a `TSWD` reader as a secondary path for binaries shipped without objects.

> **Relocation:** OMF offsets are segment-relative; the final PDB needs image RVAs. Use the linker `.MAP` (segment base addresses, already parsed in the analysis) — or parse `FIXUPP32` + segment placement — to map `(segment, offset) → RVA`. The MAP route is simplest for v1.

## 3. Emission strategy — DECIDED (see `docs/research/pdb-emission-toolchain.md`)

The hard part is *writing* a valid PDB; we will not implement the MSF/TPI container by hand. Research outcome (provenance caveat: the toolchain findings came from model training knowledge, not live verification — **do a quick live check of the actual LLVM build's capabilities before committing**):

- **`yaml2pdb`** → fine for a throwaway spike; built on the same `PDBFileBuilder` as LLD, but tedious to hand-author correct type indices/TPI hashes. **Prototype only.**
- **LLVM `PDBFileBuilder` C++ libraries** → the production path used by LLD, clang-cl, Rust, Zig. `lld/COFF/PDB.cpp` is a near-complete worked example. **← chosen back-end.**
- **cv2pdb / `mspdb140.dll`** → Windows-only, fragile, undocumented MS interface; only worth it as a fast Windows-only shortcut. **Rejected** (proprietary-DLL dependency, no cross-platform).
- **DIA SDK** → read-only. Not applicable.

**Decision:**
- **Back-end = LLVM 18.1.x `PDBFileBuilder`** (pinned static lib; LLVM APIs churn across majors so we pin).
- **Hybrid split:** keep the Clarion decoder + Clarion Debug Model in **C#/Python**; serialize the CodeView IR to a small **intermediate format (JSON/binary)**; a thin **C++ emitter** drives `PDBFileBuilder`/`TypeTableBuilder`. This avoids rewriting the decoder and matches the LLD/Rust/Zig pattern.
- **Spike first:** v1 may be proven via `yaml2pdb` (Python front-end, since the analysis prototypes are Python) purely to validate the data model end-to-end in WinDbg, then the same CodeView IR is wired to the C++ `PDBFileBuilder` emitter for production.

The **CodeView IR stays back-end-agnostic**, so the yaml2pdb spike and the LLVM-libs production emitter consume the same IR.

**Carry-over risks into §10:** (R1) TPI hash-stream correctness — always build types via `TypeTableBuilder`, never hand-roll TPI binary; (R2) section-contribution accuracy must exactly match the linked PE; (R8) LLVM API churn — pin 18.1.x.

## 4. Architecture

```
                ┌────────────────────────────────────────────────────┐
                │                 clarion-pdb converter                │
                │                                                      │
  .obj (OMF) ──▶│  OMF reader ─┐                                       │
  .MAP        ──▶│  MAP reader ─┼─▶  Clarion Debug Model (CDM)         │
  (.exe TSWD) ··▶│  TSWD reader ┘     • modules, source files          │
                │                      • publics  • line maps           │
                │                      • types (tokens→CDM types)       │
                │                      • structs/members(+offsets)      │
                │                      • procs(+frame offsets, locals)  │
                │                      • classes/methods/vtables        │
                │                                                      │
                │   CDM ─▶ CodeView IR builder ─▶ [ back-end ]          │
                │                                   • yaml2pdb (v1)     │
                │                                   • LLVM libs (v2+)   │
                └────────────────────────────────────────────────────┘
                                          │
                                          ▼
                                   TestDashboard.pdb
                       (+ optional: patch PE debug dir / RSDS GUID)
```

Components:
- **OMF reader** — record walker (THEADR, LNAMES, SEGDEF32, GRPDEF, PUBDEF32, EXTDEF, LEDATA32, FIXUPP32, **LINNUM32**, **COMENT** incl. `0xD3/0xCB/0xC5`). Most already prototyped in the analysis scripts.
- **`0xD3` decoder** — the per-module type/member/method grammar (`06 <token> <size>`, `0c <offset> <name>`, method records). Reuse the token table (analysis §5.6).
- **MAP reader** — segment→RVA + by-address publics (already prototyped).
- **Clarion Debug Model (CDM)** — language-neutral IR of everything.
- **CodeView IR builder** — CDM → CodeView records, applying the type-mapping table (§6 below).
- **Back-end** — YAML serializer (v1) or LLVM `PDBFileBuilder` (v2+).
- **PE patcher** (optional) — ensure the EXE's debug directory has an `RSDS` entry with a GUID/age matching the PDB so the loader binds it. (Clarion's PE currently has no RSDS — analysis §3.4.)

## 5. Staged roadmap

Each stage is independently shippable and testable.

**v1 — Publics + Lines (symbolized stacks + source stepping).**
- OMF `PUBDEF32` → `S_PUB32`; `LINNUM32` + `0xCB` source files → `DEBUG_S_LINES`/`DEBUG_S_FILECHKSMS`.
- Section contributions + RSDS binding.
- *Validate:* `llvm-pdbutil dump`/`cvdump` clean; WinDbg shows names in `k` and steps by line on `TestDashboard.exe`.

**v2 — Global data + structure types.**
- `0xD3` types → `LF_STRUCTURE`/`LF_FIELDLIST`/`LF_MEMBER` (byte offsets we already verified); globals → `S_GDATA32` typed.
- Exotic types per §6.
- *Validate:* `dt`-style inspection of a global `GROUP`/`QUEUE` shows correct members at correct offsets.

**v3 — Procedures + locals.**
- `S_GPROC32`/`S_LPROC32` + `S_FRAMEPROC`; locals via bp-relative records (`S_BPREL32` or `S_LOCAL`+defrange — choice from research). Frame offsets already observed in `0xD3` (e.g. `SELF` at fp-4).
- *Validate:* locals visible with correct values at a breakpoint.

**v4 — Classes / methods / VMT.**
- `LF_CLASS` + `LF_METHODLIST`/`LF_ONEMETHOD`/`LF_MFUNCTION`; vtable shape from VMT slot order (analysis §5.8); base classes/interfaces from VMTP$ + mangling → `LF_BCLASS`.
- *Validate:* virtual call stacks resolve to the right overrides; class layout matches.

**v5 — Polish.**
- NatVis pack for Clarion-idiomatic display (packed DECIMAL, CSTRING/PSTRING, QUEUE/GROUP, DATE/TIME pictures) — gives the "native Clarion debugger" feel inside VS/WinDbg without writing a debugger.
- Demangling of `@F<n><CLASS><params>` to readable signatures.
- Batch tool / build-step integration; optional symbol-server layout.

## 6. Clarion → CodeView record mapping — FINALIZED

Full record reference: **`docs/research/codeview-record-mapping.md`** (enum/flag values flagged for byte-level verification against `cvinfo.h`/LLVM headers before coding). Primitive mapping (analysis §5.6 / §7):

| Clarion (token) | CodeView |
|---|---|
| BYTE 0x12/1 | `T_UCHAR` |
| SHORT 0x11/2 · USHORT 0x12/2 | `T_INT2` · `T_UINT2` |
| LONG/SIGNED 0x11/4 · ULONG 0x12/4 | `T_INT4` · `T_UINT4` |
| SREAL 0x13/4 · REAL 0x13/8 | `T_REAL32` · `T_REAL64` |
| STRING(n) 0x18 | `LF_ARRAY` of `T_RCHAR`×n |
| CSTRING/PSTRING(n) 0x18 | `LF_ARRAY`×n (sub-semantic via NatVis) |
| GROUP/QUEUE 0x08 | `LF_STRUCTURE` + `LF_FIELDLIST` |
| `&` reference 0x16 | `LF_POINTER` |
| DECIMAL 0x23 / PDECIMAL 0x24 | synthetic packed-BCD `LF_STRUCTURE` (size+scale) + NatVis |
| BFLOAT4/8 0x25 | synthetic struct or nearest real + NatVis |
| DATE/TIME 0x12/4 | `T_UINT4` (+ NatVis formatter) |

**Exotic types (decided):**
- **DECIMAL/PDECIMAL** → one synthetic `LF_STRUCTURE` per (size,scale), `_data: u8[size]` member; NatVis pretty-print.
- **BFLOAT4/8 (MBF)** → `LF_STRUCTURE __mbf32/__mbf64` with `_data: u8[4|8]`; NatVis.
- **STRING/CSTRING/PSTRING(n)** → `LF_ARRAY(T_UCHAR, n)` (optionally name-wrapped); NatVis distinguishes CSTRING/PSTRING display.
- **`&` reference** → `LF_POINTER(target)`; ANY/untyped → `T_32PVOID`.

**Per-stage record set** (detail in the reference):
- **v1** publics+lines: DBI section-contribs + module entry; `S_PUB32`; `DEBUG_S_STRINGTABLE`→`FILECHKSMS`→`LINES`. TPI/IPI empty.
- **v2** +types: TPI `LF_ARRAY`,`LF_FIELDLIST`,`LF_STRUCTURE`(fwdref+complete),`LF_POINTER`; `S_GDATA32`/`S_LDATA32`.
- **v3** +procs/locals: TPI `LF_ARGLIST`,`LF_PROCEDURE`; `S_GPROC32`/`S_LPROC32`,`S_FRAMEPROC`,`S_BPREL32`,`S_END`. (Start with `S_BPREL32`; defer `S_LOCAL`+defrange.)
- **v4** +classes/vtables: TPI `LF_VTSHAPE`,`LF_MFUNCTION`,`LF_METHODLIST`, extended `LF_FIELDLIST`(`LF_VFUNCTAB`/`LF_BCLASS`/`LF_ONEMETHOD`),`LF_CLASS`. Virtual slot order from the decoded VMT (analysis §5.8) → `LF_VTSHAPE` + `LF_ONEMETHOD.vbaseoff`.

**Hard rules to honour in the IR builder:** TPI index N references only `<N` (+ built-in `T_*`); use forward-refs for recursion; `LF_FIELDLIST` before its struct, `LF_ARGLIST` before its proc, `LF_VTSHAPE` before its class; module symbols ordered `S_GPROC32→S_FRAMEPROC→locals→S_END` with `pEnd` back-patched; at least one section contribution per code section; build TPI hashes via LLVM `TypeTableBuilder` (never hand-roll).

## 7. Validation & test strategy

- **Structural:** `llvm-pdbutil dump --all` and Microsoft `cvdump` must parse the PDB without error; compare emitted records against a reference MSVC PDB of a toy program.
- **Functional (the real bar):** scripted WinDbg (`cdb -c`) sessions over `TestDashboard.exe`: resolve a known method address → name; set a source-line breakpoint; dump a global GROUP; walk a call stack through an ABC virtual call.
- **Golden oracle:** we have ground truth — the source (`TestDashboard001.clw`), the MAP, and the decoded model — so every emitted symbol/offset is checkable.
- **Regression corpus:** start with `TestDashboard`; add the calibration GROUP build (`zzCal`) which exercises every primitive type.

## 8. Tooling and language

- **Front-end (OMF/TSWD/MAP readers + CDM + CodeView IR):** language-flexible if v1 uses `yaml2pdb`. Candidates: **C#** (fits the user's existing .NET/Clarion tooling in this repo; good for a build-step/IDE add-in later) or **Python** (fastest to prototype; the analysis scripts are already Python). **Recommendation: prototype in Python, port the keeper to C#** for IDE integration — unless research shows we must link LLVM C++ libs, in which case a thin C++ back-end behind a C#/Python front-end.
- **Back-end:** `llvm-pdbutil` (ship the binary) for v1; LLVM `DebugInfo` C++ as needed.
- **Decision gate:** §3 research result picks the back-end before v1 coding starts.

## 9. Repo layout (proposed)

```
clarion-pdb/
  docs/
    TestDashboard-DebugInfo-Analysis.md   ← the reverse-engineering reference
    PDB-Generation-Plan.md                ← this file
    research/                             ← agent findings land here
  src/
    omf/        OMF + 0xD3 reader
    map/        linker MAP reader
    tswd/       (fallback) TSWD blob reader
    cdm/        Clarion Debug Model
    codeview/   CDM → CodeView IR
    backend/    yaml2pdb / llvm emitters
    pe/         debug-directory / RSDS patcher
  tools/        llvm-pdbutil, cvdump (or references)
  tests/        golden corpus + WinDbg scripts
  samples/      TestDashboard objects/exe/map (copies or links)
```

## 10. Risks and open questions

| # | Risk / question | Mitigation / who answers |
|---|---|---|
| R1 | TPI **hash-stream** correctness — wrong hashes silently break type resolution | always build types via LLVM `TypeTableBuilder`; never hand-roll TPI binary |
| R2 | Section-contribution accuracy — DBI `(module,section,offset,length)` must exactly match the linked PE or line stepping mis-lands | parse PE section table; validate in v1 |
| R8 | LLVM PDB builder API churn across majors | pin LLVM **18.1.x** static lib; don't rely on machine-installed LLVM |
| R9 | Toolchain findings were training-knowledge, not live-verified | quick spike to confirm actual LLVM build supports the needed records before committing |
| R3 | Clarion calling convention / ABC virtual dispatch in stack unwinding | publics+`S_FRAMEPROC` usually enough; test in v1/v4 |
| R4 | Local-variable scoping & live ranges in optimised code | start with `S_BPREL32` whole-proc scope; refine later |
| R5 | Exotic types (BCD, MBF, fixed strings) have no native CV type | synthetic structs + NatVis (lossy-but-usable) |
| R6 | x64 Clarion targets? | confirm; plan currently x86-only |
| R7 | RSDS/GUID binding — patch PE vs `.symbol add` manual load | v1 supports manual load; add PE patch as polish |

## 11. Immediate next steps

1. ✅ Research captured (`docs/research/pdb-emission-toolchain.md`, `docs/research/codeview-record-mapping.md`); back-end locked (§3); record mapping finalized (§6).
2. **Live verification pass** — confirm the actual LLVM build / `llvm-pdbutil` version and the exact `cvinfo.h` enum/flag/struct values for the v1 record set (the research is training-knowledge; addresses R1/R9). Smallest possible: round-trip a tiny MSVC PDB via `pdb2yaml`/`yaml2pdb` and diff.
3. **Promote prototypes to reusable code** — turn the analysis Python OMF walker + `0xD3` decoder + MAP reader into the `src/omf`, `src/map` modules feeding the Clarion Debug Model.
4. **v1 spike:** emit a **publics-only** PDB for `TestDashboard.exe` via `yaml2pdb`, load in WinDbg, confirm `k` resolves method names → smallest end-to-end proof.
5. **Add lines** (`DEBUG_S_*`) → first genuinely useful PDB (source stepping); then wire the same CodeView IR to the C++ `PDBFileBuilder` emitter for production.

---

## 12. Progress log

**Toolchain (installed):**
- LLVM via scoop (user-scope, no admin): `~\scoop\apps\llvm\current\bin` — provides `llvm-pdbutil`, `lld-link`, `clang-cl`, `llvm-readobj` (74 tools). *(scoop only shims a few bins; call these by full path.)*
- VS 2026 Community already present: MSVC `cl.exe`/`link.exe`, bundled **vcpkg** (`VC\vcpkg`) for the future LLVM-libs build, DIA SDK.

**Pipeline de-risked (R1/R9 cleared for emission):** `clang-cl /Z7` → `lld-link /debug` → valid PDB that `llvm-pdbutil` reads back (Has Debug/Types/Publics). The exact `yaml2pdb` schema captured at `tests/spike/hello.pdb.yaml` (our generation target). Notes: `MachineType` for x86 = `x86`; line-dump flag = `-l`.

**✅ v1a DONE — publics PDB for the real binary.** `tests/gen_publics_pdb.py` (using `src/pe/pe_sections.py` + `src/map/map_reader.py`) emits `testdashboard.pub.yaml`; `yaml2pdb` → **`TestDashboard.pdb`, 1645 publics** (1472 code + 173 data). Addresses verified byte-exact: `VIEWHISTORY@F10ERRORCLASS`→seg1:5812 (VA 0x4026B4), `VMT$ERRORCLASS`→seg2:7932 (VA 0x48BEFC, data).

**Code written (front-end, validated against real artifacts):**
- `src/omf/omf_reader.py` — OMF record walker (histogram/COMENT classes match analysis §6 exactly).
- `src/pe/pe_sections.py` — PE32 sections + RVA→(seg,off).
- `src/map/map_reader.py` — linker MAP (by-address publics + segment table).
- `tests/gen_publics_pdb.py` — v1a generator.

**✅ RSDS binding DONE — debugger resolves our symbols.** `src/pe/rsds_patch.py` writes a CodeView/RSDS `IMAGE_DEBUG_DIRECTORY` entry (GUID/age matching the PDB, `PDBFileName=TestDashboard.pdb`) into the `.cwdebug` slack of a copy of the EXE, **preserving** the original TSWD entry. `llvm-readobj` shows both entries; **`llvm-symbolizer` follows RSDS→PDB and resolves correctly**: `0x4026B4 → VIEWHISTORY@F10ERRORCLASS`, `0x4047D8 → DESTRUCT@F10ERRORCLASS`. This is the live binding proof (same RSDS→PDB path WinDbg/VS use; `cdb` isn't installed).

**v1a limitation (expected, motivates v3):** publics resolve **exactly**; *procedure-local* methods (e.g. `INIT@F10THISWINDOW`, which is in the TSWD but **not** a MAP public) resolve to the nearest preceding public (`0x483844 → CONSTRUCT@F10TSYSSTRING+0xFF8`). Fix = emit `S_GPROC32` per procedure from the decoded TSWD/OMF method records (which *do* include locals), giving precise ranges.

**✅ v1b (partial) — source lines extracted, relocated, and correct in the PDB.** `src/tswd/tswd_lines.py` decodes the TSWD line table (dir[4], `[line:u16][RVA:u32]`, **already relocated** — solves the OMF problem that per-proc `_TEXT` segments have no public anchor). `tests/gen_lines_pdb.py` attributes each entry to a source file by **RVA → MAP code-segment → .clw**, and emits `!Lines`. `llvm-pdbutil dump -l` confirms correct `(file, line, addr)` — e.g. **`StringTheory.clw` line 161 → `0001:00042FC8`** (1540 entries). Recipe for `!Lines`: `!FileChecksums` (`Kind: None`, `Checksum: ''`) before `!Lines`, with `Columns: []` and a `Modi` block. (Earlier `yaml2pdb` line crash = resolved.)

**Findings / limits (v1b):**
- **LT2** (dir[5]) is **not** a line table (decodes to garbage RVAs); only dir[4] (LT1, 3411 entries, 8 modules) is used. Full line coverage for all 36 source files needs locating the other modules' line data (more TSWD RE).
- File attribution is **RVA→module** (no file field in the table); correct where a `_TEXT` segment maps to a `.clw`, approximate for multi-source modules.
- **Key coupling:** the lines are correct *in* the PDB but `llvm-symbolizer` returns `??:0:0` for them — because **yaml2pdb derives the address→module association from `S_GPROC32` records**, and our modules have `Records: []`. A known-good reference PDB resolves lines and its modules carry `S_GPROC32`. **⇒ v1b line *resolution* is unlocked by v3 (procedures); do v3 next, not v2.**

**✅ v3 data — procedures emitted.** `tests/gen_full_pdb.py` emits publics + per-module `S_GPROC32` (procs grouped into modules by address→segment→.clw, sized by gap-to-next) + lines. **1472 `S_GPROC32` records** land correctly in the PDB (verified `dump --symbols`), with correct names incl. interface impls (`KILL_@_WINDOWCOMPONENT_@_HISTHANDLERCLASS`).

### 🔑 DECISIVE FINDING — the `yaml2pdb` spike has hit its ceiling
The spike emitter **cannot make lines or procedures resolve** in a debugger/symbolizer, because it cannot emit the DBI **section-contributions** substream:
- Round-tripping a *known-good* lld PDB through `pdb2yaml → yaml2pdb` **breaks** its line resolution (`fa` still resolves, `aa.c:1` → `??:0:0`). So it's a `yaml2pdb` limitation, not our data.
- `SectionContributions` is an **unknown key** in the `yaml2pdb` DbiStream schema (probed → parser error). There is no way to supply them.
- Publics still resolve (they go through the GSI hash, which needs no contributions) — which is why v1a worked.

**Conclusion:** all our CodeView *data* (publics, 1472 procs, 3411 lines) is correct and lands in the PDB (proven via `dump`/`dump -l`). Getting it to **resolve** requires the DBI section contributions, which only a real PDB writer builds. This is exactly the planned trigger to move off the spike onto the **LLVM `PDBFileBuilder`** back-end (§3) — it builds section contributions automatically (as lld does).

**✅ CodeView IR contract formalized.** `src/cdm/ir.py` emits the emitter-agnostic JSON the C++ back-end will consume (`{machine, image_base, sections, publics, modules:[{file, procs, lines}]}`, all section-relative). For `TestDashboard`: 7 sections, 1645 publics, 30 modules, 1472 procs, 3411 lines. This decouples the (done, Python) front-end from the (phase-2, C++) back-end.

**Tests:** `tests/test_pipeline.py` — **6/6 green** (readers; e2e publics PDB + RSDS + symbolize; e2e lines-in-PDB via `dump -l`; the IR contract). `README.md` orients the project.

### ✅✅ Phase 2 WORKING — functions AND source lines resolve.

- **LLVM dev libs:** built via vcpkg → `F:\vcpkg\installed\x64-windows` (**LLVM 18.1.6**, 59-min one-time build).
- **C++ emitter built & working:** `src/backend/pdb_emit.cpp` (`clarion-pdb-emit.exe`) reads `ir.json` and writes a real PDB via `PDBFileBuilder`/`DbiStreamBuilder`/`GSIStreamBuilder`, emitting **1472 DBI section contributions** — the piece `yaml2pdb` could not.
- **Verified on the real win32 EXE:** RSDS-patched `TestDashboard.exe`, then `llvm-symbolizer` resolves **both** functions and **source lines** — `0x443FC8 → StringTheory.clw:161`, `0x444060 → :165`, `0x443FE4 → :163`. (PDB `MachineType=x86`; emitter tool is x64.)
- **Build:** `cmake -S src/backend -B build/backend -DCMAKE_TOOLCHAIN_FILE=F:/vcpkg/scripts/buildsystems/vcpkg.cmake` then `cmake --build … --config Release`.

**Key fixes vs the scaffold (LLVM 18 API + the real bug):**
- **Reserve `kSpecialStreamCount` MSF streams** after `initialize()` (`getMsfBuilder().addStream(0)` ×5) — the missing step that caused `commit()` "stream too short". Found by diffing against LLVM 18.1.6's own `yaml2pdb` source.
- Publics via `addPublicSymbols(vector<BulkPublic>)`; source files via `DbiStreamBuilder::addModuleSourceFile`; lines/checksums via a shared `DebugStringTableSubsection` + `getStringTableBuilder().setStrings(...)`.

### ✅ v2 (types) WORKING — Clarion GROUP/QUEUE → `LF_STRUCTURE`, byte-exact, resolves in `llvm-pdbutil`.

- **OMF `0xD3` grammar fully reverse-engineered** (analysis doc §6.5) and decoded in `src/omf/d3_decoder.py`: member records (`0c <off> <name> <typedesc>`), self-delimiting type descriptors (scalar `06`/decimal `07`/string+array `0e 0f …`), and aggregate leaves (`0a 08 <size>`, named GROUP vs anonymous `,TYPE` QUEUE). Validated **byte-exact** against the `TestDashboard001.clw` calibration structs (BarWrap 184, PieWrap 124, BarRowQ/PieRowQ row queues — every offset/size/element type matches).
- **IR carries types:** `src/cdm/ir.py` `build_ir(exe, map, obj)` mines one module's `.obj` into a `types[]` section (94 structs for `TestDashboard001.obj`). Type-refs: `{prim}` / `{array}` / `{ptr}` / `{struct}`. STRING(n)→`array[n] of char`, DECIMAL→layout-faithful `u8[size]` (NatVis pretty-print deferred to v5), `&`→`void*` (cross-type linking deferred).
- **C++ emitter builds TPI:** `pdb_emit.cpp` resolves type-refs via `AppendingTypeTableBuilder` (`LF_STRUCTURE`+`LF_FIELDLIST`/`LF_MEMBER`, `LF_ARRAY` incl. nested `DIM`, `LF_POINTER`), hashes each record with `hashTypeRecord` (R1) and adds to `TpiStreamBuilder`.
- **Verified:** `llvm-pdbutil dump -types` reads back `BARWRAP` (sizeof 184) with `LABELKEY@0`, `SERIESKEYS@60` (nested `LF_ARRAY[2]` of `LF_ARRAY[60]` char), `ROWS@180`; row queue `CLIENT@0/INVVALUE@60/PROFIT@68`. Whole PDB sound (`Has Types: true, no conflicting types`). Tests: `tests/test_pipeline.py` **8/8** (added `test_d3_decoder_types`, `test_e2e_types_in_pdb`).
- **Scope (v2a, "prove pipeline first"):** emits the app's named GROUPs/QUEUEs + row queues from one `.obj`; refs render as `void*`; no `S_GDATA32` typed globals yet.

### ✅ Line coverage — switched to the TSWD `+0x1C` address→line table (full coverage + exact module tags).

Cross-referencing a sibling project (`F:/Playground/CA-Debugger`, a Clarion source-debugger decoding the same TSWD format) revealed we'd been reading **Table A** (`+0x14`) and **mislabeling `+0x1C` as a "type sub-stream."** `+0x1C` is the authoritative line index: 8-byte `{u32 rva, u16 line, u16 moduleIdx}`.

- `src/tswd/tswd_lines.py` rewritten to read `+0x1C`: **3,411 → 21,471 line records, 8 → 29 modules, 100% in `.text`.** `read_tswd` now returns `(module_names, entries)` with `entries[i].module_idx`.
- `src/cdm/ir.py` attributes each line by **exact `module_idx`** (`names[module_idx]`), replacing the approximate `RVA→MAP-segment→.clw` heuristic — and template-proof (generated `.clw`s are line-identical; bind by index, not source content). Per-file line numbers verified exact vs ground truth (`TestDashboard.clw` 96, `TestDashboard001.clw` 770).
- `_find_blob` now locates the TOC **structurally** (ascending non-zero stream offsets), build-agnostic — there are two `TSWD` tags (the PE debug-dir descriptor + the real TOC).
- **Verified resolution** through the C++ emitter: `llvm-symbolizer 0x401480 → ABERROR.CLW:1221` (cross-checked: that VA is in `STRINGTHEORY_TEXT`/`ABERROR_TEXT` MAP segments — `+0x1C` agrees with the MAP). Tests **9/9** (added `test_e2e_line_resolution`; updated counts). Analysis doc §3 corrected.

### ✅ v2b — typed data globals (`S_GDATA32`) from the TSWD `+0x2C` symbol tree.

- **`src/tswd/tswd_symbols.py`** decodes the `+0x2C` typed-symbol tree: tag-04 records (`tag|u32 link|u32 nameRef|u32 rva|u32 backref|typeinfo`), recovering `linkBase` as the mode of `recOff−link` (self-consistency), names via the `+0x20` pool. A tag-04 whose `rva` is in an initialized-data section (not `.text`) is a **static global**. **133 data globals** for `TestDashboard.exe` (COLORMAP, DEFAULTERRORS, `STDERRORFILE$RECORD` file buffer, VMT$/VMTP$ vtables). Verified: `VMT$ERRORCLASS → rva 0x8BEFC` == its MAP public VA `0x48BEFC`.
- **`ir.py`** adds a `globals[]` section (`seg/off/name/type`), data-section only, deduped. **`pdb_emit.cpp`** emits `S_GDATA32` via `GSIStreamBuilder::addGlobalSymbol(DataSym)`, type indices resolved into the same TTB before the TPI flush.
- **Verified:** `llvm-pdbutil dump -globals` shows 133 `S_GDATA32`; `VMT$ERRORCLASS @ 0002:7932` (matches the public); `COLORMAP` typed `LF_ARRAY[54] of uint8`. PDB sound (`Has Globals: true`). Tests **11/11** (added `test_tswd_data_globals`, `test_e2e_globals_in_pdb`).
### ✅ `+0x2C` child tree CRACKED — GROUP globals get byte-exact member structs.

The child-pointer convention both we and CA-Debugger had left open is solved: a GROUP's typeinfo is `00 08 <u32 size> <u32 count> <u32 childptr×count>`, and each field record sits at **`child_abs = tbl2C + childptr`** (declaration order). Field records are tag-0C (`0C|link|nameRef|i32 offset|u32 parent(=parent's link)|typeinfo`); tag-0C `linkBase` is tag-04's **+1** (the off-by-1 CA-Debugger noted). Field **type** comes from the typeinfo code byte (same `0xD3` vocabulary); field **byte size** from the offset gap to the next field (no need to decode the string-size sub-record).

- `src/tswd/tswd_symbols.py` walks the children (gated: only fully-resolved flat groups become structs; partial/DIM'd aggregates stay byte blobs). `ir.py` builds a per-GROUP-global `LF_STRUCTURE` (named after the global, collision-avoided vs OMF types) and points `S_GDATA32` at it. **No C++ change needed** — the emitter already resolves `{struct}` refs.
- **Verified:** `dump -globals` shows `COLORMAP` `type = (COLORMAP)`; `dump -types` shows `LF_STRUCTURE COLORMAP` sizeof 54 with `COLOR`@0 (LONG), `TEXT`@4 / `TEXTKEY`@29 (char[25]). **14 group globals** typed as structs (COLORMAP, file-record buffers `*$RECORD`, `FILESMANAGER`, …); the rest faithful byte blobs. Tests **11/11** (member-level assertions added).

### ✅✅ VALIDATED IN A REAL MS DEBUGGER (VS Code `cppvsdbg` = the Visual Studio debug engine).

Loaded a `clarion-pdb`-generated PDB into the VS debugger (via VS Code's C/C++ extension, `cppvsdbg`) on the bound `TestDashboard.dbg.exe`:
- **Call stack resolves Clarion symbols** — paused at entry showed `TestDashboard.dbg.exe!CONSTRUCT@F14TSTRINGBUILDER()` (from our publics/procs; a raw EXE frame would be a bare address).
- **Typed globals expand with byte-exact members** — `COLORMAP` watch → `{COLOR=0, TEXT="" , TEXTKEY=""}` (our `S_GDATA32` + `LF_STRUCTURE` + the `+0x2C` child tree, member offsets correct).

This is the plan's MVP "definition of done" for symbol + type resolution, confirmed in the actual MS engine (not just `llvm-symbolizer`).

### ✅ Source paths + checksums — `dt` source display works; breakpoint root-cause found.

- **Full source paths from the build FileList.** Parse `<proj>.cwproj.FileList.xml` (`<Opened_Files>` lists every source's absolute path) → emit the real path per line-table module instead of the bare name. `build_ir(exe, map, obj, filelist)`; driver auto-locates it (`--filelist`). No `.red` reimplementation. (`ir.py parse_filelist`.)
- **MD5 file checksums.** Emit `FileChecksumKind::MD5` per module (the VS/DIA engine cross-references the line table's file → checksum stream and drops the mapping when it's `None`, hence "Unknown Source"). `dump -l` now shows `ABERROR.CLW (MD5: …)`; on-disk MD5 verified to match the PDB.
- **Breakpoint root-cause (the real blocker):** the VS engine binds a source-line breakpoint to its **enclosing `S_GPROC32`**. We emit procs only for MAP **publics**; a Clarion window proc is mostly **local** methods (`ThisWindow.Init`, …) with no proc, so breakpoints there have nothing to anchor to (CA-Debugger avoids this by planting `INT3` at the address directly — engine, not PDB). **Fix = v4:** real per-method `S_GPROC32` (locals included) from the TSWD method table. *(A synthetic gap-filler-proc experiment hung llvm-symbolizer/VS and was reverted.)*

### ✅✅ v4 (procs) — real source-level debugging works in VS (breakpoints + stepping).

- **`src/tswd/tswd_symbols.py read_procs`** extracts EVERY proc/method/routine definition from the `+0x2C` tree — incl. **local** methods the MAP lacks — via the CA-Debugger filter (12-byte `{nameRef, entryRVA(.text), moduleBackref∈+0x28 set}`, NUL-preceded name). **1780 defs** (vs 1472 publics), e.g. `INIT@F10THISWINDOW → rva 0x83844`.
- **`ir.py`** emits an `S_GPROC32` per def, attributed to the module whose **`+0x1C` line range** contains the entry RVA (the `+0x28` backref index does NOT match the `+0x1C` moduleIdx), sized by gap to the next def → **1749 procs**. Lines built before procs. **`pdb_emit.cpp`** now emits DBI section contributions **sorted by (section, offset)**.
- **VALIDATED IN VS (cppvsdbg):** breakpoint on `TestDashboard001.clw:245` (`ThisWindow.Init`, a local method) **binds and hits**; step in/over/out work; call stack shows correct **source file:line** across app + ABC modules. Tests **13/13**.

**Known issues (not blockers):**
- **Local frame names show the nearest *public*** (`CONSTRUCT@F10TSYSSTRING` instead of `TAKEWINDOWEVENT@F10THISWINDOW`). Our proc attribution is correct; VS distrusts the scope because `S_GPROC32.End`/`Next` are `0` (not back-patched to the `S_END`) and falls back to publics. **Fix: back-patch End/Next** (the LLD pattern).
- **A few statements have no line record** (e.g. module-main `ThisWindow.Run()` at line 235) — confirmed absent in BOTH OMF `LINNUM32` and TSWD `+0x1C`; inherent to Clarion. Breakpoint there can't bind; `MAIN@F` frame shows the nearest record (230).
- **`llvm-symbolizer` hangs** resolving addresses at the very start of `.text` (module 0); does not affect VS. Test oracle switched to a resolving local-method address.

**Remaining (polish, not blockers):**
1. ~~**v2 types**~~ ✅. ~~**typed globals (`S_GDATA32`)**~~ ✅. ~~**GROUP-global member breakdown**~~ ✅ (above). Next within types: nested-GROUP / DIM'd-record fields (recurse the child tree); cross-type `&`→struct linking; DECIMAL/CSTRING NatVis (v5); class/VMT (v4).
2. ~~**Extend line coverage**~~ ✅ done — `+0x1C` gives full per-module coverage with exact attribution.
3. ~~**GUID handling**~~ ✅ — emitter takes `-guid`/`-age`; the `clarion-pdb` driver generates one GUID per build and threads it through the emitter **and** `rsds_patch` so the PE always binds the PDB built with it.
4. **One command** ✅ — `src/clarion_pdb.py` wires `build_ir → clarion-pdb-emit → rsds_patch` into `clarion-pdb <exe>` (auto-locates the `.MAP`, emits `<stem>.pdb` + a bound `<stem>.dbg.exe`). Tests **12/12** (added `test_e2e_driver`). **Still open:** fold the Python front-end + the native emitter into a *single self-contained exe* (zero deps for the user — the friction tenet); currently needs Python 3 + the prebuilt `clarion-pdb-emit.exe` (LLVM statically linked). The LLVM *command-line tools* are NOT a runtime dep (test-only).

---
*Living document — updated as research lands and stages complete.*
