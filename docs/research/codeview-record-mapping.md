# Research: CodeView / PDB Record Mapping Reference

> **Provenance caveat:** produced by a research agent whose live web/file tools were **denied**; drawn from model training knowledge of `cvinfo.h`, LLVM `CodeViewTypes.def`/`CodeViewSymbols.def`, and the LLVM PDB docs. **Exact enum values, flag bits, and struct field orders MUST be byte-level verified against `microsoft/microsoft-pdb` `include/cvinfo.h` and LLVM `SymbolRecord.h`/`TypeRecord.h` before implementation.** Use as an engineering map, not as ground truth for byte layout.

## Stream topology

```
PDB superblock
  Stream 1 = PDB info (named-stream map, features)
  Stream 2 = TPI  — type leaf records (LF_*), indices 0x1000+
  Stream 3 = DBI  — module list, section contributions, publics/globals headers
  Stream 4 = IPI  — id records (LF_FUNC_ID, LF_STRING_ID, LF_UDT_SRC_LINE …)
  Stream N = per-module symbol+lines stream (one per .obj / module)
  Stream  = publics stream (hash over S_PUB32)
  Stream  = globals stream (hash over S_GDATA32/S_GPROC32/…)
```

Rules: TPI indices start at **0x1000**; **0x0000–0x0FFF are built-in primitive `T_*` indices**. IPI is a separate index namespace (also 0x1000+) — never mix into TPI references. Every TPI/IPI record and every symbol record is prefixed by `{uint16 RecordLen; uint16 RecordKind;}`.

## Record reference (condensed)

### Publics / globals (symbol stream)
- **S_PUB32 `0x110E`** `{u32 flags; u32 off; u16 seg; char name[]}` — `flags` bit `0x02`=function. Goes in the dedicated Publics (hash) stream. Minimum needed for address→name in call stacks.
- **S_GDATA32 `0x110D` / S_LDATA32 `0x110C`** `{u32 typind; u32 off; u16 seg; char name[]}` — typed globals/file-locals.

### Procedures (symbol stream)
- **S_GPROC32 `0x1110` / S_LPROC32 `0x110F`** `{u32 pParent; u32 pEnd; u32 pNext; u32 len; u32 DbgStart; u32 DbgEnd; u32 typind; u32 off; u16 seg; u8 flags; char name[]}` — `typind` → **LF_PROCEDURE** (not LF_FUNC_ID). `pParent/pNext=0` top-level; `pEnd`→S_END (back-patch).
- **S_END `0x0006`** — empty; closes proc/block scope.
- **S_FRAMEPROC `0x1012`** — frame size + flags; standard x86 EBP frame `flags≈0x00A00000` (local+param base = EBP). Follows the proc, before locals.
- **LF_PROCEDURE `0x1008` (TPI)** `{u32 rvtype; u8 calltype; u8 funcattr; u16 parmcount; u32 arglist}`.
- **LF_ARGLIST `0x1201` (TPI)** `{u32 count; u32 arg[count]}`.
- **LF_FUNC_ID `0x1601` (IPI)** — name+scope→LF_PROCEDURE; needed for inline sites / UDT-src-line, **not** for basic stack display.
- **LF_MFUNCTION `0x1009` (TPI)** — like LF_PROCEDURE + `classtype`, `thistype`, `thisadjust`; `calltype 0x0B`=thiscall.

Minimal named frame: LF_ARGLIST + LF_PROCEDURE in TPI, then S_GPROC32.

### Line numbers (per-module stream subsections)
Subsection header `{u32 Kind; u32 Length}` (data 4-byte aligned).
- **DEBUG_S_STRINGTABLE `0xF3`** — concatenated NUL-terminated file paths; starts with `\0`.
- **DEBUG_S_FILECHKSMS `0xF4`** — entries `{u32 FileNameOffset; u8 ChecksumSize; u8 ChecksumKind; u8 checksum[]}` (kind 0 / size 0 = no checksum is acceptable). The entry **byte position** is the `fileIndex` used by lines.
- **DEBUG_S_LINES `0xF2`** — header `{u32 RelocOffset; u16 RelocSegment; u16 Flags; u32 CodeSize}` + file blocks `{u32 fileIndex; u32 numLines; u32 blockSize}` + entries `{u32 offset; u32 lineStart:24, deltaEnd:7, isStmt:1}`.
- Emit order in module stream: **all symbols first**, then STRINGTABLE → FILECHKSMS → LINES.

### Structures (TPI)
- **LF_STRUCTURE `0x1505` / LF_CLASS `0x1504`** (identical layout) `{u16 count; u16 property; u32 field(LF_FIELDLIST); u32 derived; u32 vshape; <numeric-leaf size>; char name[]; char uniquename[]}`. `property` bits: `0x80`=fwdref, `0x200`=unique name, `0x01`=packed.
- **Numeric leaf** (size/offset/value encoding): `<0x8000` inline u16; else `LF_SHORT 0x8001`/`LF_LONG 0x8003`/`LF_ULONG 0x8004`/… followed by the value.
- **LF_FIELDLIST `0x1203`** — flat blob of sub-records, each 4-byte aligned with `LF_PAD0..3 0xF0–0xF3`; chain with **LF_INDEX `0x1404`** if >~64 KB.
- **LF_MEMBER `0x150D`** (sub-record) `{u16 attr; u32 index; <numeric-leaf offset>; char name[]}` — `attr=0x03` public.
- **LF_ARRAY `0x1503`** `{u32 elemtype; u32 idxtype(T_UINT4=0x75); <numeric-leaf total-bytes>; char name[]}`.
- **Forward-ref pattern:** emit fwdref (`property|=0x80`, `field=0`) → index N; reference N in members; emit complete type later.
- **LF_POINTER `0x1002`** `{u32 utype; u32 attr}` — near32 ptr `attr=0x0405`.

### Classes / methods / vtables (TPI)
- **LF_VTSHAPE `0x000A`** `{u16 count; nibbles[]}` — near dispatch nibble `0x0`; one entry per **intro** virtual slot.
- **LF_VFUNCTAB `0x1409`** (fieldlist sub-record) — first entry for a class with virtuals; points to LF_POINTER→LF_VTSHAPE.
- **LF_BCLASS `0x1400`** (sub-record) `{u16 attr; u32 index; <numeric-leaf offset>}` — one per direct base, declaration order. (Virtual bases: LF_VBCLASS `0x1401`/LF_IVBCLASS `0x1402`.)
- **LF_ONEMETHOD `0x1511`** (sub-record, non-overloaded) `{u16 attr; u32 index(LF_MFUNCTION); [u32 vbaseoff if intro]; char name[]}`. `attr.mprop`: 0=vanilla,1=virtual(override),2=static,4=intro(new virtual),6=pureintro. `vbaseoff = slot_index * ptr_size`.
- **LF_METHOD `0x150F`** + **LF_METHODLIST `0x1206`** for overloaded names.
- **Virtual slot order = declaration order**; LF_VTSHAPE count = intro+pureintro count.

### Locals (symbol stream)
- **S_BPREL32 `0x110B`** `{i32 off; u32 typind; char name[]}` — BP-relative, whole-proc lifetime, self-contained. **Use for v1–v3.**
- **S_LOCAL `0x113E` + S_DEFRANGE_FRAMEPOINTER_REL `0x1142`** (or full-scope `0x1144`) — newer split with live ranges; only when register-allocator data exists.

### Primitive type indices (built-in, no record)
```
T_VOID 0x03  T_CHAR 0x10  T_UCHAR 0x20  T_RCHAR 0x70
T_SHORT 0x11  T_USHORT 0x21  T_LONG 0x12  T_ULONG 0x22
T_INT4 0x74  T_UINT4 0x75  T_QUAD 0x13  T_UQUAD 0x23
T_BOOL08 0x30  T_REAL32 0x40  T_REAL64 0x41  T_REAL80 0x42
near32 ptr = base | 0x0400  (T_32PVOID 0x0403, T_32PUCHAR 0x0420)
```

## Clarion exotic-type modeling (decisions)
- **DECIMAL(d,p) / PDECIMAL(d,p)** → one synthetic `LF_STRUCTURE` per (size,scale), e.g. `__clarion_decimal_15_2`, with a `_data: u8[size]` member (+ scale in the name/member). Pretty-print via NatVis. (Same pattern COBOL/RPG→PDB converters use.)
- **BFLOAT4/8 (MBF)** → `LF_STRUCTURE __mbf32/__mbf64` with `_data: u8[4|8]`; NatVis to render.
- **STRING(n)** → `LF_ARRAY(T_UCHAR, n)`, optionally wrapped in a named `LF_STRUCTURE` for a friendly type name.
- **CSTRING(n)/PSTRING(n)** → same `LF_ARRAY`/wrapper (token identical at debug level); NatVis distinguishes display (NUL-terminated vs length-prefixed).
- **`&` reference** → `LF_POINTER(utype=target)`; untyped/ANY → `T_32PVOID 0x0403`.

## Ordering / dependency rules
1. TPI record N may reference only indices `<N` (+ built-in T_*); use fwdref for recursion.
2. LF_FIELDLIST before its LF_STRUCTURE/LF_CLASS; LF_ARGLIST before LF_PROCEDURE/LF_MFUNCTION; LF_VTSHAPE before LF_CLASS.
3. Module symbols: S_GPROC32 → S_FRAMEPROC → locals → S_END; back-patch `pEnd`.
4. Subsections: symbols, then STRINGTABLE → FILECHKSMS → LINES.
5. Publics/Globals are hash streams — rebuild as a whole (LLVM `GSIStreamBuilder` does this).
6. Emit at least one **section contribution** per code section covering the module's range or address→module mapping may fail.

## Per-stage record set
- **v1 (publics+lines):** DBI section contribs + module entry; S_PUB32 (publics stream); DEBUG_S_STRINGTABLE/FILECHKSMS/LINES. TPI/IPI empty.
- **v2 (+global/struct types):** TPI: LF_ARRAY, LF_FIELDLIST, LF_STRUCTURE (fwdref+complete), LF_POINTER; symbols: S_GDATA32/S_LDATA32.
- **v3 (+procs/locals):** TPI: LF_ARGLIST, LF_PROCEDURE; symbols: S_GPROC32/S_LPROC32, S_FRAMEPROC, S_BPREL32, S_END.
- **v4 (+classes/vtables):** TPI: LF_VTSHAPE, LF_POINTER→VTSHAPE, LF_MFUNCTION, LF_METHODLIST, extended LF_FIELDLIST (LF_VFUNCTAB/LF_BCLASS/LF_ONEMETHOD/LF_METHOD), LF_CLASS.

## Key enum quick-ref
```
S_END 0x0006  S_BPREL32 0x110B  S_LDATA32 0x110C  S_GDATA32 0x110D
S_PUB32 0x110E  S_LPROC32 0x110F  S_GPROC32 0x1110  S_FRAMEPROC 0x1012
S_LOCAL 0x113E  S_DEFRANGE_FP_REL 0x1142  ..._FULL_SCOPE 0x1144
LF_POINTER 0x1002 LF_PROCEDURE 0x1008 LF_MFUNCTION 0x1009 LF_VTSHAPE 0x000A
LF_ARGLIST 0x1201 LF_FIELDLIST 0x1203 LF_METHODLIST 0x1206
LF_BCLASS 0x1400 LF_INDEX 0x1404 LF_VFUNCTAB 0x1409
LF_ARRAY 0x1503 LF_CLASS 0x1504 LF_STRUCTURE 0x1505
LF_MEMBER 0x150D LF_METHOD 0x150F LF_ONEMETHOD 0x1511
LF_FUNC_ID 0x1601 LF_STRING_ID 0x1605 LF_UDT_SRC_LINE 0x1606
DEBUG_S_SYMBOLS 0xF1 LINES 0xF2 STRINGTABLE 0xF3 FILECHKSMS 0xF4
numeric leaves: LF_SHORT 0x8001 LF_LONG 0x8003 LF_ULONG 0x8004
fieldlist pad: LF_PAD0..3 0xF0–0xF3
```

## References (verify byte-level before coding)
- `microsoft/microsoft-pdb` `include/cvinfo.h`
- LLVM `CodeViewSymbols.def` / `CodeViewTypes.def`, `SymbolRecord.h` / `TypeRecord.h`
- https://llvm.org/docs/PDB/ (CodeViewSymbols, CodeViewTypes, DbiStream, ModiStream)
