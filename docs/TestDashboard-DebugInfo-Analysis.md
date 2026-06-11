# Clarion `TSWD` Debug Information — Reverse-Engineering Analysis

**Subject binary:** `F:\Playground\ComProjects\EasyEdge-Dashboard\TestDashboard\TestDashboard.exe`
**Calibration source:** `TestDashboard001.clw` (one of the generator-emitted modules)
**Generated MAP:** `…\TestDashboard\map\debug\TestDashboard.MAP`
**Analyst:** Claude (Clarion IDE assistant) · **Date:** 2026-06-10
**Goal:** Identify the debug information embedded in a Clarion-generated EXE, characterise its format, and determine whether it is sufficient to generate a Microsoft PDB.

---

## 1. Executive Summary

`TestDashboard.exe` is a 32-bit (PE32, machine `0x14C`) Clarion executable that carries a **complete, self-embedded, proprietary debug database** identified by the magic signature **`TSWD`**. It is **not** CodeView, PDB, Borland TD32, Watcom/DIP, COFF, or DWARF.

The debug database is **appended after the last PE section** (file offset `0xAF400` → EOF, ~864 KB) and is referenced through the standard PE Debug Data Directory via a 28-byte `.cwdebug` section descriptor.

Key conclusions:

| Question | Answer |
|---|---|
| Debug info present? | **Yes**, embedded in the EXE |
| Format | **Clarion-proprietary `TSWD`** (TopSpeed HLL debug) |
| Object format | **32-bit OMF** (`.obj`); debug in COMENT records (§6) |
| Symbol names | **Yes** (~4,300+ identifiers) |
| Source line info | **Yes** (line → code-RVA tables) |
| Source file names | **Yes** (full module list) |
| Type information | **Yes** (structure members, type tokens, DECIMAL scale) |
| **Field offsets** | **Yes — byte-accurate (verified against source)** |
| Local variable info | Yes (Clarion-mangled) |
| Embedded vs external | **Embedded** (no external `.pdb`/`.dbg` reference) |
| Sufficient to build a PDB? | **Yes** — publics + lines + typed structures; the scalar/aggregate type-token vocabulary is now decoded (§5.6) |

---

## 2. PE-Level Findings

Parsed from the PE headers:

```
File size            : 0x1824C8 (1,582,280 bytes)
PE offset (e_lfanew) : 0x80
Machine              : 0x14C  (x86 / PE32)
NumberOfSections     : 7
TimeDateStamp        : 0x6A299D06
PointerToSymbolTable : 0   (no COFF symbol table)
NumberOfSymbols      : 0
Characteristics      : 0x818E
    LINE_NUMS_STRIPPED  = True
    LOCAL_SYMS_STRIPPED = True
    DEBUG_STRIPPED      = False   ← debug info retained, in a non-COFF form
```

### 2.1 Sections

| Name | VA | VSize | RawPtr | RawSize |
|---|---|---|---|---|
| `.text` | 0x00001000 | 0x0881C1 | 0x00000400 | 0x088200 |
| `.data` | 0x0008A000 | 0x00E5B4 | 0x00088600 | 0x00C600 |
| `.cwtls` | 0x00099000 | 0x011EA8 | 0x00094C00 | 0x000200 |
| `.idata` | 0x000AB000 | 0x003350 | 0x00094E00 | 0x003400 |
| `.rsrc` | 0x000AF000 | 0x00BC54 | 0x00098200 | 0x00BE00 |
| `.reloc` | 0x000BB000 | 0x00B140 | 0x000A4000 | 0x00B200 |
| **`.cwdebug`** | 0x000C7000 | 0x00001C | 0x000AF200 | 0x000200 |

The `.cwdebug` section is only **28 bytes** (0x1C). It is **not** the debug data itself — it is a descriptor pointing to the real blob.

### 2.2 Debug Data Directory

```
IMAGE_DIRECTORY_ENTRY_DEBUG (#6): RVA 0x000C7000, Size 0x1C  → .cwdebug
```

The 28-byte record, interpreted as the Clarion descriptor:

```
00 00 00 00 00 00 00 00 00 00 00 00     (reserved/zero)
54 53 57 44                              = "TSWD"  ← magic
c8 30 0d 00                              = 0x000D30C8 (864,456) ← SizeOfData
00 00 00 00
00 f4 0a 00 …                            (offsets)
```

The `PtrRawData` resolves to file offset **`0xAF400`**, which is **immediately after `.reloc`/`.cwdebug`'s raw data, i.e. appended to the file**. The blob spans `0xAF400` → EOF.

---

## 3. The `TSWD` Blob Layout

Blob base = file offset **`0xAF400`**, length **`0xD30C8`** (~864 KB). It begins with `TSWD` + a TOC of 32-bit stream offsets at `blob+0x04+4k`. (TOC field offsets are quoted below blob-relative; the cross-decode in `F:/Playground/CA-Debugger/docs/TSWD-format.md` independently confirms this layout. **There are two `TSWD` tags** — the 28-byte PE debug-directory descriptor, whose TOC fields are zero and which points at the real blob, then the real TOC; locate the TOC structurally, not by a magic constant.)

| TOC off | Value (this build) | Stream contents (decoded) |
|---|---|---|
| +0x08 | `0x38` | **module-name offset array** (u32 offset-into-pool per module) |
| +0x0C | `0xC8` | **module-name string pool** (CLW/C names — same set as source files) |
| +0x10 | `0x2CC` | per-module byte-slice table into Table A (boundaries fall mid-run — see CA-Debugger "+0x10 trap"; not used) |
| +0x14 | `0x3EC` | **Table A** — line-major `[u16 line][u32 rva]` (6-byte); per-compiland runs, cross-check/fallback only |
| +0x18 | `0x53DF` | **Table B** — flat 6-byte parse is unreliable (out-of-`.text` RVAs); unused |
| **+0x1C** | `0x1D5B4` | **ADDRESS→LINE table — `[u32 rva][u16 line][u16 moduleIdx]` (8-byte).** The authoritative line index: RVA-ascending, 100% in `.text`, **module-tagged**. *(Earlier draft mislabeled this a "type/symbol sub-stream" — it is not.)* |
| +0x20 | `0x474AC` | **symbol-name string pool** (bounds the +0x1C table) |
| +0x24 | `36` | module count |
| +0x28 | … | module backref array (one u32 per module) |
| +0x2C | … | **typed symbol tree** — globals/file-fields/locals with offsets, type codes, sizes, parent/child (see CA-Debugger §+0x2C). Aligns with the OMF `0xD3` token vocabulary (§5.6 / §6.5). **Fully decoded** (`src/tswd/tswd_symbols.py`): tag-04 record = `tag\|u32 link\|u32 nameRef\|u32 rva\|u32 backref\|typeinfo`; `linkBase = mode(recOff−link)` ≈ `tbl2C−0x12`; tag-04 with a non-`.text` rva = a **static data global** → `S_GDATA32`. **Child tree CRACKED:** a GROUP's typeinfo `00 08 <u32 size> <u32 count> <u32 childptr×count>` locates each tag-0C field at **`child_abs = tbl2C + childptr`** (declaration order); tag-0C = `0C\|link\|nameRef\|i32 offset\|u32 parent(=parent's link)\|typeinfo`. Field type from the typeinfo code byte (0x11 int, 0x18 string, 0x16 ref, …); field **byte size from the offset gap** to the next field. Verified: `COLORMAP` → `COLOR` LONG@0, `TEXT`/`TEXTKEY` STRING(25)@4/@29 (=54). |

### 3.1 Source file-name table (`+0xC8`)

Plain null-terminated names, e.g.:

```
ABBROWSE.CLW  ABEIP.CLW  ABERROR.CLW  ABFILE.CLW  ABFUZZY.CLW  ABPOPUP.CLW
ABQUERY.CLW   ABRESIZE.CLW  ABTOOLBA.CLW  ABUTIL.CLW  ABVCRFRM.CLW  ABWINDOW.CLW
CWSYNCHC.CLW  CWUTIL.CLW  Reflection.CLW  ResizeAndSplit.Clw  StringTheory.clw
TESTDASHBOARD_BC.CLW  TestDashboard.clw  TestDashboard001.clw  TestDashboard_BC0.CLW
Web2DashChart.clw  …  cjson.clw  claedge.clw  claedgeutils.clw  dynstrclass.CLW
jFiles.CLW  ojmd5.c  printf.CLW  tbstr.clw  winapi.clw
```

### 3.2 Line tables — use the `+0x1C` address→line table

Three line structures exist; **`+0x1C` is the one to use** (clean, complete, module-tagged):

- **`+0x1C` ADDRESS→LINE table** — 8-byte `{u32 rva, u16 line, u16 moduleIdx}`. For this build: **21,471 records, strictly RVA-ascending, 100% within `.text`, spanning all 29 code modules.** `moduleIdx` indexes the `+0x08` module-name array (`names[moduleIdx]` → `.clw`), so file attribution is exact and **template-proof** (generated browse/form `.clw`s are line-for-line identical, so binding by source content mis-attributes — bind by `moduleIdx`). Line numbers are **per-file** (verified exact: `TestDashboard.clw` max line 96 = file length; `TestDashboard001.clw` 770 = length). Decoded in `src/tswd/tswd_lines.py`; lands in the PDB and resolves (`0x401480 → ABERROR.CLW:1221`).
- **`+0x14` Table A** — line-major `[u16 line][u32 rva]` (6-byte), e.g. `39 00 | cc 8a 01 00 → line 57 @ RVA 0x18ACC`. Per-compiland runs delimited by line resets; an earlier read of this gave only ~3,411 entries / 8 modules (the runs we could segment). Now a cross-check/fallback — `+0x1C` supersedes it.
- **`+0x18` Table B** — parses flat as 6-byte but to out-of-`.text` RVAs; **unused**.

### 3.3 Name pool (`+0x4749C`)

A packed pool of null-terminated identifiers, referenced **everywhere by 16-bit offsets relative to the pool base** (`0x4749C`). ~4,300+ names: procedures, globals, classes, structure members, mangled method names (`DESTRUCT@F10DICTIONARY`, `TestDashboard$$$__attach_thread`, etc.).

### 3.4 Signature scan (whole file)

```
TSWD     : present (x2)        ← Clarion magic
RSDS     : ABSENT              ← no PDB 7.0 CodeView
NB09/10/11: ABSENT             ← no older CodeView
TD32     : ABSENT              ← no Borland
FB09     : ABSENT
WATCOM   : ABSENT
.pdb     : ABSENT              ← no external PDB reference
Microsoft C/C++ : ABSENT
```

---

## 4. Symbol / Procedure Records

The 470 KB descriptor stream (`+0x5BCD4`) is keyed to **code addresses**:

- **95,569** 3-byte little-endian fields decode to valid `.text` RVAs (e.g. `0x011863` → VA `0x411863`), cross-checked against the MAP (`ABERROR_TEXT @ 0x401480`, etc.).
- **371** 8-byte `FF FF FF FF FF FF FF FF` sentinels act as record markers / null parent-VMT links (present on CLASS records).
- Records reference identifiers by LE16 name-pool offset.

This stream interleaves procedure entries, a sorted name index, and the structure member records analysed below.

---

## 5. Type System — Decoded via Source Calibration

The breakthrough came from using `TestDashboard001.clw` as ground truth. It declares structures whose member **types and byte-offsets are known from the language rules**:

```clarion
BarRowQ   QUEUE,TYPE
client      STRING(60),NAME('client')              ! offset 0,  size 60
invValue    DECIMAL(15,2),NAME('Invoiced value')   ! offset 60, size 8
profit      DECIMAL(15,2),NAME('Profit')           ! offset 68, size 8
          END

PieRowQ   QUEUE,TYPE
jobtype     STRING(40),NAME('jobtype')             ! offset 0,  size 40
cnt         LONG,NAME('count')                     ! offset 40, size 4
          END

BarWrap   GROUP
labelKey    STRING(60)                             ! offset 0
seriesKeys  STRING(60),DIM(2)                       ! offset 60, size 120
rows        &BarRowQ                                ! reference (4 bytes)
          END
```

### 5.1 Member-record format

Each field is a fixed-stride record, stored in **reverse declaration order**, ending with:

```
… [0c] [type-ptr : 4 bytes] [name-ref : LE16] [pad : 2] [field-offset : LE16]
        │                     │                          └─ byte offset within the structure
        │                     └─ index into the name pool
        └─ pointer (relative to stream base 0x5BCD4) to the field's TYPE LEAF
  [0c] = field/member tag
```

### 5.2 Field offsets — VERIFIED byte-accurate ✅

Decoded directly from the binary and matched against the language-defined layout:

| Member | Declared type | Expected offset | **Decoded offset** | Match |
|---|---|---|---|---|
| `client` | `STRING(60)` | 0 | **0** | ✅ |
| `invValue` | `DECIMAL(15,2)` | 60 | **60** | ✅ |
| `profit` | `DECIMAL(15,2)` | 68 | **68** | ✅ |
| `jobtype` | `STRING(40)` | 0 | **0** | ✅ |
| `cnt` | `LONG` | 40 | **40** | ✅ |
| `labelKey` | `STRING(60)` | 0 | **0** | ✅ |

Raw evidence (name-ref + offset trailer of each record):

```
CLIENT   : … 0c 93 ae 03 00 | 80 31 | 00 00 | 00 00   → name=CLIENT(0x3180)   offset=0
INVVALUE : … 0c 7c ae 03 00 | 87 31 | 00 00 | 3c 00   → name=INVVALUE(0x3187) offset=0x3C=60
PROFIT   : … 0c 65 ae 03 00 | 90 31 | 00 00 | 44 00   → name=PROFIT(0x3190)   offset=0x44=68
JOBTYPE  : … 0c af af 03 00 | 61 31 | 00 00 | 00 00   → name=JOBTYPE(0x3161)  offset=0
CNT      : … 0c 99 af 03 00 | 69 31 | 00 00 | 28 00   → name=CNT(0x3169)      offset=0x28=40
```

### 5.3 Type leaves — tokens identified

Following each member's type-pointer (relative to base `0x5BCD4`) to its leaf node:

**STRING** (`client`, `jobtype`, `labelKey`) — all three resolve to a **byte-identical** leaf:

```
18  9c ae 03 00  a1 ae 03 00  14 01 00 00 00  0f  ae ae 03 00  01   (client,  STRING(60))
18  b8 af 03 00  bd af 03 00  14 01 00 00 00  0f  ca af 03 00  01   (jobtype, STRING(40))
18  19 af 03 00  1e af 03 00  14 01 00 00 00  0f  2b af 03 00  01   (labelKey,STRING(60))
└─ token 0x18 ─────────────── signature: 14 01 00 00 00 0f … 01 ──────────────┘
```

→ **STRING ⇒ type token `0x18`.** The declared length (60 vs 40) is held in the member record's size field, not in the shared leaf.

**DECIMAL(15,2)** (`invValue`, `profit`) — both resolve to:

```
23  08  00 00 00  02
│   │              └─ decimal places = 2          (matches DECIMAL(15,2))
│   └──────────────── byte size      = 8
└──────────────────── token 0x23
```

→ **DECIMAL ⇒ type token `0x23`**, and **scale metadata is preserved**.

**Storage rule (from the Clarion Language Reference — `DECIMAL`, signed packed decimal):** each byte holds two decimal digits (4 bits each); the **left-most byte holds the sign in its high nibble (0 = positive, non-zero = negative) plus one digit**. Hence DECIMALs always occupy a fixed *odd* number of digit positions and:

```
bytes = floor(length / 2) + 1
```

For `DECIMAL(15,2)`: `floor(15/2) + 1 = 8` bytes — **exactly the decoded `size = 8`.** (Cross-check from the help: `DECIMAL(5,0)` → `floor(5/2)+1 = 3` bytes, and `DECIMAL(10)`/`DECIMAL(11)` both → 6 bytes.)

The leaf therefore stores **token `0x23`, byte-size `8`, and places `2`** — enough to know the physical layout and scale. **Caveat:** the *declared* `length` is **not uniquely recoverable from byte-size alone**, because the storage rounds up to an odd digit count: `DECIMAL(14,p)` and `DECIMAL(15,p)` both occupy 8 bytes. The physical capacity is `2*bytes − 1 = 15` digit positions; for `DECIMAL(15,2)` (declared at the odd maximum) this reconstructs exactly, but a 14-digit declaration would be indistinguishable from 15 at this level. If exact declared length matters for a consumer, it must come from elsewhere (or be normalised to the physical odd capacity).

### 5.4 Type-keyword strings are NOT stored

Confirmed by exhaustive search: the type keywords `LONG`, `BYTE`, `STRING`, `CSTRING`, `CLASS`, `SHORT`, `REAL`, `DECIMAL` do **not** appear as standalone strings anywhere in the blob (only as substrings of user identifiers). Therefore **all data types are encoded as numeric tokens**, consistent with the leaves below.

### 5.5 Type-leaf grammar

A scalar type leaf is:

```
[token:1] [byte-size:LE32] [chain-tag 0x0c] [next-ptr:4] …
```

- For **DECIMAL/PDECIMAL** a `places` byte follows the size: `[token][size:LE32][places:1] …`
- For the **STRING family** the leaf is an array descriptor carrying the character count as an LE32 near its tail: `18 [pA:4][pB:4] 14 01 00 00 00 0f [pC:4] 01 00 00 00 [LENGTH:LE32] …`
- For **GROUP/QUEUE** the leaf is a container: `[token:1] [total-size:LE32] [member-count:LE32] [member-ptrs…]`
- For a **reference** (`&`): `[0x16] [target-ptr:4] … [4-byte pointer storage]`

### 5.6 Type-Token Vocabulary — FULLY DECODED (calibration build)

A dedicated calibration GROUP (`zzCal`, 20 fields, one per type) was compiled into the EXE and decoded. **Every predicted field offset matched exactly** (byte-packed, no alignment padding), and the `STRING`/`DECIMAL` anchors re-decoded to `0x18`/`0x23`, confirming alignment. Resolved tokens:

| Clarion type | Token | Size (bytes) | Extra | Offset verified |
|---|---|---|---|---|
| `BYTE` | **0x12** | 1 | unsigned integer | @0 ✅ |
| `SHORT` | **0x11** | 2 | signed integer | @1 ✅ |
| `USHORT` | **0x12** | 2 | unsigned integer | @3 ✅ |
| `LONG` | **0x11** | 4 | signed integer | @5 ✅ |
| `ULONG` | **0x12** | 4 | unsigned integer | @9 ✅ |
| `SIGNED` | **0x11** | 4 | = LONG | @13 ✅ |
| `UNSIGNED` | **0x11** | 4 | ⚠️ emitted as *signed* token (see note) | @17 ✅ |
| `SREAL` | **0x13** | 4 | IEEE float | @21 ✅ |
| `REAL` | **0x13** | 8 | IEEE float | @25 ✅ |
| `BFLOAT4` | **0x25** | 4 | Microsoft Binary float | @33 ✅ |
| `BFLOAT8` | **0x25** | 8 | Microsoft Binary float | @37 ✅ |
| `DATE` | **0x12** | 4 | unsigned int (no distinct date semantic) | @45 ✅ |
| `TIME` | **0x12** | 4 | unsigned int (no distinct time semantic) | @49 ✅ |
| `DECIMAL(d,p)` | **0x23** | floor(d/2)+1 | signed packed BCD; `places` stored | @53 ✅ |
| `PDECIMAL(d,p)` | **0x24** | ceil(d/2) | unsigned packed BCD; `places` stored | @61 ✅ |
| `STRING(n)` | **0x18** | n | char array; length LE32 = `n` | @69 ✅ |
| `CSTRING(n)` | **0x18** | n | same token as STRING; length LE32 = `n` | @89 ✅ |
| `PSTRING(n)` | **0x18** | n | same token as STRING; length LE32 = `n` | @110 ✅ |
| nested `GROUP` | **0x08** | total | container: size + member-count | @131 ✅ |
| `&` reference | **0x16** | 4 | pointer to target type leaf | @143 ✅ |

Container confirmation: the whole `zzCal` GROUP leaf decoded as `08 | 93 00 00 00 | 14 00 00 00` → token **0x08**, total size **147**, **20** members — both exact. Nested `zzNest` (LONG + STRING(8)) → `08 | 0c 00 00 00 | 02 00 00 00` (size 12, 2 members). A `&QUEUE` reference renders its row as a `0x08` container, i.e. **QUEUE rows and GROUPs share the same container token**.

### 5.7 Semantic findings (what the debug format keeps vs loses)

1. **Signed vs unsigned integers are distinguished by token** — `0x11` = signed, `0x12` = unsigned — and width by the size field. (One integer family, two tokens.)
2. **Floating point has two families:** IEEE (`SREAL`/`REAL` = `0x13`) and Microsoft Binary Format (`BFLOAT4`/`BFLOAT8` = `0x25`), distinguished by token; width by size.
3. **Packed decimal has two tokens:** `DECIMAL` (signed) = `0x23`, `PDECIMAL` (unsigned) = `0x24`; both carry byte-size **and** decimal `places`.
4. **`DATE` and `TIME` collapse to unsigned 4-byte integer (`0x12`)** — there is *no* distinct date/time type marker at this level; the semantic is lost (matches Clarion's runtime model where DATE/TIME are LONG-based).
5. **`UNSIGNED` emits the *signed* token `0x11`** (same as `LONG`/`SIGNED`), not `0x12`. This is a compiler/debug-emitter alias quirk — `UNSIGNED` is not round-tripped as unsigned in the debug record.
6. **`STRING`, `CSTRING`, and `PSTRING` are indistinguishable at the leaf level** — all token `0x18` with a length. The null-terminator (CSTRING) and length-prefix (PSTRING) semantics are **not** encoded in the type leaf, even though the stored length includes those bytes (CSTRING(21)→21, PSTRING(21)→21, STRING(20)→20).
7. **GROUP and QUEUE rows use the same container token `0x08`** (size + member-count + member list). CLASS additionally carries parent/VMT pointer slots (the `FFFFFFFF` sentinels in §4).
8. **All structure offsets are byte-packed** with no alignment padding — confirmed across 20 heterogeneous fields.

This vocabulary is now sufficient to drive a `TSWD`→CodeView/PDB type-record emitter for the scalar and aggregate types exercised here.

### 5.8 CLASS, Method Tables, and VMT

Decoded against known classes in the module: `ThisWindow CLASS(WindowManager)`, `csResize CLASS(csResizeClass)`, `Kpi1 CLASS(Web2DashKpiClass)`, plus library classes `jsonClass`, `StringTheory`.

**Data members vs methods are in separate tables.** Structure/class *data* members live in the descriptor region around `0x96xxx` (the `0x0c` member records of §5.2); class *methods* live in a dedicated **method table** region (around `0xA0xxx` for this module's classes). They are not interleaved.

**Method-record layout** (per method):

```
[mangled-name-ref:LE16] [pad:2] [code-entry-RVA:LE32] [enclosing-scope-ptr:LE32] [flags:LE32=0x0600] [ …param descriptors… ]
```

- **code-entry-RVA** is per-method and verified against the MAP. Examples:
  `INIT@F10THISWINDOW → 0x483844`, `KILL → 0x4837B0`, `TAKEEVENT → 0x483754`, `TAKEWINDOWEVENT → 0x482CAC` — all inside `TESTDASHBOARD001_TEXT` (`0x482874`–`0x486244`). `jsonClass` methods (`GETTREEENCODING → 0x419AD4`, `SETCODEPAGE → 0x419B48`) fall inside `JFILES_TEXT` (`0x4191B8`–`0x431FF4`). ✅
- **enclosing-scope-ptr** groups methods by their *declaring scope*, not by signature: `ThisWindow`, `csResize`, and `Kpi1` methods all share `0x394BF` (they are declared inside the same `Main` PROCEDURE), while `jsonClass` methods share `0x63680`. This is a back-link to the owning module/procedure descriptor.
  > *Correction to an earlier hypothesis:* this `+8` field was first mis-read as a per-signature "prototype descriptor." It is **not** — methods with different signatures (`Init()`, `Update(STRING×3)`, `Fetch(STRING,STRING,*?)`) share the same value because they share an enclosing scope. Parameter/return typing is carried by the mangled name (and the per-method param tail), not this pointer.
- **flags** is a constant `0x0600` word across the methods sampled.
- The record tail is variable-length and grows with parameter count (records for 3-param methods are ~30–60 bytes longer than 0-param methods).

**Name mangling encodes class membership, inheritance role, and the signature:**

```
METHODNAME @ F <classname-length> <CLASSNAME> <param-type-codes>
```

- Length-prefixed class name: `INIT@F10THISWINDOW` (THISWINDOW = 10 chars), `INIT@F8CSRESIZE` (8), `@F13WINDOWMANAGER` (13), `@F9JSONCLASS` (9).
- **Inheritance is visible in the naming:** a *derived override* is mangled with the **instance/derived-class** name, while the *inherited base* method keeps the **base-class** name. For `csResize CLASS(csResizeClass)`: the three overrides appear as `INIT@F8CSRESIZE`, `UPDATE@F8CSRESIZEsbsbsb`, `FETCH@F8CSRESIZEsbsbRu`, and the full base surface appears as `…@F13CSRESIZECLASS`. The complete inherited method surface of each class is present (e.g. `WINDOWMANAGER` exposes ~40 methods, `JSONCLASS` ~352, `STRINGTHEORY` ~510).

**Parameter type codes** (suffix on the mangled name), calibrated from known prototypes (`Fetch(STRING,STRING,*?)`→`sbsbRu`, `Update(STRING,STRING,STRING)`→`sbsbsb`, `TakeNotify(LONG,LONG,LONG)`→`lll`):

| Code | Meaning |
|---|---|
| `sb` | `STRING` (passed by string descriptor) |
| `l` | `LONG` (by value) |
| `Rl` | `*LONG` (LONG by reference) |
| `Ru` | `*?` / `ANY` by reference |
| `Rg` | `*GROUP` |
| `Bq` | `QUEUE` by address |
| `Uc`, `O`, `Bi`, `Bf` | further decoration codes (omittable markers / by-address kinds) — partially identified |

**VMT data structures (decoded from `.data`).** Each class has three runtime data symbols (located via the MAP's by-address publics list): **`VMT$<CLASS>`** (the vtable), **`VMTP$<CLASS>`** (sub-object/interface table), and **`TYPE$<CLASS>`** (RTTI). 80 `VMT$`/`VMTP$` pairs are present.

`VMT$<CLASS>` byte layout:

```
+0  : pointer to VMTP$<CLASS>
+4  : class descriptor word (echoed in TYPE$; e.g. ERRORCLASS = 0x31)
+8  : pointer to TYPE$<CLASS>   (RTTI)
+12 : method[0], method[1], …   ← function pointers in VIRTUAL SLOT ORDER
```

The method array runs until the first non-`.text` pointer. Resolved example — **`VMT$ERRORCLASS` (17 slots, recovered in dispatch order)**:

```
slot  0  DESTRUCT@F10ERRORCLASS              (0x4047D8)
slot  1  ADDERROR@F10ERRORCLASSUsRsbRsbUcsa  (0x404698)
slot  2  ADDERRORS@F10ERRORCLASS10ERRORBLOCK (0x404410)
slot  3  ADDHISTORY        slot  9  SUBSSTRING       slot 14  TAKEPROGRAM
slot  4  HISTORYMSG        slot 10  TAKEBENIGN       slot 15  TAKEUSER
slot  5  MSG               slot 11  TAKEFATAL        slot 16  VIEWHISTORY
slot  6  MESSAGEBOX        slot 12  TAKENOTIFY
slot  7  REMOVEERROR       slot 13  TAKEOTHER
slot  8  SETERRORLOG
```

`VMTP$<CLASS>` is an array of **`{VMT-ptr, VMT-byte-size}` pairs** — the class's own vtable plus the vtables of any embedded interface/sub-objects. The size field equals `12 + N*4` and therefore independently confirms the slot count:

```
VMTP$ERRORCLASS            : {VMT$ERRORCLASS, 0x50=80}   {VMT$STANDARDERRORLOGCLASS, 0x18=24}
VMTP$STANDARDERRORLOGCLASS : {VMT$STANDARDERRORLOGCLASS, 0x18}  {VMT$ERRORSTATUSCLASS, 0xC}
```

`0x50 = 12 + 17*4` ✓ (ErrorClass), `0x18 = 12 + 3*4` ✓ (StandardErrorLogClass), `0x10 = 12 + 1*4` ✓ (CJSON). The second pair shows `ErrorClass` embeds a `StandardErrorLogClass` sub-object — and that class's mangled slot names expose **interface implementation**: `CLOSE_@_ERRORLOGINTERFACE_@_STANDARDERRORLOGCLASS`, i.e. `StandardErrorLogClass` implementing `ErrorLogInterface`. So the `VMTP$` table is the interface/sub-object dispatch map.

`TYPE$<CLASS>` is the runtime RTTI descriptor: a header word (matching `VMT+4`) followed by the class's **data-member layout** (member names + type codes) — e.g. `TYPE$ERRORCLASS` enumerates `DEFAULTCATEGORY`, `ERRORS`, … This is the reflection counterpart of the §5.2 member records.

**Putting it together — full virtual-slot reconstruction is possible:** the MAP (or method records) give `method → code-RVA`; `VMT$` gives the **ordered slot array** (resolve each pointer back to a method name); `VMTP$` gives the embedded-interface vtables and confirms slot counts; `TYPE$` gives data-member RTTI. For a derived class, inherited slots point to the base method's RVA and overridden slots point to the derived RVA — directly readable from the resolved array.

**CodeView/PDB mapping implication:** the per-method `name → code-RVA` set maps to `S_GPROC32`/`S_LPROC32` + `S_PUB32`; mangled signatures synthesise `LF_MFUNCTION` + `LF_METHODLIST` on the class `LF_STRUCTURE`; the **`VMT$` slot order gives the `LF_VFUNCTAB`/virtual-slot indices**, and `VMTP$`/interface naming reconstructs base classes and interfaces (`LF_BCLASS`). Demangling to MS-style signatures is optional.

---

## 6. Object Format (OMF) and Debug Provenance

The intermediate object files (`obj\debug\*.obj`) were inspected directly. **They are 32-bit OMF** (Relocatable Object Module Format / OMF-386), the TopSpeed compiler's native output. This establishes the full toolchain provenance behind the `TSWD` blob.

### 6.1 The objects are OMF

`ABERROR.obj` begins `80 0d 00 …` — an OMF **THEADR** record (`"ABERROR.CLW"`). The complete record inventory is canonical OMF:

| Record | Type | Count | Role |
|---|---|---|---|
| THEADR | 0x80 | 1 | module header (source name) |
| LNAMES | 0x96 | 13 | segment/class/group name list |
| SEGDEF32 | 0x99 | 388 | segment definitions |
| GRPDEF | 0x9A | 1 | group definition (`FLAT`) |
| PUBDEF32 | 0x91 | 177 | public symbols → offsets |
| EXTDEF | 0x8C | 124 | external references |
| LEDATA32 | 0xA1 | 392 | enumerated data (code/data bytes) |
| FIXUPP32 | 0x9D | 136 | relocations/fixups |
| LINNUM32 | 0x95 | 120 | source line-number records |
| COMENT | 0x88 | 119 | comments (incl. debug — see §6.2) |
| MODEND32 | 0x8B | 1 | module end |

The **segment model** matches the linker MAP precisely: LNAMES defines per-module segments `ABERROR_TEXT`(class `CODE`), `ABERROR_DATA`(`DATA`), `ABERROR_CONST`(`CONST`), `ABERROR_BSS`(`BSS`), `INIT_TEXT`(`flat`), grouped under `FLAT`. (COFF, by contrast, opens with a machine-id word and uses fixed sections — not the case here.)

### 6.2 Debug info travels inside the OMF as COMENT records

Clarion/TopSpeed debug is **High-Level-Language (HLL) debug carried in vendor COMENT records**, not CodeView. Comment-class breakdown in `ABERROR.obj`:

| COMENT class | Count | Contents |
|---|---|---|
| `0xA1` (+ `"HLL"`) | 1 | HLL debug-format declaration |
| `0xC5` | 24 | source-dependency records with timestamps (`ABERROR.CLW`, `EQUATES.CLW`, …) |
| `0xCB` | 50 | source-file markers (line-number association) |
| `0xCF` | 1 | `#pragma link(...)` default-library directive |
| **`0xD3`** | **41** | **debug symbol/type records** |

The `0xD3` records use an opcode grammar that mirrors the linked `TSWD` member records (§5.2/§5.6): `06 <type-token> <size:LE32>` defines a type, `0c <offset> <name>` defines a member at a byte offset, plus method records carrying mangled names (`SETMSGSTYLE@F10ERRORCLASS`, `REMOVEERROR@F10ERRORCLASSUs`). Example fragment from `TYPE$ERRORCLASS`'s definition:

```
06 11 04 00 00 00   LONG   (token 0x11, size 4)
06 14 01 00 00 00   …      (token 0x14, size 1)
0c 14 00 00 00 'PROCNAMES'   member PROCNAMES at offset 0x14
06 12 01 00 00 00   BYTE   (token 0x12, size 1)
0f 0c 15 00 00 00 'CATEGORY'  member CATEGORY
```

### 6.3 The OMF tokens are identical to the decoded `TSWD` tokens

This independently **validates §5.6** — the type tokens reverse-engineered from the EXE are emitted verbatim at the compile/OMF stage. Counts of `[06 <token>]` in `ABERROR.obj`'s `0xD3` records:

| Token | Type | `[06 tok]` occurrences |
|---|---|---|
| `0x11` | LONG / signed | 378 |
| `0x12` | BYTE / unsigned | 369 |
| `0x16` | reference | 398 |
| `0x18` | STRING | 175 |

(`0x23` DECIMAL is absent here only because `ErrorClass` declares no DECIMAL members; it appears in `TestDashboard001.obj`, which holds the §5.6 calibration GROUP.) Standard OMF `PUBDEF32` already provides publics (`$WINDOW @0`, the `…@F10ERRORCLASS` methods) and `LINNUM32` provides line→offset records — i.e. the EXE's `TSWD` line tables and public symbols are simply the linker-consolidated form of standard OMF records.

### 6.4 Provenance chain

```
TopSpeed compiler
   → 32-bit OMF .obj   (code/data + HLL debug in COMENT 0xD3/0xCB/0xC5, type tokens,
                        publics in PUBDEF32, lines in LINNUM32)
   → TopSpeed linker
   → PE32 .exe         (OMF segments → PE sections; debug consolidated into the
                        appended TSWD blob; vtables emitted as VMT$/VMTP$/TYPE$ in .data)
```

**Layer summary:** object/link format = **OMF** (yes); executable container = **PE32** (Windows requirement); debug format = **TopSpeed HLL** (proprietary), in OMF COMENT records pre-link and in the `TSWD` blob post-link.

> **Converter note:** the per-module OMF objects are arguably an *easier* source for a PDB emitter than the linked `TSWD` blob — `LINNUM32` (lines) and `PUBDEF32` (publics) are already standard, parseable OMF, and the `0xD3` records carry the same type/member/method information per-module with local offsets, before the linker flattens and relocates everything.

### 6.5 OMF `0xD3` aggregate/member grammar — FULLY DECODED ✅

Decoded against `TestDashboard001.obj` (concatenate every `0xD3` COMENT payload in record order; the grammar spans COMENT boundaries). Validated byte-exact against the known `TestDashboard001.clw` declarations — every offset, size, and element type matched.

**Type descriptor** (a self-delimiting leaf; recursive):

| Form | Bytes | Meaning |
|---|---|---|
| scalar | `06 <token:1> <size:LE32>` | int/float/ref/char by token (§5.6); e.g. `06 11 04 00 00 00` = LONG |
| packed decimal | `07 <token:1> <size:LE32> <places:1>` | `07 23 08 00 00 00 02` = DECIMAL(15,2): size 8, scale 2 |
| string/array | `06 18 <size:LE32>` **followed by** an array descriptor | char count in `size`; descriptor below |
| array descriptor | `0e 0f <idxsize:LE32> <count:LE32> <lobound:LE32> <indextype:desc> <elemtype:desc>` | `elemtype` recurses (nested array for `DIM`); element `06 14 01 00 00 00` = char (token `0x14`, size 1) |

`STRING(60)` → `06 18 3c..` + `0e 0f 04 00 00 00 | 3c 00 00 00 | 01 00 00 00 | 06 11 04.. | 06 14 01..` (60 chars, lobound 1, LONG index, char element). `STRING(60),DIM(2)` (120 bytes) → outer `count=2` array whose `elemtype` is the `STRING(60)` leaf above (nested).

**Member record:** `0c <offset:LE32> <NAME\0> <type-descriptor>`

```
0c 3c 00 00 00 'INVVALUE' 00  07 23 08 00 00 00 02   → INVVALUE @60, DECIMAL(15,2)
0c 28 00 00 00 'CNT' 00       06 11 04 00 00 00       → CNT @40, LONG
0c 3c 00 00 00 'SERIESKEYS'00 06 18 78 00 00 00 0e..  → SERIESKEYS @60, STRING[2][60]
```

(The byte immediately *before* each `0c`/aggregate — `0x0a/0x0d/0x0e/0x0f/0x11/0x18…` — is a per-record discriminator/length tag, not yet fully characterised; the decoder keys off `0c`+typedesc and does not depend on it.)

**Aggregate (struct) leaf:** `0a 08 <total-size:LE32> <ptr:LE32>`, with the members emitted **after** it in stream order.

- **Named GROUP** = `<NAME\0> 06 16 04 00 00 00 0a 08 <total-size:LE32> <ptr>`:
  `BARWRAP` → `08 b8..` = **184** (60 + 120 + 4) ✅; `PIEWRAP` → `08 7c..` = **124** ✅.
- **Anonymous `,TYPE` QUEUE** (e.g. `BarRowQ`, `PieRowQ`) — **no name string** is emitted; just `0a 08 <size>` + members. `PieRowQ` → `08 2c..` = **44** (40 + 4) ✅. A queue's member run ends with internal-field trailer `02 09 02 09 13 04 04 <off> ff ff ff 00 00 00 00`. Such types must be named synthetically (or after the referencing `&` member) when emitted to CodeView.
- The trailing `<ptr:LE32>` (`…e3 6f 00`) is a back-reference (name/type-table pointer in the linked image); not resolvable from the `.obj` alone and not required for member layout.

This is sufficient to emit `LF_STRUCTURE`/`LF_FIELDLIST`/`LF_MEMBER` (+ `LF_ARRAY` for strings, `LF_POINTER` for `&` refs) with byte-exact offsets. Implemented in `src/omf/d3_decoder.py`.

---

## 7. Sufficiency for Microsoft PDB Generation

**Revised assessment (upgraded after calibration):** sufficient to generate a useful, partially type-aware PDB.

Available raw material in the EXE:

- **Public symbols** — names + RVAs → CodeView `S_PUB32`. ✅
- **Source-line tables** — file + line → address → `DEBUG_S_LINES`. ✅ (enables stack symbolisation + source stepping)
- **Module / source-file list** → PDB module streams. ✅
- **Typed structures** — per field: name + byte-offset + type leaf (with DECIMAL scale) → `LF_FIELDLIST` / `LF_MEMBER` / `LF_STRUCTURE`. ✅ (mechanism proven; offsets byte-accurate)

Proposed Clarion → CodeView/PDB primitive mapping (now that the token table is decoded):

| Clarion (token) | CodeView primitive / record |
|---|---|
| `BYTE` (0x12,1) | `T_UCHAR` (0x0020) |
| `SHORT` (0x11,2) | `T_INT2` (0x0072) |
| `USHORT` (0x12,2) | `T_UINT2` (0x0073) |
| `LONG`/`SIGNED` (0x11,4) | `T_INT4` (0x0074) |
| `ULONG` (0x12,4) | `T_UINT4` (0x0075) |
| `SREAL` (0x13,4) | `T_REAL32` (0x0040) |
| `REAL` (0x13,8) | `T_REAL64` (0x0041) |
| `BFLOAT4/8` (0x25) | no IEEE equivalent → synthesise struct or map to nearest real |
| `DATE`/`TIME` (0x12,4) | `T_UINT4` (semantic lost) |
| `DECIMAL`/`PDECIMAL` (0x23/0x24) | synthesised packed-BCD `LF_STRUCTURE` (size+scale known) |
| `STRING(n)` (0x18) | `LF_ARRAY` of `T_RCHAR`[n] |
| `CSTRING(n)`/`PSTRING(n)` (0x18) | `LF_ARRAY`[n] (sub-semantic unavailable — see §5.7.6) |
| `GROUP`/`QUEUE` (0x08) | `LF_STRUCTURE` + `LF_FIELDLIST`/`LF_MEMBER` (offsets known) |
| `&` reference (0x16) | `LF_POINTER` to target |

> **Known limitation — PSTRING display (confirmed June 2026).** Following the
> `+0x2C` **local** string leaf's pointer chain (pA/pB/pC) for `STRING(20)`,
> `CSTRING(20)`, `PSTRING(20)` declared side-by-side: the descriptors are
> **byte-for-byte identical** (token `0x18`, same `14 01 00 00 00 0f … 01 00 00 00`
> leaf, same recorded length 20) — the only deltas are name-pool pointers and
> addresses. So the sub-distinction is **absent from the debug data entirely**,
> not just the OMF leaf. Practical effect in VS Code: STRING and CSTRING display
> correctly via `{value,s8}` (CSTRING stops at its NUL; STRING shows the padded
> buffer), but **PSTRING renders as `<Invalid characters in string.>`** because
> its leading length byte (e.g. `0x08`) is a control char the `,s8` formatter
> rejects, and we cannot detect it to skip byte 0. Resolution: **accept as a
> documented limitation** (PSTRING is legacy/rare). A heuristic ("byte[0] < 0x20
> ⇒ treat as PSTRING") is rejected — it would mangle real STRINGs that start with
> a control char or are empty (`byte[0]==0`). The clean fix is an **IDE-extension
> type hint**: the extension knows the *declared* type from the app source and
> can pass clarion-pdb a PSTRING field list, which would emit a `Clarion_PSTRING`
> wrapper (skip byte 0, length = byte 0).

Remaining (minor) work for a faithful converter:

1. Decode the **string-family sub-discriminator** if CSTRING/PSTRING must be distinguished from STRING (not in the type leaf; may require the element sub-pointer or be accepted as lossy).
2. Map the handful of types with **no native CodeView equivalent** (Microsoft Binary floats, packed BCD) to synthesised structures.
3. Demangle Clarion names (`@F10`, `$$$__`, trailing `'`) if MS-style signatures are desired (optional).

Conclusion: **field offsets are present and byte-accurate, and the scalar/aggregate type-token vocabulary is now decoded.** A `TSWD`→PDB converter producing publics, source lines, **and typed structures** is feasible today; only a few exotic types (MBF floats, packed BCD) and the CSTRING/PSTRING sub-distinction remain as lossy edge cases.

---

## 8. Reproduction Notes

All findings were produced by direct byte-level parsing of the EXE (Python, no external libraries). Key anchors:

The blob's stream directory (TSWD + 16 LE32 offsets at blob+0x04) gives all sub-stream bases; they shift slightly between builds, so always re-read it. Indices: `[2]` source files, `[4]/[5]` line tables, `[6]` type sub-stream, `[7]` name-pool base, `[10]` descriptor/member-record base (type-ptrs are relative to this), `[12]` tail.

```
            Original build      Calibration build
Blob base : 0xAF400             0xAF400
Name pool : blob + 0x4749C      blob + 0x474AC      (LE16 name refs relative to this)
Desc base : blob + 0x5BCD4      blob + 0x5BD98      (type-ptrs relative to this)
Type sub  : blob + 0x1D5AC      blob + 0x1D5B4
```

Member record layout (in the descriptor stream, reverse declaration order):

```
… [0x0c tag] [type-ptr:LE32] [name-ref:LE16] [pad:2] [field-offset:LE16]
                  │ relative to Desc base → scalar/aggregate type leaf
                  └ leaf: [token:1][byte-size:LE32]… (see §5.5/§5.6)
```

Decode recipe: find a member name's LE16 in the name pool; locate it in the descriptor stream where it is preceded by `0c`+4-byte ptr; read the field offset at `name-ref+4`; follow the type-ptr (relative to Desc base) to the leaf and read `[token][size]`.

---

## 9. Glossary of Signatures

| Signature | Meaning | Present? |
|---|---|---|
| `TSWD` | Clarion proprietary debug database magic | ✅ |
| `RSDS` | CodeView 7.0 / PDB reference (GUID+age) | ❌ |
| `NB09`/`NB10`/`NB11` | Older CodeView / NBxx | ❌ |
| `TD32`/`FB09` | Borland Turbo Debugger 32 | ❌ |
| Watcom / DIP | Watcom debug | ❌ |
| COFF symbols | `IMAGE_SYMBOL` table | ❌ |
| DWARF | `.debug_*` sections | ❌ |

Object-file (`.obj`) markers (§6):

| Marker | Meaning | Present? |
|---|---|---|
| `0x80` THEADR / `0x99` SEGDEF32 / `0x9D` FIXUPP32 | 32-bit OMF object | ✅ |
| COMENT `0xA1` + `"HLL"` | TopSpeed High-Level-Language debug | ✅ |
| COMENT `0xD3` | OMF debug symbol/type records | ✅ |
| COMENT `0xCB` / `0xC5` | source-file / dependency records | ✅ |
| CodeView in `.obj` | — | ❌ (debug is HLL COMENT, not CV) |

---

*End of report.*
