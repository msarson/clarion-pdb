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
                 "lines": [ {"seg":1, "off":..., "line":161} ] }, ... ],
  "types":    [ {"name":"BARWRAP", "kind":"struct", "size":184,
                 "members":[ {"name":"LABELKEY", "offset":0,
                              "type": <typeref>}, ... ]}, ... ],
  "globals":  [ {"seg":2, "off":7932, "name":"VMT$ERRORCLASS",
                 "type": <typeref>}, ... ]            # S_GDATA32 data globals
}
A <typeref> is one of: {"prim":<char|i1|i2|i4|byte|u2|u4|r4|r8>},
{"array":{"count":N,"elem":<typeref>}}, {"ptr":<typeref|null>}, {"struct":<name>}.
All addresses are section-relative (seg = 1-based PE section, off = offset in it).
"""
from __future__ import annotations
import os
import re
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ))
from pe.pe_sections import read_pe              # noqa: E402
from map.map_reader import read_map              # noqa: E402
from tswd.tswd_lines import read_tswd            # noqa: E402
from omf.d3_decoder import decode_module, struct_ir  # noqa: E402
from tswd.tswd_symbols import read_globals, read_procs, read_locals  # noqa: E402
import bisect                                           # noqa: E402


def _local_typeref(code: int, target: int = 0, size: int = 0, places: int = 0):
    """Clarion local/param type code (+ referent type/size for refs) -> CodeView
    IR type-ref. Scalars use their natural width. A reference (0x16) to a STRING
    (target 0x18) is typed `char(*)[N]` — a pointer to the fixed N-char buffer —
    so the debugger shows the whole space-padded string (no NUL over-read); other
    refs stay void*."""
    if code == 0x11:                                   # signed int (BYTE/SHORT/LONG width)
        return {"prim": {1: "i1", 2: "i2", 4: "i4"}.get(size, "i4")}
    if code == 0x12:                                   # unsigned int (BYTE/USHORT/ULONG)
        return {"prim": {1: "byte", 2: "u2", 4: "u4"}.get(size, "u4")}
    if code in (0x13, 0x25):                            # real (SREAL=4 / REAL=8)
        return {"prim": "r4" if size == 4 else "r8"}
    if code == 0x14:
        return {"prim": "char"}
    if code == 0x18 and size:        # inline STRING -> named Clarion_STRING_<n> (by value)
        return {"_str": size}
    if code in (0x23, 0x24) and size:   # DECIMAL (0x23) / PDECIMAL (0x24): different BCD layout
        return {"_dec": [size, places, 1 if code == 0x24 else 0]}
    if code == 0x16 and target == 0x18 and size:   # &STRING -> struct-wrapped ref (no raw addr)
        return {"_strref": size}
    return {"ptr": None}             # other refs / groups -> void*

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# Clarion method mangling: METHOD @F <classname-len> <CLASSNAME> <param-codes>
_METHOD = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)@F(\d+)(.+)$")


def build_classes(pubs) -> list:
    """Group MAP public methods into classes via the @F<len><CLASS> mangling.

    v4a: emit one LF_CLASS per class carrying its method roster (overloads
    grouped by name). Methods are vanilla (non-virtual) for now — vtable slot
    order (LF_VTSHAPE / virtual marking) and base classes come from VMT$/VMTP$
    in a follow-on. Methods already resolve as publics/S_GPROC32; this adds the
    type-level class so `dt ClassName` lists the members.
    """
    classes: dict[str, list] = {}
    for p in pubs:
        if "_@_" in p.name:                       # interface-impl form, defer
            continue
        m = _METHOD.match(p.name)
        if not m:
            continue
        ln = int(m.group(2)); rest = m.group(3)
        if ln > len(rest):
            continue
        cls = rest[:ln]
        if not _IDENT.match(cls):
            continue
        classes.setdefault(cls, []).append(m.group(1))   # method name
    return [{"name": c, "methods": sorted(ms)} for c, ms in sorted(classes.items())]


def _member_typeref(code: int, size: int):
    """Clarion +0x2C field type-code (same vocabulary as the OMF 0xD3, §5.6) +
    byte size -> CodeView IR type-ref."""
    if code == 0x11:                                   # signed int
        return {"prim": {1: "i1", 2: "i2", 4: "i4"}.get(size, "i4")}
    if code == 0x12:                                   # unsigned int / BYTE
        return {"prim": {1: "byte", 2: "u2", 4: "u4"}.get(size, "u4")}
    if code in (0x13, 0x25):                            # IEEE / MS-binary float
        return {"prim": "r4" if size == 4 else "r8"}
    if code == 0x14:                                   # char
        return {"prim": "char"}
    if code == 0x18:                                   # STRING/CSTRING/PSTRING
        return {"_str": size}
    if code in (0x23, 0x24):                            # DECIMAL/PDECIMAL (packed BCD)
        return {"_dec": [size, 0, 1 if code == 0x24 else 0]}   # scale unknown in +0x2C -> 0
    if code == 0x16:                                   # & reference
        return {"ptr": None}
    # nested GROUP (0x08), VMT (0x10), unknown -> byte blob
    return {"array": {"count": size, "elem": {"prim": "byte"}}}


def _byte_blob(size: int):
    return {"array": {"count": max(size, 1), "elem": {"prim": "byte"}}}


def build_globals(exe: str, pe, type_names: set) -> tuple:
    """Static-data globals from the TSWD +0x2C tree -> S_GDATA32 IR entries,
    plus a struct type per GROUP/RECORD global whose members fully decoded.

    GROUP globals reference a real LF_STRUCTURE (members at byte-exact offsets,
    from the +0x2C tag-0C child tree); everything else is typed array[size] of
    byte (faithful name+address+size). Data globals only (rva not in a code
    section); deduped by (seg, off, name). `type_names` = already-used type
    names (OMF types) to avoid struct-name collisions.
    """
    globals_out, gtypes, seen = [], [], set()
    used = set(type_names)
    for g in read_globals(exe):
        so = pe.va_to_seg_off(pe.image_base + g.rva)
        if so is None or pe.sections[so[0] - 1].is_code:
            continue
        seg, off = so
        key = (seg, off, g.name)
        if key in seen:
            continue
        seen.add(key)
        if g.members and g.name not in used:
            used.add(g.name)
            gtypes.append({
                "name": g.name, "kind": "struct", "size": g.size,
                "members": [{"name": m.name, "offset": m.offset,
                             "type": _member_typeref(m.code, m.size)}
                            for m in g.members],
            })
            tref = {"struct": g.name}
        else:
            # scalar/STRING/ref globals -> their real primitive (LONG, REAL, char
            # array, &ref, …) from the +0x2C type code; VMT/unknown -> byte blob.
            tref = _member_typeref(g.kind, g.size)
        sec = pe.sections[seg - 1]
        globals_out.append({"seg": seg, "off": off, "name": g.name, "type": tref,
                            "rva": g.rva, "size": g.size, "section": sec.name,
                            # globals in .cwtls are ,THREAD (per-thread storage); a
                            # static S_GDATA32 address reads the wrong copy in a
                            # stock debugger — the manifest flags them so the IDE
                            # extension can mark/handle them (see docs §threaded).
                            "threaded": sec.name.lower() == ".cwtls"})
    return globals_out, gtypes


def build_types(obj: str) -> list:
    """Mine struct/group/queue types from one module's OMF 0xD3 records.

    v2a ('prove pipeline first'): emit self-contained aggregates whose members
    are all valid identifiers (filters decoder garbage); references render as
    void* until cross-type linking lands. Deduped by emitted name.
    """
    aggs, _ = decode_module(obj)
    out, seen = [], set()
    anon = 0
    for a in aggs:
        if len(a.members) < 2:
            continue
        if not all(_IDENT.match(m.name) for m in a.members):
            continue
        name = a.name if _IDENT.match(a.name) else None
        if name is None:
            anon += 1
            name = f"clarion_anon_{anon}"
        if name in seen:
            continue
        seen.add(name)
        out.append(struct_ir(a, name))
    return out


def parse_filelist(path: str) -> dict:
    """Clarion build emits `<proj>.cwproj.FileList.xml` listing every source with
    its full path. Return {BASENAME.UPPER: full_path} so bare PDB module names
    (e.g. `ABERROR.CLW`) can be emitted as real on-disk paths the debugger opens."""
    import re as _re
    text = open(path, "r", encoding="latin1").read()
    out = {}
    for m in _re.finditer(r'name="([^"]+)"', text):
        full = m.group(1)
        base = os.path.basename(full).upper()
        if base.rsplit(".", 1)[-1] in ("CLW", "C", "CLA", "INC", "EQU"):
            out.setdefault(base, full)         # first (Opened_Files) wins
    return out


def _seg_to_source(name: str, source_files: list) -> str:
    stem = (name[:-5] if name.upper().endswith("_TEXT") else name).upper()
    for sf in source_files:
        if os.path.splitext(sf)[0].upper() == stem:
            return sf
    return name


# ---- synthetic named types + NatVis for STRING / DECIMAL --------------------
# Clarion STRING and DECIMAL have no native CodeView equivalent: STRING is a
# fixed, space-padded (non-NUL) char buffer, DECIMAL is packed BCD. Emitted as
# anonymous char[]/byte[] arrays they are inspectable but unlabelled, and NatVis
# cannot retarget anonymous arrays — it matches by *type name*. So the typeref
# builders emit markers ({"_str": n} / {"_dec": [size, scale]}) and this pass
# lowers each marker to a reference to a named LF_STRUCTURE wrapper, accumulates
# the wrapper definitions, and generates a matching NatVis (embedded in the PDB).

def _decimal_parts(size: int, packed: bool):
    """Return (magnitude-expr, negative-condition) NatVis expressions for a Clarion
    packed-decimal `bcd[size]`. Two layouts, both verified against real values:

      DECIMAL (0x23, sign-first; DECIMAL(7,2)=-123.45 -> F0 01 23 45):
        sign  = HIGH nibble of byte 0 (0x0F = negative)
        digits= byte0.low, then byte1.hi,byte1.lo, ... (MSB first)
      PDECIMAL (0x24, sign-last/IBM; PDECIMAL(9,4)=-12345.6789 -> 12 34 56 78 9D):
        sign  = LOW nibble of the last byte (0x0D = negative)
        digits= byte0.hi,byte0.lo, ... up to the last byte's HIGH nibble (MSB first)

    Magnitude uses `long long` so digit*10^p products don't overflow 32-bit."""
    hi = lambda i: f"((bcd[{i}]>>4)&0xf)"
    lo = lambda i: f"(bcd[{i}]&0xf)"
    if not packed:                                   # DECIMAL: sign-first
        # docs: "high-order nibble of the left-most byte ... 0 = positive,
        # anything else is negative".
        neg = "(bcd[0]>>4)!=0"
        digs = [lo(0)]
        for i in range(1, size):
            digs += [hi(i), lo(i)]
    else:                                            # PDECIMAL: sign-last
        neg = f"(bcd[{size - 1}]&0xf)==0xd"
        digs = []
        for i in range(size):
            digs.append(hi(i))
            if i < size - 1:
                digs.append(lo(i))
    nd = len(digs)                                   # == 2*size - 1
    terms = [f"(long long){d}*{10 ** (nd - 1 - k)}" for k, d in enumerate(digs)]
    return "(" + " + ".join(terms) + ")", neg


def _xml_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


_PRIM_DISPLAY = {"i1": "SIGNED", "byte": "BYTE", "i2": "SHORT", "u2": "USHORT",
                 "i4": "LONG", "u4": "ULONG", "r4": "SREAL", "r8": "REAL", "char": "CHAR"}


def _type_display(t) -> str:
    """A short human-readable rendering of a (lowered) IR type-ref for the globals
    manifest. Clarion-ish where unambiguous; the synthesized wrapper name for
    STRING/DECIMAL/GROUP (e.g. Clarion_DECIMAL_4_2, COLORMAP)."""
    if not isinstance(t, dict):
        return "?"
    if "prim" in t:
        return _PRIM_DISPLAY.get(t["prim"], t["prim"])
    if "struct" in t:
        return t["struct"]
    if "array" in t:
        return f"{_type_display(t['array']['elem'])}[{t['array']['count']}]"
    if "ptr" in t:
        return "&" + (_type_display(t["ptr"]) if t.get("ptr") else "void")
    return "?"


def _globals_manifest(ir: dict) -> dict:
    """Sidecar describing every static-data global (S_GDATA32) for the IDE
    extension's 'Globals' view — VS Code's cppvsdbg exposes only Locals/Registers
    scopes, so a globals pane must be built extension-side from this list. The
    `threaded` flag marks .cwtls (,THREAD) globals whose static address reads the
    wrong per-thread copy in a stock debugger."""
    gl = []
    for g in ir["globals"]:
        gl.append({"name": g["name"], "seg": g["seg"], "off": g["off"],
                   "rva": g.get("rva"), "size": g.get("size"),
                   "section": g.get("section"), "threaded": g.get("threaded", False),
                   "display": _type_display(g["type"]), "type": g["type"]})
    gl.sort(key=lambda x: x["name"])
    return {"machine": ir["machine"], "image_base": ir["image_base"],
            "count": len(gl), "threaded_count": sum(1 for g in gl if g["threaded"]),
            "globals": gl}


def _decimal_display_body(mag: str, scale: int) -> str:
    """The (unsigned) NatVis DisplayString body: integer part then each fractional
    digit separately (avoids float formatting). Sign is prepended by the caller via
    a Condition. e.g. scale 2: `{mag/100}.{(mag/10)%10}{mag%10}`."""
    if scale <= 0:
        return f"{{{mag}}}"
    body = f"{{{mag}/{10 ** scale}}}."
    for j in range(scale):
        body += f"{{({mag}/{10 ** (scale - 1 - j)})%10}}"
    return body


def _natvis(strings: dict, strrefs: dict, decimals: dict) -> str:
    """Generate the AutoVisualizer XML for the collected STRING/DECIMAL wrappers."""
    L = ['<?xml version="1.0" encoding="utf-8"?>',
         '<AutoVisualizer xmlns="http://schemas.microsoft.com/vstudio/debugger/natvis/2010">']
    # by-value STRING: `,s8` is bounded by the char[n] array (Clarion STRINGs are
    # space-padded, not NUL-terminated, so the full padded value shows; `[n]s8`
    # format syntax is rejected by the cppvsdbg evaluator, hence the plain array).
    for n, name in sorted(strings.items()):
        L.append(f'  <Type Name="{name}">')
        L.append('    <DisplayString>{value,s8}</DisplayString>')
        L.append('    <StringView>value,s8</StringView>')
        L.append('  </Type>')
    # by-ref STRING (&STRING locals): the value is a pointer; wrapping it in a
    # struct means VS shows the struct's DisplayString (no raw address) and the
    # ->value read stays bounded by the pointee's char[n].
    for n, name in sorted(strrefs.items()):
        L.append(f'  <Type Name="{name}">')
        L.append('    <DisplayString>{_p->value,s8}</DisplayString>')
        L.append('    <StringView>_p->value,s8</StringView>')
        L.append('  </Type>')
    for (size, scale, packed), name in sorted(decimals.items()):
        mag, neg = _decimal_parts(size, bool(packed))
        body = _xml_escape(_decimal_display_body(mag, scale))
        neg = _xml_escape(neg)
        L.append(f'  <Type Name="{name}">')
        L.append(f'    <DisplayString Condition="{neg}">-{body}</DisplayString>')
        L.append(f'    <DisplayString>{body}</DisplayString>')
        L.append('  </Type>')
    L.append('</AutoVisualizer>')
    return "\n".join(L) + "\n"


def _lower_synth(ir: dict) -> str:
    """Replace STRING/DECIMAL markers throughout the IR with refs to named struct
    wrappers, prepend the wrapper type definitions to ir["types"] (so they precede
    any GROUP that references them), and return the matching NatVis XML."""
    strings: dict[int, str] = {}       # n -> Clarion_STRING_<n>     (by value)
    strrefs: dict[int, str] = {}       # n -> Clarion_STRINGREF_<n>  (&STRING)
    decimals: dict[tuple, str] = {}    # (size, scale) -> Clarion_DECIMAL_<s>_<p>

    def lower(t):
        if not isinstance(t, dict):
            return t
        if "_str" in t:
            n = max(int(t["_str"]), 1)
            strings[n] = f"Clarion_STRING_{n}"
            return {"struct": strings[n]}
        if "_strref" in t:
            n = max(int(t["_strref"]), 1)
            strings[n] = f"Clarion_STRING_{n}"          # the pointee, also emitted
            strrefs[n] = f"Clarion_STRINGREF_{n}"
            return {"struct": strrefs[n]}
        if "_dec" in t:
            d = t["_dec"]
            size, scale = max(int(d[0]), 1), int(d[1])
            packed = int(d[2]) if len(d) > 2 else 0
            name = f"Clarion_{'PDECIMAL' if packed else 'DECIMAL'}_{size}_{scale}"
            decimals[(size, scale, packed)] = name
            return {"struct": name}
        if "ptr" in t:
            return {"ptr": lower(t["ptr"])}
        if "array" in t:
            a = t["array"]
            return {"array": {"count": a["count"], "elem": lower(a["elem"])}}
        return t

    for g in ir["globals"]:
        g["type"] = lower(g["type"])
    for ty in ir["types"]:
        for m in ty.get("members", []):
            m["type"] = lower(m["type"])
    for mod in ir["modules"]:
        for p in mod["procs"]:
            for loc in p.get("locals", []):
                loc["type"] = lower(loc["type"])

    # Emit by-value strings first (the STRINGREF wrappers point at them), so each
    # referenced struct precedes its user in the prepended type list.
    synth = []
    for n, name in sorted(strings.items()):
        synth.append({"name": name, "kind": "struct", "size": n,
                      "members": [{"name": "value", "offset": 0,
                                   "type": {"array": {"count": n, "elem": {"prim": "char"}}}}]})
    for n, name in sorted(strrefs.items()):
        synth.append({"name": name, "kind": "struct", "size": 4,
                      "members": [{"name": "_p", "offset": 0,
                                   "type": {"ptr": {"struct": f"Clarion_STRING_{n}"}}}]})
    for (size, scale, packed), name in sorted(decimals.items()):
        synth.append({"name": name, "kind": "struct", "size": size,
                      "members": [{"name": "bcd", "offset": 0,
                                   "type": {"array": {"count": size, "elem": {"prim": "byte"}}}}]})
    ir["types"] = synth + ir["types"]
    return _natvis(strings, strrefs, decimals)


def build_ir(exe: str, mapf: str, obj: str | None = None,
             filelist: str | None = None) -> dict:
    pe = read_pe(exe)
    srcmap = parse_filelist(filelist) if filelist else {}
    pubs, segs = read_map(mapf)
    source_files, entries = read_tswd(exe)   # source_files = module names by index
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
        "publics": [], "modules": [], "types": [], "globals": [],
    }
    if obj:
        ir["types"] = build_types(obj)
    # data globals + per-GROUP struct types (named to avoid colliding with OMF types)
    ir["globals"], gtypes = build_globals(exe, pe, {t["name"] for t in ir["types"]})
    ir["types"].extend(gtypes)

    for p in pubs:
        so = pe.va_to_seg_off(p.va)
        if so is None:
            continue
        seg, off = so
        ir["publics"].append({"seg": seg, "off": off, "name": p.name,
                              "code": pe.sections[seg - 1].is_code})

    mods: dict[str, dict] = {}
    text = pe.sections[0]
    text_lo, text_hi = text.vaddr, text.vaddr + max(text.vsize, text.rawsize)

    # source lines first (TSWD +0x1C address->line table; module attribution is
    # exact via the record's module_idx). Built before procs because procs are
    # attributed to modules by these line address-ranges.
    seen = {}
    for e in entries:
        so = pe.rva_to_seg_off(e.rva)
        if so is None or so[0] != 1:          # IR line model is section-1-relative
            continue
        f = source_files[e.module_idx]
        seen.setdefault(f, {})[so[1]] = e.line
    for f, offmap in seen.items():
        mods.setdefault(f, {"procs": [], "lines": []})
        mods[f]["lines"] = [{"seg": 1, "off": o, "line": ln}
                            for o, ln in sorted(offmap.items())]

    # procedures: the UNION of every TSWD +0x2C def (incl. local methods the MAP
    # lacks) AND every MAP code public (incl. the program entry `_main` and other
    # symbols with no +0x2C def). A source-line breakpoint needs an enclosing
    # S_GPROC32; covering both sources means program-startup code and the first
    # line of any procedure are breakable. Attribute each by the MAP code segment
    # containing its entry (covers prologues/cold code before the first line
    # record) and size by gap to the next entry, capped at the segment end.
    ib = pe.image_base
    ent = {}                                              # rva -> name (def preferred)
    for name, rva in read_procs(exe, text_lo, text_hi):
        ent[rva] = name
    for p in pubs:
        so = pe.va_to_seg_off(p.va)
        if so is not None and pe.sections[so[0] - 1].is_code:
            ent.setdefault(p.va - ib, p.name)
    items = sorted(ent.items())                           # (rva, name) by rva
    for i, (rva, name) in enumerate(items):
        s = seg_for_va(ib + rva)
        if s is None:
            continue
        f = _seg_to_source(s.name, source_files)
        seg_end = (s.va + s.length) - ib
        nxt = items[i + 1][0] if i + 1 < len(items) else seg_end
        size = max(1, min(nxt, seg_end) - rva)
        mods.setdefault(f, {"procs": [], "lines": []})["procs"].append(
            {"seg": 1, "off": rva - text_lo, "size": size, "name": name})
    for m in mods.values():
        m["procs"].sort(key=lambda p: p["off"])

    # attach local variables + parameters to each proc (keyed by entry RVA), so
    # the emitter can put S_BPREL32 records inside the proc scope.
    locmap = read_locals(exe, text_lo, text_hi)
    for m in mods.values():
        for proc in m["procs"]:
            ls = locmap.get(proc["off"] + text_lo)
            if ls:
                proc["locals"] = [{"name": L.name, "fo": L.frame_off,
                                   "type": _local_typeref(L.code, L.target, L.size, L.places)} for L in ls]

    # emit the real on-disk source path (from the build FileList) where known,
    # so the debugger can open the source; bare module name otherwise. Also emit
    # the source MD5 — the VS/DIA engine cross-references the line table's file to
    # the checksum stream and drops the line mapping if the checksum is absent
    # (FileChecksumKind::None), so without this VS shows "Unknown Source".
    import hashlib
    for f, m in sorted(mods.items()):
        path = srcmap.get(f.upper(), f)
        md5 = None
        if os.path.isabs(path) and os.path.isfile(path):
            try:
                md5 = hashlib.md5(open(path, "rb").read()).hexdigest()
            except OSError:
                md5 = None
        mod = {"file": path,
               "procs": sorted(m["procs"], key=lambda x: x["off"]),
               "lines": m["lines"]}
        if md5:
            mod["md5"] = md5
        ir["modules"].append(mod)

    # lower STRING/DECIMAL markers to named struct wrappers + build the NatVis
    # (stashed under a private key the emitter ignores; the driver writes it to a
    # file and passes --natvis so the emitter embeds it as a PDB named stream).
    ir["natvis"] = _lower_synth(ir)
    ir["globals_manifest"] = _globals_manifest(ir)
    return ir


if __name__ == "__main__":
    base = r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard"
    exe = sys.argv[1] if len(sys.argv) > 1 else f"{base}/TestDashboard.exe"
    mapf = sys.argv[2] if len(sys.argv) > 2 else f"{base}/map/debug/TestDashboard.MAP"
    out = sys.argv[3] if len(sys.argv) > 3 else \
        r"F:/Playground/DiscoverClarion/clarion-pdb/tests/spike/testdashboard.ir.json"
    obj = sys.argv[4] if len(sys.argv) > 4 else f"{base}/obj/debug/TestDashboard001.obj"
    flist = sys.argv[5] if len(sys.argv) > 5 else \
        f"{base}/obj/debug/TestDashboard.cwproj.FileList.xml"
    ir = build_ir(exe, mapf, obj, flist if os.path.isfile(flist) else None)
    json.dump(ir, open(out, "w"), indent=1)
    print("wrote", out)
    print(f"sections={len(ir['sections'])} publics={len(ir['publics'])} "
          f"modules={len(ir['modules'])} "
          f"procs={sum(len(m['procs']) for m in ir['modules'])} "
          f"lines={sum(len(m['lines']) for m in ir['modules'])} "
          f"types={len(ir['types'])} globals={len(ir['globals'])}")
