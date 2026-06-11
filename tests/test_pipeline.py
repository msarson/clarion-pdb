"""
Regression tests for the clarion-pdb front-end and the v1a publics pipeline.

Dependency-free (no pytest): run with `python tests/test_pipeline.py`.
Uses the real sample artifacts as a golden oracle (source + MAP + decoded model).
End-to-end tests (yaml2pdb / symbolize) auto-skip if the LLVM tools are absent.

Override sample/LLVM locations with env vars:
  CLARION_PDB_SAMPLES   (dir containing TestDashboard.exe, TestDashboard.MAP, ABERROR.obj)
  CLARION_PDB_LLVM_BIN  (dir containing llvm-pdbutil.exe etc.)
"""
from __future__ import annotations
import os
import sys
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from omf.omf_reader import read_module           # noqa: E402
from pe.pe_sections import read_pe                 # noqa: E402
from map.map_reader import read_map                # noqa: E402
from pe.rsds_patch import patch as rsds_patch      # noqa: E402

sys.path.insert(0, HERE)
from gen_publics_pdb import generate               # noqa: E402
from gen_lines_pdb import build as build_lines      # noqa: E402
from cdm.ir import build_ir                          # noqa: E402

# ---- sample locations -------------------------------------------------------
SAMPLES = os.environ.get(
    "CLARION_PDB_SAMPLES",
    r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard")
EXE = os.path.join(SAMPLES, "TestDashboard.exe")
MAP = os.path.join(SAMPLES, "map", "debug", "TestDashboard.MAP")
OBJ = os.path.join(SAMPLES, "obj", "debug", "ABERROR.obj")
OBJ001 = os.path.join(SAMPLES, "obj", "debug", "TestDashboard001.obj")  # calibration structs
FLIST = os.path.join(SAMPLES, "obj", "debug", "TestDashboard.cwproj.FileList.xml")
EMIT = os.path.join(ROOT, "build", "backend", "Release", "clarion-pdb-emit.exe")


def find_llvm_bin():
    env = os.environ.get("CLARION_PDB_LLVM_BIN")
    if env and os.path.isdir(env):
        return env
    cand = os.path.expanduser(os.path.join("~", "scoop", "apps", "llvm", "current", "bin"))
    if os.path.isfile(os.path.join(cand, "llvm-pdbutil.exe")):
        return cand
    p = shutil.which("llvm-pdbutil")
    return os.path.dirname(p) if p else None


LLVM = find_llvm_bin()


def tool(name):
    return os.path.join(LLVM, name + ".exe") if LLVM else None


# ---- tiny test framework ----------------------------------------------------
class Skip(Exception):
    pass


TESTS = []


def test(fn):
    TESTS.append(fn)
    return fn


def eq(got, want, msg=""):
    assert got == want, f"{msg}: got {got!r}, want {want!r}"


# ---- unit tests: front-end readers -----------------------------------------
@test
def test_omf_reader_aberror():
    if not os.path.isfile(OBJ):
        raise Skip("ABERROR.obj not found")
    m = read_module(OBJ)
    eq(m.name, "ABERROR.CLW", "module name")
    eq(m.record_hist.get("LEDATA32"), 392, "LEDATA32 count")
    eq(m.record_hist.get("SEGDEF32"), 388, "SEGDEF32 count")
    eq(m.record_hist.get("PUBDEF32"), 177, "PUBDEF32 count")
    eq(len(m.publics), 177, "publics parsed")
    nlines = sum(len(l.entries) for l in m.linenums)
    eq(nlines, 1136, "line entries")
    cc = {}
    for c in m.coments:
        cc[c.cclass] = cc.get(c.cclass, 0) + 1
    eq(cc.get(0xD3), 41, "0xD3 debug records")
    eq(cc.get(0xCB), 50, "0xCB source-file records")


@test
def test_pe_sections():
    if not os.path.isfile(EXE):
        raise Skip("TestDashboard.exe not found")
    pe = read_pe(EXE)
    eq(pe.image_base, 0x400000, "image base")
    eq(pe.machine, 0x14C, "machine (x86)")
    eq(pe.sections[0].name, ".text", "first section")
    assert pe.sections[0].is_code, "first section should be code"
    eq(pe.va_to_seg_off(0x4026B4), (1, 5812), "VIEWHISTORY VA -> seg/off")
    eq(pe.va_to_seg_off(0x48BEFC), (2, 7932), "VMT$ERRORCLASS VA -> seg/off")


@test
def test_map_reader():
    if not os.path.isfile(MAP):
        raise Skip("TestDashboard.MAP not found")
    pubs, segs = read_map(MAP)
    eq(len(pubs), 1645, "publics count (baseline)")
    by = {p.name: p.va for p in pubs}
    eq(by.get("VIEWHISTORY@F10ERRORCLASS"), 0x4026B4, "VIEWHISTORY va")
    eq(by.get("DESTRUCT@F10ERRORCLASS"), 0x4047D8, "DESTRUCT va")
    eq(by.get("VMT$ERRORCLASS"), 0x48BEFC, "VMT$ERRORCLASS va")
    assert "INIT@F10THISWINDOW" not in by, "local method must NOT be a public"


# ---- end-to-end: generate -> yaml2pdb -> read back / symbolize ---------------
@test
def test_e2e_publics_pdb():
    if not LLVM:
        raise Skip("LLVM tools not found")
    if not (os.path.isfile(EXE) and os.path.isfile(MAP)):
        raise Skip("samples not found")
    out = tempfile.mkdtemp(prefix="clarionpdb_")
    yaml = os.path.join(out, "td.yaml")
    pdb = os.path.join(out, "TestDashboard.pdb")
    text, stats = generate(EXE, MAP)
    open(yaml, "w", encoding="utf-8").write(text)
    eq(stats["emitted"], 1645, "emitted publics")

    r = subprocess.run([tool("llvm-pdbutil"), "yaml2pdb", "-pdb", pdb, yaml],
                       capture_output=True, text=True)
    assert os.path.isfile(pdb), f"pdb not created: {r.stderr[-300:]}"

    d = subprocess.run([tool("llvm-pdbutil"), "dump", "--publics", pdb],
                       capture_output=True, text=True).stdout
    eq(d.count("S_PUB32"), 1645, "S_PUB32 round-tripped")

    # RSDS patch a copy of the exe, then symbolize via the bound PDB
    patched = os.path.join(out, "TestDashboard.patched.exe")
    rsds_patch(EXE, patched, "TestDashboard.pdb",
               "{A11C0000-C1A1-40DB-9C1A-000000000001}", 1)

    def sym(addr):
        # hard timeout: llvm-symbolizer can hang spinning a core on some .text
        # addresses (the .text-start bug) — never let a stray call run unbounded.
        try:
            r = subprocess.run([tool("llvm-symbolizer"), f"--obj={patched}", hex(addr)],
                               capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"llvm-symbolizer hung on {hex(addr)} (killed at 30s)")
        return r.stdout.splitlines()[0].strip() if r.stdout.strip() else ""

    eq(sym(0x4026B4), "VIEWHISTORY@F10ERRORCLASS", "symbolize public #1")
    eq(sym(0x4047D8), "DESTRUCT@F10ERRORCLASS", "symbolize public #2")
    # known v1a limitation: local method falls through to nearest public
    assert sym(0x483844) != "INIT@F10THISWINDOW", \
        "local method unexpectedly resolved (v3 not yet implemented)"
    shutil.rmtree(out, ignore_errors=True)


@test
def test_e2e_lines_in_pdb():
    """v1b: TSWD line data is extracted, relocated, attributed to source files,
    and lands correctly in the PDB's line table (verified via dump -l).
    (Debugger *resolution* of these lines needs S_GPROC32/contributions — v3.)"""
    if not LLVM:
        raise Skip("LLVM tools not found")
    if not (os.path.isfile(EXE) and os.path.isfile(MAP)):
        raise Skip("samples not found")
    out = tempfile.mkdtemp(prefix="clarionpdb_l_")
    yaml = os.path.join(out, "td.lines.yaml")
    pdb = os.path.join(out, "TestDashboard.lines.pdb")
    text, stats = build_lines(EXE, MAP)
    open(yaml, "w", encoding="utf-8").write(text)
    eq(stats["unmapped"], 0, "all +0x1C entries land in .text (section 1)")
    assert stats["mapped"] > 20000, f"expected >20000 line entries, got {stats['mapped']}"

    r = subprocess.run([tool("llvm-pdbutil"), "yaml2pdb", "-pdb", pdb, yaml],
                       capture_output=True, text=True)
    assert os.path.isfile(pdb), f"pdb not created: {r.stderr[-300:]}"

    d = subprocess.run([tool("llvm-pdbutil"), "dump", "-l", pdb],
                       capture_output=True, text=True).stdout
    assert "StringTheory.clw" in d, "StringTheory.clw lines missing from PDB"
    # the StringTheory line block should carry >1000 line/addr entries
    import re as _re
    m = _re.search(r"StringTheory\.clw.*?line/addr entries = (\d+)", d, _re.S)
    assert m and int(m.group(1)) > 1000, "StringTheory line block too small"
    shutil.rmtree(out, ignore_errors=True)


@test
def test_codeview_ir():
    """The front-end -> back-end IR contract (consumed by the C++ emitter)."""
    if not (os.path.isfile(EXE) and os.path.isfile(MAP)):
        raise Skip("samples not found")
    ir = build_ir(EXE, MAP)
    eq(ir["machine"], "x86", "machine")
    eq(ir["image_base"], 0x400000, "image base")
    eq(len(ir["sections"]), 7, "sections")
    eq(len(ir["publics"]), 1645, "publics")
    nproc = sum(len(m["procs"]) for m in ir["modules"])
    nline = sum(len(m["lines"]) for m in ir["modules"])
    eq(nproc, 1786, "procs (TSWD +0x2C defs UNION MAP code publics)")
    eq(nline, 21471, "lines (TSWD +0x1C table — full coverage)")
    # local methods (not MAP publics) now get real procs -> breakpoints can bind
    allprocs = {p["name"] for m in ir["modules"] for p in m["procs"]}
    assert "INIT@F10THISWINDOW" in allprocs, "local method missing an S_GPROC32"
    # local variables: INIT@F10THISWINDOW has ReturnValue (BYTE,AUTO) + SELF
    initp = next(p for m in ir["modules"] for p in m["procs"] if p["name"] == "INIT@F10THISWINDOW")
    lnames = {l["name"]: l for l in initp.get("locals", [])}
    assert "RETURNVALUE" in lnames and "SELF" in lnames, f"INIT locals: {list(lnames)}"
    eq(lnames["RETURNVALUE"]["type"], {"prim": "byte"}, "ReturnValue is BYTE")
    # source-line coverage now spans every code module (29), not just LT1's 8
    nfiles = sum(1 for m in ir["modules"] if m["lines"])
    eq(nfiles, 29, "modules with line coverage")
    # spot-check a known proc + a known line module
    st = next((m for m in ir["modules"] if m["file"] == "StringTheory.clw"), None)
    assert st and len(st["lines"]) > 1000, "StringTheory lines present in IR"
    # typed data globals (TSWD +0x2C) — VMT$ERRORCLASS is a known data symbol
    eq(len(ir["globals"]), 133, "data globals")
    ve = next((g for g in ir["globals"] if g["name"] == "VMT$ERRORCLASS"), None)
    assert ve and (ve["seg"], ve["off"]) == (2, 7932), \
        f"VMT$ERRORCLASS global addr: {ve}"
    # GROUP globals carry a real struct type (members from the +0x2C child tree)
    cmg = next((g for g in ir["globals"] if g["name"] == "COLORMAP"), None)
    assert cmg and cmg["type"] == {"struct": "COLORMAP"}, f"COLORMAP global type: {cmg}"
    cmt = next((t for t in ir["types"] if t["name"] == "COLORMAP"), None)
    assert cmt and cmt["size"] == 54 and len(cmt["members"]) == 3, "COLORMAP struct"
    off = {m["name"]: m["offset"] for m in cmt["members"]}
    eq((off["COLOR"], off["TEXT"], off["TEXTKEY"]), (0, 4, 29), "COLORMAP member offsets")


# ---- v2: types (OMF 0xD3 decoder -> IR -> TPI) ------------------------------
@test
def test_d3_decoder_types():
    """The OMF 0xD3 decoder recovers GROUP/QUEUE member layout byte-exact
    (ground truth: TestDashboard001.clw calibration structs)."""
    if not os.path.isfile(OBJ001):
        raise Skip("TestDashboard001.obj not found")
    from omf.d3_decoder import decode_module
    aggs, _ = decode_module(OBJ001)

    def by_members(names):
        want = set(names)
        for a in aggs:
            if {m.name for m in a.members} == want:
                return {m.name: m for m in a.members}, a
        return None, None

    # named GROUP: BarWrap (labelKey STRING(60)@0, seriesKeys STRING(60)DIM(2)@60, rows &@180)
    bw = next((a for a in aggs if a.name == "BARWRAP"), None)
    assert bw and bw.size == 184, "BARWRAP size 184"
    m = {x.name: x for x in bw.members}
    eq(m["LABELKEY"].offset, 0, "BarWrap.labelKey offset")
    eq((m["SERIESKEYS"].offset, m["SERIESKEYS"].type.size), (60, 120), "BarWrap.seriesKeys")
    eq(m["ROWS"].offset, 180, "BarWrap.rows offset")

    # anonymous ,TYPE queue: BarRowQ (client@0, invValue DECIMAL@60, profit DECIMAL@68)
    mm, q = by_members(["CLIENT", "INVVALUE", "PROFIT"])
    assert mm, "BarRowQ row-queue decoded"
    eq((mm["CLIENT"].offset, mm["CLIENT"].type.size), (0, 60), "BarRowQ.client")
    eq((mm["INVVALUE"].offset, mm["INVVALUE"].type.kind, mm["INVVALUE"].type.size),
       (60, "decimal", 8), "BarRowQ.invValue DECIMAL(15,2)")
    eq(mm["PROFIT"].offset, 68, "BarRowQ.profit offset")


@test
def test_tswd_data_globals():
    """The TSWD +0x2C decoder recovers static-data globals with correct
    addresses (cross-checked: VMT$ERRORCLASS rva == its MAP public VA)."""
    if not os.path.isfile(EXE):
        raise Skip("TestDashboard.exe not found")
    from tswd.tswd_symbols import read_globals
    gs = {g.name: g for g in read_globals(EXE)}
    ve = gs.get("VMT$ERRORCLASS")
    assert ve and ve.rva == 0x8BEFC, f"VMT$ERRORCLASS rva: {ve}"  # VA 0x48BEFC
    cm = gs.get("COLORMAP")
    assert cm and cm.size == 54 and cm.kind == 0x08, f"COLORMAP: {cm}"
    # +0x2C tag-0C child tree: COLORMAP = COLOR LONG@0, TEXT/TEXTKEY STRING(25)
    mm = {m.name: m for m in cm.members}
    eq(len(cm.members), 3, "COLORMAP field count")
    eq((mm["COLOR"].offset, mm["COLOR"].code, mm["COLOR"].size), (0, 0x11, 4), "COLOR")
    eq((mm["TEXT"].offset, mm["TEXT"].code, mm["TEXT"].size), (4, 0x18, 25), "TEXT")
    eq(mm["TEXTKEY"].offset, 29, "TEXTKEY offset")


@test
def test_globals_manifest():
    """The globals manifest carries section + a `threaded` flag derived from the
    .cwtls (thread-local) section. The canonical Clarion per-thread globals
    (GlobalRequest/Response/ErrorStatus, FilesManager) must be flagged threaded;
    static data (COLORMAP) must not."""
    if not (os.path.isfile(EXE) and os.path.isfile(MAP)):
        raise Skip("samples not found")
    man = build_ir(EXE, MAP)["globals_manifest"]
    eq(man["count"], 133, "manifest global count")
    eq(man["threaded_count"], 11, "threaded (.cwtls) count")
    by = {g["name"]: g for g in man["globals"]}
    for n in ("GLOBALREQUEST", "GLOBALRESPONSE", "GLOBALERRORSTATUS", "FILESMANAGER"):
        assert by[n]["threaded"] and by[n]["section"].lower() == ".cwtls", \
            f"{n} should be threaded (.cwtls): {by[n]}"
    assert not by["COLORMAP"]["threaded"] and by["COLORMAP"]["section"] == ".data", \
        f"COLORMAP should be static .data: {by['COLORMAP']}"


@test
def test_e2e_globals_in_pdb():
    """v2b end-to-end: typed data globals -> S_GDATA32 via the C++ emitter,
    read back by llvm-pdbutil with the right address and (byte-array) type."""
    if not LLVM:
        raise Skip("LLVM tools not found")
    if not os.path.isfile(EMIT):
        raise Skip("clarion-pdb-emit.exe not built")
    if not (os.path.isfile(EXE) and os.path.isfile(MAP)):
        raise Skip("samples not found")
    import json
    out = tempfile.mkdtemp(prefix="clarionpdb_g_")
    irf = os.path.join(out, "td.ir.json")
    pdb = os.path.join(out, "td.g.pdb")
    ir = build_ir(EXE, MAP)
    assert len(ir["globals"]) > 100, f"expected >100 globals, got {len(ir['globals'])}"
    json.dump(ir, open(irf, "w"))
    r = subprocess.run([EMIT, irf, "-o", pdb], capture_output=True, text=True)
    assert os.path.isfile(pdb), f"pdb not emitted: {r.stderr[-300:]}"

    d = subprocess.run([tool("llvm-pdbutil"), "dump", "-globals", pdb],
                       capture_output=True, text=True).stdout
    assert d.count("S_GDATA32") == len(ir["globals"]), "S_GDATA32 count mismatch"
    # VMT$ERRORCLASS lands at the known data address (0002:7932)
    import re as _re
    m = _re.search(r"S_GDATA32 \[size = \d+\] `VMT\$ERRORCLASS`\s*\n\s*type = .*?addr = (\d+):(\d+)", d)
    assert m and (int(m.group(1)), int(m.group(2))) == (2, 7932), \
        "VMT$ERRORCLASS global address"
    # COLORMAP global is typed with a named struct (not a bare byte array)
    assert _re.search(r"S_GDATA32 \[size = \d+\] `COLORMAP`\s*\n\s*type = 0x[0-9A-F]+ \(COLORMAP\)", d), \
        "COLORMAP global not typed as struct COLORMAP"
    # and that struct carries the byte-exact members from the +0x2C child tree
    t = subprocess.run([tool("llvm-pdbutil"), "dump", "-types", pdb],
                       capture_output=True, text=True).stdout
    assert _re.search(r"LF_STRUCTURE \[size = \d+\] `COLORMAP`[\s\S]*?sizeof 54", t), "COLORMAP struct/size"
    assert "name = `TEXTKEY`, Type = 0x" in t and "offset = 29" in t, "COLORMAP.TEXTKEY @29"
    shutil.rmtree(out, ignore_errors=True)


@test
def test_e2e_types_in_pdb():
    """v2 end-to-end: IR-with-types -> C++ PDBFileBuilder emitter -> TPI that
    llvm-pdbutil reads back with correct struct layout."""
    if not LLVM:
        raise Skip("LLVM tools not found")
    if not os.path.isfile(EMIT):
        raise Skip("clarion-pdb-emit.exe not built")
    if not (os.path.isfile(EXE) and os.path.isfile(MAP) and os.path.isfile(OBJ001)):
        raise Skip("samples not found")
    import json
    out = tempfile.mkdtemp(prefix="clarionpdb_t_")
    irf = os.path.join(out, "td.ir.json")
    pdb = os.path.join(out, "td.types.pdb")
    ir = build_ir(EXE, MAP, OBJ001)
    assert len(ir["types"]) > 50, f"expected many types, got {len(ir['types'])}"
    json.dump(ir, open(irf, "w"))

    r = subprocess.run([EMIT, irf, "-o", pdb], capture_output=True, text=True)
    assert os.path.isfile(pdb), f"pdb not emitted: {r.stderr[-300:]}"

    d = subprocess.run([tool("llvm-pdbutil"), "dump", "-types", pdb],
                       capture_output=True, text=True).stdout
    assert "`BARWRAP`" in d, "BARWRAP struct missing from TPI"
    assert "sizeof 184" in d, "BARWRAP wrong size"
    # member offsets land correctly through the round-trip
    assert "name = `SERIESKEYS`" in d and "offset = 60" in d, "SERIESKEYS member"
    assert "name = `ROWS`" in d and "offset = 180" in d, "ROWS member at 180"
    shutil.rmtree(out, ignore_errors=True)


@test
def test_e2e_line_resolution():
    """v1b/v3 end-to-end: emit via the C++ PDBFileBuilder backend, RSDS-bind, and
    confirm llvm-symbolizer resolves an address to the correct source file:line
    (the TSWD +0x1C table -> exact module attribution)."""
    if not LLVM:
        raise Skip("LLVM tools not found")
    if not os.path.isfile(EMIT):
        raise Skip("clarion-pdb-emit.exe not built")
    if not (os.path.isfile(EXE) and os.path.isfile(MAP)):
        raise Skip("samples not found")
    import json
    out = tempfile.mkdtemp(prefix="clarionpdb_lr_")
    irf = os.path.join(out, "td.ir.json")
    pdb = os.path.join(out, "td.lr.pdb")
    exe2 = os.path.join(out, "td.lr.exe")
    json.dump(build_ir(EXE, MAP), open(irf, "w"))
    r = subprocess.run([EMIT, irf, "-o", pdb], capture_output=True, text=True)
    assert os.path.isfile(pdb), f"pdb not emitted: {r.stderr[-300:]}"
    rsds_patch(EXE, exe2, os.path.basename(pdb),
               "{A11C0000-C1A1-40DB-9C1A-000000000001}", 1)
    # pdb sits next to exe2 (same temp dir) — the RSDS PDBFileName is relative

    def sym(addr):
        r = subprocess.run([tool("llvm-symbolizer"), f"--obj={exe2}", hex(addr)],
                           capture_output=True, text=True, timeout=30)
        return r.stdout
    # 0x483844 is the LOCAL method ThisWindow.Init (TestDashboard001.clw:245);
    # it resolves only because the +0x2C def table gives it a proc + line.
    out_sym = sym(0x483844)
    assert "245" in out_sym and "TESTDASHBOARD001" in out_sym.upper(), \
        f"local-method line did not resolve: {out_sym!r}"
    shutil.rmtree(out, ignore_errors=True)


@test
def test_filelist_source_paths():
    """With the build FileList.xml, line-table modules carry full on-disk source
    paths (so a debugger can open the .clw), not bare filenames."""
    if not (os.path.isfile(EXE) and os.path.isfile(MAP)):
        raise Skip("samples not found")
    if not os.path.isfile(FLIST):
        raise Skip("FileList.xml not found")
    ir = build_ir(EXE, MAP, None, FLIST)
    ab = next((m for m in ir["modules"] if m["file"].upper().endswith("ABERROR.CLW")), None)
    assert ab and os.path.isabs(ab["file"]) and os.path.isfile(ab["file"]), \
        f"ABERROR.CLW not resolved to a real path: {ab and ab['file']}"
    # without a filelist it stays a bare name
    ir0 = build_ir(EXE, MAP)
    assert any(m["file"] == "ABERROR.CLW" for m in ir0["modules"]), "bare name expected w/o filelist"


@test
def test_e2e_driver():
    """The single `clarion-pdb <exe>` command: build_ir -> emit -> rsds_patch,
    one GUID threaded through both, producing a PDB + a bound EXE that resolves."""
    if not LLVM:
        raise Skip("LLVM tools not found")
    if not os.path.isfile(EMIT):
        raise Skip("clarion-pdb-emit.exe not built")
    if not (os.path.isfile(EXE) and os.path.isfile(MAP)):
        raise Skip("samples not found")
    import clarion_pdb
    out = tempfile.mkdtemp(prefix="clarionpdb_drv_")
    pdb = os.path.join(out, "app.pdb")
    dbg = os.path.join(out, "app.dbg.exe")
    guid = "{0BADF00D-1234-4567-89AB-CDEF01234567}"
    clarion_pdb.main([EXE, "--map", MAP, "--obj", OBJ001, "--pdb", pdb,
                      "--out-exe", dbg, "--guid", guid, "--emitter", EMIT])
    assert os.path.isfile(pdb) and os.path.isfile(dbg), "driver outputs missing"
    r = subprocess.run([tool("llvm-symbolizer"), f"--obj={dbg}", hex(0x483844)],
                       capture_output=True, text=True, timeout=30)
    assert "245" in r.stdout and "TESTDASHBOARD001" in r.stdout.upper(), \
        f"bound exe didn't resolve: {r.stdout!r}"
    shutil.rmtree(out, ignore_errors=True)


# ---- runner -----------------------------------------------------------------
def main():
    print(f"LLVM bin : {LLVM or '(none — e2e tests will skip)'}")
    print(f"samples  : {SAMPLES}\n")
    npass = nfail = nskip = 0
    for fn in TESTS:
        try:
            fn()
            print(f"  PASS  {fn.__name__}")
            npass += 1
        except Skip as s:
            print(f"  SKIP  {fn.__name__}  ({s})")
            nskip += 1
        except AssertionError as a:
            print(f"  FAIL  {fn.__name__}  -> {a}")
            nfail += 1
        except Exception as ex:  # noqa: BLE001
            print(f"  ERROR {fn.__name__}  -> {type(ex).__name__}: {ex}")
            nfail += 1
    print(f"\n{npass} passed, {nfail} failed, {nskip} skipped")
    sys.exit(1 if nfail else 0)


if __name__ == "__main__":
    main()
