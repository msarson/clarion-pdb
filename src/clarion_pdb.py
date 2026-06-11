"""
clarion-pdb — one command: a linked Clarion EXE/DLL in, a Microsoft PDB out
(plus an RSDS-bound copy of the binary so WinDbg / VS / llvm tools load it).

    python -m clarion_pdb  TestDashboard.exe
    python src/clarion_pdb.py  path\\to\\App.exe  --obj obj\\debug\\App001.obj

Pipeline (wraps the three steps that were manual):
    build_ir (publics/procs/lines/types/globals)  ->  ir.json
    clarion-pdb-emit (LLVM PDBFileBuilder)         ->  <stem>.pdb
    rsds_patch (CodeView debug-dir entry)          ->  <stem>.dbg.exe

One freshly-generated GUID is threaded through the emitter and the PE patch so the
binary always binds to the PDB it was built with (override with --guid for a stable
symbol-server identity). The MAP is auto-located next to the EXE if not given.
"""
from __future__ import annotations
import argparse
import json
import os
import subprocess
import sys
import tempfile
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from cdm.ir import build_ir                        # noqa: E402
from pe.rsds_patch import patch as rsds_patch       # noqa: E402


def find_emitter(explicit: str | None) -> str:
    for c in (explicit, os.environ.get("CLARION_PDB_EMIT"),
              os.path.join(ROOT, "build", "backend", "Release", "clarion-pdb-emit.exe"),
              os.path.join(ROOT, "build", "backend", "clarion-pdb-emit.exe")):
        if c and os.path.isfile(c):
            return c
    sys.exit("clarion-pdb-emit.exe not found — build src/backend or pass --emitter")


def find_map(exe: str, explicit: str | None) -> str | None:
    if explicit:
        return explicit if os.path.isfile(explicit) else sys.exit(f"MAP not found: {explicit}")
    d = os.path.dirname(os.path.abspath(exe))
    stem = os.path.splitext(os.path.basename(exe))[0]
    for rel in (("map", "debug", stem + ".MAP"), ("map", stem + ".MAP"), (stem + ".MAP",)):
        for cand in (os.path.join(d, *rel), os.path.join(d, *rel[:-1], rel[-1].lower())):
            if os.path.isfile(cand):
                return cand
    return None


def gen_guid() -> str:
    return "{" + str(uuid.uuid4()).upper() + "}"


def find_filelist(exe: str, explicit: str | None) -> str | None:
    if explicit:
        return explicit if os.path.isfile(explicit) else sys.exit(f"FileList not found: {explicit}")
    d = os.path.dirname(os.path.abspath(exe))
    stem = os.path.splitext(os.path.basename(exe))[0]
    for cand in (os.path.join(d, "obj", "debug", stem + ".cwproj.FileList.xml"),
                 os.path.join(d, "obj", stem + ".cwproj.FileList.xml"),
                 os.path.join(d, stem + ".cwproj.FileList.xml")):
        if os.path.isfile(cand):
            return cand
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(prog="clarion-pdb",
                                 description="Clarion EXE/DLL -> Microsoft PDB (+ RSDS-bound copy)")
    ap.add_argument("exe", help="linked Clarion PE (EXE or DLL)")
    ap.add_argument("--map", help="linker .MAP (default: auto-locate next to the EXE)")
    ap.add_argument("--obj", help="a module .obj to mine GROUP/QUEUE types from (optional)")
    ap.add_argument("--filelist", help="<proj>.cwproj.FileList.xml for full source paths "
                                       "(default: auto-locate under obj\\debug)")
    ap.add_argument("--pdb", help="output PDB (default: <exe stem>.pdb beside the EXE)")
    ap.add_argument("--out-exe", help="RSDS-bound EXE copy (default: <stem>.dbg.exe); see --no-patch")
    ap.add_argument("--no-patch", action="store_true", help="emit the PDB only; don't write a bound EXE")
    ap.add_argument("--guid", help="RSDS GUID {8-4-4-4-12} (default: freshly generated)")
    ap.add_argument("--age", type=int, default=1)
    ap.add_argument("--emitter", help="path to clarion-pdb-emit.exe")
    ap.add_argument("--keep-ir", action="store_true", help="keep the intermediate ir.json")
    args = ap.parse_args(argv)

    exe = args.exe
    if not os.path.isfile(exe):
        sys.exit(f"EXE not found: {exe}")
    emitter = find_emitter(args.emitter)
    mapf = find_map(exe, args.map)
    if not mapf:
        sys.exit("no .MAP found (needed for publics/procedures) — pass --map")
    stem = os.path.splitext(os.path.basename(exe))[0]
    exedir = os.path.dirname(os.path.abspath(exe))
    pdb = args.pdb or os.path.join(exedir, stem + ".pdb")
    guid = args.guid or gen_guid()
    filelist = find_filelist(exe, args.filelist)

    # 1) front-end -> CodeView IR (+ generated NatVis for STRING/DECIMAL)
    ir = build_ir(exe, mapf, args.obj, filelist)
    natvis = ir.pop("natvis", "")
    manifest = ir.pop("globals_manifest", None)
    ir_path = (os.path.splitext(pdb)[0] + ".ir.json") if args.keep_ir \
        else os.path.join(tempfile.gettempdir(), f"clarion_pdb_{os.getpid()}.ir.json")
    json.dump(ir, open(ir_path, "w"))
    # The .natvis is BOTH embedded in the PDB and written as a sidecar next to it:
    # VS uses the embedded copy; VS Code's cppvsdbg is more reliable with an
    # explicit launch.json "visualizerFile" pointing at the sidecar.
    nv_path = os.path.splitext(pdb)[0] + ".natvis"
    open(nv_path, "w", encoding="utf-8").write(natvis)
    # globals manifest sidecar: VS Code's cppvsdbg has no Globals pane (only
    # Locals/Registers), so the IDE extension builds one from this list.
    gm_path = os.path.splitext(pdb)[0] + ".globals.json"
    if manifest is not None:
        open(gm_path, "w", encoding="utf-8").write(json.dumps(manifest, indent=2))

    # 2) IR -> PDB (LLVM PDBFileBuilder), GUID/age threaded through; embed NatVis
    r = subprocess.run([emitter, ir_path, "-o", pdb, "-guid", guid, "-age", str(args.age),
                        "-natvis", nv_path], capture_output=True, text=True)
    if not args.keep_ir:
        try: os.remove(ir_path)
        except OSError: pass
    if r.returncode != 0 or not os.path.isfile(pdb):
        sys.exit(f"emitter failed:\n{r.stdout}{r.stderr}")

    # 3) bind: RSDS debug-directory entry in a copy of the EXE (same GUID)
    out_exe = None
    if not args.no_patch:
        out_exe = args.out_exe or os.path.join(exedir, stem + ".dbg.exe")
        rsds_patch(exe, out_exe, os.path.basename(pdb), guid, args.age)

    nproc = sum(len(m["procs"]) for m in ir["modules"])
    nline = sum(len(m["lines"]) for m in ir["modules"])
    print(f"clarion-pdb: {os.path.basename(exe)}  ({ir['machine']})")
    print(f"  MAP      {mapf}")
    print(f"  sources  {filelist if filelist else '(none — bare filenames; pass --filelist for source paths)'}")
    print(f"  PDB      {pdb}")
    print(f"  natvis   {nv_path}  (embedded in the PDB; for VS Code set launch.json visualizerFile to this)")
    if manifest is not None:
        print(f"  globals  {gm_path}  ({manifest['count']} globals, {manifest['threaded_count']} threaded/.cwtls)")
    print(f"  GUID     {guid}  age {args.age}")
    print(f"  symbols  {len(ir['publics'])} publics, {nproc} procs, {nline} lines, "
          f"{len(ir['types'])} types, {len(ir['globals'])} globals")
    if out_exe:
        print(f"  bound    {out_exe}  (debug this — its RSDS points at the PDB)")
    else:
        print("  (no-patch: load the PDB manually, e.g. WinDbg `.reload /f`)")


if __name__ == "__main__":
    main()
