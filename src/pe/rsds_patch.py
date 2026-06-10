"""
Add an RSDS (CodeView) entry to a PE's debug directory so a Microsoft-format
debugger (WinDbg / VS / llvm-symbolizer) will locate and bind a generated PDB.

Clarion PEs ship with a single, non-standard `TSWD` debug-directory entry and
no RSDS (analysis §3.4). We append a second IMAGE_DEBUG_DIRECTORY entry of
type CODEVIEW pointing at an RSDS record whose GUID/age match the PDB. The
original TSWD entry is preserved (debuggers ignore the unknown type).

The new directory (2 entries) + the RSDS record are written into the slack of
the existing `.cwdebug` section (it has 0x200 raw bytes for 0x1C of content),
which is within a mapped page, so the directory RVA stays valid at load time.

Usage:
    python rsds_patch.py <in.exe> <out.exe> <pdbname> <guid> <age>
"""
from __future__ import annotations
import struct
import uuid
import shutil


def patch(in_exe: str, out_exe: str, pdb_name: str,
          guid_str: str, age: int) -> dict:
    data = bytearray(open(in_exe, "rb").read())
    e = struct.unpack_from("<I", data, 0x3C)[0]
    coff = e + 4
    numsec = struct.unpack_from("<H", data, coff + 2)[0]
    optsize = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    dd_base = opt + (112 if magic == 0x20B else 96)  # DataDirectory
    dbg_dd = dd_base + 6 * 8                          # IMAGE_DIRECTORY_ENTRY_DEBUG
    dbg_rva, dbg_size = struct.unpack_from("<II", data, dbg_dd)

    # section table -> rva/file mapping + locate the section holding the dir
    sec_off = opt + optsize
    secs = []
    for i in range(numsec):
        o = sec_off + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("latin1")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
        secs.append((i, o, name, vaddr, vsize, rawsize, rawptr))

    def rva_to_file(rva):
        for _i, _o, _n, va, vs, rs, rp in secs:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        raise ValueError(f"RVA 0x{rva:X} not in any section")

    host = next(s for s in secs if s[3] <= dbg_rva < s[3] + max(s[4], s[5]))
    host_idx, host_hdr_off, host_name, host_va, host_vs, host_rs, host_rp = host

    dbg_file = rva_to_file(dbg_rva)

    # preserve the original (single) debug directory entry
    orig_entry = bytes(data[dbg_file:dbg_file + 28])

    # build RSDS record: "RSDS" + GUID(16, bytes_le) + Age(u32) + name + \0
    g = uuid.UUID(guid_str)
    rsds = b"RSDS" + g.bytes_le + struct.pack("<I", age) + pdb_name.encode("utf-8") + b"\0"

    # layout within the host section's raw slack:
    new_dir_size = 28 * 2                # two IMAGE_DEBUG_DIRECTORY entries
    rsds_rva = dbg_rva + new_dir_size
    rsds_file = dbg_file + new_dir_size
    end_off_in_sec = (rsds_file - host_rp) + len(rsds)
    if end_off_in_sec > host_rs:
        raise ValueError(f"not enough slack in {host_name} "
                         f"(need 0x{end_off_in_sec:X}, have 0x{host_rs:X})")

    # entry[1]: CODEVIEW descriptor -> RSDS
    new_entry = struct.pack("<IIHHIIII",
                            0,            # Characteristics
                            0,            # TimeDateStamp
                            0, 0,         # Major/Minor
                            2,            # Type = IMAGE_DEBUG_TYPE_CODEVIEW
                            len(rsds),    # SizeOfData
                            rsds_rva,     # AddressOfRawData
                            rsds_file)    # PointerToRawData

    # write directory (orig + new) and the RSDS blob
    data[dbg_file:dbg_file + 28] = orig_entry
    data[dbg_file + 28:dbg_file + 56] = new_entry
    data[rsds_file:rsds_file + len(rsds)] = rsds

    # grow data directory size to cover both entries
    struct.pack_into("<I", data, dbg_dd + 4, new_dir_size)

    # ensure the host section's VirtualSize covers our content (stay within page)
    need_vs = (rsds_file - host_rp) + len(rsds)
    if host_vs < need_vs:
        struct.pack_into("<I", data, host_hdr_off + 8, need_vs)

    shutil.copyfile(in_exe, out_exe)
    open(out_exe, "wb").write(data)
    return {
        "host_section": host_name,
        "dbg_rva": dbg_rva, "dbg_file": dbg_file,
        "rsds_rva": rsds_rva, "rsds_file": rsds_file, "rsds_len": len(rsds),
        "new_dir_size": new_dir_size, "guid": guid_str, "age": age, "pdb": pdb_name,
    }


if __name__ == "__main__":
    import sys
    a = sys.argv
    in_exe = a[1] if len(a) > 1 else r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard/TestDashboard.exe"
    out_exe = a[2] if len(a) > 2 else r"F:/Playground/DiscoverClarion/clarion-pdb/tests/spike/TestDashboard.patched.exe"
    pdb = a[3] if len(a) > 3 else "TestDashboard.pdb"
    guid = a[4] if len(a) > 4 else "{A11C0000-C1A1-40DB-9C1A-000000000001}"
    age = int(a[5]) if len(a) > 5 else 1
    info = patch(in_exe, out_exe, pdb, guid, age)
    print("patched ->", out_exe)
    for k, v in info.items():
        print(f"  {k}: {v if not isinstance(v,int) else hex(v) if k.endswith(('rva','file')) else v}")
