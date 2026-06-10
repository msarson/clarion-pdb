"""
Minimal PE32 section-table reader for the PDB generator.

Provides the image base, machine type, and the section table, plus an
RVA -> (1-based section index, offset-in-section) mapping. The PDB's
PublicsStream / line records are section-relative (Segment + Offset), so we
convert linked virtual addresses to that form here.
"""
from __future__ import annotations
from dataclasses import dataclass
import struct


@dataclass
class Section:
    index: int          # 1-based (PDB "Segment")
    name: str
    vaddr: int          # RVA
    vsize: int
    rawsize: int
    rawptr: int
    characteristics: int

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics & 0x20)  # IMAGE_SCN_CNT_CODE


@dataclass
class PeInfo:
    image_base: int
    machine: int        # 0x14C = x86, 0x8664 = x64
    sections: list      # list[Section]

    def rva_to_seg_off(self, rva: int):
        for s in self.sections:
            if s.vaddr <= rva < s.vaddr + max(s.vsize, s.rawsize):
                return s.index, rva - s.vaddr
        return None

    def va_to_seg_off(self, va: int):
        return self.rva_to_seg_off(va - self.image_base)


def read_pe(path: str) -> PeInfo:
    data = open(path, "rb").read()
    e = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[e:e + 4] == b"PE\0\0", "not a PE file"
    coff = e + 4
    machine, numsec = struct.unpack_from("<HH", data, coff)
    optsize = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    # ImageBase: PE32 at opt+28 (u32), PE32+ at opt+24 (u64)
    if magic == 0x20B:
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    else:
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
    sec_off = opt + optsize
    sections = []
    for i in range(numsec):
        o = sec_off + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("latin1")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
        chars = struct.unpack_from("<I", data, o + 36)[0]
        sections.append(Section(i + 1, name, vaddr, vsize, rawsize, rawptr, chars))
    return PeInfo(image_base, machine, sections)


if __name__ == "__main__":
    import sys
    p = sys.argv[1] if len(sys.argv) > 1 else \
        r"F:/Playground/ComProjects/EasyEdge-Dashboard/TestDashboard/TestDashboard.exe"
    pe = read_pe(p)
    print(f"image_base=0x{pe.image_base:X}  machine=0x{pe.machine:X}  sections={len(pe.sections)}")
    for s in pe.sections:
        print(f"  #{s.index} {s.name:<10} RVA=0x{s.vaddr:06X} VSize=0x{s.vsize:06X} "
              f"code={s.is_code} chars=0x{s.characteristics:08X}")
