// clarion-pdb-emit : read the CodeView IR (ir.json) produced by the Python
// front-end and write a real Microsoft PDB using LLVM's PDBFileBuilder.
//
// This is the production back-end (phase 2). Unlike the yaml2pdb spike, the
// PDBFileBuilder/DbiStreamBuilder path emits the DBI **section contributions**
// and TPI hashes, so functions AND source lines resolve in WinDbg/VS/llvm-
// symbolizer.
//
// NOTE: the target binaries are win32 (PE32, machine 0x14C). This *tool* is
// built x64 (PDB content is target-agnostic); the PDB's MachineType is set to
// x86 from ir["machine"]. Addresses in the IR are section-relative (1-based
// segment + offset), matching CodeView/PDB conventions.
//
// Pattern reference: llvm-project/lld/COFF/PDB.cpp.
// Some exact API signatures vary across LLVM majors — verify against the
// installed LLVM (we pin via vcpkg) and adjust where marked TODO(verify).

#include "llvm/DebugInfo/CodeView/AppendingTypeTableBuilder.h"
#include "llvm/DebugInfo/CodeView/CodeView.h"
#include "llvm/DebugInfo/CodeView/DebugChecksumsSubsection.h"
#include "llvm/DebugInfo/CodeView/DebugLinesSubsection.h"
#include "llvm/DebugInfo/CodeView/DebugStringTableSubsection.h"
#include "llvm/DebugInfo/CodeView/SymbolRecord.h"
#include "llvm/DebugInfo/CodeView/SymbolSerializer.h"
#include "llvm/DebugInfo/MSF/MSFBuilder.h"
#include "llvm/DebugInfo/PDB/Native/DbiModuleDescriptorBuilder.h"
#include "llvm/DebugInfo/PDB/Native/DbiStreamBuilder.h"
#include "llvm/DebugInfo/PDB/Native/GSIStreamBuilder.h"
#include "llvm/DebugInfo/PDB/Native/InfoStreamBuilder.h"
#include "llvm/DebugInfo/PDB/Native/PDBFileBuilder.h"
#include "llvm/DebugInfo/PDB/Native/RawConstants.h"
#include "llvm/DebugInfo/PDB/Native/TpiStreamBuilder.h"
#include "llvm/DebugInfo/MSF/MSFBuilder.h"
#include "llvm/Object/COFF.h"
#include "llvm/Support/Allocator.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"

#include <string>
#include <vector>

using namespace llvm;
using namespace llvm::codeview;
using namespace llvm::pdb;
using namespace llvm::msf;

namespace {

cl::opt<std::string> IrPath(cl::Positional, cl::Required, cl::desc("<ir.json>"));
cl::opt<std::string> OutPath("o", cl::Required, cl::desc("<out.pdb>"));

[[noreturn]] void fail(const Twine &Msg) {
  errs() << "clarion-pdb-emit: " << Msg << "\n";
  std::exit(1);
}
void must(Error E) {
  if (E)
    fail(toString(std::move(E)));
}

// ---- IR model (mirrors src/cdm/ir.py) --------------------------------------
struct IrSection {
  std::string Name;
  uint32_t Rva, VSize, RawSize, RawPtr, Characteristics;
  bool Code;
};
struct IrPublic { uint16_t Seg; uint32_t Off; std::string Name; bool Code; };
struct IrProc { uint16_t Seg; uint32_t Off, Size; std::string Name; };
struct IrLine { uint16_t Seg; uint32_t Off; uint32_t Line; };
struct IrModule { std::string File; std::vector<IrProc> Procs; std::vector<IrLine> Lines; };
struct Ir {
  std::string Machine;
  uint64_t ImageBase;
  std::vector<IrSection> Sections;
  std::vector<IrPublic> Publics;
  std::vector<IrModule> Modules;
};

Ir loadIr(StringRef Path) {
  auto Buf = MemoryBuffer::getFile(Path);
  if (!Buf)
    fail("cannot read " + Path);
  auto V = json::parse((*Buf)->getBuffer());
  if (!V)
    fail(toString(V.takeError()));
  json::Object *O = V->getAsObject();
  Ir I;
  I.Machine = O->getString("machine").value_or("x86").str();
  I.ImageBase = (uint64_t)O->getInteger("image_base").value_or(0x400000);
  for (json::Value &SV : *O->getArray("sections")) {
    auto *S = SV.getAsObject();
    I.Sections.push_back({S->getString("name")->str(),
                          (uint32_t)*S->getInteger("rva"),
                          (uint32_t)*S->getInteger("vsize"),
                          (uint32_t)*S->getInteger("rawsize"),
                          (uint32_t)*S->getInteger("rawptr"),
                          (uint32_t)*S->getInteger("characteristics"),
                          S->getBoolean("code").value_or(false)});
  }
  for (json::Value &PV : *O->getArray("publics")) {
    auto *P = PV.getAsObject();
    I.Publics.push_back({(uint16_t)*P->getInteger("seg"),
                         (uint32_t)*P->getInteger("off"),
                         P->getString("name")->str(),
                         P->getBoolean("code").value_or(false)});
  }
  for (json::Value &MV : *O->getArray("modules")) {
    auto *M = MV.getAsObject();
    IrModule Mod;
    Mod.File = M->getString("file")->str();
    for (json::Value &PV : *M->getArray("procs")) {
      auto *P = PV.getAsObject();
      Mod.Procs.push_back({(uint16_t)*P->getInteger("seg"),
                           (uint32_t)*P->getInteger("off"),
                           (uint32_t)*P->getInteger("size"),
                           P->getString("name")->str()});
    }
    for (json::Value &LV : *M->getArray("lines")) {
      auto *L = LV.getAsObject();
      Mod.Lines.push_back({(uint16_t)*L->getInteger("seg"),
                           (uint32_t)*L->getInteger("off"),
                           (uint32_t)*L->getInteger("line")});
    }
    I.Modules.push_back(std::move(Mod));
  }
  return I;
}

// COFF section headers, rebuilt from the IR, for the DBI "Section Header" dbg
// stream (debuggers map RVA->section through this).
std::vector<object::coff_section> buildSectionHeaders(const Ir &I) {
  std::vector<object::coff_section> Hdrs;
  for (auto &S : I.Sections) {
    object::coff_section H{};
    std::memset(&H, 0, sizeof(H));
    std::memcpy(H.Name, S.Name.data(), std::min<size_t>(8, S.Name.size()));
    H.VirtualSize = S.VSize;
    H.VirtualAddress = S.Rva;
    H.SizeOfRawData = S.RawSize;
    H.PointerToRawData = S.RawPtr;
    H.Characteristics = S.Characteristics;
    Hdrs.push_back(H);
  }
  return Hdrs;
}

} // namespace

int main(int Argc, char **Argv) {
  cl::ParseCommandLineOptions(Argc, Argv, "Clarion IR -> PDB emitter\n");
  Ir I = loadIr(IrPath);

  BumpPtrAllocator Alloc;
  PDBFileBuilder Builder(Alloc);
  must(Builder.initialize(4096)); // block size

  // Reserve the fixed PDB streams (Old MSF dir, PDB, TPI, DBI, IPI). Without
  // these the MSF layout is undersized and commit() fails "stream too short".
  for (uint32_t S = 0; S < kSpecialStreamCount; ++S)
    cantFail(Builder.getMsfBuilder().addStream(0));

  // ---- PDB Info stream ----------------------------------------------------
  // GUID/age must match the RSDS we patch into the EXE (src/pe/rsds_patch.py).
  InfoStreamBuilder &Info = Builder.getInfoBuilder();
  Info.setVersion(PdbImplVC70);
  Info.setHashPDBContentsToGUID(false);
  Info.setAge(1);
  // Fixed GUID (mirror rsds_patch default {A11C0000-...-0001}); make this a flag.
  codeview::GUID Guid = {{0x00, 0x00, 0x1C, 0xA1, 0xA1, 0xC1, 0xDB, 0x40,
                         0x9C, 0x1A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}};
  Info.setGuid(Guid);
  Info.setSignature(0);
  Info.addFeature(PdbRaw_FeatureSig::VC140);

  // ---- empty TPI / IPI (types arrive in v2) -------------------------------
  Builder.getTpiBuilder().setVersionHeader(PdbTpiV80);
  Builder.getIpiBuilder().setVersionHeader(PdbTpiV80);

  // ---- DBI stream ---------------------------------------------------------
  DbiStreamBuilder &Dbi = Builder.getDbiBuilder();
  Dbi.setAge(1);
  Dbi.setVersionHeader(PdbDbiV70);
  Dbi.setMachineType(I.Machine == "x86" ? PDB_Machine::x86 : PDB_Machine::Amd64);
  Dbi.setFlags(DbiFlags::FlagStrippedMask & 0); // none

  // Section header dbg stream (RVA->section mapping for the debugger).
  auto Hdrs = buildSectionHeaders(I);
  must(Dbi.addDbgStream(DbgHeaderType::SectionHdr,
                        {reinterpret_cast<const uint8_t *>(Hdrs.data()),
                         Hdrs.size() * sizeof(object::coff_section)}));
  Dbi.createSectionMap(Hdrs);

  // One CodeView string table shared by all modules' checksum/line subsections.
  // Must outlive commit() (the subsections hold references); its contents become
  // the PDB /names stream via setStrings() after the module loop.
  DebugStringTableSubsection CvStrings;

  // ---- modules: procedures (S_GPROC32) + lines ----------------------------
  for (size_t Mi = 0; Mi < I.Modules.size(); ++Mi) {
    const IrModule &M = I.Modules[Mi];
    DbiModuleDescriptorBuilder &Mod =
        cantFail(Dbi.addModuleInfo(M.File));
    Mod.setObjFileName(M.File);

    // procedure symbols
    for (const IrProc &P : M.Procs) {
      ProcSym Proc(SymbolRecordKind::GlobalProcSym);
      Proc.Parent = 0;
      Proc.End = 0;
      Proc.Next = 0;
      Proc.CodeSize = P.Size;
      Proc.DbgStart = 0;
      Proc.DbgEnd = 0;
      Proc.FunctionType = TypeIndex::None(); // untyped until v2
      Proc.CodeOffset = P.Off;
      Proc.Segment = P.Seg;
      Proc.Flags = ProcSymFlags::None;
      Proc.Name = P.Name;
      Mod.addSymbol(SymbolSerializer::writeOneSymbol(Proc, Alloc,
                                                     CodeViewContainer::Pdb));
      ScopeEndSym End(SymbolRecordKind::ScopeEndSym);
      Mod.addSymbol(SymbolSerializer::writeOneSymbol(End, Alloc,
                                                     CodeViewContainer::Pdb));
    }

    // line subsection (+ file checksums)
    if (!M.Lines.empty()) {
      must(Dbi.addModuleSourceFile(Mod, M.File));
      auto Checksums = std::make_shared<DebugChecksumsSubsection>(CvStrings);
      Checksums->addChecksum(M.File, FileChecksumKind::None, {});
      Mod.addDebugSubsection(Checksums);

      // group is contiguous in section 1; emit one block spanning the module
      uint32_t Base = M.Lines.front().Off;
      uint32_t Span = M.Lines.back().Off - Base + 1;
      auto Lines = std::make_shared<DebugLinesSubsection>(*Checksums, CvStrings);
      Lines->createBlock(M.File);
      Lines->setCodeSize(Span);
      Lines->setRelocationAddress(M.Lines.front().Seg, Base);
      for (const IrLine &L : M.Lines)
        Lines->addLineInfo(L.Off - Base,
                           LineInfo(L.Line, L.Line, /*IsStatement=*/true));
      Mod.addDebugSubsection(Lines);
    }

    // ---- section contributions (THE piece yaml2pdb can't emit) ------------
    // One contribution per proc range ties this module to its addresses, so
    // the debugger consults this module's line table for those addresses.
    for (const IrProc &P : M.Procs) {
      SectionContrib SC{};
      std::memset(&SC, 0, sizeof(SC));
      SC.Imod = (uint16_t)Mi;
      SC.ISect = P.Seg;
      SC.Off = P.Off;
      SC.Size = P.Size;
      SC.Characteristics = 0x60000020; // IMAGE_SCN_CNT_CODE|MEM_EXECUTE|MEM_READ
      Dbi.addSectionContrib(SC);
    }
  }

  // Copy the CodeView string table into the PDB /names stream (the checksum
  // subsections' file-name offsets refer into it).
  Builder.getStringTableBuilder().setStrings(CvStrings);

  // ---- publics (GSI) ------------------------------------------------------
  // LLVM 18: bulk API. BulkPublic.Name is a borrowed pointer — the backing
  // strings live in I.Publics, which outlives the commit below.
  if (!I.Publics.empty()) {
    GSIStreamBuilder &Gsi = Builder.getGsiBuilder();
    std::vector<BulkPublic> Pubs;
    Pubs.reserve(I.Publics.size());
    for (const IrPublic &P : I.Publics) {
      BulkPublic B;
      B.Name = P.Name.c_str();
      B.NameLen = (uint32_t)P.Name.size();
      B.Offset = P.Off;
      B.Segment = P.Seg;
      B.setFlags(P.Code ? PublicSymFlags::Function : PublicSymFlags::None);
      Pubs.push_back(B);
    }
    Gsi.addPublicSymbols(std::move(Pubs));
  }

  // ---- commit -------------------------------------------------------------
  codeview::GUID Ignored;
  must(Builder.commit(OutPath, &Ignored));
  outs() << "wrote " << OutPath << "  (" << I.Publics.size() << " publics, "
         << I.Modules.size() << " modules)\n";
  return 0;
}
