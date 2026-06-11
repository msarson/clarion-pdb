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
#include "llvm/DebugInfo/CodeView/ContinuationRecordBuilder.h"
#include "llvm/DebugInfo/CodeView/TypeRecord.h"
#include "llvm/DebugInfo/PDB/Native/TpiHashing.h"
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

#include <algorithm>
#include <cctype>
#include <deque>
#include <functional>
#include <map>
#include <tuple>
#include <memory>
#include <string>
#include <vector>

using namespace llvm;
using namespace llvm::codeview;
using namespace llvm::pdb;
using namespace llvm::msf;

namespace {

cl::opt<std::string> IrPath(cl::Positional, cl::Required, cl::desc("<ir.json>"));
cl::opt<std::string> OutPath("o", cl::Required, cl::desc("<out.pdb>"));
cl::opt<std::string> GuidOpt("guid", cl::init("{A11C0000-C1A1-40DB-9C1A-000000000001}"),
                             cl::desc("RSDS GUID; must match the PE patch"));
cl::opt<unsigned> AgeOpt("age", cl::init(1), cl::desc("PDB age; must match the PE patch"));
cl::opt<std::string> NatvisPath("natvis", cl::init(""),
                                cl::desc("optional .natvis file to embed as a PDB named stream"));

[[noreturn]] void fail(const Twine &Msg) {
  errs() << "clarion-pdb-emit: " << Msg << "\n";
  std::exit(1);
}
void must(Error E) {
  if (E)
    fail(toString(std::move(E)));
}

// Parse "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" into the 16-byte layout Python's
// uuid.bytes_le produces (Data1/2/3 little-endian, Data4 big-endian) — the exact
// bytes src/pe/rsds_patch.py writes, so the PDB GUID binds to the patched PE.
std::vector<uint8_t> hexToBytes(StringRef S) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < S.size(); i += 2)
    out.push_back((uint8_t)std::stoul(std::string{S[i], S[i + 1]}, nullptr, 16));
  return out;
}

codeview::GUID parseGuid(StringRef S) {
  uint8_t raw[16] = {0};
  int n = 0;
  for (size_t i = 0; i + 1 < S.size() && n < 16;) {
    char a = S[i], b = S[i + 1];
    auto isx = [](char c) { return std::isxdigit((unsigned char)c); };
    if (!isx(a)) { ++i; continue; }            // skip '{', '-', '}'
    if (!isx(b)) { i += 2; continue; }
    raw[n++] = (uint8_t)std::stoul(std::string{a, b}, nullptr, 16);
    i += 2;
  }
  if (n != 16)
    fail("bad --guid (need 32 hex digits): " + S);
  codeview::GUID G{};
  const int order[16] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
  for (int i = 0; i < 16; ++i)
    G.Guid[i] = raw[order[i]];
  return G;
}

// ---- IR model (mirrors src/cdm/ir.py) --------------------------------------
struct IrSection {
  std::string Name;
  uint32_t Rva, VSize, RawSize, RawPtr, Characteristics;
  bool Code;
};
struct IrPublic { uint16_t Seg; uint32_t Off; std::string Name; bool Code; };
struct IrTypeRef;                                  // fwd (defined below)
struct IrLocal { int32_t FrameOff; std::string Name; std::shared_ptr<struct IrTypeRef> Type;
                 codeview::TypeIndex Ti; };
struct IrProc { uint16_t Seg; uint32_t Off, Size; std::string Name; std::vector<IrLocal> Locals; };
struct IrLine { uint16_t Seg; uint32_t Off; uint32_t Line; };
struct IrModule { std::string File; std::string Md5; std::vector<IrProc> Procs; std::vector<IrLine> Lines; };
// Type-ref tree (mirrors the JSON <typeref> in src/cdm/ir.py).
struct IrTypeRef {
  enum K { KPrim, KArray, KPtr, KStruct } Kind = KPtr;
  std::string Prim, StructName;
  uint32_t Count = 0;
  std::shared_ptr<IrTypeRef> Elem;   // Array element / Ptr target (null => void)
};
struct IrMember { std::string Name; uint32_t Offset; IrTypeRef Type; };
struct IrType { std::string Name; uint32_t Size; std::vector<IrMember> Members; };
struct IrGlobal { uint16_t Seg; uint32_t Off; std::string Name; IrTypeRef Type; };
struct Ir {
  std::string Machine;
  uint64_t ImageBase;
  std::vector<IrSection> Sections;
  std::vector<IrPublic> Publics;
  std::vector<IrModule> Modules;
  std::vector<IrType> Types;
  std::vector<IrGlobal> Globals;
};

IrTypeRef parseTypeRef(json::Object *O) {
  IrTypeRef R;
  if (auto S = O->getString("prim")) {
    R.Kind = IrTypeRef::KPrim; R.Prim = S->str(); return R;
  }
  if (auto *A = O->getObject("array")) {
    R.Kind = IrTypeRef::KArray;
    R.Count = (uint32_t)A->getInteger("count").value_or(0);
    R.Elem = std::make_shared<IrTypeRef>(parseTypeRef(A->getObject("elem")));
    return R;
  }
  if (auto S = O->getString("struct")) {
    R.Kind = IrTypeRef::KStruct; R.StructName = S->str(); return R;
  }
  // "ptr": value may be null (void*) or a nested typeref object.
  R.Kind = IrTypeRef::KPtr;
  if (json::Value *PV = O->get("ptr"))
    if (json::Object *PO = PV->getAsObject())
      R.Elem = std::make_shared<IrTypeRef>(parseTypeRef(PO));
  return R;
}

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
    if (auto S = M->getString("md5"))
      Mod.Md5 = S->str();
    for (json::Value &PV : *M->getArray("procs")) {
      auto *P = PV.getAsObject();
      IrProc Pr;
      Pr.Seg = (uint16_t)*P->getInteger("seg");
      Pr.Off = (uint32_t)*P->getInteger("off");
      Pr.Size = (uint32_t)*P->getInteger("size");
      Pr.Name = P->getString("name")->str();
      if (json::Array *LA = P->getArray("locals")) {
        for (json::Value &LV : *LA) {
          json::Object *Lo = LV.getAsObject();
          IrLocal L;
          L.FrameOff = (int32_t)*Lo->getInteger("fo");
          L.Name = Lo->getString("name")->str();
          L.Type = std::make_shared<IrTypeRef>(parseTypeRef(Lo->getObject("type")));
          Pr.Locals.push_back(std::move(L));
        }
      }
      Mod.Procs.push_back(std::move(Pr));
    }
    for (json::Value &LV : *M->getArray("lines")) {
      auto *L = LV.getAsObject();
      Mod.Lines.push_back({(uint16_t)*L->getInteger("seg"),
                           (uint32_t)*L->getInteger("off"),
                           (uint32_t)*L->getInteger("line")});
    }
    I.Modules.push_back(std::move(Mod));
  }
  if (json::Array *TA = O->getArray("types")) {
    for (json::Value &TV : *TA) {
      json::Object *T = TV.getAsObject();
      IrType Ty;
      Ty.Name = T->getString("name")->str();
      Ty.Size = (uint32_t)T->getInteger("size").value_or(0);
      for (json::Value &MV : *T->getArray("members")) {
        json::Object *M = MV.getAsObject();
        IrMember Mm;
        Mm.Name = M->getString("name")->str();
        Mm.Offset = (uint32_t)M->getInteger("offset").value_or(0);
        Mm.Type = parseTypeRef(M->getObject("type"));
        Ty.Members.push_back(std::move(Mm));
      }
      I.Types.push_back(std::move(Ty));
    }
  }
  if (json::Array *GA = O->getArray("globals")) {
    for (json::Value &GV : *GA) {
      json::Object *G = GV.getAsObject();
      IrGlobal Gl;
      Gl.Seg = (uint16_t)*G->getInteger("seg");
      Gl.Off = (uint32_t)*G->getInteger("off");
      Gl.Name = G->getString("name")->str();
      Gl.Type = parseTypeRef(G->getObject("type"));
      I.Globals.push_back(std::move(Gl));
    }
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
  // GUID/age come from flags and MUST match the RSDS the PE patch writes
  // (src/pe/rsds_patch.py); the clarion-pdb driver passes one GUID to both.
  InfoStreamBuilder &Info = Builder.getInfoBuilder();
  Info.setVersion(PdbImplVC70);
  Info.setHashPDBContentsToGUID(false);
  Info.setAge(AgeOpt);
  codeview::GUID Guid = parseGuid(GuidOpt);
  Info.setGuid(Guid);
  Info.setSignature(0);
  Info.addFeature(PdbRaw_FeatureSig::VC140);

  // ---- TPI types (v2: Clarion GROUP/QUEUE -> LF_STRUCTURE) -----------------
  Builder.getTpiBuilder().setVersionHeader(PdbTpiV80);
  Builder.getIpiBuilder().setVersionHeader(PdbTpiV80);

  AppendingTypeTableBuilder TTB(Alloc);
  std::map<std::string, TypeIndex> StructMap;

  std::function<uint64_t(const IrTypeRef &)> sizeOf =
      [&](const IrTypeRef &R) -> uint64_t {
    switch (R.Kind) {
    case IrTypeRef::KPrim: {
      const std::string &p = R.Prim;
      if (p == "char" || p == "byte" || p == "i1") return 1;
      if (p == "i2" || p == "u2") return 2;
      if (p == "r8") return 8;
      return 4;
    }
    case IrTypeRef::KArray: return (uint64_t)R.Count * (R.Elem ? sizeOf(*R.Elem) : 1);
    case IrTypeRef::KPtr: return 4;
    case IrTypeRef::KStruct: return 0;
    }
    return 0;
  };

  std::function<TypeIndex(const IrTypeRef &)> resolve =
      [&](const IrTypeRef &R) -> TypeIndex {
    switch (R.Kind) {
    case IrTypeRef::KPrim: {
      const std::string &p = R.Prim;
      if (p == "char") return TypeIndex(SimpleTypeKind::NarrowCharacter);
      if (p == "i1")   return TypeIndex(SimpleTypeKind::SignedCharacter);
      if (p == "byte") return TypeIndex(SimpleTypeKind::Byte);
      if (p == "i2")   return TypeIndex(SimpleTypeKind::Int16Short);
      if (p == "u2")   return TypeIndex(SimpleTypeKind::UInt16Short);
      if (p == "i4")   return TypeIndex(SimpleTypeKind::Int32);
      if (p == "u4")   return TypeIndex(SimpleTypeKind::UInt32);
      if (p == "r4")   return TypeIndex(SimpleTypeKind::Float32);
      if (p == "r8")   return TypeIndex(SimpleTypeKind::Float64);
      return TypeIndex(SimpleTypeKind::UInt32);
    }
    case IrTypeRef::KPtr: {
      if (!R.Elem) return TypeIndex::VoidPointer32();
      PointerRecord PR(resolve(*R.Elem), PointerKind::Near32,
                       PointerMode::Pointer, PointerOptions::None, 4);
      return TTB.writeLeafType(PR);
    }
    case IrTypeRef::KArray: {
      TypeIndex Et = R.Elem ? resolve(*R.Elem)
                            : TypeIndex(SimpleTypeKind::NarrowCharacter);
      ArrayRecord AR(Et, TypeIndex(SimpleTypeKind::UInt32), sizeOf(R), "");
      return TTB.writeLeafType(AR);
    }
    case IrTypeRef::KStruct: {
      auto It = StructMap.find(R.StructName);
      return It != StructMap.end() ? It->second : TypeIndex::VoidPointer32();
    }
    }
    return TypeIndex::None();
  };

  for (const IrType &T : I.Types) {
    ContinuationRecordBuilder CRB;
    CRB.begin(ContinuationRecordKind::FieldList);
    for (const IrMember &M : T.Members) {
      DataMemberRecord DMR(MemberAccess::Public, resolve(M.Type), M.Offset, M.Name);
      CRB.writeMemberType(DMR);
    }
    TypeIndex FieldList = TTB.insertRecord(CRB);
    ClassRecord CR(TypeRecordKind::Struct, (uint16_t)T.Members.size(),
                   ClassOptions::None, FieldList, TypeIndex(), TypeIndex(),
                   T.Size, T.Name, /*UniqueName=*/"");
    StructMap[T.Name] = TTB.writeLeafType(CR);
  }

  // Resolve global-variable types BEFORE flushing the type table to TPI (their
  // array-of-byte types are appended to the same TTB).
  std::vector<TypeIndex> GlobalTypes;
  GlobalTypes.reserve(I.Globals.size());
  for (const IrGlobal &G : I.Globals)
    GlobalTypes.push_back(resolve(G.Type));

  // ...and local-variable types (some become LF_POINTER/LF_ARRAY records that
  // must exist in the TPI before it is flushed below).
  for (IrModule &M : I.Modules)
    for (IrProc &P : M.Procs)
      for (IrLocal &L : P.Locals)
        L.Ti = L.Type ? resolve(*L.Type) : TypeIndex::None();

  // Push the serialized type records into the TPI stream with correct hashes
  // (R1: never hand-roll TPI hashes — derive them from the record bytes).
  {
    TpiStreamBuilder &Tpi = Builder.getTpiBuilder();
    for (ArrayRef<uint8_t> Rec : TTB.records()) {
      CVType CVT(Rec);
      auto Hash = hashTypeRecord(CVT);
      must(Hash.takeError());
      Tpi.addTypeRecord(Rec, *Hash);
    }
  }

  // ---- DBI stream ---------------------------------------------------------
  DbiStreamBuilder &Dbi = Builder.getDbiBuilder();
  Dbi.setAge(AgeOpt);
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
  std::deque<std::vector<uint8_t>> Md5Store;   // keep checksum bytes alive to commit()
  std::vector<SectionContrib> SectionContribs; // collected, then sorted by address

  // ---- modules: procedures (S_GPROC32) + lines ----------------------------
  for (size_t Mi = 0; Mi < I.Modules.size(); ++Mi) {
    const IrModule &M = I.Modules[Mi];
    DbiModuleDescriptorBuilder &Mod =
        cantFail(Dbi.addModuleInfo(M.File));
    Mod.setObjFileName(M.File);

    // procedure symbols. S_GPROC32.End MUST point at the matching S_END's stream
    // offset — without it the VS engine treats the proc scope as malformed and
    // names frames from the publics table instead of the proc (local methods then
    // show the nearest public). Back-patch End to the offset where S_END lands.
    for (const IrProc &P : M.Procs) {
      ProcSym Proc(SymbolRecordKind::GlobalProcSym);
      Proc.Parent = 0;
      Proc.Next = 0;
      Proc.CodeSize = P.Size;
      Proc.DbgStart = 0;
      Proc.DbgEnd = 0;
      Proc.FunctionType = TypeIndex::None(); // untyped until v2
      Proc.CodeOffset = P.Off;
      Proc.Segment = P.Seg;
      Proc.Flags = ProcSymFlags::None;
      Proc.Name = P.Name;
      // Locals/params go inside the scope as S_BPREL32 (frame-pointer-relative);
      // S_END follows them. End must point at S_END, so account for the proc
      // record AND every local record. Pre-serialize the locals to size them.
      uint32_t procOff = Mod.getNextSymbolOffset();
      CVSymbol Probe = SymbolSerializer::writeOneSymbol(Proc, Alloc,
                                                        CodeViewContainer::Pdb);
      std::vector<CVSymbol> LocalSyms;
      uint32_t localsLen = 0;
      for (const IrLocal &L : P.Locals) {
        BPRelativeSym BP(SymbolRecordKind::BPRelativeSym);
        BP.Offset = L.FrameOff;
        BP.Type = L.Ti;                 // pre-resolved before the TPI flush
        BP.Name = L.Name;
        CVSymbol S = SymbolSerializer::writeOneSymbol(BP, Alloc,
                                                      CodeViewContainer::Pdb);
        localsLen += (uint32_t)S.length();
        LocalSyms.push_back(S);
      }
      Proc.End = procOff + (uint32_t)Probe.length() + localsLen;
      Mod.addSymbol(SymbolSerializer::writeOneSymbol(Proc, Alloc,
                                                     CodeViewContainer::Pdb));
      for (const CVSymbol &S : LocalSyms)
        Mod.addSymbol(S);
      ScopeEndSym End(SymbolRecordKind::ScopeEndSym);
      Mod.addSymbol(SymbolSerializer::writeOneSymbol(End, Alloc,
                                                     CodeViewContainer::Pdb));
    }

    // line subsection (+ file checksums)
    if (!M.Lines.empty()) {
      must(Dbi.addModuleSourceFile(Mod, M.File));
      auto Checksums = std::make_shared<DebugChecksumsSubsection>(CvStrings);
      if (M.Md5.size() == 32) {                  // real MD5 -> VS/DIA binds source
        Md5Store.push_back(hexToBytes(M.Md5));
        Checksums->addChecksum(M.File, FileChecksumKind::MD5, Md5Store.back());
      } else {
        Checksums->addChecksum(M.File, FileChecksumKind::None, {});
      }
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
    // Collected here, then emitted sorted by (section, offset) below — the DBI
    // section-contribution substream MUST be address-sorted or readers
    // (llvm-symbolizer, DIA/VS) binary-search it wrong and hang/misresolve.
    for (const IrProc &P : M.Procs) {
      SectionContrib SC{};
      std::memset(&SC, 0, sizeof(SC));
      SC.Imod = (uint16_t)Mi;
      SC.ISect = P.Seg;
      SC.Off = P.Off;
      SC.Size = P.Size;
      SC.Characteristics = 0x60000020; // IMAGE_SCN_CNT_CODE|MEM_EXECUTE|MEM_READ
      SectionContribs.push_back(SC);
    }
  }

  // Emit section contributions in address order (sorted invariant the DBI
  // substream requires).
  std::sort(SectionContribs.begin(), SectionContribs.end(),
            [](const SectionContrib &A, const SectionContrib &B) {
              return std::tie(A.ISect, A.Off) < std::tie(B.ISect, B.Off);
            });
  for (const SectionContrib &SC : SectionContribs)
    Dbi.addSectionContrib(SC);

  // Copy the CodeView string table into the PDB /names stream (the checksum
  // subsections' file-name offsets refer into it).
  Builder.getStringTableBuilder().setStrings(CvStrings);

  // ---- publics + globals (GSI) --------------------------------------------
  // Name pointers are borrowed; backing strings live in I.Publics / I.Globals,
  // which outlive the commit below.
  GSIStreamBuilder &Gsi = Builder.getGsiBuilder();
  if (!I.Publics.empty()) {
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
  // Typed data globals -> S_GDATA32 (v2b). Type indices were resolved above.
  for (size_t Gi = 0; Gi < I.Globals.size(); ++Gi) {
    const IrGlobal &G = I.Globals[Gi];
    DataSym Data(SymbolRecordKind::GlobalData);
    Data.Type = GlobalTypes[Gi];
    Data.DataOffset = G.Off;
    Data.Segment = G.Seg;
    Data.Name = G.Name;
    Gsi.addGlobalSymbol(Data);
  }

  // ---- embedded NatVis ----------------------------------------------------
  // The VS/cppvsdbg engine loads any PDB named stream whose name ends in
  // ".natvis" (same mechanism lld's /NATVIS uses). addNamedStream copies the
  // data, so a temporary buffer is fine.
  if (!NatvisPath.empty()) {
    auto NvBuf = MemoryBuffer::getFile(NatvisPath);
    if (!NvBuf)
      fail("cannot read --natvis " + NatvisPath);
    must(Builder.addNamedStream("clarion.natvis", (*NvBuf)->getBuffer()));
  }

  // ---- commit -------------------------------------------------------------
  codeview::GUID Ignored;
  must(Builder.commit(OutPath, &Ignored));
  outs() << "wrote " << OutPath << "  (" << I.Publics.size() << " publics, "
         << I.Globals.size() << " globals, " << I.Modules.size() << " modules)\n";
  return 0;
}
