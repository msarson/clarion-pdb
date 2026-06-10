# clarion-pdb-emit — reads the CodeView IR (ir.json) and writes a real PDB via
# LLVM PDBFileBuilder (the LLD pattern). Needs LLVM dev libraries.
#
# Configure (with the vcpkg-built LLVM):
#   cmake -S src/backend -B build/backend ^
#     -DCMAKE_TOOLCHAIN_FILE=F:/vcpkg/scripts/buildsystems/vcpkg.cmake ^
#     -DVCPKG_TARGET_TRIPLET=x64-windows
#   cmake --build build/backend --config Release
cmake_minimum_required(VERSION 3.20)
project(clarion_pdb_emit CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(LLVM REQUIRED CONFIG)
message(STATUS "Found LLVM ${LLVM_PACKAGE_VERSION} (${LLVM_DIR})")

separate_arguments(LLVM_DEFINITIONS_LIST NATIVE_COMMAND "${LLVM_DEFINITIONS}")
add_executable(clarion-pdb-emit pdb_emit.cpp)
target_include_directories(clarion-pdb-emit PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(clarion-pdb-emit PRIVATE ${LLVM_DEFINITIONS_LIST})

# The components the PDB writer needs (resolved to concrete lib names).
llvm_map_components_to_libnames(llvm_libs
  DebugInfoPDB DebugInfoCodeView DebugInfoMSF
  Object BinaryFormat Support Core)
target_link_libraries(clarion-pdb-emit PRIVATE ${llvm_libs})
