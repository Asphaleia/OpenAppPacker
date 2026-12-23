cmake_minimum_required(VERSION 3.20)
project(CAgentStub C)

# ---------------------------------------------------------------------------
# Stub-only tree: everything here runs inside a packed executable.
# No packer source is listed below and none may be
# added: the container writer, the deflater, the resource rewriter and
# tools/pack.c live with the packer.
# ---------------------------------------------------------------------------

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Static CRT (/MT) so a packed app never needs a redistributable and a mapped
# image never binds to a CRT DLL that may be absent.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
add_compile_options(/W3 /MP)

set(CAG_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")
set(CAG_INCLUDES
  "${CAG_ROOT}/include"
  "${CAG_ROOT}/third_party/minhook"
  "${CAG_ROOT}/third_party/minhook/hde"
  "${CAG_ROOT}/third_party/memorymodule"
)

# Explicit lists. A file(GLOB) here would silently pull pack-time code into the
# stub the day someone drops container_build.c beside container_read.c.
set(STUB_SRC
  src/main.c
  src/stub.c
  src/engine.c
  src/loader.c
  src/ldrmod.c
  src/modhooks.c
  src/proc_host.c
  src/prochooks.c
  src/store_snapshot.c
  src/close_hub.c
  src/tlsmap.c
  src/hooks_ntfile.c
  src/live_arena.c
  src/vfs_path.c
  src/vfs_store.c
  src/vfs_handles.c
  src/vfs_info.c
  src/vfs_section.c
  src/vfs_delete.c
  src/reg_engine.c
  src/reg_store.c
  src/reg_hooks.c
  src/clr_host.c
  src/splash.c
  src/png.c
  src/inflate.c
  src/cag_util.c
  src/container_read.c
  src/cmdline.c
  src/debuglog.c
  src/vfs_dialog.c
  src/vfs_cache.c
)

set(STUB_TP
  third_party/minhook/buffer.c
  third_party/minhook/hook.c
  third_party/minhook/trampoline.c
  third_party/minhook/hde/hde32.c
  third_party/minhook/hde/hde64.c
  third_party/memorymodule/MemoryModule.c
)

list(TRANSFORM STUB_SRC PREPEND "${CAG_ROOT}/")
list(TRANSFORM STUB_TP  PREPEND "${CAG_ROOT}/")

add_library(cag_stub STATIC ${STUB_SRC} ${STUB_TP})
target_include_directories(cag_stub PUBLIC ${CAG_INCLUDES})
# gdi32 must be named explicitly: splash.c calls CreateCompatibleDC /
# CreateDIBSection / SelectObject / DeleteObject and only ever got gdi32 from
# MSVC's default library set. cagent.exe's real import list is exactly these
# five DLLs.
target_link_libraries(cag_stub PUBLIC kernel32 user32 gdi32 advapi32 ntdll)

set(CAG_BIN_DIR "${CMAKE_BINARY_DIR}/bin")
set_target_properties(cag_stub PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

# ---------------------------------------------------------------------------
# the stub executable
# ---------------------------------------------------------------------------
add_executable(cagent "${CAG_ROOT}/src/main.c" "${CAG_ROOT}/res/cagent.rc")
target_link_libraries(cagent PRIVATE cag_stub)
set_target_properties(cagent PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")

# ---------------------------------------------------------------------------
# fixtures with a stub-side consumer only
# ---------------------------------------------------------------------------
add_library(payload_dll SHARED "${CAG_ROOT}/tests/fixtures/payload_dll.c")
target_include_directories(payload_dll PRIVATE "${CAG_ROOT}/include")
set_target_properties(payload_dll PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" PREFIX "" OUTPUT_NAME "payload")

add_executable(payload_exe "${CAG_ROOT}/tests/fixtures/payload_exe.c")
target_include_directories(payload_exe PRIVATE "${CAG_ROOT}/include")
set_target_properties(payload_exe PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_exe")

add_executable(payload_app "${CAG_ROOT}/tests/fixtures/payload_app.c")
set_target_properties(payload_app PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_app")

add_executable(payload_integrity "${CAG_ROOT}/tests/fixtures/payload_integrity.c")
target_link_libraries(payload_integrity PRIVATE bcrypt)
set_target_properties(payload_integrity PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_integrity")

add_library(payload_dll_native SHARED "${CAG_ROOT}/tests/fixtures/payload_dll_native.c")
set_target_properties(payload_dll_native PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" PREFIX "" OUTPUT_NAME "payload_dll_native")

add_executable(payload_compress "${CAG_ROOT}/tests/fixtures/payload_compress.c")
set_target_properties(payload_compress PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_compress")

add_executable(payload_alias_app "${CAG_ROOT}/tests/fixtures/payload_alias_app.c")
set_target_properties(payload_alias_app PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_alias_app")

add_executable(payload_vdelete "${CAG_ROOT}/tests/fixtures/payload_vdelete.c")
set_target_properties(payload_vdelete PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_vdelete")

add_executable(payload_vwrite "${CAG_ROOT}/tests/fixtures/payload_vwrite.c")
target_link_libraries(payload_vwrite PRIVATE bcrypt)
set_target_properties(payload_vwrite PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_vwrite")

add_executable(payload_vwritereg "${CAG_ROOT}/tests/fixtures/payload_vwritereg.c")
set_target_properties(payload_vwritereg PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_vwritereg")

# Prints GetCommandLineW()/argv and reads a virtual file; packed with
# --cmdline by the acceptance run.
add_executable(payload_cmdline "${CAG_ROOT}/tests/fixtures/payload_cmdline.c")
target_link_libraries(payload_cmdline PRIVATE shell32)
set_target_properties(payload_cmdline PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_cmdline")

# Reads a small embedded file and a 300 MiB embedded entry (including offsets
# past 256 MiB), then reports its own commit charge. Packed by test_bigimage,
# which builds a >256 MiB sparse fixture and runs it.
add_executable(payload_bigfile "${CAG_ROOT}/tests/fixtures/payload_bigfile.c")
target_link_libraries(payload_bigfile PRIVATE psapi)
set_target_properties(payload_bigfile PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_bigfile")

# The identity probe for the run-as-virtual-exe mode: prints PID/parent PID,
# GetModuleFileNameW(NULL), the PEB image base, GetCommandLineW, argv, the
# module list it sees (Toolhelp32 + EnumProcessModules), a virtual file and a
# seeded registry value, and writes both back when write virtualization is on.
add_executable(payload_vproc "${CAG_ROOT}/tests/fixtures/payload_vproc.c")
target_link_libraries(payload_vproc PRIVATE psapi)
set_target_properties(payload_vproc PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_vproc")

# The child-sharing probe: --probe prints the four signals a child-sharing
# decision has to get right (file, registry, module, command line) plus the
# kernel image path; --spawn and --chain drive a child of the packed app.
add_executable(payload_share "${CAG_ROOT}/tests/fixtures/payload_share.c")
target_link_libraries(payload_share PRIVATE ntdll)
set_target_properties(payload_share PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_share")

# payload_splash.c is deliberately absent: no test references it.

# ---------------------------------------------------------------------------
# managed (.NET Framework) CLR fixtures
# ---------------------------------------------------------------------------
set(CAG_CSC_EXE "")
if(DEFINED ENV{SystemRoot})
  set(CAG_WINDIR "$ENV{SystemRoot}")
else()
  set(CAG_WINDIR "C:/Windows")
endif()
foreach(_csc
    "${CAG_WINDIR}/Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    "${CAG_WINDIR}/Microsoft.NET/Framework/v4.0.30319/csc.exe")
  if(EXISTS "${_csc}")
    set(CAG_CSC_EXE "${_csc}")
    break()
  endif()
endforeach()

if(NOT CAG_CSC_EXE)
  message(FATAL_ERROR
    "csc.exe (the .NET Framework C# compiler) was not found under "
    "${CAG_WINDIR}/Microsoft.NET/Framework64/v4.0.30319 or "
    "${CAG_WINDIR}/Microsoft.NET/Framework/v4.0.30319. "
    "test_clr / test_integration need clr_bootstrap.dll and the managed payloads.")
endif()
file(TO_CMAKE_PATH "${CAG_CSC_EXE}" CAG_CSC_EXE)
message(STATUS "Managed CLR fixtures: using ${CAG_CSC_EXE}")

set(CAG_MANAGED_OUT "${CAG_BIN_DIR}/$<CONFIG>")
set(CAG_MANAGED_SRC "${CAG_ROOT}/tests/fixtures")

# csc.exe (pre-Roslyn) keeps only the last segment of a forward-slash path, so
# every source and output path handed to it is converted to native form.
set(CAG_BOOTSTRAP_OUT "${CAG_MANAGED_OUT}/clr_bootstrap.dll")
set(CAG_PAYLOAD_OUT   "${CAG_MANAGED_OUT}/managed_payload.exe")
set(CAG_PAYLOAD7_OUT  "${CAG_MANAGED_OUT}/managed_payload_exit7.exe")
set(CAG_INTEGRATION_OUT "${CAG_MANAGED_OUT}/managed_integration.exe")
file(TO_NATIVE_PATH "${CAG_BOOTSTRAP_OUT}" CAG_BOOTSTRAP_OUT_ARG)
file(TO_NATIVE_PATH "${CAG_PAYLOAD_OUT}" CAG_PAYLOAD_OUT_ARG)
file(TO_NATIVE_PATH "${CAG_PAYLOAD7_OUT}" CAG_PAYLOAD7_OUT_ARG)
file(TO_NATIVE_PATH "${CAG_INTEGRATION_OUT}" CAG_INTEGRATION_OUT_ARG)
file(TO_NATIVE_PATH "${CAG_MANAGED_SRC}/clr_bootstrap.cs" CAG_BOOTSTRAP_CS_ARG)
file(TO_NATIVE_PATH "${CAG_MANAGED_SRC}/managed_payload.cs" CAG_PAYLOAD_CS_ARG)
file(TO_NATIVE_PATH "${CAG_MANAGED_SRC}/managed_payload_exit7.cs" CAG_PAYLOAD7_CS_ARG)
file(TO_NATIVE_PATH "${CAG_MANAGED_SRC}/managed_integration.cs" CAG_INTEGRATION_CS_ARG)

add_custom_command(
  OUTPUT "${CAG_BOOTSTRAP_OUT}"
  COMMAND "${CAG_CSC_EXE}" /nologo /noconfig /optimize+ /target:library /platform:anycpu
          "/out:${CAG_BOOTSTRAP_OUT_ARG}" "${CAG_BOOTSTRAP_CS_ARG}"
  DEPENDS "${CAG_MANAGED_SRC}/clr_bootstrap.cs"
  COMMENT "csc: clr_bootstrap.dll (managed CLR bootstrap)"
  VERBATIM)

add_custom_command(
  OUTPUT "${CAG_PAYLOAD_OUT}"
  COMMAND "${CAG_CSC_EXE}" /nologo /noconfig /optimize+ /target:exe /platform:anycpu
          "/out:${CAG_PAYLOAD_OUT_ARG}" "${CAG_PAYLOAD_CS_ARG}"
  DEPENDS "${CAG_MANAGED_SRC}/managed_payload.cs"
  COMMENT "csc: managed_payload.exe (returns 0, prints MANAGED_PAYLOAD_OK)"
  VERBATIM)

add_custom_command(
  OUTPUT "${CAG_PAYLOAD7_OUT}"
  COMMAND "${CAG_CSC_EXE}" /nologo /noconfig /optimize+ /target:exe /platform:anycpu
          "/out:${CAG_PAYLOAD7_OUT_ARG}" "${CAG_PAYLOAD7_CS_ARG}"
  DEPENDS "${CAG_MANAGED_SRC}/managed_payload_exit7.cs"
  COMMENT "csc: managed_payload_exit7.exe (returns 7)"
  VERBATIM)

add_custom_command(
  OUTPUT "${CAG_INTEGRATION_OUT}"
  COMMAND "${CAG_CSC_EXE}" /nologo /noconfig /optimize+ /target:exe /platform:anycpu
          "/out:${CAG_INTEGRATION_OUT_ARG}" "${CAG_INTEGRATION_CS_ARG}"
  DEPENDS "${CAG_MANAGED_SRC}/managed_integration.cs"
  COMMENT "csc: managed_integration.exe (virtual file + virtual registry)"
  VERBATIM)

add_custom_target(clr_managed_fixtures ALL
  DEPENDS
    "${CAG_BOOTSTRAP_OUT}"
    "${CAG_PAYLOAD_OUT}"
    "${CAG_PAYLOAD7_OUT}"
    "${CAG_INTEGRATION_OUT}")

# ---------------------------------------------------------------------------
# stub-side test executables (the eight core suites + test_inflate,
# which carries the rejection half of the pack-time test_deflate, and
# test_splash, which covers the splash window itself)
# ---------------------------------------------------------------------------
foreach(_test test_loader test_vfs test_reg test_clr test_png test_splash
              test_integration test_integrity test_section test_inflate
              test_vwritereg test_cmdline test_dialogfilter test_cache
              test_virtualexe test_sharedenv test_container_corrupt test_bigimage
              test_livefile)
  add_executable(${_test} "${CAG_ROOT}/tests/${_test}.c")
  target_link_libraries(${_test} PRIVATE cag_stub)
  set_target_properties(${_test} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")
endforeach()

add_dependencies(test_loader payload_exe payload_dll)
add_dependencies(test_vfs payload_dll_native)
add_dependencies(test_clr clr_managed_fixtures)
add_dependencies(test_integration clr_managed_fixtures payload_dll payload_app)
add_dependencies(test_section payload_dll_native)
add_dependencies(test_integrity payload_integrity)
add_dependencies(test_sharedenv payload_share)
target_link_libraries(test_sharedenv PRIVATE ntdll)
target_link_libraries(test_integrity PRIVATE bcrypt)
add_dependencies(test_bigimage payload_bigfile)

# ---------------------------------------------------------------------------
# Per-area test scaffolding. Each file owns one area so concurrent work does not
# contend on this list: TLS callbacks, process identity, integrity checks.
# ---------------------------------------------------------------------------
include("${CAG_ROOT}/cmake/TestsTls.cmake")
include("${CAG_ROOT}/cmake/TestsIdentity.cmake")
include("${CAG_ROOT}/cmake/TestsIntegrity.cmake")
include("${CAG_ROOT}/cmake/TestsEdge.cmake")
include("${CAG_ROOT}/cmake/TestsPipe.cmake")
include("${CAG_ROOT}/cmake/TestsReg.cmake")
# The PNG test encodes its reference image with GDI+, the encoder family
# System.Drawing uses; that is test-side only, the stub itself has no image lib.
target_link_libraries(test_png PRIVATE gdiplus ole32)
# The file-dialog suite enumerates through the shell namespace
# (IShellFolder::EnumObjects), the same path the dialog's list view uses.
target_link_libraries(test_dialogfilter PRIVATE shell32 ole32)

# ---------------------------------------------------------------------------
# verification gates
# ---------------------------------------------------------------------------
# dumpbin ships with the MSVC toolset; locate it without requiring a developer
# prompt. If it cannot be found the gate reports that instead of silently
# passing.
set(CAG_DUMPBIN "")
if(DEFINED ENV{VCToolsInstallDir})
  file(TO_CMAKE_PATH "$ENV{VCToolsInstallDir}" _vctools)
  file(GLOB _dumpbins "${_vctools}/bin/Hostx64/x64/dumpbin.exe"
                      "${_vctools}/bin/Hostx86/x86/dumpbin.exe")
  list(GET _dumpbins 0 CAG_DUMPBIN)
endif()
if(NOT CAG_DUMPBIN)
  file(GLOB _dumpbins
    "C:/Program Files/Microsoft Visual Studio/2022/*/VC/Tools/MSVC/*/bin/Hostx64/x64/dumpbin.exe"
    "C:/Program Files (x86)/Microsoft Visual Studio/2022/*/VC/Tools/MSVC/*/bin/Hostx64/x64/dumpbin.exe")
  if(_dumpbins)
    list(GET _dumpbins 0 CAG_DUMPBIN)
  endif()
endif()
if(CAG_DUMPBIN)
  message(STATUS "Split gate: using ${CAG_DUMPBIN}")
  add_custom_target(verify_split
    COMMAND "${CMAKE_COMMAND}"
            "-DDUMPBIN=${CAG_DUMPBIN}"
            "-DCAG_STUB_LIB=$<TARGET_FILE:cag_stub>"
            "-DCAGENT_EXE=$<TARGET_FILE:cagent>"
            -P "${CAG_ROOT}/cmake/VerifySplit.cmake"
    DEPENDS cag_stub cagent
    COMMENT "verify_split: no pack-time symbols in cag_stub.lib, no extra imports in cagent.exe"
    VERBATIM)
else()
  message(WARNING "Split gate: dumpbin.exe not found; target verify_split is unavailable")
endif()
