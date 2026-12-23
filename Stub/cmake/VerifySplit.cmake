# Mechanical proof that the Stub/Packer split held.
#
#   1. cag_stub.lib must define no pack-time symbol. If the container builder,
#      the deflater or the resource rewriter ever gets linked into the stub,
#      this fails.
#   2. cagent.exe's import directory must contain exactly the five DLLs the
#      stub has always imported. The "mscoree.dll" string in clr_host.c is a
#      LoadLibraryW literal, not an import; a VCRUNTIME/UCRT/mscoree import
#      would mean the /MT or dynamic-CLR property was lost.
#
# Invoked by the verify_split target. Paths arrive as -D arguments.

if(NOT DEFINED DUMPBIN OR NOT DEFINED CAG_STUB_LIB OR NOT DEFINED CAGENT_EXE)
  message(FATAL_ERROR "verify_split: DUMPBIN, CAG_STUB_LIB and CAGENT_EXE are required")
endif()

# ---------------------------------------------------------------- symbols ---
execute_process(
  COMMAND "${DUMPBIN}" /nologo /symbols "${CAG_STUB_LIB}"
  OUTPUT_VARIABLE syms
  ERROR_VARIABLE syms_err
  RESULT_VARIABLE syms_rc)
if(NOT syms_rc EQUAL 0)
  message(FATAL_ERROR "verify_split: dumpbin /symbols failed (${syms_rc}): ${syms_err}")
endif()

set(forbidden
  "cag_container_build"     # builder entry point and cag_container_builder_*
  "cag_deflate_zlib"        # encoder, pack-time only
  "cag_res_patch"           # PE resource rewriting, pack-time only
  "cag_res_options_active")
foreach(sym ${forbidden})
  string(FIND "${syms}" "${sym}" at)
  if(NOT at EQUAL -1)
    message(FATAL_ERROR
      "verify_split: pack-time symbol '${sym}' is defined in cag_stub.lib -- the split broke")
  endif()
endforeach()
message(STATUS "verify_split: cag_stub.lib defines no pack-time symbol")

# ---------------------------------------------------------------- imports ---
execute_process(
  COMMAND "${DUMPBIN}" /nologo /imports "${CAGENT_EXE}"
  OUTPUT_VARIABLE imps
  ERROR_VARIABLE imps_err
  RESULT_VARIABLE imps_rc)
if(NOT imps_rc EQUAL 0)
  message(FATAL_ERROR "verify_split: dumpbin /imports failed (${imps_rc}): ${imps_err}")
endif()

string(REGEX MATCHALL "[A-Za-z0-9_.-]+\\.dll" dlls "${imps}")
list(REMOVE_DUPLICATES dlls)
set(allowed ADVAPI32.DLL GDI32.DLL KERNEL32.DLL USER32.DLL NTDLL.DLL)
set(unexpected "")
foreach(dll ${dlls})
  string(TOUPPER "${dll}" upper)
  list(FIND allowed "${upper}" idx)
  if(idx EQUAL -1)
    list(APPEND unexpected "${dll}")
  endif()
endforeach()
if(unexpected)
  message(FATAL_ERROR
    "verify_split: cagent.exe imports unexpected DLL(s): ${unexpected}. "
    "Allowed: ${allowed}")
endif()
message(STATUS "verify_split: cagent.exe imports exactly ${dlls}")
