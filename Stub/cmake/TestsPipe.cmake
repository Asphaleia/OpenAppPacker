# Pipe coverage: CreatePipe, CreateNamedPipe and CreateFile on a pipe path
# inside a packed payload.
#
# Owned by the named-pipe agent. To pick the suite up, add ONE line to
# CMakeLists.txt beside the other per-area includes:
#
#   include("${CAG_ROOT}/cmake/TestsPipe.cmake")
#
# payload_pipe  the fixture that exercises the pipe surface from inside the
#               virtual process and, under bit 5, spawns the container's own
#               child image with its stdout redirected into a pipe it owns.
# test_pipe     packs it three ways (header flags 0, bit 4, bit 5), runs each
#               and compares every PASS marker against the unpacked control;
#               it also runs the whole pipe surface in-process with the
#               detours installed, against a real store.

add_executable(payload_pipe "${CAG_ROOT}/tests/fixtures/payload_pipe.c")
set_target_properties(payload_pipe PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_pipe")

add_executable(test_pipe "${CAG_ROOT}/tests/test_pipe.c")
target_link_libraries(test_pipe PRIVATE cag_stub)
set_target_properties(test_pipe PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")
add_dependencies(test_pipe payload_pipe)
