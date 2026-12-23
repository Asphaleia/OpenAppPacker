# Edge-case coverage: allocation failure, leaks, integer safety, hostile paths,
# ntdll status propagation, concurrency and teardown.
#
# Owned by the edge-case agent. Add the two test executables here so concurrent
# work never has to edit the main CMakeLists.txt. To pick the suite up, add ONE
# line to CMakeLists.txt beside the other per-area includes:
#
#   include("${CAG_ROOT}/cmake/TestsEdge.cmake")
#
# test_edge       deterministic: allocation sweeps, 10k-cycle leak loops,
#                 integer limits, path forms, the status-propagation table.
# test_edge_conc  race-shaped: concurrent open/read/close, delete during read,
#                 enumeration during delete, registry under two threads, and
#                 the teardown matrix. Every phase is bounded by its own
#                 watchdog, so a deadlock fails instead of hanging the run.

add_executable(test_edge "${CAG_ROOT}/tests/test_edge.c")
target_include_directories(test_edge PRIVATE "${CAG_ROOT}/tests")
target_link_libraries(test_edge PRIVATE cag_stub psapi)
set_target_properties(test_edge PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")

add_executable(test_edge_conc "${CAG_ROOT}/tests/test_edge_conc.c")
target_include_directories(test_edge_conc PRIVATE "${CAG_ROOT}/tests")
target_link_libraries(test_edge_conc PRIVATE cag_stub psapi)
set_target_properties(test_edge_conc PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")
