# Registry coverage: change notification and hive-root virtualisation.
#
# Owned by the registry/notification agent. To pick the suite up, add ONE line
# to CMakeLists.txt beside the other per-area includes:
#
#   include("${CAG_ROOT}/cmake/TestsReg.cmake")
#
# test_reg_notify  RegNotifyChangeKeyValue over the virtual store: the
#                  synchronous form blocks until a virtual write and the
#                  ordering is asserted (a thread is waiting, the write fires
#                  it); the asynchronous form returns immediately, signals the
#                  caller's event once, and is unarmed afterwards; bWatchSubtree
#                  reaches a child but not a sibling; NAME and LAST_SET are
#                  honoured separately; asynchronous without an event is
#                  ERROR_INVALID_PARAMETER; a watch on a key with no store
#                  presence is served by the real registry. It also writes a
#                  value on HKLM itself and a key below HKLM\Software, proves
#                  the real hive never saw either, and measures handle counts
#                  across 1,000 arm/fire cycles and 1,000 hive-root writes.
#                  Every blocking step is bounded, so a hang fails the suite.

add_executable(test_reg_notify "${CAG_ROOT}/tests/test_reg_notify.c")
target_link_libraries(test_reg_notify PRIVATE cag_stub)
set_target_properties(test_reg_notify PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")
