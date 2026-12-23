# Integrity coverage: a virtual process passing validation checks made against it.
#
# Owned by the integrity agent. Add payload fixtures and the test executable here
# so concurrent work never has to edit the main CMakeLists.txt.
#
# Pattern (copy from the main file):
#   add_executable(payload_integrity_ext "${CAG_ROOT}/tests/fixtures/payload_integrity_ext.c")
#   target_link_libraries(payload_integrity_ext PRIVATE bcrypt)
#   set_target_properties(payload_integrity_ext PROPERTIES
#     RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_integrity_ext")
#
#   add_executable(test_integrity_ext "${CAG_ROOT}/tests/test_integrity_ext.c")
#   target_link_libraries(test_integrity_ext PRIVATE cag_stub bcrypt)
#   set_target_properties(test_integrity_ext PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")
#   add_dependencies(test_integrity_ext payload_integrity_ext)

# (targets added by the integrity agent)

# test_integrity_ext proves the file/mapping/section/signature surface of a
# virtual process under all three launch modes (inline, bit 4, bit 5):
#   payload_integrity_ext  the fixture that checks its own image and an
#                          embedded data file from inside the packed process
#   test_integrity_ext     packs it three ways, runs it, compares every answer
#                          with the same questions asked of a real file on disk

add_executable(payload_integrity_ext "${CAG_ROOT}/tests/fixtures/payload_integrity_ext.c")
target_link_libraries(payload_integrity_ext PRIVATE bcrypt)
set_target_properties(payload_integrity_ext PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_integrity_ext")

add_executable(test_integrity_ext "${CAG_ROOT}/tests/test_integrity_ext.c")
target_link_libraries(test_integrity_ext PRIVATE cag_stub bcrypt)
set_target_properties(test_integrity_ext PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")
add_dependencies(test_integrity_ext payload_integrity_ext)
