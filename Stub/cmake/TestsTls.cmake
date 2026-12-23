# TLS coverage: payload TLS callbacks and thread-local storage under the stub.
#
# Owned by the TLS agent. Add payload fixtures and the test executable here so
# concurrent work never has to edit the main CMakeLists.txt.
#
# Pattern (copy from the main file):
#   add_executable(payload_tls "${CAG_ROOT}/tests/fixtures/payload_tls.c")
#   set_target_properties(payload_tls PROPERTIES
#     RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_tls")
#
#   add_executable(test_tls "${CAG_ROOT}/tests/test_tls.c")
#   target_link_libraries(test_tls PRIVATE cag_stub)
#   set_target_properties(test_tls PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")
#   add_dependencies(test_tls payload_tls)

# The fixture carries a real IMAGE_TLS_DIRECTORY: two .CRT$XLB callbacks and a
# __declspec(thread) initializer. test_tls re-parses the built PE before it
# asserts anything, so a toolchain that stopped emitting the directory fails
# the suite instead of passing vacuously.
add_executable(payload_tls "${CAG_ROOT}/tests/fixtures/payload_tls.c")
set_target_properties(payload_tls PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_tls")

add_executable(test_tls "${CAG_ROOT}/tests/test_tls.c")
target_link_libraries(test_tls PRIVATE cag_stub)
set_target_properties(test_tls PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")
add_dependencies(test_tls payload_tls)
