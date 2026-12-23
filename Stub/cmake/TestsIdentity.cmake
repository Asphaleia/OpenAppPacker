# Identity coverage: what a virtual process observes about itself.
#
# Owned by the identity agent. Add payload fixtures and the test executable here
# so concurrent work never has to edit the main CMakeLists.txt.
#
# payload_identity prints a machine-readable report of every identity route a
# real application uses on itself (module paths, PEB/Ldr, PSAPI, Toolhelp,
# NtQueryVirtualMemory, the kernel image path, file attributes, a byte-exact
# self-read and the version resource). payload_identity.rc gives it a version
# resource so that read is a positive check rather than "absent on both sides".

add_executable(payload_identity
  "${CAG_ROOT}/tests/fixtures/payload_identity.c"
  "${CAG_ROOT}/tests/fixtures/payload_identity.rc")
target_link_libraries(payload_identity PRIVATE psapi bcrypt version ntdll)
set_target_properties(payload_identity PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}" OUTPUT_NAME "payload_identity")

add_executable(test_identity "${CAG_ROOT}/tests/test_identity.c")
target_link_libraries(test_identity PRIVATE cag_stub psapi bcrypt version)
set_target_properties(test_identity PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CAG_BIN_DIR}")
add_dependencies(test_identity payload_identity)
