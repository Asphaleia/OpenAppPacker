#ifndef CAG_LDRMOD_H
#define CAG_LDRMOD_H

/*
 * Making a manually mapped payload the process's *main module* in the
 * loader's own view, and the identity filters that go with it.
 *
 * cag_peb_set_identity() (modhooks.c) already gives the payload the PEB image
 * base, image path and command line, and cag_module_register() answers
 * GetModuleHandle / GetModuleFileName. What is still missing -- and what any
 * module-list walk (Toolhelp32, EnumProcessModules, LdrEnumerateLoadedModules)
 * reads -- is the Ldr entry for the process image itself.
 *
 * cag_ldr_adopt_main_module() rewrites the *existing* first LDR_DATA_TABLE_ENTRY
 * (the packed exe's) instead of inserting a second one, and
 * cag_ldr_restore_main_module() puts the original values back, so a process
 * that runs several payloads in a row (every stub suite does) is left exactly
 * as the loader built it.
 *
 * The filters are installed only for a virtual-process child, where the payload
 * is the process image and must stay indistinguishable from a loaded one:
 *   NtQueryVirtualMemory  the payload's range reports MEM_IMAGE with the
 *                         payload's base as AllocationBase
 *   LdrGetDllFullName     the main module reports the virtual path
 */

#include "cag.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Rewrites the loader's first module entry so it describes the payload.
 * payload_entry is the mapped entry point (payload_base + AddressOfEntryPoint).
 * Returns CAG_ERR_NOT_FOUND when the loader list does not carry the entry.
 */
cag_result cag_ldr_adopt_main_module(HMODULE payload_base, size_t payload_size,
                                     void *payload_entry, const wchar_t *virtual_path);

/* Puts back the DllBase / SizeOfImage / EntryPoint / names adopted above. */
void cag_ldr_restore_main_module(void);

/*
 * Installs the two identity filters for the given payload. They answer only
 * while the identity is active (they are removed by the uninstall below), so
 * the default path never sees a different answer than it does today.
 */
cag_result cag_ldr_identity_filters_install(HMODULE payload_base, size_t payload_size,
                                            const wchar_t *virtual_path);
void cag_ldr_identity_filters_uninstall(void);

#ifdef __cplusplus
}
#endif

#endif /* CAG_LDRMOD_H */
