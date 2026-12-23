#ifndef CAG_ENGINE_H
#define CAG_ENGINE_H

#include "cag.h"
#include "vfs.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The engine installs the in-process interception layer (ntdll file APIs via
 * MinHook) so the store is visible to the host process through ordinary
 * Win32/NT calls.
 *
 * dll_loader is invoked for LoadLibraryW/ExW of a path that lives in the
 * store; the implementation (loader module) maps the DLL from memory and
 * returns an HMODULE. May be NULL (virtual DLL loads then fail cleanly).
 */
typedef HMODULE (*cag_virtual_dll_loader_fn)(void *user, const wchar_t *virtual_path);

cag_result cag_engine_install(cag_vfs *vfs,
                              cag_virtual_dll_loader_fn dll_loader, void *user);
void cag_engine_uninstall(void);
cag_vfs *cag_engine_vfs(void);

#ifdef __cplusplus
}
#endif

#endif /* CAG_ENGINE_H */
