#ifndef CAG_LOADER_H
#define CAG_LOADER_H

#include "cag.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * In-memory PE execution.
 *
 * EXEs are manual-mapped into the *current* process and executed on a dedicated
 * thread; no process is created, nothing is hollowed, no code is injected into
 * another process and no remote thread is used. The payload's CRT ExitProcess
 * is detoured for the duration of the run, so the exit ends only the payload
 * thread and its exit code becomes the return value of cag_exe_run(). The host
 * process survives.
 *
 * DLLs are mapped with the bundled MemoryModule, so they are never written to
 * disk.
 *
 * Every mapped module is registered {base, size, virtual_path} so that the
 * module-identity hooks below can answer the Windows loader APIs for it.
 *
 * Lifetime rules:
 *   - one manually mapped EXE at a time (it owns the PEB image identity);
 *   - cag_exe_run() executes the entry point once per mapped image;
 *   - call cag_loader_install_hooks() once at start-up before loading modules
 *     if payloads must see their virtual path through the loader APIs.
 */

/* Manually mapped EXE (no process hollowing; mapped into this process). */
typedef struct cag_exe cag_exe;

/*
 * Map an EXE image that already lives in a memory buffer. virtual_path is the
 * path the payload will report (GetModuleFileName, GetCommandLine,
 * PEB->ProcessParameters) and is never touched on disk.
 */
cag_result cag_exe_load(const void *image, size_t size,
                        const wchar_t *virtual_path, cag_exe **out);

/*
 * Run the mapped entry point on a dedicated thread and wait for it. Returns the
 * payload exit code (its CRT's ExitProcess value or the entry point return
 * value), or -1 if the image could not be executed.
 */
int  cag_exe_run(cag_exe *exe);

/* Restore the PEB identity, unregister the module and release the image. */
void cag_exe_free(cag_exe *exe);
HMODULE cag_exe_module_base(cag_exe *exe);
size_t  cag_exe_module_size(cag_exe *exe);
/* Raw mapped entry point (payload base + AddressOfEntryPoint, else NULL). */
void   *cag_exe_entry(cag_exe *exe);

/* DLL mapped from memory (MemoryModule). */
cag_result cag_dll_load(const void *image, size_t size,
                        const wchar_t *virtual_path, HMODULE *out);
void *cag_dll_get_proc(HMODULE module, const char *name);
void  cag_dll_free(HMODULE module);

/*
 * Module-identity hooks: GetModuleHandleA/W, GetModuleHandleExA/W
 * (including GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS), GetModuleFileNameA/W.
 * Manual modules must first be registered.
 *
 * Install once at start-up; uninstall removes only the hooks installed here and
 * leaves the MinHook instance alive if other components still use it.
 */
cag_result cag_loader_install_hooks(void);
void cag_loader_uninstall_hooks(void);

/*
 * Register/unregister a manually mapped module. Names are matched
 * case-insensitively; a name without a path matches the module's file name and
 * ".dll" may be omitted, mirroring the real loader.
 */
cag_result cag_module_register(HMODULE base, size_t size, const wchar_t *virtual_path);
void cag_module_unregister(HMODULE base);

#ifdef __cplusplus
}
#endif

#endif /* CAG_LOADER_H */
