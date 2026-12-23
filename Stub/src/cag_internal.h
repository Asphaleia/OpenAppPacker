#ifndef CAG_INTERNAL_H
#define CAG_INTERNAL_H

/*
 * Private interfaces shared between the loader translation units. Not part of
 * the public CAgent API (see include/cagent/loader.h and tlsmap.h).
 */

#include <windows.h>

#include "cagent/cag.h"
#include "cagent/loader.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- MinHook lifetime (modhooks.c) ------------------------------------- */

/*
 * Reference-counted MinHook init/uninit: the module-identity hooks and the
 * ExitProcess hooks are installed independently but share one MinHook instance.
 */
cag_result cag_mh_acquire(void);
void       cag_mh_release(void);

/*
 * In-flight detour epoch (modhooks.c). A detour brackets its body with
 * enter/leave; a teardown calls cag_detours_quiesce() before it lets MinHook
 * free a trampoline, so a thread that is inside the detour cannot jump into
 * freed memory. quiesce() returns 1 when drained, 0 when the bound expired --
 * in which case the caller must not free anything.
 */
void cag_detour_enter(void);
void cag_detour_leave(void);
int  cag_detours_quiesce(DWORD timeout_ms);
LONG cag_detour_inflight_count(void);
int  cag_detours_quiesced(void);
void cag_mh_set_quiesce_ms(unsigned long ms);
int  cag_mh_uninit_skipped(void);
int  cag_loader_hooks_active(void);

/* Return the export of a manual module, or NULL when the module is not ours.
 * Never falls back to the real GetProcAddress, so it is safe to call from a
 * GetProcAddress detour. */
void *cag_dll_get_proc_internal(HMODULE module, const char *name);

/* ---- PEB identity fixups (modhooks.c) ---------------------------------- */

/*
 * Point the PEB at the mapped image: ImageBaseAddress, ProcessParameters->
 * ImagePathName and ProcessParameters->CommandLine, so GetModuleFileNameW(NULL),
 * GetModuleHandleW(NULL) and GetCommandLineW() report the virtual path from
 * inside the payload. Only one identity may be active at a time; the previous
 * values are restored by cag_peb_restore_identity().
 */
cag_result cag_peb_set_identity(HMODULE image_base, const wchar_t *virtual_path);
void       cag_peb_restore_identity(void);
int        cag_peb_identity_active(void);

/*
 * The command line the process reports right now: the container override when
 * one is active, else the mapped EXE's identity text (virtual path + the packed
 * exe's own arguments), else the real one. cag_exe_run() uses it for argv.
 */
const wchar_t *cag_peb_reported_command_line(void);

/*
 * Replace the command line the process reports -- PEB->ProcessParameters->
 * CommandLine and the GetCommandLineA/W detours -- with `command_line`.
 *
 * Independent of cag_peb_set_identity(): it may be called with or without an
 * identity active, because a managed payload runs with the packed exe's image
 * identity and still gets the overridden command line. The original is restored
 * by cag_peb_clear_command_line() (or, when an identity is active, by
 * cag_peb_restore_identity(), which clears the override first).
 */
cag_result cag_peb_set_command_line(const wchar_t *command_line);
void       cag_peb_clear_command_line(void);

/* ---- ExitProcess interception (modhooks.c) ----------------------------- */

/* Install the ExitProcess / RtlExitUserProcess detours (idempotent). */
cag_result cag_exit_hooks_install(void);

/*
 * Arm the detours for one thread: while armed, ExitProcess called on that
 * thread terminates only the thread (NtTerminateThread) and never the process.
 */
void cag_exit_hooks_arm(DWORD thread_id);
void cag_exit_hooks_disarm(void);

#ifdef __cplusplus
}
#endif

#endif /* CAG_INTERNAL_H */
