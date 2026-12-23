#ifndef CAG_CLOSE_HUB_H
#define CAG_CLOSE_HUB_H

/*
 * Shared NtClose dispatch.
 *
 * MinHook can only place one detour on a given target, but more than one
 * subsystem (virtual file system, virtual registry, ...) needs to observe
 * NtClose to release the event-handle tokens it handed to the application.
 * This hub owns the single NtClose detour and fans it out to registered
 * handlers.
 *
 * Handler contract: return TRUE when the handle belonged to the subsystem and
 * has been dealt with (the handler is responsible for closing the underlying
 * kernel handle with cag_close_hub_close_original()); return FALSE to let the
 * next handler - or the real NtClose - see the handle.
 *
 * The detour is installed lazily on the first registration and removed again
 * when the last handler unregisters, so each subsystem stays usable on its
 * own (test_vfs / test_reg install and uninstall independently).
 */

#include <windows.h>
#include <winternl.h>

#include "cagent/cag.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef BOOL (*cag_close_handler_fn)(void *user, HANDLE handle);

/* Idempotent for an identical (fn, user) pair. */
cag_result cag_close_hub_register(cag_close_handler_fn fn, void *user);
void       cag_close_hub_unregister(cag_close_handler_fn fn, void *user);

/* TRUE while the single NtClose detour is placed. */
BOOL cag_close_hub_installed(void);

/*
 * Calls the real NtClose, never the detour. Safe to call at any time (also
 * after the detour has been removed); the ntdll entry point is resolved once
 * and cached. Falls back to CloseHandle() if ntdll cannot be resolved.
 */
NTSTATUS cag_close_hub_close_original(HANDLE handle);

/* Drop every handler and remove the detour. Diagnostics / teardown only. */
void cag_close_hub_uninstall(void);

#ifdef __cplusplus
}
#endif

#endif /* CAG_CLOSE_HUB_H */
