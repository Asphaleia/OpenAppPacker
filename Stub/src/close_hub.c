/*
 * close_hub.c -- the single NtClose detour shared by every CAgent subsystem.
 *
 * MinHook refuses a second hook on the same target, so the VFS and the virtual
 * registry cannot each detour NtClose. Both register a handler here instead;
 * the hub installs one detour lazily when the first handler arrives and
 * removes it when the last one leaves.
 */

#include <windows.h>
#include <stdlib.h>

#include "cagent/close_hub.h"
#include "MinHook.h"
#include "cag_internal.h"

#define CAG_CLOSE_MAX_HANDLERS 8

typedef struct cag_close_slot {
    cag_close_handler_fn fn;
    void *user;
} cag_close_slot;

static INIT_ONCE       g_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_lock;
static cag_close_slot  g_handlers[CAG_CLOSE_MAX_HANDLERS];
static unsigned        g_count;
static BOOL            g_installed;
static void           *g_real;        /* ntdll!NtClose entry, cached forever */
static void           *g_trampoline;  /* MinHook trampoline while installed */

static BOOL CALLBACK close_hub_init(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_lock);
    return TRUE;
}

static void *resolve_real_ntclose(void)
{
    HMODULE ntdll;
    void *proc;

    if (g_real)
        return g_real;
    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
        ntdll = LoadLibraryW(L"ntdll.dll");
    if (!ntdll)
        return NULL;
    proc = (void *)GetProcAddress(ntdll, "NtClose");
    if (proc)
        g_real = proc;
    return proc;
}

NTSTATUS cag_close_hub_close_original(HANDLE handle)
{
    typedef NTSTATUS(NTAPI * pfn_ntclose)(HANDLE);
    pfn_ntclose fn;

    /* While the detour is live the only way past it is the trampoline; once it
     * has been removed the raw ntdll entry is the original again (and the
     * trampoline has been freed). Both words are sampled once: a teardown
     * between them would otherwise pair "installed" with a cleared pointer. */
    {
        void *trampoline = g_trampoline;
        BOOL installed = g_installed;

        fn = (pfn_ntclose)((installed && trampoline) ? trampoline : resolve_real_ntclose());
    }
    if (fn)
        return fn(handle);
    return CloseHandle(handle) ? (NTSTATUS)0 : (NTSTATUS)0xC0000008L;
}

static NTSTATUS NTAPI hub_detour(HANDLE handle)
{
    cag_close_slot snapshot[CAG_CLOSE_MAX_HANDLERS];
    unsigned count, i;
    void *trampoline;
    typedef NTSTATUS(NTAPI * pfn_ntclose)(HANDLE);

    /*
     * The trampoline is sampled together with the handler list. A teardown
     * that runs while this call is in flight clears g_trampoline and restores
     * the prologue; the raw entry point is the original again at that point,
     * so it is the correct fallback. Calling through the global directly
     * dereferences NULL (or a trampoline MinHook already freed) and takes the
     * process down - which is what an uninstall racing a worker thread does.
     */
    EnterCriticalSection(&g_lock);
    count = g_count;
    for (i = 0; i < count; i++)
        snapshot[i] = g_handlers[i];
    trampoline = g_trampoline;
    LeaveCriticalSection(&g_lock);

    for (i = 0; i < count; i++) {
        if (snapshot[i].fn && snapshot[i].fn(snapshot[i].user, handle))
            return (NTSTATUS)0;
    }

    {
        pfn_ntclose fn = (pfn_ntclose)(trampoline ? trampoline : resolve_real_ntclose());

        if (fn)
            return fn(handle);
    }
    return (NTSTATUS)0xC0000008L; /* STATUS_INVALID_HANDLE */
}

static BOOL install_detour(void)
{
    void *target;

    if (g_installed)
        return TRUE;

    target = resolve_real_ntclose();
    if (!target)
        return FALSE;

    if (cag_mh_acquire() != CAG_OK)
        return FALSE;

    if (MH_CreateHook(target, (LPVOID)hub_detour, &g_trampoline) != MH_OK) {
        g_trampoline = NULL;
        cag_mh_release();
        cag_log("close_hub: MH_CreateHook(NtClose) failed");
        return FALSE;
    }

    if (MH_EnableHook(target) != MH_OK) {
        MH_RemoveHook(target);
        g_trampoline = NULL;
        cag_mh_release();
        cag_log("close_hub: MH_EnableHook(NtClose) failed");
        return FALSE;
    }

    g_installed = TRUE;
    return TRUE;
}

static void remove_detour(void)
{
    if (!g_installed)
        return;
    g_installed = FALSE;
    MH_DisableHook(g_real); /* no new caller can enter the detour from here */
    g_trampoline = NULL;    /* an in-flight caller now takes the raw entry */
    MH_RemoveHook(g_real);
    cag_mh_release();
}

cag_result cag_close_hub_register(cag_close_handler_fn fn, void *user)
{
    unsigned i;

    if (!fn)
        return CAG_ERR_INVALID_ARG;

    InitOnceExecuteOnce(&g_once, close_hub_init, NULL, NULL);
    EnterCriticalSection(&g_lock);

    for (i = 0; i < g_count; i++) {
        if (g_handlers[i].fn == fn && g_handlers[i].user == user) {
            LeaveCriticalSection(&g_lock);
            return CAG_OK;
        }
    }
    if (g_count >= CAG_CLOSE_MAX_HANDLERS) {
        LeaveCriticalSection(&g_lock);
        cag_log("close_hub: handler table full (%d)", CAG_CLOSE_MAX_HANDLERS);
        return CAG_ERR_OUT_OF_MEMORY;
    }

    g_handlers[g_count].fn = fn;
    g_handlers[g_count].user = user;
    g_count++;

    if (!install_detour()) {
        g_count--;
        LeaveCriticalSection(&g_lock);
        return CAG_ERR_HOOK;
    }

    LeaveCriticalSection(&g_lock);
    return CAG_OK;
}

void cag_close_hub_unregister(cag_close_handler_fn fn, void *user)
{
    unsigned i;

    if (!fn)
        return;
    InitOnceExecuteOnce(&g_once, close_hub_init, NULL, NULL);

    EnterCriticalSection(&g_lock);
    for (i = 0; i < g_count; i++) {
        if (g_handlers[i].fn == fn && g_handlers[i].user == user) {
            if (i + 1 < g_count)
                memmove(&g_handlers[i], &g_handlers[i + 1],
                        (g_count - i - 1) * sizeof(g_handlers[0]));
            g_count--;
            break;
        }
    }
    if (g_count == 0)
        remove_detour();
    LeaveCriticalSection(&g_lock);
}

BOOL cag_close_hub_installed(void)
{
    return g_installed;
}

void cag_close_hub_uninstall(void)
{
    InitOnceExecuteOnce(&g_once, close_hub_init, NULL, NULL);
    EnterCriticalSection(&g_lock);
    g_count = 0;
    remove_detour();
    LeaveCriticalSection(&g_lock);
}
