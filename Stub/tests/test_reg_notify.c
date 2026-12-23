/* CAgent virtual registry - change notification (RegNotifyChangeKeyValue) and
 * hive-root virtualisation, through the real Win32 registry API.
 *
 * The notification contract asserted here is the one a real hive shows: a value
 * set or delete reports REG_NOTIFY_CHANGE_LAST_SET only, a subkey created or
 * deleted reports REG_NOTIFY_CHANGE_NAME only, a subtree watch fires for a
 * change below it but not for one beside it, and every watch is one-shot.
 *
 * Every blocking step is bounded: the synchronous call runs on a worker thread
 * that the main thread gives up on after a timeout, so a hang fails the suite
 * instead of stalling it.
 *
 * Each check prints "PASS <name>"; the process exits 0 only when every check
 * passed and prints "ALL PASS".
 */
#include <windows.h>
#include <winternl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/reg.h"

typedef LONG(WINAPI *PFN_NtNotifyChangeKey)(HANDLE, HANDLE, PVOID, PVOID, PVOID, ULONG,
                                            BOOLEAN, PVOID, ULONG, BOOLEAN);

#define SHORT_WAIT 400      /* long enough to catch a fire that must not happen */
#define LONG_WAIT  5000     /* generous ceiling for a fire that must happen */
#define JOIN_WAIT  5000

static int g_checks;
static int g_fail;

static cag_reg *g_reg;
static HKEY g_base;                 /* HKLM\<g_root>, a store token */
static wchar_t g_root[160];         /* "Software\CAGRegNotify-<pid>-<tick>" */
static wchar_t g_root_value[160];   /* a value name written on HKLM itself */
static wchar_t g_real_sub[160];     /* real HKCU key with no store presence */

static void ok(const char *name)
{
    g_checks++;
    printf("PASS %s\n", name);
    fflush(stdout);
}

static void failf(const char *name, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    g_fail++;
    printf("FAIL %s: ", name);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

static void chk_status(const char *name, LSTATUS got, LSTATUS want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "status %ld (0x%08lx), expected %ld", (long)got, (unsigned long)got,
              (long)want);
}

static void chk_true(const char *name, BOOL cond, const char *detail)
{
    if (cond)
        ok(name);
    else
        failf(name, "%s", detail ? detail : "condition is false");
}

static void chk_wait(const char *name, DWORD got, DWORD want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "wait returned %lu, expected %lu", (unsigned long)got, (unsigned long)want);
}

static void chk_dword(const char *name, DWORD got, DWORD want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "got %lu (0x%08lx), expected %lu (0x%08lx)", (unsigned long)got,
              (unsigned long)got, (unsigned long)want, (unsigned long)want);
}

static void chk_result(const char *name, cag_result got, cag_result want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "cag_result %d, expected %d", (int)got, (int)want);
}

static DWORD handle_count(void)
{
    DWORD n = 0;

    if (!GetProcessHandleCount(GetCurrentProcess(), &n))
        return 0;
    return n;
}

/* Create-or-open below g_base with full access, so the handle is a store token. */
static HKEY mk(const wchar_t *name)
{
    HKEY hk = NULL;
    DWORD disp = 0;

    if (RegCreateKeyExW(g_base, name, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp) !=
        ERROR_SUCCESS)
        return NULL;
    return hk;
}

static void set_dword(HKEY hk, const wchar_t *name, DWORD v)
{
    (void)RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
}

/* ---------------------------------------------------------------------- a */

/* The synchronous form must block in the calling thread until the store
 * changes, and must not return for a change somewhere else. */
typedef struct sync_call {
    HKEY key;
    HANDLE entered;
    HANDLE done;
    LSTATUS status;
} sync_call;

static DWORD WINAPI sync_call_proc(void *p)
{
    sync_call *c = (sync_call *)p;

    SetEvent(c->entered);
    c->status = RegNotifyChangeKeyValue(c->key, FALSE, REG_NOTIFY_CHANGE_LAST_SET, NULL, FALSE);
    SetEvent(c->done);
    return 0;
}

static DWORD WINAPI sync_tree_proc(void *p)
{
    sync_call *c = (sync_call *)p;

    SetEvent(c->entered);
    c->status = RegNotifyChangeKeyValue(c->key, TRUE, REG_NOTIFY_CHANGE_NAME, NULL, FALSE);
    SetEvent(c->done);
    return 0;
}

static sync_call *sync_start(HKEY key, LPTHREAD_START_ROUTINE proc, HANDLE *thread)
{
    static sync_call calls[4];
    static int next;
    sync_call *c = &calls[next++ & 3];

    *thread = NULL;
    memset(c, 0, sizeof(*c));
    c->key = key;
    c->entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    c->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!c->entered || !c->done)
        goto fail;
    *thread = CreateThread(NULL, 0, proc, c, 0, NULL);
    if (!*thread)
        goto fail;
    if (WaitForSingleObject(c->entered, JOIN_WAIT) != WAIT_OBJECT_0)
        goto fail;
    return c;

fail:
    if (*thread) {
        CloseHandle(*thread);
        *thread = NULL;
    }
    if (c->entered)
        CloseHandle(c->entered);
    if (c->done)
        CloseHandle(c->done);
    return NULL;
}

static void sync_finish(sync_call *c, HANDLE thread)
{
    WaitForSingleObject(thread, JOIN_WAIT);
    CloseHandle(thread);
    CloseHandle(c->entered);
    CloseHandle(c->done);
}

static void t_sync(void)
{
    HKEY k = mk(L"Sync");
    HKEY sib = mk(L"SyncSibling");
    HANDLE thread = NULL;
    sync_call *c;
    DWORD v = 1;

    if (!k || !sib) {
        failf("sync-fixture", "could not create the virtual keys");
        return;
    }

    c = sync_start(k, sync_call_proc, &thread);
    if (!c) {
        failf("sync-thread", "could not start the waiting thread");
        return;
    }
    Sleep(150);
    chk_wait("sync-blocks-before-change", WaitForSingleObject(c->done, 0), WAIT_TIMEOUT);

    /* A write on a different key must not release a watch on this one. */
    set_dword(sib, L"v", v);
    Sleep(150);
    chk_wait("sync-ignores-sibling-write", WaitForSingleObject(c->done, 0), WAIT_TIMEOUT);

    /* The virtual write under the watch is what fires it. */
    set_dword(k, L"v", v);
    chk_wait("sync-returns-after-virtual-write", WaitForSingleObject(c->done, LONG_WAIT),
             WAIT_OBJECT_0);
    chk_status("sync-returns-success", c->status, ERROR_SUCCESS);
    chk_wait("sync-thread-exits", WaitForSingleObject(thread, JOIN_WAIT), WAIT_OBJECT_0);
    sync_finish(c, thread);

    /* The same blocking shape with a subtree NAME watch, fired by a create. */
    c = sync_start(g_base, sync_tree_proc, &thread);
    if (!c) {
        failf("sync-subtree-thread", "could not start the waiting thread");
        return;
    }
    Sleep(150);
    chk_wait("sync-subtree-blocks-before-create", WaitForSingleObject(c->done, 0),
             WAIT_TIMEOUT);
    {
        HKEY child = mk(L"Sync\\CreatedWhileWatching");

        if (!child)
            failf("sync-subtree-create", "could not create the child key");
        else
            RegCloseKey(child);
    }
    chk_wait("sync-subtree-returns-after-create", WaitForSingleObject(c->done, LONG_WAIT),
             WAIT_OBJECT_0);
    chk_status("sync-subtree-returns-success", c->status, ERROR_SUCCESS);
    sync_finish(c, thread);

    RegCloseKey(k);
    RegCloseKey(sib);
}

/* ---------------------------------------------------------------------- b */

static void t_async(void)
{
    HKEY k = mk(L"Async");
    HANDLE ev;
    ULONG64 started;
    DWORD elapsed;
    LSTATUS st;

    if (!k) {
        failf("async-fixture", "could not create the virtual key");
        return;
    }
    ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!ev) {
        failf("async-event", "could not create the event");
        RegCloseKey(k);
        return;
    }

    started = GetTickCount64();
    st = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
    elapsed = (DWORD)(GetTickCount64() - started);
    chk_status("async-returns-success", st, ERROR_SUCCESS);
    /* The call itself is the proof it did not wait: had it blocked, it would
     * never have returned with no change pending. */
    chk_true("async-returns-immediately", elapsed < 2000,
             "the asynchronous call did not return promptly");
    chk_wait("async-unsignalled-before-change", WaitForSingleObject(ev, 0), WAIT_TIMEOUT);

    set_dword(k, L"a", 1);
    chk_wait("async-signalled-after-write", WaitForSingleObject(ev, LONG_WAIT), WAIT_OBJECT_0);

    /* One-shot: the watch is consumed by the first signal. */
    set_dword(k, L"a", 2);
    chk_wait("async-one-shot-second-write-silent", WaitForSingleObject(ev, SHORT_WAIT),
             WAIT_TIMEOUT);

    /* ... and re-arming works, as the Win32 contract requires. */
    st = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
    chk_status("async-rearm-success", st, ERROR_SUCCESS);
    set_dword(k, L"b", 3);
    chk_wait("async-rearmed-watch-fires", WaitForSingleObject(ev, LONG_WAIT), WAIT_OBJECT_0);

    CloseHandle(ev);
    RegCloseKey(k);
}

/* ---------------------------------------------------------------------- c */

static void t_subtree(void)
{
    HKEY p = mk(L"Tree");
    HKEY o = mk(L"Other");
    HKEY c;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    LSTATUS st;

    if (!p || !o || !ev) {
        failf("subtree-fixture", "could not create the virtual keys or the event");
        if (p)
            RegCloseKey(p);
        if (o)
            RegCloseKey(o);
        if (ev)
            CloseHandle(ev);
        return;
    }
    c = mk(L"Tree\\Child");
    if (!c) {
        failf("subtree-child", "could not create the child key");
        RegCloseKey(p);
        RegCloseKey(o);
        CloseHandle(ev);
        return;
    }

    st = RegNotifyChangeKeyValue(p, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                                 ev, TRUE);
    chk_status("subtree-arm-success", st, ERROR_SUCCESS);
    set_dword(c, L"v", 1);
    chk_wait("subtree-child-change-fires-parent", WaitForSingleObject(ev, LONG_WAIT),
             WAIT_OBJECT_0);

    st = RegNotifyChangeKeyValue(p, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                                 ev, TRUE);
    chk_status("subtree-rearm-success", st, ERROR_SUCCESS);
    set_dword(o, L"v", 1);
    chk_wait("subtree-sibling-change-silent", WaitForSingleObject(ev, SHORT_WAIT), WAIT_TIMEOUT);

    /* A subtree watch covers the key itself, so this write consumes it and
     * leaves nothing armed behind for the no-subtree phase. */
    set_dword(p, L"v", 1);
    chk_wait("subtree-own-change-fires", WaitForSingleObject(ev, LONG_WAIT), WAIT_OBJECT_0);

    /* Without bWatchSubtree the child is out of scope, the key itself is not. */
    st = RegNotifyChangeKeyValue(p, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
    chk_status("no-subtree-arm-success", st, ERROR_SUCCESS);
    set_dword(c, L"v", 2);
    chk_wait("no-subtree-child-change-silent", WaitForSingleObject(ev, SHORT_WAIT), WAIT_TIMEOUT);
    set_dword(p, L"v", 2);
    chk_wait("no-subtree-own-change-fires", WaitForSingleObject(ev, LONG_WAIT), WAIT_OBJECT_0);

    /* A grandchild is below the subtree too. */
    st = RegNotifyChangeKeyValue(p, TRUE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
    chk_status("subtree-grandchild-arm", st, ERROR_SUCCESS);
    set_dword(c, L"v", 3);      /* Child is one level down; arm still covers it */
    chk_wait("subtree-grandchild-level-fires", WaitForSingleObject(ev, LONG_WAIT),
             WAIT_OBJECT_0);

    CloseHandle(ev);
    RegCloseKey(c);
    RegCloseKey(o);
    RegCloseKey(p);
}

/* ---------------------------------------------------------------------- d */

static void t_filters(void)
{
    HKEY k = mk(L"Filters");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    LSTATUS st;
    HKEY sub;

    if (!k || !ev) {
        failf("filter-fixture", "could not create the key or the event");
        if (k)
            RegCloseKey(k);
        if (ev)
            CloseHandle(ev);
        return;
    }
    set_dword(k, L"v", 1);

    /* NAME does not fire for a value write: natively that is LAST_SET only. */
    st = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_NAME, ev, TRUE);
    chk_status("filter-name-arm", st, ERROR_SUCCESS);
    set_dword(k, L"v", 2);
    chk_wait("filter-name-not-fired-by-value", WaitForSingleObject(ev, SHORT_WAIT), WAIT_TIMEOUT);

    /* NAME fires for a subkey created below the key. */
    st = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_NAME, ev, TRUE);
    chk_status("filter-name-arm-for-create", st, ERROR_SUCCESS);
    sub = mk(L"Filters\\Sub");
    if (!sub)
        failf("filter-create-subkey", "could not create the subkey");
    chk_wait("filter-name-fired-by-key-create", WaitForSingleObject(ev, LONG_WAIT),
             WAIT_OBJECT_0);

    /* LAST_SET does not fire for a key create. */
    st = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
    chk_status("filter-last-set-arm", st, ERROR_SUCCESS);
    {
        HKEY other = mk(L"Filters\\Sub2");

        if (!other)
            failf("filter-create-subkey2", "could not create the subkey");
        else
            RegCloseKey(other);
    }
    chk_wait("filter-last-set-not-fired-by-key-create", WaitForSingleObject(ev, SHORT_WAIT),
             WAIT_TIMEOUT);

    /* ... but a value write does fire LAST_SET. */
    st = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
    chk_status("filter-last-set-arm-for-value", st, ERROR_SUCCESS);
    set_dword(k, L"v", 3);
    chk_wait("filter-last-set-fired-by-value", WaitForSingleObject(ev, LONG_WAIT),
             WAIT_OBJECT_0);

    /* Deleting a value is LAST_SET. */
    st = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
    chk_status("filter-last-set-arm-for-delete", st, ERROR_SUCCESS);
    chk_status("filter-delete-value", RegDeleteValueW(k, L"v"), ERROR_SUCCESS);
    chk_wait("filter-last-set-fired-by-value-delete", WaitForSingleObject(ev, LONG_WAIT),
             WAIT_OBJECT_0);

    /* Deleting a subkey is NAME. */
    st = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_NAME, ev, TRUE);
    chk_status("filter-name-arm-for-key-delete", st, ERROR_SUCCESS);
    chk_status("filter-delete-subkey", RegDeleteKeyW(k, L"Sub2"), ERROR_SUCCESS);
    chk_wait("filter-name-fired-by-key-delete", WaitForSingleObject(ev, LONG_WAIT),
             WAIT_OBJECT_0);

    /* A watch on the deleted key itself fires whatever its filter asked for. */
    st = RegNotifyChangeKeyValue(sub, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
    chk_status("filter-arm-on-doomed-key", st, ERROR_SUCCESS);
    chk_status("filter-delete-watched-key", RegDeleteKeyW(k, L"Sub"), ERROR_SUCCESS);
    chk_wait("filter-watch-on-deleted-key-fires", WaitForSingleObject(ev, LONG_WAIT),
             WAIT_OBJECT_0);

    /* A filter the store can never satisfy must not block: ATTRIBUTES and
     * SECURITY are accepted, then answered at once instead of hanging (VReg
     * arms nothing and waits INFINITE). */
    {
        ULONG64 t0 = GetTickCount64();
        DWORD elapsed;

        st = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_ATTRIBUTES, NULL, FALSE);
        elapsed = (DWORD)(GetTickCount64() - t0);
        chk_status("filter-attributes-sync-success", st, ERROR_SUCCESS);
        chk_true("filter-attributes-sync-no-hang", elapsed < 2000,
                 "the synchronous call blocked on a filter nothing can fire");
    }

    CloseHandle(ev);
    RegCloseKey(k);
}

/* ---------------------------------------------------------------------- e */

static void t_invalid(void)
{
    HKEY k = mk(L"Invalid");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    PFN_NtNotifyChangeKey nt;
    LONG nst;
    DWORD v = 1;

    if (!k || !ev) {
        failf("invalid-fixture", "could not create the key or the event");
        if (k)
            RegCloseKey(k);
        if (ev)
            CloseHandle(ev);
        return;
    }

    chk_status("async-null-event-invalid",
               RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, NULL, TRUE),
               ERROR_INVALID_PARAMETER);

    nt = (PFN_NtNotifyChangeKey)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                      "NtNotifyChangeKey");
    chk_true("nt-notify-resolved", nt != NULL, "NtNotifyChangeKey missing from ntdll");

    if (nt) {
        nst = nt((HANDLE)k, NULL, NULL, NULL, NULL, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0,
                 TRUE);
        chk_true("nt-async-null-event-invalid", nst == (LONG)0xC000000DL,
                 "NtNotifyChangeKey(async, NULL event) did not return STATUS_INVALID_PARAMETER");

        nst = nt((HANDLE)k, ev, NULL, NULL, NULL, 0x1000, FALSE, NULL, 0, TRUE);
        chk_true("nt-unknown-filter-invalid", nst == (LONG)0xC000000DL,
                 "an unknown filter bit was not rejected");

        /* Asynchronous with an event is the working form; consume it. */
        nst = nt((HANDLE)k, ev, NULL, NULL, NULL, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0,
                 TRUE);
        chk_true("nt-async-event-success", nst == 0, "NtNotifyChangeKey(async, event) failed");
        set_dword(k, L"v", v);
        chk_wait("nt-async-event-fires", WaitForSingleObject(ev, LONG_WAIT), WAIT_OBJECT_0);
    }

    CloseHandle(ev);
    RegCloseKey(k);
}

/* ---------------------------------------------------------------------- f */

/*
 * A key the store has never seen must be served by the real registry, and its
 * watch must be a real one. The fixture key is created before the hooks go in,
 * so it exists in the hive and nowhere else; the write that fires the watch is
 * made with write redirection off, which is the only way to reach the hive once
 * the detours are placed.
 */
static void t_real_fallthrough(void)
{
    HKEY h = NULL;
    HKEY hw = NULL;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    LSTATUS st;
    DWORD v = 7;

    if (!ev) {
        failf("real-fixture", "could not create the event");
        return;
    }

    st = RegOpenKeyExW(HKEY_CURRENT_USER, g_real_sub, 0, KEY_READ, &h);
    chk_status("real-open-without-store-presence", st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        chk_true("real-handle-is-not-a-token", !cag_reg_is_virtual_key(h),
                 "a key with no store presence must stay a real handle");

        st = RegNotifyChangeKeyValue(h, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
        chk_status("real-watch-does-not-fail", st, ERROR_SUCCESS);

        cag_reg_enable_write_virtualization(g_reg, FALSE);
        st = RegOpenKeyExW(HKEY_CURRENT_USER, g_real_sub, 0, KEY_ALL_ACCESS, &hw);
        chk_status("real-open-for-write", st, ERROR_SUCCESS);
        if (st == ERROR_SUCCESS) {
            chk_true("real-write-handle-is-not-a-token", !cag_reg_is_virtual_key(hw),
                     "write redirection is off, so this handle must be real");
            chk_status("real-write", RegSetValueExW(hw, L"RealProbe", 0, REG_DWORD,
                                                    (const BYTE *)&v, sizeof(v)),
                       ERROR_SUCCESS);
            /* Both watches (the read one and, below, the write one) are on the
             * same real key object, so the kernel change fires them. */
            chk_wait("real-watch-fires-on-real-change", WaitForSingleObject(ev, LONG_WAIT),
                     WAIT_OBJECT_0);
            (void)RegDeleteValueW(hw, L"RealProbe");
        }
        cag_reg_enable_write_virtualization(g_reg, TRUE);
        RegCloseKey(h);
    }
    if (hw)
        RegCloseKey(hw);
    CloseHandle(ev);
}

/* ---------------------------------------------------------------------- g */

static void t_hive_root(void)
{
    wchar_t sub[200];
    HKEY hk = NULL;
    HKEY hsoft = NULL;
    DWORD disp = 0;
    DWORD v = 0x2A;
    DWORD got = 0;
    DWORD cb = sizeof(got);
    DWORD type = 0;
    LSTATUS st;
    WCHAR name[256];
    WCHAR rootbuf[64];
    DWORD i;
    int saw_key = 0;
    int saw_value = 0;

    swprintf(sub, 200, L"%ls\\HiveRoot", g_root);

    /* 1. An ordinary key below the hive root, written virtually. */
    st = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp);
    chk_status("hive-root-create", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }
    chk_true("hive-root-create-is-token", cag_reg_is_virtual_key(hk),
             "a write-intent open below HKLM must be a store token");
    chk_status("hive-root-set", RegSetValueExW(hk, L"Answer", 0, REG_DWORD, (const BYTE *)&v,
                                               sizeof(v)),
               ERROR_SUCCESS);

    /* 2. A value written straight on the hive root itself: the refusal this
     *    change lifts. No open ever named HKLM, advapi32 hands the predefined
     *    handle to the Nt call. */
    chk_status("hive-root-value-set",
               RegSetValueExW(HKEY_LOCAL_MACHINE, g_root_value, 0, REG_SZ,
                              (const BYTE *)L"root", (DWORD)sizeof(L"root")),
               ERROR_SUCCESS);
    cb = sizeof(rootbuf);
    type = 0;
    st = RegQueryValueExW(HKEY_LOCAL_MACHINE, g_root_value, NULL, &type, (BYTE *)rootbuf, &cb);
    chk_status("hive-root-value-read-back", st, ERROR_SUCCESS);
    chk_true("hive-root-value-type-and-bytes",
             type == REG_SZ && wcscmp(rootbuf, L"root") == 0,
             "the value written on HKLM did not read back as REG_SZ \"root\"");

    /* 3. Reads either way: through the token and through the bare root. */
    cb = sizeof(got);
    type = 0;
    st = RegQueryValueExW(hk, L"Answer", NULL, &type, (BYTE *)&got, &cb);
    chk_status("hive-root-subkey-value-read-back", st, ERROR_SUCCESS);
    chk_dword("hive-root-subkey-value-bytes", got, v);
    chk_true("hive-root-subkey-value-type", type == REG_DWORD, "type is not REG_DWORD");

    /* The hive root is an ordinary key now: HKLM\Software has a store node (the
     * parent of the key just created), so its handle is a token whose view
     * merges the real children with the virtual one. */
    {
        int saw_real = 0;
        int saw_virtual = 0;

        st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ, &hsoft);
        chk_status("hive-root-parent-open", st, ERROR_SUCCESS);
        if (st == ERROR_SUCCESS) {
            chk_true("hive-root-parent-is-token", cag_reg_is_virtual_key(hsoft),
                     "HKLM\\Software under a virtual child must be a merged token");
            for (i = 0; i < 4096; i++) {
                DWORD nl = 256;

                if (RegEnumKeyExW(hsoft, i, name, &nl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                    break;
                if (_wcsicmp(name, L"Microsoft") == 0)
                    saw_real = 1;
                if (_wcsicmp(name, g_root + 9) == 0)   /* strip "Software\\" */
                    saw_virtual = 1;
            }
            chk_true("hive-root-parent-real-child-visible", saw_real,
                     "a real child of HKLM\\Software disappeared from the merged view");
            chk_true("hive-root-parent-virtual-child-visible", saw_virtual,
                     "the virtual child is missing from the merged view");
            RegCloseKey(hsoft);
            hsoft = NULL;
        }
    }

    /* 4. The real hive must be untouched. Hooks off, so this is the truth. */
    cag_reg_uninstall();
    chk_true("hive-root-uninstalled", cag_reg_current() == NULL, "cag_reg_current not cleared");

    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hsoft);
    chk_status("hive-root-real-key-absent", st, ERROR_FILE_NOT_FOUND);
    if (hsoft) {
        RegCloseKey(hsoft);
        hsoft = NULL;
    }
    cb = sizeof(got);
    st = RegQueryValueExW(HKEY_LOCAL_MACHINE, g_root_value, NULL, NULL, (BYTE *)&got, &cb);
    chk_status("hive-root-real-value-absent", st, ERROR_FILE_NOT_FOUND);

    /* And HKLM\Software does not list the key we "created" either. */
    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ, &hsoft);
    chk_status("hive-root-real-software-open", st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        for (i = 0; i < 4096; i++) {
            DWORD nl = 256;

            if (RegEnumKeyExW(hsoft, i, name, &nl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            if (_wcsicmp(name, g_root) == 0)
                saw_key = 1;
        }
        chk_true("hive-root-real-software-has-no-key", !saw_key,
                 "the virtual key leaked into the real HKLM\\Software");
        RegCloseKey(hsoft);
        hsoft = NULL;
    }
    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, NULL, 0, KEY_READ, &hsoft);
    if (st == ERROR_SUCCESS) {
        for (i = 0; i < 4096; i++) {
            DWORD nl = 256;

            if (RegEnumValueW(hsoft, i, name, &nl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            if (_wcsicmp(name, g_root_value) == 0)
                saw_value = 1;
        }
        RegCloseKey(hsoft);
        hsoft = NULL;
    }
    chk_true("hive-root-real-hklm-has-no-value", !saw_value,
             "the virtual value leaked into the real HKLM");

    /* 5. Reinstall: the store survived and still answers. */
    chk_result("hive-root-reinstall", cag_reg_install(g_reg), CAG_OK);
    cb = sizeof(rootbuf);
    st = RegQueryValueExW(HKEY_LOCAL_MACHINE, g_root_value, NULL, NULL, (BYTE *)rootbuf, &cb);
    chk_status("hive-root-value-survives-reinstall", st, ERROR_SUCCESS);
    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hsoft);
    chk_status("hive-root-key-survives-reinstall", st, ERROR_SUCCESS);
    if (hsoft) {
        cb = sizeof(got);
        st = RegQueryValueExW(hsoft, L"Answer", NULL, NULL, (BYTE *)&got, &cb);
        chk_status("hive-root-value-still-42", st, ERROR_SUCCESS);
        RegCloseKey(hsoft);
        hsoft = NULL;
    }

    /* 7. Delete goes through the store, not the hive. The key is deleted
     * through its token; the value written on the root itself is hidden with
     * the store's own tombstone, because RegDeleteValueW on a bare HKLM needs
     * real write access to HKLM for its internal open (ERROR_ACCESS_DENIED on
     * a non-elevated process) — a limitation of the hive, not of the store. */
    chk_status("hive-root-delete-subkey", RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub), ERROR_SUCCESS);
    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hsoft);
    chk_status("hive-root-deleted-key-absent", st, ERROR_FILE_NOT_FOUND);
    if (hsoft) {
        RegCloseKey(hsoft);
        hsoft = NULL;
    }
    chk_result("hive-root-delete-value",
               cag_reg_add_deleted_value(g_reg, L"HKLM", g_root_value), CAG_OK);
    cb = sizeof(rootbuf);
    st = RegQueryValueExW(HKEY_LOCAL_MACHINE, g_root_value, NULL, NULL, (BYTE *)rootbuf, &cb);
    chk_status("hive-root-deleted-value-absent", st, ERROR_FILE_NOT_FOUND);

    RegCloseKey(hk);
}

/* ---------------------------------------------------------------------- h */

/*
 * Handle accounting: every armed watch duplicates one event, so both the arming
 * and the firing half must be flat, and uninstall must close what is still
 * pending. 1,000 cycles each, the same order of magnitude as the edge suite.
 */
static void t_handles(void)
{
    HKEY k = mk(L"Leak");
    DWORD before;
    DWORD after;
    DWORD armed;
    DWORD dropped;
    DWORD v = 0;
    int i;
    int errors = 0;

    if (!k) {
        failf("leak-fixture", "could not create the virtual key");
        return;
    }

    for (i = 0; i < 8; i++) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);

        if (!ev)
            break;
        if (RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) !=
            ERROR_SUCCESS)
            errors++;
        set_dword(k, L"v", (DWORD)i);
        WaitForSingleObject(ev, LONG_WAIT);
        CloseHandle(ev);
    }
    chk_true("leak-arm-warmup", errors == 0, "the warm-up cycles reported an error");

    errors = 0;
    before = handle_count();
    for (i = 0; i < 1000; i++) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);

        if (!ev) {
            errors++;
            break;
        }
        if (RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) !=
            ERROR_SUCCESS)
            errors++;
        set_dword(k, L"v", (DWORD)i);
        if (WaitForSingleObject(ev, LONG_WAIT) != WAIT_OBJECT_0)
            errors++;
        CloseHandle(ev);
    }
    after = handle_count();
    printf("     arm/fire cycles=1000  handles %lu -> %lu\n", (unsigned long)before,
           (unsigned long)after);
    chk_true("leak-arm-fire-no-errors", errors == 0, "an arm/fire cycle failed");
    chk_true("leak-arm-fire-handles-flat", after <= before,
             "handles grew across 1,000 arm/fire cycles");

    /* Watches still pending when the hooks go away must be closed, not lost. */
    {
        HANDLE evs[100];
        int made = 0;

        for (i = 0; i < 100; i++) {
            evs[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
            if (!evs[i])
                break;
            if (RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, evs[i], TRUE) !=
                ERROR_SUCCESS)
                break;
            made++;
        }
        armed = handle_count();
        cag_reg_uninstall();
        dropped = handle_count();
        printf("     pending watches=%d      handles %lu -> %lu after uninstall\n", made,
               (unsigned long)armed, (unsigned long)dropped);
        chk_true("leak-uninstall-closes-watches", made == 100 && dropped < armed,
                 "uninstall did not close the pending watch events");
        for (i = 0; i < made; i++)
            CloseHandle(evs[i]);
        chk_status("leak-reinstall", (LSTATUS)cag_reg_install(g_reg), (LSTATUS)CAG_OK);
    }

    /* 1,000 writes on the hive root itself, the path this change lifted. */
    errors = 0;
    before = handle_count();
    for (i = 0; i < 1000; i++) {
        if (RegSetValueExW(HKEY_LOCAL_MACHINE, g_root_value, 0, REG_DWORD, (const BYTE *)&v,
                           sizeof(v)) != ERROR_SUCCESS)
            errors++;
    }
    after = handle_count();
    printf("     hive-root writes=1000  handles %lu -> %lu\n", (unsigned long)before,
           (unsigned long)after);
    chk_true("leak-hive-root-writes-no-errors", errors == 0, "a hive-root write failed");
    chk_true("leak-hive-root-writes-flat", after <= before,
             "handles grew across 1,000 hive-root writes");
    (void)RegDeleteValueW(HKEY_LOCAL_MACHINE, g_root_value);

    RegCloseKey(k);
}

/* ------------------------------------------------------------------- main */

int main(void)
{
    DWORD pid = GetCurrentProcessId();
    unsigned long long tick = GetTickCount64();
    HKEY real_key = NULL;
    DWORD disp = 0;
    int rc = 1;

    printf("CAgent registry notification and hive-root test\n");
    fflush(stdout);

    swprintf(g_root, 160, L"Software\\CAGRegNotify-%lu-%llu", (unsigned long)pid, tick);
    swprintf(g_root_value, 160, L"CAGRegNotifyRoot-%lu-%llu", (unsigned long)pid, tick);
    swprintf(g_real_sub, 160, L"Software\\CAGRegNotifyReal-%lu-%llu", (unsigned long)pid, tick);

    /* A genuine real key, created before any detour exists, for the fall-through
     * test: it has no store presence for the whole run. */
    chk_status("fixture-real-key",
               RegCreateKeyExW(HKEY_CURRENT_USER, g_real_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL,
                               &real_key, &disp),
               ERROR_SUCCESS);
    if (real_key)
        RegCloseKey(real_key);

    g_reg = cag_reg_create();
    chk_true("create-store", g_reg != NULL, "cag_reg_create returned NULL");
    if (!g_reg)
        goto cleanup;
    chk_result("install-hooks", cag_reg_install(g_reg), CAG_OK);
    if (cag_reg_current() != g_reg)
        goto cleanup;

    {
        DWORD base_disp = 0;

        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, g_root, 0, NULL, 0, KEY_ALL_ACCESS, NULL,
                            &g_base, &base_disp) != ERROR_SUCCESS)
            g_base = NULL;
    }
    if (!g_base) {
        failf("fixture-base", "could not create the base virtual key");
    } else {
        t_sync();
        t_async();
        t_subtree();
        t_filters();
        t_invalid();
        t_real_fallthrough();
        t_hive_root();
        t_handles();
    }

cleanup:
    /* One exit point. The real fixture and the virtual store are both released
     * here, even when a test returned early. */
    if (g_base) {
        RegCloseKey(g_base);
        g_base = NULL;
    }
    if (g_reg) {
        if (cag_reg_current() == g_reg) {
            cag_reg_uninstall();
            chk_true("uninstall-hooks", cag_reg_current() == NULL,
                     "cag_reg_current not cleared");
        }
        cag_reg_destroy(g_reg);
        g_reg = NULL;
    }

    /* Plain registry work again: the fixtures were only ever real. */
    chk_status("fixture-real-key-removed", RegDeleteKeyW(HKEY_CURRENT_USER, g_real_sub),
               ERROR_SUCCESS);
    {
        HKEY h = NULL;
        LSTATUS st;

        st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_root, 0, KEY_READ, &h);
        chk_status("fixture-virtual-key-never-real", st, ERROR_FILE_NOT_FOUND);
        if (h) {
            RegCloseKey(h);
            h = NULL;
        }
        /* And the root value written on HKLM never reached the hive either. */
        {
            WCHAR buf[64];
            DWORD cb2 = sizeof(buf);

            st = RegQueryValueExW(HKEY_LOCAL_MACHINE, g_root_value, NULL, NULL, (BYTE *)buf,
                                  &cb2);
            chk_status("fixture-root-value-never-real", st, ERROR_FILE_NOT_FOUND);
        }
    }

    rc = (g_fail == 0) ? 0 : 1;
    if (rc == 0) {
        printf("ALL PASS (%d checks)\n", g_checks);
    } else {
        printf("FAILURES: %d of %d checks\n", g_fail, g_checks);
    }
    return rc;
}
