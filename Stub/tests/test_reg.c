/* CAgent virtual registry - end-to-end tests through the real Win32 registry
 * API (advapi32 -> ntdll -> our detours).
 *
 * Each check prints "PASS <name>"; the process exits 0 only when every check
 * passed and prints "ALL PASS".
 */
#include <windows.h>
#include <winternl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/reg.h"

/* Direct Nt calls used for the parts advapi32 does not expose. */
typedef LONG(WINAPI *PFN_NtQueryKey)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG(WINAPI *PFN_NtRenameKey)(HANDLE, PUNICODE_STRING);
typedef LONG(WINAPI *PFN_NtQueryMultipleValueKey)(HANDLE, void *, ULONG, PVOID, PULONG, PULONG);
typedef LONG(WINAPI *PFN_NtQueryValueKey)(HANDLE, PUNICODE_STRING, ULONG, PVOID, ULONG, PULONG);

typedef struct cag_test_kve {
    UNICODE_STRING ValueName;
    ULONG DataLength;
    ULONG DataOffset;
    ULONG Type;
} cag_test_kve;

typedef struct cag_test_nameinfo {
    ULONG NameLength;
    WCHAR Name[1];
} cag_test_nameinfo;

static int g_fail;
static int g_checks;

/*
 * Every real-hive fixture this suite creates carries a per-run identity:
 * process id plus the tick count, the same rule the other suites use. Two runs
 * can never collide, and an assertion that a key is absent can only ever be
 * about the name this run owns -- never about a fixed key some earlier run (or
 * another product) happened to leave in HKCU.
 */
static wchar_t g_vroot[256];       /* HKLM virtual root: Software\CAGTest-...      */
static wchar_t g_vroot_leaf[128];
static wchar_t g_wow[256];         /* HKLM virtual WOW64 root                      */
static wchar_t g_hkcu[256];        /* HKCU virtual root                            */
static wchar_t g_tomb[256];        /* real fixture: tombstone case                 */
static wchar_t g_tomb_leaf[128];
static wchar_t g_vdel[256];        /* real fixture: virtual-delete case            */
static wchar_t g_vdel_leaf[128];
static wchar_t g_vdel_hidden[320];
static wchar_t g_vdel_inner[384];
static wchar_t g_vdel_keep[320];
static wchar_t g_vdel_hkcu[320];
static wchar_t g_vdel_hkcu_hidden[384];

static void make_run_names(void)
{
    DWORD pid = GetCurrentProcessId();
    unsigned long long tick = GetTickCount64();

    swprintf_s(g_vroot_leaf, 128, L"CAGTest-%lu-%llu", (unsigned long)pid, tick);
    swprintf_s(g_vroot, 256, L"Software\\%ls", g_vroot_leaf);
    swprintf_s(g_wow, 256, L"Software\\CAGTestWow32-%lu-%llu", (unsigned long)pid, tick);
    swprintf_s(g_hkcu, 256, L"Software\\CAGTestHKCU-%lu-%llu", (unsigned long)pid, tick);
    swprintf_s(g_tomb_leaf, 128, L"CAGTestRealTomb-%lu-%llu", (unsigned long)pid, tick);
    swprintf_s(g_tomb, 256, L"Software\\%ls", g_tomb_leaf);
    swprintf_s(g_vdel_leaf, 128, L"CAGTestVDelete-%lu-%llu", (unsigned long)pid, tick);
    swprintf_s(g_vdel, 256, L"Software\\%ls", g_vdel_leaf);
    swprintf_s(g_vdel_hidden, 320, L"%ls\\HiddenSub", g_vdel);
    swprintf_s(g_vdel_inner, 384, L"%ls\\Innermost", g_vdel_hidden);
    swprintf_s(g_vdel_keep, 320, L"%ls\\KeepSub", g_vdel);
    swprintf_s(g_vdel_hkcu, 320, L"HKCU\\%ls", g_vdel);
    swprintf_s(g_vdel_hkcu_hidden, 384, L"%ls\\HiddenSub", g_vdel_hkcu);
}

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
        failf(name, "status %ld (0x%08lx), expected %ld", (long)got, (unsigned long)got, (long)want);
}

static void chk_result(const char *name, cag_result got, cag_result want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "cag_result %d, expected %d", (int)got, (int)want);
}

static void chk_true(const char *name, BOOL cond, const char *detail)
{
    if (cond)
        ok(name);
    else
        failf(name, "%s", detail ? detail : "condition is false");
}

static void chk_wstr(const char *name, const wchar_t *got, const wchar_t *want)
{
    if (got && want && wcscmp(got, want) == 0)
        ok(name);
    else
        failf(name, "got \"%ls\", expected \"%ls\"", got ? got : L"(null)",
              want ? want : L"(null)");
}

static void test_create_set_query(void)
{
    HKEY hk = NULL;
    HKEY hs = NULL;
    DWORD disp = 0xFFFFFFFF;
    LSTATUS st;
    BYTE buf[128];
    DWORD cb, type;
    DWORD nlen, slen;
    WCHAR name[256];
    WCHAR sname[256];
    DWORD nsub = 0, nval = 0;
    static const WCHAR hello[] = L"hello";
    static const WCHAR subval[] = L"sub-data";
    DWORD dw = 0x11223344;

    st = RegCreateKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, NULL, 0,
                         KEY_ALL_ACCESS, NULL, &hk, &disp);
    chk_status("create-key", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }
    chk_true("create-key-disposition-new", disp == REG_CREATED_NEW_KEY,
             "disposition is not REG_CREATED_NEW_KEY");
    chk_true("create-key-is-token", cag_reg_is_virtual_key(hk),
             "HKEY is not a fabricated token");

    {
        HKEY hk2 = NULL;
        DWORD disp2 = 0;

        st = RegCreateKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, NULL, 0,
                             KEY_ALL_ACCESS, NULL, &hk2, &disp2);
        chk_status("recreate-existing-key", st, ERROR_SUCCESS);
        chk_true("recreate-disposition-existing", disp2 == REG_OPENED_EXISTING_KEY,
                 "second create did not report REG_OPENED_EXISTING_KEY");
        if (hk2)
            RegCloseKey(hk2);
    }

    st = RegSetValueExW(hk, L"value1", 0, REG_SZ, (const BYTE *)hello, (DWORD)sizeof(hello));
    chk_status("set-value-sz", st, ERROR_SUCCESS);

    cb = sizeof(buf);
    type = 0;
    memset(buf, 0xCC, sizeof(buf));
    st = RegQueryValueExW(hk, L"value1", NULL, &type, buf, &cb);
    chk_status("query-value-sz", st, ERROR_SUCCESS);
    chk_true("query-value-sz-type", type == REG_SZ, "type is not REG_SZ");
    chk_true("query-value-sz-bytes",
             cb == sizeof(hello) && memcmp(buf, hello, sizeof(hello)) == 0,
             "value bytes do not match exactly");

    cb = 0;
    st = RegQueryValueExW(hk, L"value1", NULL, NULL, NULL, &cb);
    chk_true("query-value-size-only", cb == sizeof(hello), "size-only query returned wrong size");

    st = RegSetValueExW(hk, L"value2", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));
    chk_status("set-value-dword", st, ERROR_SUCCESS);

    nlen = 256;
    cb = sizeof(buf);
    type = 0;
    st = RegEnumValueW(hk, 0, name, &nlen, NULL, &type, buf, &cb);
    chk_status("enum-value-0", st, ERROR_SUCCESS);
    chk_wstr("enum-value-0-name", name, L"value1");
    chk_true("enum-value-0-data",
             type == REG_SZ && cb == sizeof(hello) && memcmp(buf, hello, sizeof(hello)) == 0,
             "enumered data does not match");

    nlen = 256;
    cb = sizeof(buf);
    type = 0;
    st = RegEnumValueW(hk, 1, name, &nlen, NULL, &type, buf, &cb);
    chk_status("enum-value-1", st, ERROR_SUCCESS);
    chk_wstr("enum-value-1-name", name, L"value2");
    chk_true("enum-value-1-data",
             type == REG_DWORD && cb == sizeof(dw) && memcmp(buf, &dw, sizeof(dw)) == 0,
             "dword value does not match");

    nlen = 256;
    cb = sizeof(buf);
    st = RegEnumValueW(hk, 2, name, &nlen, NULL, &type, buf, &cb);
    chk_status("enum-value-end", st, ERROR_NO_MORE_ITEMS);

    st = RegCreateKeyExW(hk, L"Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hs, &disp);
    chk_status("create-subkey-relative", st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        st = RegSetValueExW(hs, L"subval", 0, REG_SZ, (const BYTE *)subval,
                            (DWORD)sizeof(subval));
        chk_status("set-subkey-value", st, ERROR_SUCCESS);
        RegCloseKey(hs);
    }

    slen = 256;
    st = RegEnumKeyExW(hk, 0, sname, &slen, NULL, NULL, NULL, NULL);
    chk_status("enum-key-0", st, ERROR_SUCCESS);
    chk_wstr("enum-key-0-name", sname, L"Sub");

    slen = 256;
    st = RegEnumKeyExW(hk, 1, sname, &slen, NULL, NULL, NULL, NULL);
    chk_status("enum-key-end", st, ERROR_NO_MORE_ITEMS);

    st = RegQueryInfoKeyW(hk, NULL, NULL, NULL, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL);
    chk_status("query-info-key", st, ERROR_SUCCESS);
    chk_true("query-info-subkeys", nsub == 1, "subkey count is not 1");
    chk_true("query-info-values", nval == 2, "value count is not 2");

    st = RegFlushKey(hk);
    chk_status("flush-key", st, ERROR_SUCCESS);

    st = RegDeleteValueW(hk, L"value1");
    chk_status("delete-value", st, ERROR_SUCCESS);

    cb = sizeof(buf);
    st = RegQueryValueExW(hk, L"value1", NULL, NULL, buf, &cb);
    chk_status("query-deleted-value", st, ERROR_FILE_NOT_FOUND);

    st = RegDeleteValueW(hk, L"value1");
    chk_status("delete-missing-value", st, ERROR_FILE_NOT_FOUND);

    nlen = 256;
    cb = sizeof(buf);
    st = RegEnumValueW(hk, 0, name, &nlen, NULL, &type, buf, &cb);
    chk_status("enum-after-delete-0", st, ERROR_SUCCESS);
    chk_wstr("enum-after-delete-0-name", name, L"value2");
    nlen = 256;
    cb = sizeof(buf);
    st = RegEnumValueW(hk, 1, name, &nlen, NULL, &type, buf, &cb);
    chk_status("enum-after-delete-end", st, ERROR_NO_MORE_ITEMS);

    RegCloseKey(hk);
}

static void test_overlay(void)
{
    HKEY hk = NULL;
    LSTATUS st;
    BYTE buf[512];
    DWORD cb, type;
    DWORD i;
    int saw_overlay = 0, saw_real = 0;
    static const WCHAR payload[] = L"overlay-data";
    WCHAR name[256];

    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
                       0, KEY_READ, &hk);
    chk_status("overlay-open", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }

    cb = sizeof(buf);
    type = 0;
    st = RegQueryValueExW(hk, L"CAGTestOverlay", NULL, &type, buf, &cb);
    chk_status("overlay-query-virtual-value", st, ERROR_SUCCESS);
    chk_true("overlay-virtual-type", type == REG_SZ, "type is not REG_SZ");
    chk_true("overlay-virtual-bytes",
             cb == sizeof(payload) && memcmp(buf, payload, sizeof(payload)) == 0,
             "virtual value bytes do not match");

    cb = sizeof(buf);
    type = 0;
    st = RegQueryValueExW(hk, L"ProgramFilesDir", NULL, &type, buf, &cb);
    chk_status("overlay-query-real-value", st, ERROR_SUCCESS);
    chk_true("overlay-real-value-type", type == REG_SZ, "real value type is not REG_SZ");
    chk_true("overlay-real-value-nonempty", cb > sizeof(WCHAR), "real value is empty");

    for (i = 0; i < 512; i++) {
        DWORD nlen = 256;

        cb = sizeof(buf);
        type = 0;
        st = RegEnumValueW(hk, i, name, &nlen, NULL, &type, buf, &cb);
        if (st == ERROR_NO_MORE_ITEMS)
            break;
        if (st != ERROR_SUCCESS)
            break;
        if (wcscmp(name, L"CAGTestOverlay") == 0)
            saw_overlay = 1;
        if (wcscmp(name, L"ProgramFilesDir") == 0)
            saw_real = 1;
    }
    chk_true("overlay-enum-virtual", saw_overlay, "virtual value missing from enumeration");
    chk_true("overlay-enum-real", saw_real, "real value missing from merged enumeration");

    RegCloseKey(hk);

    /* Subkey merge: HKLM\\Software carries the virtual child CAGTest plus every
     * real child, and the overlay anchor "Microsoft" must appear exactly once. */
    {
        HKEY hsoft = NULL;
        int saw_virtual = 0, saw_real = 0, microsoft_count = 0;

        st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ, &hsoft);
        chk_status("merge-open-parent", st, ERROR_SUCCESS);
        if (st == ERROR_SUCCESS) {
            chk_true("merge-parent-is-token", cag_reg_is_virtual_key(hsoft),
                     "HKLM\\Software should be an overlay token");
            for (i = 0; i < 512; i++) {
                DWORD nl = 256;

                st = RegEnumKeyExW(hsoft, i, name, &nl, NULL, NULL, NULL, NULL);
                if (st != ERROR_SUCCESS)
                    break;
                if (wcscmp(name, g_vroot_leaf) == 0)
                    saw_virtual = 1;
                if (_wcsicmp(name, L"Microsoft") == 0) {
                    saw_real = 1;
                    microsoft_count++;
                }
            }
            chk_true("merge-subkey-virtual", saw_virtual, "virtual child missing from enumeration");
            chk_true("merge-subkey-real", saw_real, "real child missing from enumeration");
            chk_true("merge-subkey-dedupe", microsoft_count == 1,
                     "overlay anchor duplicated a real subkey");
            RegCloseKey(hsoft);
        }
    }
}

static void test_passthrough(void)
{
    HKEY hk = NULL;
    HKEY hcur = NULL;
    LSTATUS st;
    BYTE buf[512];
    DWORD cb, type;
    DWORD slen;
    WCHAR sname[256];
    DWORD i;
    int saw_windows_nt = 0;

    /* HKLM\\SYSTEM has no virtual nodes at all (the overlay anchors created by
     * cag_reg_add_value live under SOFTWARE\\Microsoft). */
    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control", 0, KEY_READ, &hk);
    chk_status("passthrough-open", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }
    chk_true("passthrough-handle-is-real", !cag_reg_is_virtual_key(hk),
             "a path with no virtual node must return a real handle");

    for (i = 0; i < 512; i++) {
        slen = 256;
        st = RegEnumKeyExW(hk, i, sname, &slen, NULL, NULL, NULL, NULL);
        if (st == ERROR_NO_MORE_ITEMS)
            break;
        if (st != ERROR_SUCCESS)
            break;
        if (_wcsicmp(sname, L"Session Manager") == 0)
            saw_windows_nt = 1;
    }
    chk_true("passthrough-enum", saw_windows_nt, "\"Session Manager\" not enumerated on a real key");
    RegCloseKey(hk);

    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                       0, KEY_READ, &hcur);
    chk_status("passthrough-open-deep", st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        cb = sizeof(buf);
        type = 0;
        st = RegQueryValueExW(hcur, L"ProductName", NULL, &type, buf, &cb);
        chk_status("passthrough-query-value", st, ERROR_SUCCESS);
        chk_true("passthrough-value-type", type == REG_SZ, "ProductName is not REG_SZ");
        chk_true("passthrough-value-nonempty", cb > sizeof(WCHAR), "ProductName is empty");
        RegCloseKey(hcur);
    }
}

static void test_hkcu(void)
{
    HKEY hk = NULL;
    LSTATUS st;
    BYTE buf[64];
    DWORD cb, type;
    static const WCHAR payload[] = L"hkcu-data";

    st = RegCreateKeyExW(HKEY_CURRENT_USER, g_hkcu, 0, NULL, 0,
                         KEY_ALL_ACCESS, NULL, &hk, NULL);
    chk_status("hkcu-create", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }

    st = RegSetValueExW(hk, L"u", 0, REG_SZ, (const BYTE *)payload, (DWORD)sizeof(payload));
    chk_status("hkcu-set-value", st, ERROR_SUCCESS);

    cb = sizeof(buf);
    type = 0;
    st = RegQueryValueExW(hk, L"u", NULL, &type, buf, &cb);
    chk_status("hkcu-query-value", st, ERROR_SUCCESS);
    chk_true("hkcu-value-bytes",
             type == REG_SZ && cb == sizeof(payload) && memcmp(buf, payload, sizeof(payload)) == 0,
             "hkcu value bytes do not match");

    /* The fabricated key must carry the \Registry\User\<SID> path. */
    {
        PFN_NtQueryKey pfn = (PFN_NtQueryKey)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                                   "NtQueryKey");
        BYTE nb[2048];
        ULONG req = 0;

        if (pfn && pfn((HANDLE)hk, 3 /* KeyNameInformation */, nb, sizeof(nb), &req) == 0) {
            cag_test_nameinfo *ni = (cag_test_nameinfo *)nb;
            wchar_t full[1024];
            ULONG nl = ni->NameLength / sizeof(WCHAR);

            if (nl > 1023)
                nl = 1023;
            memcpy(full, ni->Name, nl * sizeof(WCHAR));
            full[nl] = 0;
            chk_true("hkcu-resolves-to-user-sid",
                     _wcsnicmp(full, L"\\Registry\\User\\S-1-", 19) == 0,
                     "key name does not start with \\Registry\\User\\S-1-");
        } else {
            failf("hkcu-resolves-to-user-sid", "NtQueryKey(KeyNameInformation) failed");
        }
    }

    RegCloseKey(hk);
}

static void test_token_sanity(void)
{
    HKEY a = NULL, b = NULL;
    LSTATUS st;
    BYTE buf[64];
    DWORD cb, type;
    DWORD dw = 0x2A;

    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, KEY_ALL_ACCESS, &a);
    chk_status("tokens-open-a", st, ERROR_SUCCESS);
    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, KEY_ALL_ACCESS, &b);
    chk_status("tokens-open-b", st, ERROR_SUCCESS);

    if (a && b) {
        chk_true("tokens-are-distinct", a != b, "two opens returned the same HKEY");
        chk_true("tokens-both-virtual", cag_reg_is_virtual_key(a) && cag_reg_is_virtual_key(b),
                 "HKEYs are not fabricated tokens");

        st = RegSetValueExW(a, L"tok", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));
        chk_status("tokens-set-through-a", st, ERROR_SUCCESS);

        cb = sizeof(buf);
        type = 0;
        st = RegQueryValueExW(b, L"tok", NULL, &type, buf, &cb);
        chk_status("tokens-query-through-b", st, ERROR_SUCCESS);
        chk_true("tokens-share-key-object",
                 type == REG_DWORD && cb == sizeof(dw) && memcmp(buf, &dw, sizeof(dw)) == 0,
                 "value set through A not visible through B");

        st = RegQueryValueExW(a, L"tok", NULL, &type, buf, &cb);
        chk_status("tokens-query-through-a", st, ERROR_SUCCESS);
    }
    if (a)
        RegCloseKey(a);
    if (b)
        RegCloseKey(b);
}

static void test_access_checks(void)
{
    HKEY hk = NULL;
    LSTATUS st;
    static const WCHAR v[] = L"x";

    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, KEY_READ, &hk);
    chk_status("access-open-read-only", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }

    st = RegSetValueExW(hk, L"denied", 0, REG_SZ, (const BYTE *)v, (DWORD)sizeof(v));
    chk_status("access-set-denied", st, ERROR_ACCESS_DENIED);

    st = RegDeleteValueW(hk, L"tok");
    chk_status("access-delete-denied", st, ERROR_ACCESS_DENIED);

    {
        HKEY hsub = NULL;

        st = RegCreateKeyExW(hk, L"DeniedSub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsub, NULL);
        chk_status("access-create-subkey-denied", st, ERROR_ACCESS_DENIED);
        if (hsub)
            RegCloseKey(hsub);
    }

    RegCloseKey(hk);
}

static void test_wow64_views(void)
{
    HKEY hk = NULL;
    LSTATUS st;
    DWORD dw = 7;
    BYTE buf[64];
    DWORD cb, type;

    st = RegCreateKeyExW(HKEY_LOCAL_MACHINE, g_wow, 0, NULL, 0,
                         KEY_ALL_ACCESS | KEY_WOW64_32KEY, NULL, &hk, NULL);
    chk_status("wow32-create", st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        st = RegSetValueExW(hk, L"v", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));
        chk_status("wow32-set", st, ERROR_SUCCESS);
        cb = sizeof(buf);
        type = 0;
        st = RegQueryValueExW(hk, L"v", NULL, &type, buf, &cb);
        chk_status("wow32-query", st, ERROR_SUCCESS);
        RegCloseKey(hk);
    }

    hk = NULL;
    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_wow, 0,
                       KEY_READ | KEY_WOW64_32KEY, &hk);
    chk_status("wow32-reopen", st, ERROR_SUCCESS);
    if (hk)
        RegCloseKey(hk);

    hk = NULL;
    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_wow, 0,
                       KEY_READ | KEY_WOW64_64KEY, &hk);
    chk_status("wow64-view-is-separate", st, ERROR_FILE_NOT_FOUND);
    if (hk)
        RegCloseKey(hk);
}

static void test_multi_value_and_rename(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    PFN_NtQueryMultipleValueKey pfnMulti =
        (PFN_NtQueryMultipleValueKey)(void *)GetProcAddress(ntdll, "NtQueryMultipleValueKey");
    PFN_NtRenameKey pfnRename = (PFN_NtRenameKey)(void *)GetProcAddress(ntdll, "NtRenameKey");
    HKEY hk = NULL, hs = NULL;
    LSTATUS st;
    DWORD a = 0xABCD, b = 0;
    BYTE vbuf[64];
    ULONG blen = sizeof(vbuf), required = 0;
    WCHAR name1[] = L"mv1";
    WCHAR name2[] = L"mv2";
    cag_test_kve entries[2];
    UNICODE_STRING newname;
    WCHAR sname[256];
    DWORD slen;
    DWORD i;
    int saw_renamed = 0, saw_old = 0;

    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, KEY_ALL_ACCESS, &hk);
    chk_status("multi-open-parent", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }

    st = RegSetValueExW(hk, L"mv1", 0, REG_DWORD, (const BYTE *)&a, sizeof(a));
    chk_status("multi-set-mv1", st, ERROR_SUCCESS);
    st = RegSetValueExW(hk, L"mv2", 0, REG_DWORD, (const BYTE *)&b, sizeof(b));
    chk_status("multi-set-mv2", st, ERROR_SUCCESS);

    memset(entries, 0, sizeof(entries));
    entries[0].ValueName.Buffer = name1;
    entries[0].ValueName.Length = (USHORT)(wcslen(name1) * sizeof(WCHAR));
    entries[0].ValueName.MaximumLength = entries[0].ValueName.Length;
    entries[1].ValueName.Buffer = name2;
    entries[1].ValueName.Length = (USHORT)(wcslen(name2) * sizeof(WCHAR));
    entries[1].ValueName.MaximumLength = entries[1].ValueName.Length;

    if (pfnMulti) {
        LONG st2 = pfnMulti((HANDLE)hk, entries, 2, vbuf, &blen, &required);

        chk_true("multi-query-status", st2 == 0, "NtQueryMultipleValueKey failed");
        chk_true("multi-query-length", blen == 8, "multi value buffer length is not 8");
        chk_true("multi-query-data",
                 entries[0].Type == REG_DWORD && entries[0].DataLength == 4 &&
                     entries[1].Type == REG_DWORD && entries[1].DataLength == 4 &&
                     memcmp(vbuf + entries[0].DataOffset, &a, 4) == 0 &&
                     memcmp(vbuf + entries[1].DataOffset, &b, 4) == 0,
                 "multi value data does not match");
    } else {
        failf("multi-query-status", "NtQueryMultipleValueKey not found");
    }

    st = RegCreateKeyExW(hk, L"RenameMe", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hs, NULL);
    chk_status("rename-create-sub", st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS)
        RegCloseKey(hs);

    hs = NULL;
    st = RegOpenKeyExW(hk, L"RenameMe", 0, KEY_ALL_ACCESS, &hs);
    chk_status("rename-open-sub", st, ERROR_SUCCESS);

    if (pfnRename && hs) {
        WCHAR target[] = L"Renamed";
        LONG st2;

        newname.Buffer = target;
        newname.Length = (USHORT)(wcslen(target) * sizeof(WCHAR));
        newname.MaximumLength = newname.Length;
        st2 = pfnRename((HANDLE)hs, &newname);
        chk_true("rename-status", st2 == 0, "NtRenameKey failed");
    } else {
        failf("rename-status", "NtRenameKey unavailable");
    }
    if (hs)
        RegCloseKey(hs);

    for (i = 0; i < 64; i++) {
        slen = 256;
        st = RegEnumKeyExW(hk, i, sname, &slen, NULL, NULL, NULL, NULL);
        if (st != ERROR_SUCCESS)
            break;
        if (wcscmp(sname, L"Renamed") == 0)
            saw_renamed = 1;
        if (wcscmp(sname, L"RenameMe") == 0)
            saw_old = 1;
    }
    chk_true("rename-visible", saw_renamed, "renamed subkey not enumerated");
    chk_true("rename-old-gone", !saw_old, "old subkey name still enumerated");

    RegCloseKey(hk);
}

static void test_tombstone(void)
{
    HKEY hk = NULL;
    LSTATUS st;
    WCHAR sname[256];
    DWORD slen;
    DWORD i;
    int found = 0;
    static const WCHAR real_value[] = L"real";

    /* The fixture key is a genuine HKCU key created before the hooks went in,
     * so deletes against it are real-handle deletes. */
    st = RegOpenKeyExW(HKEY_CURRENT_USER, g_tomb, 0, KEY_ALL_ACCESS, &hk);
    chk_status("tombstone-open-real", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }
    chk_true("tombstone-handle-is-real", !cag_reg_is_virtual_key(hk),
             "fixture key should have been a real handle");

    st = RegDeleteValueW(hk, L"keep");
    chk_status("tombstone-delete-real-value", st, ERROR_SUCCESS);

    {
        HKEY hq = NULL;

        st = RegOpenKeyExW(HKEY_CURRENT_USER, g_tomb, 0, KEY_READ, &hq);
        chk_status("tombstone-reopen-uses-overlay", st, ERROR_SUCCESS);
        if (st == ERROR_SUCCESS) {
            BYTE buf[64];
            DWORD cb = sizeof(buf);

            chk_true("tombstone-reopen-is-token", cag_reg_is_virtual_key(hq),
                     "reopen should see the overlay node");
            st = RegQueryValueExW(hq, L"keep", NULL, NULL, buf, &cb);
            chk_status("tombstone-value-hidden", st, ERROR_FILE_NOT_FOUND);
            RegCloseKey(hq);
        }
    }
    RegCloseKey(hk);

    st = RegDeleteKeyW(HKEY_CURRENT_USER, g_tomb);
    chk_status("tombstone-delete-real-key", st, ERROR_SUCCESS);

    {
        HKEY hgone = NULL;

        st = RegOpenKeyExW(HKEY_CURRENT_USER, g_tomb, 0, KEY_READ, &hgone);
        chk_status("tombstone-open-fails", st, ERROR_FILE_NOT_FOUND);
        if (hgone)
            RegCloseKey(hgone);
    }

    {
        int still_listed = 0;
        HKEY hsoft = NULL;

        st = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &hsoft);
        chk_status("tombstone-open-parent", st, ERROR_SUCCESS);
        if (st == ERROR_SUCCESS) {
            for (i = 0; i < 512; i++) {
                slen = 256;
                st = RegEnumKeyExW(hsoft, i, sname, &slen, NULL, NULL, NULL, NULL);
                if (st != ERROR_SUCCESS)
                    break;
                if (_wcsicmp(sname, g_tomb_leaf) == 0)
                    still_listed = 1;
            }
            chk_true("tombstone-hidden-from-enum", !still_listed,
                     "tombstoned key still enumerated");
            RegCloseKey(hsoft);
        }
    }

    /* Creating the path again clears the tombstone. */
    {
        HKEY hrev = NULL;

        st = RegCreateKeyExW(HKEY_CURRENT_USER, g_tomb, 0, NULL, 0,
                             KEY_ALL_ACCESS, NULL, &hrev, NULL);
        chk_status("tombstone-revive", st, ERROR_SUCCESS);
        if (hrev)
            RegCloseKey(hrev);
    }
    (void)found;
    (void)real_value;
}

static void make_real_fixture(void)
{
    HKEY hk = NULL;
    HKEY hv = NULL;
    HKEY hs = NULL;
    LSTATUS st = RegCreateKeyExW(HKEY_CURRENT_USER, g_tomb, 0, NULL, 0,
                                 KEY_ALL_ACCESS, NULL, &hk, NULL);

    if (st != ERROR_SUCCESS) {
        printf("FAIL fixture-create: status %ld\n", (long)st);
        g_fail++;
        g_checks++;
        return;
    }
    st = RegSetValueExW(hk, L"keep", 0, REG_SZ, (const BYTE *)L"real", (DWORD)sizeof(L"real"));
    if (st != ERROR_SUCCESS) {
        printf("FAIL fixture-set: status %ld\n", (long)st);
        g_fail++;
        g_checks++;
    }
    RegCloseKey(hk);

    /*
     * A second real fixture for the virtual-delete cases: a key with two
     * subkeys and three values exists in the real hive before the hooks go in,
     * so the runtime can be asked to hide something that genuinely exists.
     */
    st = RegCreateKeyExW(HKEY_CURRENT_USER, g_vdel, 0, NULL, 0,
                         KEY_ALL_ACCESS, NULL, &hk, NULL);
    if (st != ERROR_SUCCESS) {
        printf("FAIL fixture-vdelete-create: status %ld\n", (long)st);
        g_fail++;
        g_checks++;
        return;
    }
    if (RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)L"default-secret",
                       (DWORD)sizeof(L"default-secret")) != ERROR_SUCCESS ||
        RegSetValueExW(hk, L"Secret", 0, REG_SZ, (const BYTE *)L"secret",
                       (DWORD)sizeof(L"secret")) != ERROR_SUCCESS ||
        RegSetValueExW(hk, L"Control", 0, REG_SZ, (const BYTE *)L"control",
                       (DWORD)sizeof(L"control")) != ERROR_SUCCESS) {
        printf("FAIL fixture-vdelete-values\n");
        g_fail++;
        g_checks++;
    }
    if (RegCreateKeyExW(hk, L"HiddenSub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hv, NULL) !=
            ERROR_SUCCESS ||
        RegCreateKeyExW(hv, L"Innermost", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hs, NULL) !=
            ERROR_SUCCESS) {
        printf("FAIL fixture-vdelete-subkeys\n");
        g_fail++;
        g_checks++;
    }
    if (hs)
        RegCloseKey(hs);
    if (hv)
        RegCloseKey(hv);
    hv = NULL;
    if (RegCreateKeyExW(hk, L"KeepSub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hv, NULL) !=
        ERROR_SUCCESS) {
        printf("FAIL fixture-vdelete-keepsub\n");
        g_fail++;
        g_checks++;
    }
    if (hv)
        RegCloseKey(hv);
    RegCloseKey(hk);
}

/* The real fixture tree must survive every virtual-delete case untouched. */
static void check_real_vdelete_fixture(void)
{
    HKEY hk = NULL;
    LSTATUS st;
    BYTE buf[64];
    DWORD cb = sizeof(buf), type = 0;

    st = RegOpenKeyExW(HKEY_CURRENT_USER, g_vdel_hidden, 0, KEY_READ,
                       &hk);
    chk_status("vdelete-real-hidden-sub-intact", st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS)
        RegCloseKey(hk);
    hk = NULL;

    st = RegOpenKeyExW(HKEY_CURRENT_USER, g_vdel, 0, KEY_READ, &hk);
    chk_status("vdelete-real-key-intact", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS)
        return;
    st = RegQueryValueExW(hk, L"Secret", NULL, &type, buf, &cb);
    chk_status("vdelete-real-secret-intact", st, ERROR_SUCCESS);
    chk_true("vdelete-real-secret-bytes",
             type == REG_SZ && cb == sizeof(L"secret") &&
                 memcmp(buf, L"secret", sizeof(L"secret")) == 0,
             "the hidden value was modified in the real hive");
    RegCloseKey(hk);
}

static void check_real_fixture(void)
{
    HKEY hk = NULL;
    LSTATUS st;
    BYTE buf[64];
    DWORD cb = sizeof(buf), type = 0;
    static const WCHAR real_value[] = L"real";

    st = RegOpenKeyExW(HKEY_CURRENT_USER, g_tomb, 0, KEY_READ, &hk);
    chk_status("real-fixture-key-intact", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }
    st = RegQueryValueExW(hk, L"keep", NULL, &type, buf, &cb);
    chk_status("real-fixture-value-intact", st, ERROR_SUCCESS);
    chk_true("real-fixture-value-bytes",
             type == REG_SZ && cb == sizeof(real_value) &&
                 memcmp(buf, real_value, sizeof(real_value)) == 0,
             "fixture value was modified");
    RegCloseKey(hk);
}

static void remove_real_fixture(void)
{
    /* RegDeleteTree removes the whole per-run subtree whatever an earlier
     * failure left below it; a plain RegDeleteKey would refuse a non-empty key
     * and turn one failure into a leftover. */
    RegDeleteTreeW(HKEY_CURRENT_USER, g_tomb);
    RegDeleteTreeW(HKEY_CURRENT_USER, g_vdel);
}

/*
 * Virtual delete for the registry: a key and a value that really exist in the
 * hive must be invisible, while their neighbours stay readable. The fixture is
 * created before the hooks go in (make_real_fixture), so these are genuine
 * real-hive entries.
 */
static void test_vdelete(void)
{
    HKEY hk = NULL;
    HKEY hs = NULL;
    LSTATUS st;
    WCHAR name[256];
    DWORD i;
    DWORD nlen;
    DWORD cb;
    DWORD type;
    BYTE buf[128];
    int saw_hidden_sub = 0;
    int saw_keep_sub = 0;
    int saw_secret = 0;
    int saw_control = 0;
    int saw_default = 0;

    /* A hive root is never hidden. */
    chk_result("vdelete-refuse-hive-root",
               cag_reg_add_deleted_key(cag_reg_current(), L"HKLM"), CAG_ERR_INVALID_ARG);

    chk_result("vdelete-add-key",
               cag_reg_add_deleted_key(cag_reg_current(),
                                       g_vdel_hkcu_hidden),
               CAG_OK);
    chk_result("vdelete-add-value",
               cag_reg_add_deleted_value(cag_reg_current(),
                                         g_vdel_hkcu, L"Secret"),
               CAG_OK);
    chk_result("vdelete-add-default-value",
               cag_reg_add_deleted_value(cag_reg_current(),
                                         g_vdel_hkcu, NULL),
               CAG_OK);

    /* 1. The hidden key is gone, and so is everything below it. */
    st = RegOpenKeyExW(HKEY_CURRENT_USER, g_vdel_hidden, 0, KEY_READ,
                       &hs);
    chk_status("vdelete-open-hidden-key", st, ERROR_FILE_NOT_FOUND);
    if (hs)
        RegCloseKey(hs);
    hs = NULL;
    st = RegOpenKeyExW(HKEY_CURRENT_USER, g_vdel_inner, 0,
                       KEY_READ, &hs);
    chk_status("vdelete-open-key-below-hidden", st, ERROR_FILE_NOT_FOUND);
    if (hs)
        RegCloseKey(hs);
    hs = NULL;

    /* 2. The parent still opens and no longer lists it. */
    st = RegOpenKeyExW(HKEY_CURRENT_USER, g_vdel, 0, KEY_READ, &hk);
    chk_status("vdelete-open-parent", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS)
        return;
    chk_true("vdelete-parent-is-token", cag_reg_is_virtual_key(hk),
             "the parent should resolve to the overlay node");

    for (i = 0; i < 64; i++) {
        nlen = 256;
        st = RegEnumKeyExW(hk, i, name, &nlen, NULL, NULL, NULL, NULL);
        if (st != ERROR_SUCCESS)
            break;
        if (_wcsicmp(name, L"HiddenSub") == 0)
            saw_hidden_sub = 1;
        if (_wcsicmp(name, L"KeepSub") == 0)
            saw_keep_sub = 1;
    }
    chk_true("vdelete-enum-key-hidden", !saw_hidden_sub,
             "a virtually deleted key is still enumerated");
    chk_true("vdelete-enum-key-control", saw_keep_sub,
             "the control subkey disappeared from the enumeration");

    /* 3. The hidden value and the hidden default value are unreadable. */
    cb = sizeof(buf);
    type = 0;
    st = RegQueryValueExW(hk, L"Secret", NULL, &type, buf, &cb);
    chk_status("vdelete-query-hidden-value", st, ERROR_FILE_NOT_FOUND);

    cb = sizeof(buf);
    type = 0;
    st = RegQueryValueExW(hk, NULL, NULL, &type, buf, &cb);
    chk_status("vdelete-query-hidden-default", st, ERROR_FILE_NOT_FOUND);

    /* 4. The control value is untouched. */
    cb = sizeof(buf);
    type = 0;
    st = RegQueryValueExW(hk, L"Control", NULL, &type, buf, &cb);
    chk_status("vdelete-query-control-value", st, ERROR_SUCCESS);
    chk_true("vdelete-control-value-bytes",
             type == REG_SZ && cb == sizeof(L"control") &&
                 memcmp(buf, L"control", sizeof(L"control")) == 0,
             "the control value changed");

    /* 5. Neither hidden value is enumerated. */
    for (i = 0; i < 64; i++) {
        nlen = 256;
        cb = sizeof(buf);
        st = RegEnumValueW(hk, i, name, &nlen, NULL, &type, buf, &cb);
        if (st != ERROR_SUCCESS)
            break;
        if (nlen == 0)
            saw_default = 1;
        else if (_wcsicmp(name, L"Secret") == 0)
            saw_secret = 1;
        else if (_wcsicmp(name, L"Control") == 0)
            saw_control = 1;
    }
    chk_true("vdelete-enum-value-hidden", !saw_secret,
             "a virtually deleted value is still enumerated");
    chk_true("vdelete-enum-value-default-hidden", !saw_default,
             "the virtually deleted default value is still enumerated");
    chk_true("vdelete-enum-value-control", saw_control,
             "the control value disappeared from the enumeration");

    RegCloseKey(hk);
    hk = NULL;

    /* 6. Re-creating the key clears the tombstone: that is the documented
     * "delete, then create again" behaviour, and it keeps the store usable. */
    st = RegCreateKeyExW(HKEY_CURRENT_USER, g_vdel_hidden, 0, NULL, 0,
                         KEY_ALL_ACCESS, NULL, &hs, NULL);
    chk_status("vdelete-recreate-revives", st, ERROR_SUCCESS);
    if (hs)
        RegCloseKey(hs);
}

static void test_info_class_semantics(void)
{
    PFN_NtQueryKey pfnQk = (PFN_NtQueryKey)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                                 "NtQueryKey");
    PFN_NtQueryValueKey pfnQv =
        (PFN_NtQueryValueKey)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                    "NtQueryValueKey");
    HKEY hk = NULL;
    LSTATUS st;
    BYTE tiny[8];
    ULONG req = 0;
    LONG st2;

    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, KEY_ALL_ACCESS, &hk);
    chk_status("info-open", st, ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        if (hk)
            RegCloseKey(hk);
        return;
    }

    if (pfnQk) {
        /* KeyNameInformation with an 8 byte buffer must overflow and report the
         * exact required length. */
        st2 = pfnQk((HANDLE)hk, 3, tiny, sizeof(tiny), &req);
        chk_true("info-keyname-overflow",
                 st2 == (LONG)0x80000005L && req > sizeof(tiny),
                 "KeyNameInformation did not return STATUS_BUFFER_OVERFLOW + length");

        {
            BYTE *big = (BYTE *)malloc(req);
            ULONG req2 = 0;

            st2 = pfnQk((HANDLE)hk, 3, big, req, &req2);
            chk_true("info-keyname-fits",
                     st2 == 0 && req2 == req && ((cag_test_nameinfo *)big)->NameLength == req - 4,
                     "KeyNameInformation did not fill the required buffer");
            free(big);
        }

        /* KeyFullInformation on a small buffer. */
        req = 0;
        st2 = pfnQk((HANDLE)hk, 2, tiny, sizeof(tiny), &req);
        chk_true("info-full-overflow",
                 st2 == (LONG)0x80000005L && req >= sizeof(tiny),
                 "KeyFullInformation did not report the required length");
    } else {
        failf("info-keyname-overflow", "NtQueryKey unavailable");
    }

    if (pfnQv) {
        WCHAR vn[] = L"value2";
        UNICODE_STRING us;

        us.Buffer = vn;
        us.Length = (USHORT)(wcslen(vn) * sizeof(WCHAR));
        us.MaximumLength = us.Length;

        req = 0;
        st2 = pfnQv((HANDLE)hk, &us, 2 /* KeyValuePartialInformation */, tiny, 4, &req);
        chk_true("info-value-overflow",
                 st2 == (LONG)0x80000005L && req == 16,
                 "KeyValuePartialInformation did not report STATUS_BUFFER_OVERFLOW + 16");

        {
            BYTE buf[64];
            ULONG req2 = 0;

            st2 = pfnQv((HANDLE)hk, &us, 2, buf, sizeof(buf), &req2);
            chk_true("info-value-partial",
                     st2 == 0 && req2 == 16 && *(ULONG *)(buf + 4) == 4,
                     "KeyValuePartialInformation did not return the 4 byte DWORD");
        }

        req = 0;
        st2 = pfnQv((HANDLE)hk, &us, 1 /* KeyValueFullInformation */, tiny, sizeof(tiny), &req);
        chk_true("info-value-full-overflow",
                 st2 == (LONG)0x80000005L && req >= 16,
                 "KeyValueFullInformation did not report the required length");
    } else {
        failf("info-value-overflow", "NtQueryValueKey unavailable");
    }

    /* Change notification is virtualised: an asynchronous watch on a token arms
     * here and fires on the next virtual write. The full semantics (sync,
     * one-shot, subtree, filters, hive roots) are tests/test_reg_notify.c. */
    {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        DWORD fired = WAIT_FAILED;

        st = ERROR_INVALID_HANDLE;
        if (ev) {
            st = RegNotifyChangeKeyValue(hk, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
            if (st == ERROR_SUCCESS) {
                DWORD v = 1;

                RegSetValueExW(hk, L"notify-probe", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
                fired = WaitForSingleObject(ev, 5000);
            }
            CloseHandle(ev);
        }
        chk_true("notify-virtual-watch-fires",
                 st == ERROR_SUCCESS && fired == WAIT_OBJECT_0,
                 "RegNotifyChangeKeyValue did not fire for a virtual write");
    }

    RegCloseKey(hk);

    /* A write-only handle must not be able to read. */
    hk = NULL;
    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, KEY_SET_VALUE, &hk);
    chk_status("access-open-write-only", st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        DWORD cb = sizeof(tiny);

        st = RegQueryValueExW(hk, L"value2", NULL, NULL, tiny, &cb);
        chk_status("access-query-denied", st, ERROR_ACCESS_DENIED);
        {
            WCHAR nm[64];
            DWORD nl = 64;

            st = RegEnumValueW(hk, 0, nm, &nl, NULL, NULL, tiny, &cb);
            chk_status("access-enum-values-denied", st, ERROR_ACCESS_DENIED);
        }
        RegCloseKey(hk);
    }
}

static void test_real_hive_untouched(void)
{
    HKEY hk = NULL;
    LSTATUS st;
    DWORD cb;
    BYTE buf[512];

    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, KEY_READ, &hk);
    chk_status("real-hklm-key-absent", st, ERROR_FILE_NOT_FOUND);
    if (hk)
        RegCloseKey(hk);
    hk = NULL;

    st = RegOpenKeyExW(HKEY_CURRENT_USER, g_hkcu, 0, KEY_READ, &hk);
    chk_status("real-hkcu-key-absent", st, ERROR_FILE_NOT_FOUND);
    if (hk)
        RegCloseKey(hk);
    hk = NULL;

    st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
                       0, KEY_READ, &hk);
    chk_status("real-key-still-visible", st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        cb = sizeof(buf);
        st = RegQueryValueExW(hk, L"CAGTestOverlay", NULL, NULL, buf, &cb);
        chk_status("real-hive-no-virtual-value", st, ERROR_FILE_NOT_FOUND);
        RegCloseKey(hk);
    }

    check_real_fixture();
    check_real_vdelete_fixture();
}

int main(void)
{
    cag_reg *reg = NULL;
    int rc = 1;

    printf("CAgent virtual registry test\n");
    fflush(stdout);

    make_run_names();
    make_real_fixture();

    reg = cag_reg_create();
    chk_true("create-store", reg != NULL, "cag_reg_create returned NULL");
    if (!reg)
        goto cleanup;

    chk_result("add-overlay-value",
               cag_reg_add_value(reg, L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
                                 L"CAGTestOverlay", REG_SZ, L"overlay-data",
                                 (DWORD)sizeof(L"overlay-data"), 0),
               CAG_OK);

    chk_result("install-hooks", cag_reg_install(reg), CAG_OK);
    if (cag_reg_current() != reg)
        goto cleanup;

    test_create_set_query();
    test_overlay();
    test_passthrough();
    test_hkcu();
    test_token_sanity();
    test_access_checks();
    test_wow64_views();
    test_multi_value_and_rename();
    test_info_class_semantics();
    test_tombstone();
    test_vdelete();

    cag_reg_uninstall();
    chk_true("uninstall-hooks", cag_reg_current() == NULL, "cag_reg_current not cleared");

    /* Re-installing must work and must bring the virtual view back. */
    chk_result("reinstall-hooks", cag_reg_install(reg), CAG_OK);
    {
        HKEY h = NULL;
        LSTATUS s2 = RegOpenKeyExW(HKEY_LOCAL_MACHINE, g_vroot, 0, KEY_READ, &h);

        chk_status("reinstall-virtual-visible", s2, ERROR_SUCCESS);
        if (h)
            RegCloseKey(h);
    }
    cag_reg_uninstall();
    chk_true("uninstall-hooks-again", cag_reg_current() == NULL, "cag_reg_current not cleared");

    test_real_hive_untouched();
    rc = (g_fail == 0) ? 0 : 1;

cleanup:
    /* One exit point: whatever path got here, the hooks come off first and the
     * per-run real fixtures come out of HKCU. A failure can therefore never
     * leave state for the next run. */
    if (reg) {
        if (cag_reg_current() == reg)
            cag_reg_uninstall();
        cag_reg_destroy(reg);
    }
    remove_real_fixture();

    if (rc == 0) {
        printf("ALL PASS (%d checks)\n", g_checks);
    } else {
        printf("FAILURES: %d of %d checks\n", g_fail, g_checks);
    }
    return rc;
}
