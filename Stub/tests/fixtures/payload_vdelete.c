/*
 * payload_vdelete.c -- proves, from inside a packed CAgent stub, that the
 * container's --vdelete entries really hide things that exist on the machine.
 *
 * The real paths and the real registry key are created by tests/test_vdelete.c
 * and handed over in the environment, so this program never guesses:
 *
 *   CAG_VDELETE_DIR           the real fixture directory
 *   CAG_VDELETE_FILE          a real file in it, hidden by --vdelete
 *   CAG_VDELETE_CONTROL       a real file in it, NOT hidden (control)
 *   CAG_VDELETE_HIDDEN_DIR    a real directory in it, hidden by --vdelete
 *   CAG_VDELETE_INNER         a real file inside that directory
 *   CAG_VDELETE_ALIAS_REAL    a real file, hidden through --vdelete <vpath>=<real>
 *   CAG_VDELETE_ALIAS_CTRL    a real file, NOT hidden (control for the alias)
 *   CAG_VDELETE_KEY           the HKCU-relative key that carries the fixtures
 *
 * Every check prints the code it actually observed next to the code it
 * expected; the process exits 0 only when every one of them matched.
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "advapi32.lib")

#define ALIAS_VPATH L"C:\\cagent-vdelete-alias.txt"

static int g_fail;

static void observed(const char *id, const char *what, long got, long want)
{
    printf("VDEL %s %-52s got=%ld (0x%08lX) want=%ld %s\n", id, what, got,
           (unsigned long)got, want, got == want ? "OK" : "MISMATCH");
    if (got != want)
        g_fail++;
    fflush(stdout);
}

static void condition(const char *id, const char *what, int ok)
{
    printf("VDEL %s %-52s %s\n", id, what, ok ? "OK" : "MISMATCH");
    if (!ok)
        g_fail++;
    fflush(stdout);
}

static BOOL env_path(const wchar_t *name, wchar_t *out, DWORD cch)
{
    DWORD n = GetEnvironmentVariableW(name, out, cch);

    if (n == 0 || n >= cch) {
        printf("VDEL setup missing environment variable %ls\n", name);
        g_fail++;
        return FALSE;
    }
    return TRUE;
}

int main(void)
{
    wchar_t dir[1024], secret[1024], control[1024], hidden_dir[1024], inner[1024];
    wchar_t alias_real[1024], alias_ctrl[1024], key[512], sub[640], pattern[1200];
    int found_count = 0;
    int i;
    int saw_secret = 0, saw_hidden_dir = 0, saw_control = 0, saw_alias_real = 0;
    int saw_alias_ctrl = 0;
    int saw_hidden_key = 0, saw_keep_key = 0;
    int saw_secret_value = 0, saw_control_value = 0, saw_default_value = 0;
    HKEY hk = NULL;
    LSTATUS st;
    WIN32_FIND_DATAW fd;
    HANDLE find;
    HANDLE file;
    DWORD got = 0;
    char text[64];

    if (!env_path(L"CAG_VDELETE_DIR", dir, 1024) ||
        !env_path(L"CAG_VDELETE_FILE", secret, 1024) ||
        !env_path(L"CAG_VDELETE_CONTROL", control, 1024) ||
        !env_path(L"CAG_VDELETE_HIDDEN_DIR", hidden_dir, 1024) ||
        !env_path(L"CAG_VDELETE_INNER", inner, 1024) ||
        !env_path(L"CAG_VDELETE_ALIAS_REAL", alias_real, 1024) ||
        !env_path(L"CAG_VDELETE_ALIAS_CTRL", alias_ctrl, 1024) ||
        !env_path(L"CAG_VDELETE_KEY", key, 512))
        return 2;

    printf("VDELETE: running as %ls\n", GetCommandLineW());
    fflush(stdout);

    /* (a) The deleted real file cannot be opened or probed. */
    SetLastError(0);
    {
        DWORD attrs = GetFileAttributesW(secret);

        observed("a1", "GetFileAttributesW(secret.txt) error", (long)GetLastError(),
                 ERROR_FILE_NOT_FOUND);
        condition("a2", "GetFileAttributesW(secret.txt) INVALID", attrs == INVALID_FILE_ATTRIBUTES);
    }
    SetLastError(0);
    file = CreateFileW(secret, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, 0, NULL);
    observed("a3", "CreateFileW(secret.txt) error", (long)GetLastError(),
             ERROR_FILE_NOT_FOUND);
    condition("a4", "CreateFileW(secret.txt) failed", file == INVALID_HANDLE_VALUE);
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);

    /* (a5) The real path behind the <vpath>=<realpath> form is hidden too, and
     * the virtual spelling of the same entry is a name that does not exist. */
    SetLastError(0);
    {
        DWORD attrs = GetFileAttributesW(alias_real);

        observed("a5", "GetFileAttributesW(alias real path) error", (long)GetLastError(),
                 ERROR_FILE_NOT_FOUND);
        condition("a6", "GetFileAttributesW(alias real path) INVALID",
                  attrs == INVALID_FILE_ATTRIBUTES);
    }
    SetLastError(0);
    file = CreateFileW(ALIAS_VPATH, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    observed("a7", "CreateFileW(alias vpath) error", (long)GetLastError(),
             ERROR_FILE_NOT_FOUND);
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);

    /* (b) Directory enumeration loses the deleted names, keeps the others. */
    if (swprintf_s(pattern, 1200, L"%s\\*", dir) <= 0) {
        printf("VDEL setup cannot build the enumeration pattern\n");
        return 2;
    }
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE) {
        printf("VDEL b1 FindFirstFileW failed, error=%lu\n", (unsigned long)GetLastError());
        g_fail++;
    } else {
        do {
            found_count++;
            if (_wcsicmp(fd.cFileName, L"secret.txt") == 0)
                saw_secret = 1;
            else if (_wcsicmp(fd.cFileName, L"hidden_dir") == 0)
                saw_hidden_dir = 1;
            else if (_wcsicmp(fd.cFileName, L"control.txt") == 0)
                saw_control = 1;
            else if (_wcsicmp(fd.cFileName, L"alias_real.txt") == 0)
                saw_alias_real = 1;
            else if (_wcsicmp(fd.cFileName, L"alias_control.txt") == 0)
                saw_alias_ctrl = 1;
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }
    condition("b1", "FindFirstFile: secret.txt absent", !saw_secret);
    condition("b2", "FindFirstFile: hidden_dir absent", !saw_hidden_dir);
    condition("b3", "FindFirstFile: control.txt present", saw_control);
    condition("b4", "FindFirstFile: hidden alias real path absent", !saw_alias_real);
    condition("b5", "FindFirstFile: control alias present", saw_alias_ctrl);
    observed("b6", "FindFirstFile entries still listed", (long)found_count, 2);

    /* (c) The deleted registry key and its subtree are gone. */
    if (swprintf_s(sub, 640, L"%s\\HiddenKey\\Innermost", key) <= 0) {
        printf("VDEL setup cannot build the key path\n");
        return 2;
    }
    st = RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_READ, &hk);
    observed("c1", "RegOpenKeyEx(key\\HiddenKey\\Innermost)", (long)st, ERROR_FILE_NOT_FOUND);
    if (hk)
        RegCloseKey(hk);
    hk = NULL;

    if (swprintf_s(sub, 640, L"%s\\HiddenKey", key) > 0) {
        st = RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_READ, &hk);
        observed("c2", "RegOpenKeyEx(key\\HiddenKey)", (long)st, ERROR_FILE_NOT_FOUND);
        if (hk)
            RegCloseKey(hk);
        hk = NULL;
    }

    st = RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, KEY_READ, &hk);
    observed("c3", "RegOpenKeyEx(key) control open", (long)st, ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        for (i = 0; i < 64; i++) {
            wchar_t name[256];
            DWORD nlen = 256;

            st = RegEnumKeyExW(hk, i, name, &nlen, NULL, NULL, NULL, NULL);
            if (st != ERROR_SUCCESS)
                break;
            if (_wcsicmp(name, L"HiddenKey") == 0)
                saw_hidden_key = 1;
            if (_wcsicmp(name, L"KeepKey") == 0)
                saw_keep_key = 1;
        }
        condition("c4", "RegEnumKeyEx: HiddenKey absent", !saw_hidden_key);
        condition("c5", "RegEnumKeyEx: KeepKey present", saw_keep_key);

        /* (d) The deleted values are unreachable and unlisted. */
        {
            BYTE buf[128];
            DWORD cb = sizeof(buf), type = 0;

            st = RegQueryValueExW(hk, L"Secret", NULL, &type, buf, &cb);
            observed("d1", "RegQueryValueEx(Secret)", (long)st, ERROR_FILE_NOT_FOUND);

            cb = sizeof(buf);
            type = 0;
            st = RegQueryValueExW(hk, NULL, NULL, &type, buf, &cb);
            observed("d2", "RegQueryValueEx(default)", (long)st, ERROR_FILE_NOT_FOUND);

            cb = sizeof(buf);
            type = 0;
            st = RegQueryValueExW(hk, L"Control", NULL, &type, buf, &cb);
            observed("e1", "RegQueryValueEx(Control) control", (long)st, ERROR_SUCCESS);
            condition("e2", "RegQueryValueEx(Control) bytes",
                      type == REG_SZ && cb == sizeof(L"control") &&
                          memcmp(buf, L"control", sizeof(L"control")) == 0);
        }

        for (i = 0; i < 64; i++) {
            wchar_t name[256];
            DWORD nlen = 256;
            DWORD cb = 0;
            DWORD type = 0;

            st = RegEnumValueW(hk, i, name, &nlen, NULL, &type, NULL, NULL);
            if (st != ERROR_SUCCESS)
                break;
            if (nlen == 0)
                saw_default_value = 1;
            else if (_wcsicmp(name, L"Secret") == 0)
                saw_secret_value = 1;
            else if (_wcsicmp(name, L"Control") == 0)
                saw_control_value = 1;
        }
        condition("d3", "RegEnumValue: Secret absent", !saw_secret_value);
        condition("d4", "RegEnumValue: default absent", !saw_default_value);
        condition("d5", "RegEnumValue: Control present", saw_control_value);
        RegCloseKey(hk);
    }

    /* (e) The control file is undisturbed, byte for byte. */
    memset(text, 0, sizeof(text));
    file = CreateFileW(control, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, 0, NULL);
    condition("e3", "CreateFileW(control.txt) succeeds", file != INVALID_HANDLE_VALUE);
    if (file != INVALID_HANDLE_VALUE) {
        BOOL read_ok = ReadFile(file, text, 16, &got, NULL);

        CloseHandle(file);
        condition("e4", "ReadFile(control.txt) == \"control\\n\"",
                  read_ok && got == 8 && memcmp(text, "control\n", 8) == 0);
    }

    printf("VDELETE %s (%d mismatch(es))\n", g_fail ? "FAILED" : "OK", g_fail);
    fflush(stdout);
    return g_fail ? 1 : 0;
}
