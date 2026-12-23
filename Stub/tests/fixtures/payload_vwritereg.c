/*
 * payload_vwritereg.c -- proves, from inside a packed CAgent stub, that a pack
 * built with --virtualize-writes keeps every registry write, create and delete
 * in the in-process store.
 *
 * tests/test_vwritereg.c creates a real key tree under HKCU\Software, records
 * its values, then packs this payload. Everything here runs behind the stub's
 * detours, so every answer below is what the payload sees:
 *
 *   CAG_VWREG_KEY      HKCU-relative path of the fixture key
 *                      (RealValue, KeepValue, DelValue, DelSub, StaySub, EnumSub)
 *   CAG_VWREG_CONTROL  HKCU-relative path of a sibling key nobody writes to
 *                      (CtrlValue, CtrlSub)
 *   CAG_VWREG_WRITE    the REG_SZ data written over RealValue
 *   CAG_VWREG_MODE     optional; "write" only writes RealValue and reads it
 *                      back (the off-by-default run), anything else runs the
 *                      full sequence
 *
 * The exit code is 0 only when every check about the payload's own view
 * matched. Whether the real hive changed is decided by the parent test, which
 * owns the registry outside the sandbox.
 */

#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

typedef LONG(WINAPI *PFN_RENAME_KEY)(HANDLE, PUNICODE_STRING);

static int g_fail;

static void check(const char *id, const char *what, int ok)
{
    printf("VWREG %s %-56s %s\n", id, what, ok ? "OK" : "MISMATCH");
    if (!ok)
        g_fail++;
    fflush(stdout);
}

static void note_str(const char *id, const char *what, const wchar_t *value)
{
    printf("VWREG %s %-56s \"%ls\"\n", id, what, value ? value : L"(null)");
    fflush(stdout);
}

static void note_num(const char *id, const char *what, long long value)
{
    printf("VWREG %s %-56s %lld\n", id, what, value);
    fflush(stdout);
}

static BOOL env_text(const wchar_t *name, wchar_t *out, DWORD cch, BOOL required)
{
    DWORD n = GetEnvironmentVariableW(name, out, cch);

    if (n == 0 || n >= cch) {
        if (required) {
            printf("VWREG setup missing environment variable %ls\n", name);
            g_fail++;
        }
        out[0] = L'\0';
        return FALSE;
    }
    return TRUE;
}

/* Reads a REG_SZ value; *out is always NUL-terminated. */
static LSTATUS query_string(HKEY key, const wchar_t *name, wchar_t *out, DWORD chars)
{
    DWORD bytes = chars * sizeof(wchar_t);
    LSTATUS st;

    if (chars == 0)
        return ERROR_INVALID_PARAMETER;
    out[0] = L'\0';
    st = RegQueryValueExW(key, name, NULL, NULL, (BYTE *)out, &bytes);
    if (st == ERROR_SUCCESS) {
        DWORD n = bytes / sizeof(wchar_t);

        if (n >= chars)
            n = chars - 1;
        out[n] = L'\0';
    }
    return st;
}

static BOOL has_subkey(HKEY key, const wchar_t *want)
{
    DWORD index;

    for (index = 0;; index++) {
        wchar_t name[256];
        DWORD cch = (DWORD)(sizeof(name) / sizeof(name[0]));
        LSTATUS st = RegEnumKeyExW(key, index, name, &cch, NULL, NULL, NULL, NULL);

        if (st != ERROR_SUCCESS)
            return FALSE;
        if (_wcsicmp(name, want) == 0)
            return TRUE;
    }
}

static BOOL has_value(HKEY key, const wchar_t *want)
{
    DWORD index;

    for (index = 0;; index++) {
        wchar_t name[256];
        DWORD cch = (DWORD)(sizeof(name) / sizeof(name[0]));
        LSTATUS st = RegEnumValueW(key, index, name, &cch, NULL, NULL, NULL, NULL);

        if (st != ERROR_SUCCESS)
            return FALSE;
        if (_wcsicmp(name, want) == 0)
            return TRUE;
    }
}

/* The class string of a key. A store token only reports one when the key's
 * snapshot carried it (cag_key_materialize copies the class with the values),
 * so this doubles as the copy-on-write probe: the control key was never
 * written, so a class can only come from the real hive. */
static LSTATUS query_class(HKEY key, wchar_t *out, DWORD chars)
{
    DWORD cch = chars;
    LSTATUS st;

    if (chars == 0)
        return ERROR_INVALID_PARAMETER;
    out[0] = L'\0';
    st = RegQueryInfoKeyW(key, out, &cch, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    if (st == ERROR_SUCCESS) {
        if (cch < chars)
            out[cch] = L'\0';
        else
            out[chars - 1] = L'\0';
    }
    return st;
}

int main(void)
{
    wchar_t key_path[1024], ctrl_path[1024], write_data[512], mode[32];
    HKEY main_key = NULL;
    HKEY read_key = NULL;
    HKEY ctrl_key = NULL;
    HKEY sub = NULL;
    HKEY reopened = NULL;
    wchar_t text[512];
    DWORD disposition = 0;
    LSTATUS st;
    BOOL write_only;

    if (!env_text(L"CAG_VWREG_KEY", key_path, 1024, TRUE) ||
        !env_text(L"CAG_VWREG_CONTROL", ctrl_path, 1024, TRUE) ||
        !env_text(L"CAG_VWREG_WRITE", write_data, 512, TRUE))
        return 2;
    write_only = env_text(L"CAG_VWREG_MODE", mode, 32, FALSE) && !_wcsicmp(mode, L"write");

    printf("VWREG start: key=%ls mode=%ls\n", key_path, write_only ? L"write" : L"full");
    fflush(stdout);

    /* Off-by-default run: only a value write, so a pack without the flag is
     * shown to reach the hive without also creating and deleting real keys.
     * The read-back is the same either way; the parent test decides where the
     * bytes landed. */
    if (write_only) {
        st = RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_SET_VALUE | KEY_QUERY_VALUE,
                           &main_key);
        check("z0", "open the fixture key with KEY_SET_VALUE", st == ERROR_SUCCESS);
        if (st == ERROR_SUCCESS) {
            st = RegSetValueExW(main_key, L"RealValue", 0, REG_SZ,
                                (const BYTE *)write_data,
                                (DWORD)((wcslen(write_data) + 1) * sizeof(wchar_t)));
            check("z1", "RegSetValueExW(RealValue)", st == ERROR_SUCCESS);
            st = query_string(main_key, L"RealValue", text, 512);
            note_str("z2", "RealValue read back", text);
            check("z2", "the value reads back", st == ERROR_SUCCESS &&
                                                 wcscmp(text, write_data) == 0);
            RegCloseKey(main_key);
            main_key = NULL;
        }
        printf("VWREG %s (%d failure(s))\n", g_fail ? "MISMATCH" : "OK", g_fail);
        fflush(stdout);
        return g_fail ? 1 : 0;
    }

    st = RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_ALL_ACCESS, &main_key);
    check("a0", "open the real fixture key with KEY_ALL_ACCESS", st == ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        printf("VWREG open failed with %ld\n", (long)st);
        return 1;
    }

    /* (a) set a value that exists for real, read it back --------------------- */
    st = RegSetValueExW(main_key, L"RealValue", 0, REG_SZ, (const BYTE *)write_data,
                        (DWORD)((wcslen(write_data) + 1) * sizeof(wchar_t)));
    check("a1", "RegSetValueExW(RealValue) on a real value", st == ERROR_SUCCESS);
    note_num("a1s", "set status", (long long)st);

    st = query_string(main_key, L"RealValue", text, 512);
    note_str("a2", "RealValue read back on the same handle", text);
    check("a2", "the payload reads its own new data", st == ERROR_SUCCESS &&
                                                       wcscmp(text, write_data) == 0);

    RegCloseKey(main_key);
    main_key = NULL;
    st = RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_READ, &read_key);
    check("a3o", "re-open the key read-only", st == ERROR_SUCCESS);
    st = query_string(read_key, L"RealValue", text, 512);
    note_str("a3", "RealValue read back through a fresh read-only open", text);
    check("a3", "a later read-only open sees the store copy",
          st == ERROR_SUCCESS && wcscmp(text, write_data) == 0);

    st = query_string(read_key, L"KeepValue", text, 512);
    note_str("a4", "KeepValue (a real value nobody wrote)", text);
    check("a4", "the key's other real values are still readable",
          st == ERROR_SUCCESS && wcscmp(text, L"keep-original") == 0);

    /* Re-open the key writable again for the create/delete cases: a read-only
     * handle correctly refuses them (which is what a real key would do too). */
    st = RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_ALL_ACCESS, &main_key);
    check("c0", "re-open the key with KEY_ALL_ACCESS", st == ERROR_SUCCESS);
    if (st != ERROR_SUCCESS) {
        printf("VWREG MISMATCH (%d failure(s))\n", g_fail);
        return 1;
    }

    /* (c) create a key and a value that do not exist ------------------------- */
    st = RegCreateKeyExW(main_key, L"NewSub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub,
                         &disposition);
    check("c1", "RegCreateKeyExW(NewSub)", st == ERROR_SUCCESS);
    note_num("c1d", "disposition (1 == REG_CREATED_NEW_KEY)",
             (long long)(st == ERROR_SUCCESS ? disposition : -1));
    check("c1d", "the created key is new", st == ERROR_SUCCESS &&
                                             disposition == REG_CREATED_NEW_KEY);
    if (st == ERROR_SUCCESS) {
        static const wchar_t data[] = L"new-data";

        st = RegSetValueExW(sub, L"NewVal", 0, REG_SZ, (const BYTE *)data,
                            (DWORD)sizeof(data));
        check("c2", "RegSetValueExW(NewSub\\NewVal)", st == ERROR_SUCCESS);
        RegCloseKey(sub);
        sub = NULL;
    }
    st = RegOpenKeyExW(main_key, L"NewSub", 0, KEY_READ, &sub);
    check("c3o", "re-open the created subkey", st == ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        st = query_string(sub, L"NewVal", text, 512);
        note_str("c3", "NewSub\\NewVal read back", text);
        check("c3", "the created value reads back", st == ERROR_SUCCESS &&
                                                     wcscmp(text, L"new-data") == 0);
        RegCloseKey(sub);
        sub = NULL;
    }

    /* (d) rename a real subkey ---------------------------------------------- */
    {
        PFN_RENAME_KEY rename_key = (PFN_RENAME_KEY)(void *)GetProcAddress(
            GetModuleHandleW(L"ntdll.dll"), "NtRenameKey");
        static const wchar_t new_name[] = L"RenameDst";

        if (!rename_key) {
            check("g1", "NtRenameKey is available", 0);
        } else {
            HKEY src = NULL;
            UNICODE_STRING target;
            LONG nt;

            st = RegOpenKeyExW(main_key, L"RenameSrc", 0, DELETE, &src);
            check("g1o", "open RenameSrc with DELETE", st == ERROR_SUCCESS);
            target.Buffer = (PWSTR)new_name;
            target.Length = (USHORT)(wcslen(new_name) * sizeof(wchar_t));
            target.MaximumLength = (USHORT)((wcslen(new_name) + 1) * sizeof(wchar_t));
            nt = st == ERROR_SUCCESS ? rename_key(src, &target) : -1;
            if (src)
                RegCloseKey(src);
            note_num("g1", "NtRenameKey(RenameSrc -> RenameDst) status", (long long)nt);
            check("g1", "NtRenameKey on a real subkey", nt == 0);

            st = RegOpenKeyExW(main_key, L"RenameDst", 0, KEY_READ, &sub);
            check("g2o", "open the renamed subkey", st == ERROR_SUCCESS);
            if (st == ERROR_SUCCESS) {
                st = query_string(sub, L"MoveMe", text, 512);
                note_str("g2", "RenameDst\\MoveMe read back", text);
                check("g2", "the renamed key kept its values",
                      st == ERROR_SUCCESS && wcscmp(text, L"move-me") == 0);
                RegCloseKey(sub);
                sub = NULL;
            }
            st = RegOpenKeyExW(main_key, L"RenameSrc", 0, KEY_READ, &reopened);
            note_num("g3", "open RenameSrc after the rename (2 == not found)",
                     (long long)st);
            check("g3", "the old name is hidden", st == ERROR_FILE_NOT_FOUND);
            if (reopened) {
                RegCloseKey(reopened);
                reopened = NULL;
            }
        }
    }

    /* (e) delete a real value and a real subkey ------------------------------ */
    st = RegDeleteKeyW(main_key, L"NestParent");
    note_num("d0", "RegDeleteKey(NestParent) with a real child (5 == denied)", (long long)st);
    check("d0", "deleting a non-empty real key is refused", st == ERROR_ACCESS_DENIED);
    st = RegDeleteKeyW(main_key, L"NestParent\\NestChild");
    check("d0b", "the real child deletes once it is empty", st == ERROR_SUCCESS);
    st = RegDeleteKeyW(main_key, L"NestParent");
    note_num("d0c", "RegDeleteKey(NestParent) after the child is gone", (long long)st);
    check("d0c", "then the parent deletes", st == ERROR_SUCCESS);
    st = RegOpenKeyExW(main_key, L"NestParent", 0, KEY_READ, &reopened);
    check("d0d", "and the parent is gone from the payload's view",
          st == ERROR_FILE_NOT_FOUND);
    if (reopened) {
        RegCloseKey(reopened);
        reopened = NULL;
    }

    st = RegDeleteValueW(main_key, L"DelValue");
    check("d1", "RegDeleteValueW(DelValue)", st == ERROR_SUCCESS);
    note_num("d1s", "delete status", (long long)st);
    st = query_string(main_key, L"DelValue", text, 512);
    note_num("d2", "query DelValue after the delete (2 == not found)", (long long)st);
    check("d2", "the deleted value is gone from the payload's view",
          st == ERROR_FILE_NOT_FOUND);
    check("d2e", "and no longer enumerated", !has_value(main_key, L"DelValue"));

    st = RegDeleteKeyW(main_key, L"DelSub");
    check("d3", "RegDeleteKeyW(DelSub)", st == ERROR_SUCCESS);
    note_num("d3s", "delete status", (long long)st);
    st = RegOpenKeyExW(main_key, L"DelSub", 0, KEY_READ, &reopened);
    note_num("d4", "open DelSub after the delete (2 == not found)", (long long)st);
    check("d4", "the deleted subkey is gone from the payload's view",
          st == ERROR_FILE_NOT_FOUND && reopened == NULL);
    if (reopened) {
        RegCloseKey(reopened);
        reopened = NULL;
    }

    /* (e) an untouched control key is still the real one ---------------------- */
    st = RegOpenKeyExW(HKEY_CURRENT_USER, ctrl_path, 0, KEY_READ, &ctrl_key);
    check("e1o", "open the untouched control key read-only", st == ERROR_SUCCESS);
    if (st == ERROR_SUCCESS) {
        st = query_string(ctrl_key, L"CtrlValue", text, 512);
        note_str("e1", "control CtrlValue", text);
        check("e1", "the control value is the real one", st == ERROR_SUCCESS &&
                                                         wcscmp(text, L"control-original") == 0);
        check("e2", "the control key still enumerates its real subkey",
              has_subkey(ctrl_key, L"CtrlSub"));
        st = query_class(ctrl_key, text, 512);
        note_str("e3", "control key class (real hive)", text);
        check("e3", "the control key is served from the real hive",
              st == ERROR_SUCCESS && wcscmp(text, L"CAGControlClass") == 0);
        RegCloseKey(ctrl_key);
        ctrl_key = NULL;
    }
    st = query_class(main_key, text, 512);
    note_str("e4", "written key class (copy-on-write snapshot)", text);
    check("e4", "the written key's snapshot carries the real class",
          st == ERROR_SUCCESS && wcscmp(text, L"CAGFixtureClass") == 0);

    /* (f) enumeration reflects creates and deletes --------------------------- */
    check("f1", "NewSub is listed by RegEnumKeyEx", has_subkey(main_key, L"NewSub"));
    check("f2", "DelSub is not listed", !has_subkey(main_key, L"DelSub"));
    check("f3", "an untouched real subkey (StaySub) is still listed",
          has_subkey(main_key, L"StaySub"));
    check("f4", "an untouched real subkey (EnumSub) is still listed",
          has_subkey(main_key, L"EnumSub"));
    check("f5", "RealValue is still listed", has_value(main_key, L"RealValue"));
    check("f6", "the renamed subkey (RenameDst) is listed",
          has_subkey(main_key, L"RenameDst"));
    check("f7", "the old name (RenameSrc) is not listed", !has_subkey(main_key, L"RenameSrc"));

    RegCloseKey(main_key);
    main_key = NULL;
    if (read_key) {
        RegCloseKey(read_key);
        read_key = NULL;
    }

    printf("VWREG %s (%d failure(s))\n", g_fail ? "MISMATCH" : "OK", g_fail);
    fflush(stdout);
    return g_fail ? 1 : 0;
}
