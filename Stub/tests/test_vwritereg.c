/*
 * test_vwritereg.c -- registry write redirection end to end.
 *
 * The feature is the packer's --virtualize-writes flag, which now covers the
 * registry as well as the file system: every write-class registry operation a
 * payload issues is answered from the in-process store, a real key's values are
 * copied in on first write (copy on write), and the real hive is never
 * changed. Here that claim is checked against a real key tree created under
 * HKCU\Software before the pack, with the real values read from this process
 * (outside the sandbox) before and after the packed exe ran:
 *
 *   (a) the payload sets RealValue (a real value) and reads its new data back,
 *       on the same handle and through a fresh read-only open,
 *   (b) afterwards the real RealValue still holds its original data,
 *   (c) a key + value the payload creates is readable inside and absent from
 *       the real hive,
 *   (d) a real value and a real subkey the payload deletes are hidden inside
 *       and still present outside,
 *   (e) an untouched control key and value are still served from the real hive
 *       (the payload proves it is a real handle: RegGetKeySecurity works on it
 *       and fails on the store key),
 *   (f) a subkey created inside appears in RegEnumKeyEx, a deleted one does
 *       not, untouched real subkeys still do,
 *   (g) a pack built without the flag writes through to the hive as before.
 *
 * The container is written here, in test code, straight to the layout in
 * include/cagent/container_read.h: the stub-side contract being tested is the
 * header flag word and the reader, so the suite runs from this tree alone and
 * needs no packer binary. cag_container_open() validates what was written
 * before the stub ever sees it.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "child_bounded.h"
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/container_read.h"

#define CAG_TEST_CMD_MAX 4096

static int g_failures;
static int g_checks;

static void check(BOOL ok, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    fputs(ok ? "PASS: " : "FAIL: ", stdout);
    if (!ok)
        g_failures++;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

static void info(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

/* ------------------------------------------------------------- file helpers */

static void exe_dir(wchar_t *out, size_t cch)
{
    wchar_t path[MAX_PATH];
    wchar_t *slash;
    DWORD n;

    out[0] = L'\0';
    n = GetModuleFileNameW(NULL, path, (DWORD)(sizeof(path) / sizeof(path[0])));
    if (n == 0 || n >= sizeof(path) / sizeof(path[0]))
        return;
    slash = wcsrchr(path, L'\\');
    if (!slash)
        return;
    slash[1] = L'\0';
    wcsncpy_s(out, cch, path, _TRUNCATE);
}

static BOOL join_path(wchar_t *out, size_t cch, const wchar_t *dir, const wchar_t *name)
{
    size_t len = wcslen(dir);
    const wchar_t *sep = (len && dir[len - 1] != L'\\' && dir[len - 1] != L'/') ? L"\\" : L"";

    return swprintf_s(out, cch, L"%s%s%s", dir, sep, name) > 0;
}

typedef struct bytes {
    BYTE *data;
    size_t size;
} bytes;

static BOOL read_file_bytes(const wchar_t *path, bytes *out)
{
    HANDLE file;
    LARGE_INTEGER size;
    DWORD got = 0;

    out->data = NULL;
    out->size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 128 * 1024 * 1024) {
        CloseHandle(file);
        return FALSE;
    }
    out->data = (BYTE *)malloc((size_t)size.QuadPart);
    if (!out->data) {
        CloseHandle(file);
        return FALSE;
    }
    if (!ReadFile(file, out->data, (DWORD)size.QuadPart, &got, NULL) ||
        got != (DWORD)size.QuadPart) {
        free(out->data);
        out->data = NULL;
        CloseHandle(file);
        return FALSE;
    }
    out->size = (size_t)size.QuadPart;
    CloseHandle(file);
    return TRUE;
}

static void bytes_free(bytes *b)
{
    free(b->data);
    b->data = NULL;
    b->size = 0;
}

static BOOL write_whole_file(const wchar_t *path, const void *data, DWORD size)
{
    HANDLE out;
    DWORD written = 0;
    BOOL ok;

    out = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = WriteFile(out, data, size, &written, NULL) && written == size;
    CloseHandle(out);
    return ok;
}

static void remove_tree(const wchar_t *dir)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;

    if (!join_path(pattern, MAX_PATH, dir, L"*"))
        return;
    find = FindFirstFileW(pattern, &fd);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            wchar_t path[MAX_PATH];

            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L".."))
                continue;
            if (!join_path(path, MAX_PATH, dir, fd.cFileName))
                continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                remove_tree(path);      /* depth first: work\ and run\ are not empty */
            else
                DeleteFileW(path);
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }
    RemoveDirectoryW(dir);
}

/* ------------------------------------------------------------ container pack */

static void put_u32(BYTE **pp, uint32_t v)
{
    memcpy(*pp, &v, sizeof(v));
    *pp += sizeof(v);
}

static void put_u64(BYTE **pp, uint64_t v)
{
    memcpy(*pp, &v, sizeof(v));
    *pp += sizeof(v);
}

/*
 * Writes stub + a one-entry container (the payload) at out_path. flags is the
 * header flag word: a non-zero word is written as container version 2 with the
 * per-entry fields that version adds, exactly as the writer contract in
 * container_read.h describes.
 */
static BOOL pack_payload(const wchar_t *out_path, const wchar_t *stub_path,
                         const wchar_t *payload_path, const wchar_t *vpath, uint32_t flags)
{
    bytes stub, payload;
    size_t path_bytes, entry_len, meta_len, data_off, total;
    BYTE *buf = NULL;
    BYTE *p;
    BOOL ok = FALSE;

    if (!read_file_bytes(stub_path, &stub))
        return FALSE;
    if (!read_file_bytes(payload_path, &payload)) {
        bytes_free(&stub);
        return FALSE;
    }

    path_bytes = (wcslen(vpath) + 1) * sizeof(wchar_t);
    entry_len = 8 + path_bytes + 16 + (flags ? 16 : 0);
    meta_len = CAG_CONTAINER_HEADER_SIZE + entry_len;
    data_off = (meta_len + 7u) & ~(size_t)7u;
    total = data_off + payload.size + CAG_CONTAINER_END_SIZE;

    buf = (BYTE *)calloc(1, stub.size + total);
    if (!buf)
        goto done;
    memcpy(buf, stub.data, stub.size);

    p = buf + stub.size;
    put_u32(&p, CAG_CONTAINER_MAGIC);
    put_u32(&p, flags ? CAG_CONTAINER_VERSION : CAG_CONTAINER_VERSION_LEGACY);
    put_u32(&p, 1);                 /* entry_count */
    put_u32(&p, 0);                 /* reg_count */
    put_u32(&p, 0);                 /* payload_index */
    put_u32(&p, flags);
    put_u32(&p, CAG_CONTAINER_KIND_EXE);
    put_u32(&p, (uint32_t)path_bytes);
    memcpy(p, vpath, path_bytes);
    p += path_bytes;
    put_u64(&p, (uint64_t)payload.size);
    put_u64(&p, (uint64_t)(stub.size + data_off));
    if (flags) {
        put_u32(&p, 0);             /* entry flags: not compressed */
        put_u32(&p, 0);             /* reserved */
        put_u64(&p, (uint64_t)payload.size);
    }
    if ((size_t)(p - buf) != stub.size + meta_len)
        goto done;

    memcpy(buf + stub.size + data_off, payload.data, payload.size);
    p = buf + stub.size + data_off + payload.size;
    put_u32(&p, CAG_CONTAINER_END_MAGIC);
    put_u64(&p, (uint64_t)total);

    ok = write_whole_file(out_path, buf, (DWORD)(stub.size + total));

done:
    free(buf);
    bytes_free(&payload);
    bytes_free(&stub);
    return ok;
}

/* The written file must parse as a container, with one EXE entry and the flag
 * word this build understands. */
static BOOL container_selfcheck(const wchar_t *path, uint32_t *flags_out,
                                uint32_t *version_out)
{
    bytes file;
    cag_container *container = NULL;
    BOOL ok = FALSE;

    *flags_out = 0;
    *version_out = 0;
    if (!read_file_bytes(path, &file))
        return FALSE;
    if (cag_container_open(file.data, file.size, &container) == CAG_OK) {
        size_t prefix = cag_container_prefix_size(container);

        memcpy(version_out, file.data + prefix + 4, sizeof(*version_out));
        *flags_out = cag_container_flags(container);
        ok = cag_container_entry_count(container) == 1 &&
             cag_container_payload_index(container) == 0 &&
             cag_container_entry_at(container, 0) != NULL &&
             cag_container_entry_at(container, 0)->kind == CAG_CONTAINER_KIND_EXE;
        cag_container_close(container);
    }
    bytes_free(&file);
    return ok;
}

/* --------------------------------------------------------------- processes */

typedef struct cmdline {
    wchar_t text[CAG_TEST_CMD_MAX];
    size_t len;
    BOOL ok;
} cmdline;

static void cmd_put(cmdline *c, wchar_t ch)
{
    if (!c->ok)
        return;
    if (c->len + 1 >= CAG_TEST_CMD_MAX) {
        c->ok = FALSE;
        return;
    }
    c->text[c->len++] = ch;
    c->text[c->len] = L'\0';
}

static void cmd_quoted(cmdline *c, const wchar_t *arg)
{
    const wchar_t *p;

    cmd_put(c, L'"');
    for (p = arg; *p && c->ok; p++) {
        size_t backslashes = 0;
        size_t i;

        while (*p == L'\\') {
            backslashes++;
            p++;
        }
        if (!*p) {
            for (i = 0; i < backslashes * 2; i++)
                cmd_put(c, L'\\');
            break;
        } else if (*p == L'"') {
            for (i = 0; i < backslashes * 2 + 1; i++)
                cmd_put(c, L'\\');
            cmd_put(c, L'"');
        } else {
            for (i = 0; i < backslashes; i++)
                cmd_put(c, L'\\');
            cmd_put(c, *p);
        }
    }
    cmd_put(c, L'"');
}

static void cmd_begin(cmdline *c, const wchar_t *exe)
{
    c->len = 0;
    c->ok = TRUE;
    c->text[0] = L'\0';
    cmd_quoted(c, exe);
}

static BOOL append_output(char **buf, size_t *len, size_t *cap, const char *data, size_t n)
{
    if (*len + n + 1 > *cap) {
        size_t new_cap = *cap ? *cap : 4096;
        char *grown;

        while (new_cap < *len + n + 1)
            new_cap *= 2;
        grown = (char *)realloc(*buf, new_cap);
        if (!grown)
            return FALSE;
        *buf = grown;
        *cap = new_cap;
    }
    memcpy(*buf + *len, data, n);
    *len += n;
    (*buf)[*len] = '\0';
    return TRUE;
}

static BOOL run_child(const wchar_t *cmdline_text, const wchar_t *cwd, char **out_text,
                      DWORD *exit_code)
{
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE read_end = NULL;
    HANDLE write_end = NULL;
    HANDLE nul;
    wchar_t *mutable_cmd;
    char *buffer = NULL;
    size_t len = 0;
    size_t cap = 0;
    BOOL child_ok = TRUE;
    cag_child_bounds bounds;

    if (out_text)
        *out_text = NULL;
    if (exit_code)
        *exit_code = (DWORD)-1;

    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&read_end, &write_end, &sa, 0))
        return FALSE;
    if (!SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        return FALSE;
    }

    nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                      OPEN_EXISTING, 0, NULL);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul;
    si.hStdOutput = write_end;
    si.hStdError = write_end;
    memset(&pi, 0, sizeof(pi));

    mutable_cmd = (wchar_t *)malloc((wcslen(cmdline_text) + 1) * sizeof(wchar_t));
    if (!mutable_cmd) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        if (nul != INVALID_HANDLE_VALUE)
            CloseHandle(nul);
        return FALSE;
    }
    wcscpy(mutable_cmd, cmdline_text);

    if (!CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, cwd, &si,
                        &pi)) {
        info("  CreateProcess failed (%lu): %ls", (unsigned long)GetLastError(), cmdline_text);
        free(mutable_cmd);
        CloseHandle(read_end);
        CloseHandle(write_end);
        if (nul != INVALID_HANDLE_VALUE)
            CloseHandle(nul);
        return FALSE;
    }
    free(mutable_cmd);
    CloseHandle(write_end);
    CloseHandle(pi.hThread);
    if (nul != INVALID_HANDLE_VALUE)
        CloseHandle(nul);
    cag_child_bounds_begin(&bounds, pi.hProcess, 120000);

    /* Blocking ReadFile preserves the tail; the watchdog kills the child at
     * the deadline, closing the pipe and making this read return. */
    for (;;) {
        char chunk[4096];
        DWORD got = 0;

        if (!ReadFile(read_end, chunk, sizeof(chunk), &got, NULL) || got == 0)
            break;
        if (!append_output(&buffer, &len, &cap, chunk, got))
            break;
    }
    child_ok = cag_child_bounds_end(&bounds, 120000);
    if (!child_ok)
        info("  child did not finish inside 120 s: %ls", cmdline_text);
    if (exit_code)
        GetExitCodeProcess(pi.hProcess, exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(read_end);

    if (!buffer)
        buffer = (char *)calloc(1, 1);
    if (out_text) {
        *out_text = buffer;
        buffer = NULL;
    }
    free(buffer);
    return child_ok;
}

static BOOL copy_file(const wchar_t *from, const wchar_t *to)
{
    bytes file;
    BOOL ok;

    if (!read_file_bytes(from, &file))
        return FALSE;
    ok = write_whole_file(to, file.data, (DWORD)file.size);
    bytes_free(&file);
    return ok;
}

/* ------------------------------------------------------------ child output */

static const char *find_line(const char *out, const char *id)
{
    const char *p = out;
    size_t n;

    if (!out || !id)
        return NULL;
    n = strlen(id);
    while (p && *p) {
        if (strncmp(p, id, n) == 0)
            return p;
        p = strchr(p, '\n');
        if (p)
            p++;
    }
    return NULL;
}

static BOOL line_contains(const char *out, const char *id, const char *needle)
{
    const char *line = find_line(out, id);
    const char *nl;
    char buf[512];
    size_t len;

    if (!line)
        return FALSE;
    nl = strchr(line, '\n');
    len = nl ? (size_t)(nl - line) : strlen(line);
    if (len >= sizeof(buf))
        len = sizeof(buf) - 1;
    memcpy(buf, line, len);
    buf[len] = '\0';
    return strstr(buf, needle) != NULL;
}

/* ------------------------------------------------------------ real registry */

static LSTATUS set_string(HKEY key, const wchar_t *name, const wchar_t *data)
{
    return RegSetValueExW(key, name, 0, REG_SZ, (const BYTE *)data,
                          (DWORD)((wcslen(data) + 1) * sizeof(wchar_t)));
}

static LSTATUS get_string(const wchar_t *key_path, const wchar_t *name, wchar_t *out,
                          DWORD chars)
{
    HKEY key = NULL;
    DWORD bytes = chars * sizeof(wchar_t);
    LSTATUS st;

    if (chars)
        out[0] = L'\0';
    st = RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_READ, &key);
    if (st != ERROR_SUCCESS)
        return st;
    st = RegQueryValueExW(key, name, NULL, NULL, (BYTE *)out, &bytes);
    if (st == ERROR_SUCCESS) {
        DWORD n = bytes / sizeof(wchar_t);

        if (n >= chars)
            n = chars - 1;
        out[n] = L'\0';
    }
    RegCloseKey(key);
    return st;
}

static BOOL real_key_exists(const wchar_t *key_path)
{
    HKEY key = NULL;
    LSTATUS st = RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_READ, &key);

    if (key)
        RegCloseKey(key);
    return st == ERROR_SUCCESS;
}

static BOOL real_value_exists(const wchar_t *key_path, const wchar_t *name)
{
    HKEY key = NULL;
    LSTATUS st;

    st = RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_READ, &key);
    if (st != ERROR_SUCCESS)
        return FALSE;
    st = RegQueryValueExW(key, name, NULL, NULL, NULL, NULL);
    RegCloseKey(key);
    return st == ERROR_SUCCESS;
}

static LSTATUS get_class(const wchar_t *key_path, wchar_t *out, DWORD chars)
{
    HKEY key = NULL;
    DWORD cch = chars;
    LSTATUS st;

    if (chars)
        out[0] = L'\0';
    st = RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_READ, &key);
    if (st != ERROR_SUCCESS)
        return st;
    st = RegQueryInfoKeyW(key, out, &cch, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    if (st == ERROR_SUCCESS && chars)
        out[cch < chars ? cch : chars - 1] = L'\0';
    RegCloseKey(key);
    return st;
}

static BOOL make_fixture_key(const wchar_t *key_path)
{
    HKEY key = NULL;
    DWORD disp = 0;
    static const wchar_t *subkeys[] = { L"DelSub", L"StaySub", L"EnumSub", L"RenameSrc",
                                        L"NestParent" };
    size_t i;
    BOOL ok;

    if (RegCreateKeyExW(HKEY_CURRENT_USER, key_path, 0, L"CAGFixtureClass", 0, KEY_ALL_ACCESS,
                        NULL, &key, &disp) != ERROR_SUCCESS)
        return FALSE;

    ok = set_string(key, L"RealValue", L"real-original") == ERROR_SUCCESS &&
         set_string(key, L"KeepValue", L"keep-original") == ERROR_SUCCESS &&
         set_string(key, L"DelValue", L"delete-me-value") == ERROR_SUCCESS;

    for (i = 0; ok && i < sizeof(subkeys) / sizeof(subkeys[0]); i++) {
        HKEY sub = NULL;

        if (RegCreateKeyExW(key, subkeys[i], 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, &disp) !=
            ERROR_SUCCESS)
            ok = FALSE;
        if (sub)
            RegCloseKey(sub);
    }
    RegCloseKey(key);

    /* A real key that still has a real child, to prove a non-empty key cannot
     * be deleted even though the delete itself is virtual. */
    if (ok && RegCreateKeyExW(HKEY_CURRENT_USER, key_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL,
                              &key, &disp) == ERROR_SUCCESS) {
        HKEY parent = NULL;
        HKEY child = NULL;

        if (RegCreateKeyExW(key, L"NestParent", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &parent,
                            &disp) == ERROR_SUCCESS) {
            ok = RegCreateKeyExW(parent, L"NestChild", 0, NULL, 0, KEY_ALL_ACCESS, NULL,
                                 &child, &disp) == ERROR_SUCCESS;
        } else {
            ok = FALSE;
        }
        if (child)
            RegCloseKey(child);
        if (parent)
            RegCloseKey(parent);
        RegCloseKey(key);
    }
    return ok;
}

/* The key the payload renames carries one value so the snapshot can be seen to
 * travel with the new name. */
static BOOL seed_rename_key(const wchar_t *key_path)
{
    HKEY key = NULL;
    BOOL ok;

    if (RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_ALL_ACCESS, &key) != ERROR_SUCCESS)
        return FALSE;
    ok = set_string(key, L"MoveMe", L"move-me") == ERROR_SUCCESS;
    RegCloseKey(key);
    return ok;
}

static BOOL make_control_key(const wchar_t *key_path)
{
    HKEY key = NULL;
    HKEY sub = NULL;
    DWORD disp = 0;
    BOOL ok;

    if (RegCreateKeyExW(HKEY_CURRENT_USER, key_path, 0, L"CAGControlClass", 0, KEY_ALL_ACCESS,
                        NULL, &key, &disp) != ERROR_SUCCESS)
        return FALSE;
    ok = set_string(key, L"CtrlValue", L"control-original") == ERROR_SUCCESS &&
         RegCreateKeyExW(key, L"CtrlSub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, &disp) ==
             ERROR_SUCCESS;
    if (sub)
        RegCloseKey(sub);
    RegCloseKey(key);
    return ok;
}

/* ------------------------------------------------------------------- main */

int main(void)
{
    wchar_t bin_dir[MAX_PATH];
    wchar_t temp_root[MAX_PATH];
    wchar_t base[MAX_PATH];
    wchar_t work[MAX_PATH];
    wchar_t run_dir[MAX_PATH];
    wchar_t stub[MAX_PATH];
    wchar_t payload[MAX_PATH];
    wchar_t packed_on[MAX_PATH];
    wchar_t packed_off[MAX_PATH];
    wchar_t packed_on_run[MAX_PATH];
    wchar_t packed_off_run[MAX_PATH];
    wchar_t key_rel[512];
    wchar_t ctrl_rel[512];
    wchar_t sub_rel[512];
    wchar_t rename_src[512];
    wchar_t rename_dst[512];
    wchar_t text[512];
    uint32_t flags = 0, version = 0;
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = 0;
    LSTATUS st;

    printf("CAgent registry write redirection test\n");
    fflush(stdout);

    exe_dir(bin_dir, MAX_PATH);
    check(bin_dir[0] != L'\0', "test executable directory located");
    if (bin_dir[0] == L'\0')
        return 1;

    if (GetTempPathW((DWORD)(sizeof(temp_root) / sizeof(temp_root[0])), temp_root) == 0) {
        printf("FAIL: GetTempPathW failed\n");
        return 1;
    }

    if (!join_path(stub, MAX_PATH, bin_dir, L"cagent.exe") ||
        !join_path(payload, MAX_PATH, bin_dir, L"payload_vwritereg.exe")) {
        printf("FAIL: cannot build the stub/payload paths\n");
        return 1;
    }
    check(GetFileAttributesW(stub) != INVALID_FILE_ATTRIBUTES &&
              GetFileAttributesW(payload) != INVALID_FILE_ATTRIBUTES,
          "cagent.exe and payload_vwritereg.exe are beside the test");

    if (swprintf_s(base, MAX_PATH, L"%scagent-vwritereg-%lu-%llu", temp_root,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64()) <= 0 ||
        !CreateDirectoryW(base, NULL) || !join_path(work, MAX_PATH, base, L"work") ||
        !CreateDirectoryW(work, NULL) || !join_path(run_dir, MAX_PATH, base, L"run") ||
        !CreateDirectoryW(run_dir, NULL)) {
        printf("FAIL: cannot create the temporary directories under %ls\n", temp_root);
        return 1;
    }
    info("temp dir: %ls", base);

    /* A real key tree under HKCU\Software, created before the pack. The root
     * carries the run identity so a leftover from any earlier run (or from a
     * sibling test) can neither be mistaken for this fixture nor make the
     * cleanup assertion below depend on machine state. */
    if (swprintf_s(key_rel, 512, L"Software\\CAGVWriteReg-%lu-%llu",
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64()) <= 0 ||
        swprintf_s(ctrl_rel, 512, L"%s_ctrl", key_rel) <= 0 ||
        swprintf_s(sub_rel, 512, L"%s\\NewSub", key_rel) <= 0 ||
        swprintf_s(rename_src, 512, L"%s\\RenameSrc", key_rel) <= 0 ||
        swprintf_s(rename_dst, 512, L"%s\\RenameDst", key_rel) <= 0) {
        printf("FAIL: cannot build the fixture key names\n");
        remove_tree(base);
        return 1;
    }
    info("fixture key: HKCU\\%ls", key_rel);

    check(make_fixture_key(key_rel),
          "real fixture key created with 3 values and 3 subkeys + RenameSrc");
    check(make_control_key(ctrl_rel), "real control key created with its value and subkey");
    check(seed_rename_key(rename_src), "RenameSrc seeded with MoveMe=\"move-me\"");
    check(!real_key_exists(rename_dst), "precondition: RenameDst does not exist yet");

    check(get_string(key_rel, L"RealValue", text, 512) == ERROR_SUCCESS &&
              wcscmp(text, L"real-original") == 0,
          "precondition: RealValue == \"%ls\"", text);
    check(get_string(key_rel, L"KeepValue", text, 512) == ERROR_SUCCESS &&
              wcscmp(text, L"keep-original") == 0,
          "precondition: KeepValue == \"%ls\"", text);
    check(real_value_exists(key_rel, L"DelValue"), "precondition: DelValue exists");
    check(!real_key_exists(sub_rel), "precondition: NewSub does not exist yet");
    check(get_class(key_rel, text, 512) == ERROR_SUCCESS &&
              wcscmp(text, L"CAGFixtureClass") == 0,
          "precondition: the fixture key class is \"%ls\"", text);
    check(get_class(ctrl_rel, text, 512) == ERROR_SUCCESS &&
              wcscmp(text, L"CAGControlClass") == 0,
          "precondition: the control key class is \"%ls\"", text);

    /* 1. Pack with the virtualize-writes flag. */
    check(join_path(packed_on, MAX_PATH, work, L"packed_on.exe") &&
              pack_payload(packed_on, stub, payload, L"C:\\payload_vwritereg.exe",
                           CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES),
          "packed with CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES");
    check(container_selfcheck(packed_on, &flags, &version),
          "the written container re-opens with the reader");
    check(flags == CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES,
          "header flags == CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES (0x%08lx)",
          (unsigned long)flags);
    check(version == CAG_CONTAINER_VERSION, "flagged pack is container version %lu",
          (unsigned long)version);

    check(join_path(packed_on_run, MAX_PATH, run_dir, L"packed_on.exe") &&
              copy_file(packed_on, packed_on_run),
          "packed exe copied into an otherwise empty run directory");

    SetEnvironmentVariableW(L"CAG_VWREG_KEY", key_rel);
    SetEnvironmentVariableW(L"CAG_VWREG_CONTROL", ctrl_rel);
    SetEnvironmentVariableW(L"CAG_VWREG_WRITE", L"payload-written");
    SetEnvironmentVariableW(L"CAG_VWREG_MODE", NULL);

    info("--- running the packed exe (registry writes virtualized) ---");
    cmd_begin(&cmd, packed_on_run);
    check(cmd.ok && run_child(cmd.text, run_dir, &out, &exit_code),
          "packed exe started");
    if (out) {
        fputs(out, stdout);
        fflush(stdout);
    }
    check(exit_code == 0, "packed payload exit code == 0 (got %lu)", (unsigned long)exit_code);
    check(out && strstr(out, "VWREG OK") != NULL, "the payload reported VWREG OK");
    check(out && strstr(out, "MISMATCH") == NULL, "no payload check reported a mismatch");
    check(out && strstr(out, "regwrites: virtualized") != NULL,
          "the stub reported that registry writes are virtualized");
    check(out && strstr(out, "writes  : virtualized") != NULL,
          "the stub still reported file writes as virtualized");

    /* (a) what the payload saw. */
    check(line_contains(out, "VWREG a2", "\"payload-written\""),
          "(a) the payload reads its new data back on the writing handle");
    check(line_contains(out, "VWREG a3 RealValue", "\"payload-written\""),
          "(a) a fresh read-only open also sees the store copy");
    check(line_contains(out, "VWREG a4 KeepValue", "\"keep-original\""),
          "(a) the key's untouched real values are still readable");
    check(line_contains(out, "VWREG c3 NewSub", "\"new-data\""),
          "(c) the created key's value reads back inside the stub");
    check(line_contains(out, "VWREG d2 query", " 2") &&
              line_contains(out, "VWREG d4 open", " 2"),
          "(d) the deleted value and subkey are gone from the payload's view");
    check(line_contains(out, "VWREG e3", "CAGControlClass"),
          "(e) the untouched control key is served from the real hive (class read back)");
    check(line_contains(out, "VWREG e4", "CAGFixtureClass"),
          "(e) the written key's snapshot carries the real class (copy on write)");
    check(line_contains(out, "VWREG g1 NtRenameKey", " 0"),
          "(d) NtRenameKey on a real subkey succeeded inside the stub");
    check(line_contains(out, "VWREG g2 RenameDst", "\"move-me\""),
          "(d) the renamed subkey kept its value (snapshot travelled with the name)");
    check(line_contains(out, "VWREG g3 open RenameSrc", " 2"),
          "(d) the old subkey name is hidden from the payload");
    check(line_contains(out, "VWREG d0 RegDeleteKey", " 5"),
          "(d) deleting a non-empty real key is refused (ERROR_ACCESS_DENIED)");
    check(line_contains(out, "VWREG d0c RegDeleteKey", " 0"),
          "(d) once its child is virtually deleted the parent deletes");

    free(out);
    out = NULL;

    /* (b) the real hive, read from here. */
    st = get_string(key_rel, L"RealValue", text, 512);
    check(st == ERROR_SUCCESS && wcscmp(text, L"real-original") == 0,
          "(b) the real RealValue is unchanged: \"%ls\" (payload saw \"payload-written\")",
          text);
    check(get_string(key_rel, L"KeepValue", text, 512) == ERROR_SUCCESS &&
              wcscmp(text, L"keep-original") == 0,
          "(b) the real KeepValue is unchanged: \"%ls\"", text);

    /* (c) nothing the payload created reached the hive. */
    check(!real_key_exists(sub_rel), "(c) HKCU\\%ls does not exist in the real hive", sub_rel);
    check(!real_value_exists(key_rel, L"NewVal"),
          "(c) no NewVal value exists in the real hive");

    /* (d) everything the payload deleted is still real. */
    check(real_value_exists(key_rel, L"DelValue"),
          "(d) the deleted DelValue is still in the real hive");
    st = get_string(key_rel, L"DelValue", text, 512);
    check(st == ERROR_SUCCESS && wcscmp(text, L"delete-me-value") == 0,
          "(d) DelValue still holds \"%ls\"", text);
    check(real_key_exists(key_rel), "(d) the fixture root is still real");

    /* (d) the rename: the old name is untouched on disk, the new one is only
     * in the store. */
    st = get_string(rename_src, L"MoveMe", text, 512);
    check(real_key_exists(rename_src) && st == ERROR_SUCCESS &&
              wcscmp(text, L"move-me") == 0,
          "(d) the real RenameSrc is still there holding \"%ls\"", text);
    check(!real_key_exists(rename_dst),
          "(d) RenameDst does not exist in the real hive");
    {
        wchar_t path[512];

        swprintf_s(path, 512, L"%s\\NestParent\\NestChild", key_rel);
        check(real_key_exists(path),
              "(d) the non-empty real key NestParent\\NestChild is still there");
    }

    /* (e) the control key was never touched. */
    check(get_string(ctrl_rel, L"CtrlValue", text, 512) == ERROR_SUCCESS &&
              wcscmp(text, L"control-original") == 0,
          "(e) the real control value is unchanged: \"%ls\"", text);

    /* (f) the real subkeys of the fixture key are all still there. */
    {
        static const wchar_t *subs[] = { L"StaySub", L"EnumSub", L"DelSub" };
        size_t i;

        for (i = 0; i < sizeof(subs) / sizeof(subs[0]); i++) {
            wchar_t path[512];

            swprintf_s(path, 512, L"%s\\%s", key_rel, subs[i]);
            check(real_key_exists(path), "(f) the real subkey %ls is still there",
                  subs[i]);
        }
    }

    /* 2. Off by default: the same payload without the flag writes the value
     * through to the real hive, exactly as before this change. */
    info("--- packing without the flag (default) ---");
    check(join_path(packed_off, MAX_PATH, work, L"packed_off.exe") &&
              pack_payload(packed_off, stub, payload, L"C:\\payload_vwritereg.exe", 0),
          "packed without the flag");
    check(container_selfcheck(packed_off, &flags, &version) && flags == 0,
          "default container header flags == 0 (got 0x%08lx)", (unsigned long)flags);
    check(version == CAG_CONTAINER_VERSION_LEGACY, "default pack is container version %lu",
          (unsigned long)version);

    check(join_path(packed_off_run, MAX_PATH, run_dir, L"packed_off.exe") &&
              copy_file(packed_off, packed_off_run),
          "default packed exe copied into the run directory");

    SetEnvironmentVariableW(L"CAG_VWREG_MODE", L"write");
    info("--- running the packed exe (registry writes off) ---");
    cmd_begin(&cmd, packed_off_run);
    check(cmd.ok && run_child(cmd.text, run_dir, &out, &exit_code),
          "default packed exe started");
    if (out) {
        fputs(out, stdout);
        fflush(stdout);
    }
    check(exit_code == 0, "default packed payload exit code == 0 (got %lu)",
          (unsigned long)exit_code);
    check(out && strstr(out, "VWREG OK") != NULL, "the payload reported VWREG OK");
    check(out && strstr(out, "regwrites: virtualized") == NULL,
          "the default stub did not report registry write redirection");
    check(line_contains(out, "VWREG z2", "\"payload-written\""),
          "OFF: the payload reads its write back");
    free(out);
    out = NULL;

    st = get_string(key_rel, L"RealValue", text, 512);
    check(st == ERROR_SUCCESS && wcscmp(text, L"payload-written") == 0,
          "OFF: without the flag the write reached the real hive (\"%ls\")", text);

    /* Put the value back and prove the restore. */
    {
        HKEY key = NULL;
        LSTATUS rs = RegOpenKeyExW(HKEY_CURRENT_USER, key_rel, 0, KEY_SET_VALUE, &key);

        if (rs == ERROR_SUCCESS)
            rs = set_string(key, L"RealValue", L"real-original");
        if (key)
            RegCloseKey(key);
        check(rs == ERROR_SUCCESS &&
                  get_string(key_rel, L"RealValue", text, 512) == ERROR_SUCCESS &&
                  wcscmp(text, L"real-original") == 0,
              "OFF: the real value restored to \"%ls\"", text);
    }

    SetEnvironmentVariableW(L"CAG_VWREG_KEY", NULL);
    SetEnvironmentVariableW(L"CAG_VWREG_CONTROL", NULL);
    SetEnvironmentVariableW(L"CAG_VWREG_WRITE", NULL);
    SetEnvironmentVariableW(L"CAG_VWREG_MODE", NULL);

    /* 3. Clean up everything this test created. The root is this run's own
     * name, so deleting it can never touch another run's fixture. */
    RegDeleteTreeW(HKEY_CURRENT_USER, key_rel);
    RegDeleteTreeW(HKEY_CURRENT_USER, ctrl_rel);
    check(!real_key_exists(key_rel) && !real_key_exists(ctrl_rel),
          "fixture key tree removed from the real hive");
    remove_tree(base);

    printf("\n%s (%d checks, %d failure(s))\n", g_failures ? "FAILED" : "ALL PASS", g_checks,
           g_failures);
    return g_failures ? 1 : 0;
}
