/*
 * test_sharedenv.c -- "share the virtual environment with child processes"
 * (container header flag bit 5), stage 1: a copy at spawn.
 *
 * The suite packs containers byte by byte to the layout in
 * include/cagent/container_read.h -- there is no packer in this tree -- and
 * appends them to a copy of cagent.exe. Each case runs the packed exe as a
 * child process with a pipe on stdout and reads what the payload and the
 * payload's own children printed about themselves.
 *
 * What is asserted, in the order the task asks for it:
 *
 *   1. flag on: the parent and the child read the same virtual file bytes and
 *      the same registry value, including a file and a value the parent wrote
 *      *after* the container was loaded (that is the snapshot);
 *   2. flag on: a different file of the same name on the real disk is not what
 *      the child reads -- the virtual copy wins;
 *   3. flag clear: no detour at all. The same store path cannot even be
 *      created (there is no Z: drive), the child that does run reads the real
 *      disk, and the debug log has no spawn lines;
 *   4. a child that is not an embedded image is untouched, proven by four
 *      independent signals: its file read, its registry read, its module path
 *      and its command line (plus the marker as a fifth);
 *   5. fail-open: a hand-off that is corrupted or version-mismatched falls
 *      through to the original CreateProcess, with the caller's arguments, and
 *      the child still runs; a damaged marker handed to a packed exe makes it
 *      run its own container instead of failing;
 *   6. recursion: packed parent -> packed child -> child terminates, the
 *      generation count is bounded by CAG_SPAWN_MAX_DEPTH, and the chain does
 *      not hang;
 *   7. exit codes propagate through the detour (37, not 0).
 *
 * Every case that depends on the detour also has a control that would fail if
 * the fixture were simply broken (the same fixture run directly, the same pack
 * with the bit clear).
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

#include "cagent/cag.h"
#include "cagent/container_read.h"
#include "cagent/proc_host.h"
#include "cagent/vfs.h"

#define SHARE_VPAYLOAD L"C:\\payload_share.exe"
#define SHARE_VHELPER  L"Z:\\share\\helper.exe"
#define SHARE_EXIT     37
#define SHARE_FILE_VIRTUAL "virtual-copy"
#define SHARE_FILE_DISK    "disk-copy"
#define SHARE_REG_SEED     L"virtual-reg-ok"
#define SHARE_REG_WRITTEN  L"reg-parent-ok"
#define SHARE_FILE_WRITTEN "parent-write-ok"
/* The live-layer case uses its own constants: a file the
 * container does not carry, written by the parent after the child started. */
#define LIVE_NEW_LEAF      L"live-new.txt"
#define LIVE_NEW_DISK      "disk-copy"
#define LIVE_PARENT_WRITE  "parent-after-start"
#define LIVE_CHILD_WRITE   "child-write"
#define TEST_CMD_MAX 8192

static int g_checks;
static int g_fail;

/* ------------------------------------------------------------- reporting */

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

static void chk_true(const char *name, BOOL cond, const char *detail)
{
    if (cond)
        ok(name);
    else
        failf(name, "%s", detail ? detail : "condition is false");
}

static void chk_long(const char *name, long got, long want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "got %ld, expected %ld", got, want);
}

static void info(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

/* ----------------------------------------------------------- file helpers */

typedef struct bytes {
    BYTE *data;
    size_t size;
} bytes;

static void bytes_free(bytes *b)
{
    free(b->data);
    b->data = NULL;
    b->size = 0;
}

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
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 128 * 1024 * 1024) {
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
        bytes_free(out);
        CloseHandle(file);
        return FALSE;
    }
    out->size = (size_t)size.QuadPart;
    CloseHandle(file);
    return TRUE;
}

static BOOL write_whole_file(const wchar_t *path, const void *data, DWORD size)
{
    HANDLE out;
    DWORD written = 0;
    BOOL ok_write;

    out = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE)
        return FALSE;
    ok_write = WriteFile(out, data, size, &written, NULL) && written == size;
    CloseHandle(out);
    return ok_write;
}

static BOOL file_text_is(const wchar_t *path, const char *want)
{
    bytes b;
    BOOL same;

    if (!read_file_bytes(path, &b))
        return FALSE;
    same = b.size == strlen(want) && memcmp(b.data, want, b.size) == 0;
    bytes_free(&b);
    return same;
}

/* ---------------------------------------------------------- container pack */

typedef struct p_entry {
    uint32_t kind;
    const wchar_t *path;
    const void *data;
    size_t size;
} p_entry;

typedef struct p_value {
    const wchar_t *key;
    const wchar_t *name;
    uint32_t type;
    const void *data;
    uint32_t size;
} p_value;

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

static size_t align8_size(size_t v)
{
    return (v + 7u) & ~(size_t)7u;
}

static BOOL pack_image(const wchar_t *out_path, const wchar_t *stub_path,
                       const p_entry *entries_in, size_t count,
                       const p_value *values, size_t value_count, uint32_t flags)
{
    bytes stub;
    size_t meta;
    size_t cursor;
    size_t total;
    BYTE *buf = NULL;
    BYTE *p;
    size_t i;
    uint32_t version = flags ? CAG_CONTAINER_VERSION : CAG_CONTAINER_VERSION_LEGACY;
    BOOL ok_pack = FALSE;

    if (!read_file_bytes(stub_path, &stub))
        return FALSE;

    meta = CAG_CONTAINER_HEADER_SIZE;
    for (i = 0; i < count; i++) {
        meta += 8u + (wcslen(entries_in[i].path) + 1u) * sizeof(wchar_t) + 16u;
        if (version >= CAG_CONTAINER_VERSION)
            meta += 16u;
    }
    for (i = 0; i < value_count; i++) {
        size_t name_bytes = values[i].name ? (wcslen(values[i].name) + 1u) * sizeof(wchar_t) : 0;

        meta += 4u + (wcslen(values[i].key) + 1u) * sizeof(wchar_t) + 4u + name_bytes + 8u +
                values[i].size;
    }

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++)
        cursor = align8_size(cursor + entries_in[i].size);
    total = cursor - stub.size + CAG_CONTAINER_END_SIZE;

    buf = (BYTE *)calloc(1, stub.size + total);
    if (!buf)
        goto done;
    memcpy(buf, stub.data, stub.size);

    p = buf + stub.size;
    put_u32(&p, CAG_CONTAINER_MAGIC);
    put_u32(&p, version);
    put_u32(&p, (uint32_t)count);
    put_u32(&p, (uint32_t)value_count);
    put_u32(&p, 0u); /* payload index: entries[0] is the EXE */
    put_u32(&p, flags);

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++) {
        size_t path_bytes = (wcslen(entries_in[i].path) + 1u) * sizeof(wchar_t);

        put_u32(&p, entries_in[i].kind);
        put_u32(&p, (uint32_t)path_bytes);
        memcpy(p, entries_in[i].path, path_bytes);
        p += path_bytes;
        put_u64(&p, (uint64_t)entries_in[i].size);
        put_u64(&p, (uint64_t)cursor);
        if (version >= CAG_CONTAINER_VERSION) {
            put_u32(&p, 0u);
            put_u32(&p, 0u);
            put_u64(&p, (uint64_t)entries_in[i].size);
        }
        cursor = align8_size(cursor + entries_in[i].size);
    }

    for (i = 0; i < value_count; i++) {
        size_t key_bytes = (wcslen(values[i].key) + 1u) * sizeof(wchar_t);
        size_t name_bytes = values[i].name ? (wcslen(values[i].name) + 1u) * sizeof(wchar_t) : 0;

        put_u32(&p, (uint32_t)key_bytes);
        memcpy(p, values[i].key, key_bytes);
        p += key_bytes;
        put_u32(&p, (uint32_t)name_bytes);
        if (name_bytes) {
            memcpy(p, values[i].name, name_bytes);
            p += name_bytes;
        }
        put_u32(&p, values[i].type);
        put_u32(&p, values[i].size);
        if (values[i].size) {
            memcpy(p, values[i].data, values[i].size);
            p += values[i].size;
        }
    }

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++) {
        memcpy(buf + cursor, entries_in[i].data, entries_in[i].size);
        cursor = align8_size(cursor + entries_in[i].size);
    }

    p = buf + stub.size + total - CAG_CONTAINER_END_SIZE;
    put_u32(&p, CAG_CONTAINER_END_MAGIC);
    put_u64(&p, (uint64_t)total);

    {
        cag_container *check = NULL;

        if (cag_container_open(buf, stub.size + total, &check) == CAG_OK) {
            ok_pack = cag_container_entry_count(check) == count &&
                      cag_container_value_count(check) == value_count;
            cag_container_close(check);
        }
    }
    if (ok_pack && out_path)
        ok_pack = write_whole_file(out_path, buf, (DWORD)(stub.size + total));

done:
    free(buf);
    bytes_free(&stub);
    return ok_pack;
}

/* --------------------------------------------------------------- processes */

typedef struct cmdline {
    wchar_t text[TEST_CMD_MAX];
    size_t len;
    BOOL ok;
} cmdline;

/* sizeof the version 2 launch object, for the child-side fail-open sections. */
#define CAG_VPROC_HEADER_V2_BYTES 0x68u

static void cmd_put(cmdline *c, wchar_t ch)
{
    if (!c->ok)
        return;
    if (c->len + 1 >= TEST_CMD_MAX) {
        c->ok = FALSE;
        return;
    }
    c->text[c->len++] = ch;
    c->text[c->len] = L'\0';
}

static void cmd_raw(cmdline *c, const wchar_t *text)
{
    const wchar_t *p;

    for (p = text; *p && c->ok; p++)
        cmd_put(c, *p);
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

/* TRUE when `entry` (a NUL-terminated NAME=value block entry) has a name that
 * one of the ';'-separated assignments in `extra` sets. */
static BOOL env_name_in_extra(const wchar_t *extra, const wchar_t *entry)
{
    const wchar_t *p = extra;

    while (*p) {
        const wchar_t *end = wcschr(p, L';');
        size_t len = end ? (size_t)(end - p) : wcslen(p);
        const wchar_t *equals = wcschr(p, L'=');
        size_t name_len = (equals && (size_t)(equals - p) <= len) ? (size_t)(equals - p) : len;

        if (name_len && wcsncmp(entry, p, name_len) == 0 && entry[name_len] == L'=')
            return TRUE;
        if (!end)
            break;
        p = end + 1;
    }
    return FALSE;
}

/* This process's environment plus every VAR=value in `extra` (one or more,
 * ';'-separated), with any earlier value of those names dropped. */
static wchar_t *build_env_block(const wchar_t *extra)
{
    wchar_t *block = GetEnvironmentStringsW();
    const wchar_t *p;
    wchar_t *out;
    wchar_t *w;
    size_t total = 1;

    if (!block)
        return NULL;
    for (p = block; *p; p += wcslen(p) + 1) {
        if (extra && env_name_in_extra(extra, p))
            continue;
        total += wcslen(p) + 1;
    }
    if (extra) {
        const wchar_t *q = extra;

        while (*q) {
            const wchar_t *end = wcschr(q, L';');
            total += (end ? (size_t)(end - q) : wcslen(q)) + 1;
            if (!end)
                break;
            q = end + 1;
        }
    }

    out = (wchar_t *)malloc(total * sizeof(wchar_t));
    if (out) {
        w = out;
        for (p = block; *p; p += wcslen(p) + 1) {
            size_t l;

            if (extra && env_name_in_extra(extra, p))
                continue;
            l = wcslen(p);
            memcpy(w, p, (l + 1) * sizeof(wchar_t));
            w += l + 1;
        }
        if (extra) {
            const wchar_t *q = extra;

            while (*q) {
                const wchar_t *end = wcschr(q, L';');
                size_t l = end ? (size_t)(end - q) : wcslen(q);

                if (l) {
                    memcpy(w, q, l * sizeof(wchar_t));
                    w += l;
                    *w++ = L'\0';
                }
                if (!end)
                    break;
                q = end + 1;
            }
        }
        *w = L'\0';
    }
    FreeEnvironmentStringsW(block);
    return out;
}

/*
 * Runs `text` (quoted exe + arguments) with an optional extra environment
 * block, captures stdout+stderr, returns the exit code and the PID.
 */
static BOOL run_child_env(const wchar_t *text, const wchar_t *cwd, const wchar_t *extra_env,
                          char **out_text, DWORD *exit_code, DWORD *pid_out)
{
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE read_end = NULL;
    HANDLE write_end = NULL;
    HANDLE nul;
    wchar_t *mutable_cmd;
    wchar_t *environment = NULL;
    char *buffer = NULL;
    size_t len = 0;
    size_t cap = 0;
    cag_child_bounds bounds;

    if (out_text)
        *out_text = NULL;
    if (exit_code)
        *exit_code = (DWORD)-1;
    if (pid_out)
        *pid_out = 0;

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

    if (extra_env) {
        environment = build_env_block(extra_env);
        if (!environment) {
            info("  out of memory for the environment block");
            CloseHandle(read_end);
            CloseHandle(write_end);
            if (nul != INVALID_HANDLE_VALUE)
                CloseHandle(nul);
            return FALSE;
        }
    }

    mutable_cmd = (wchar_t *)malloc((wcslen(text) + 1) * sizeof(wchar_t));
    if (!mutable_cmd) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        if (nul != INVALID_HANDLE_VALUE)
            CloseHandle(nul);
        free(environment);
        return FALSE;
    }
    wcscpy(mutable_cmd, text);

    if (!CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE,
                        CREATE_NO_WINDOW | (environment ? CREATE_UNICODE_ENVIRONMENT : 0),
                        environment, cwd, &si, &pi)) {
        info("  CreateProcess failed (%lu): %ls", (unsigned long)GetLastError(), text);
        free(mutable_cmd);
        free(environment);
        CloseHandle(read_end);
        CloseHandle(write_end);
        if (nul != INVALID_HANDLE_VALUE)
            CloseHandle(nul);
        return FALSE;
    }
    free(mutable_cmd);
    free(environment);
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
    CloseHandle(read_end);

    if (!cag_child_bounds_end(&bounds, 120000))
        info("  child did not finish inside 120 s: %ls", text);
    if (exit_code)
        GetExitCodeProcess(pi.hProcess, exit_code);
    if (pid_out)
        *pid_out = pi.dwProcessId;
    CloseHandle(pi.hProcess);

    if (out_text)
        *out_text = buffer ? buffer : _strdup("");
    else
        free(buffer);
    return TRUE;
}

static BOOL run_child(const wchar_t *text, const wchar_t *cwd, char **out_text,
                      DWORD *exit_code, DWORD *pid_out)
{
    return run_child_env(text, cwd, NULL, out_text, exit_code, pid_out);
}

/* ------------------------------------------------------------ output parse */

static const char *line_starting(const char *out, const char *key)
{
    const char *p = out;
    size_t klen = strlen(key);

    if (!out)
        return NULL;
    while (*p) {
        if (strncmp(p, key, klen) == 0)
            return p + klen;
        p = strchr(p, '\n');
        if (!p)
            break;
        p++;
    }
    return NULL;
}

static BOOL value_text(const char *out, const char *key, char *dst, size_t cch)
{
    const char *v = line_starting(out, key);
    size_t n = 0;

    if (!v)
        return FALSE;
    while (v[n] && v[n] != '\r' && v[n] != '\n' && n + 1 < cch) {
        dst[n] = v[n];
        n++;
    }
    dst[n] = '\0';
    return TRUE;
}

static BOOL value_wide(const char *out, const char *key, wchar_t *dst, size_t cch)
{
    char narrow[4096];

    if (!value_text(out, key, narrow, sizeof(narrow)))
        return FALSE;
    return MultiByteToWideChar(CP_ACP, 0, narrow, -1, dst, (int)cch) > 0;
}

static BOOL value_long(const char *out, const char *key, long *dst)
{
    const char *v = line_starting(out, key);
    char *end = NULL;
    long n;

    if (!v)
        return FALSE;
    n = strtol(v, &end, 10);
    if (end == v)
        return FALSE;
    *dst = n;
    return TRUE;
}

static BOOL has_text(const char *out, const char *needle)
{
    return out && strstr(out, needle) != NULL;
}

/* ERROR_FILE_NOT_FOUND or ERROR_PATH_NOT_FOUND: the OS saying the caller's
 * path does not exist, which is the only answer a Z: path can get. */
static BOOL is_not_found(const char *text)
{
    return strcmp(text, "2") == 0 || strcmp(text, "3") == 0;
}

static int count_lines(const char *out, const char *key)
{
    int count = 0;
    const char *p = out;

    if (!out)
        return 0;
    while ((p = line_starting(p, key)) != NULL) {
        count++;
        p = strchr(p, '\n');
        if (!p)
            break;
        p++;
    }
    return count;
}

/* The last SHARE_GEN=<n> in the output -- the deepest generation that ran. */
static int last_generation(const char *out)
{
    const char *p = out;
    int last = -1;

    if (!out)
        return -1;
    while ((p = line_starting(p, "SHARE_GEN=")) != NULL) {
        last = atoi(p);
        p = strchr(p, '\n');
        if (!p)
            break;
        p++;
    }
    return last;
}

static BOOL ends_with_ci(const wchar_t *text, const wchar_t *suffix)
{
    size_t lt = wcslen(text);
    size_t ls = wcslen(suffix);

    return lt >= ls && _wcsicmp(text + lt - ls, suffix) == 0;
}

/* TRUE when the command line starts with `path`, quoted or not. */
static BOOL cmdline_names(const wchar_t *cmdline, const wchar_t *path)
{
    const wchar_t *p = cmdline;
    size_t len;

    if (!cmdline || !path)
        return FALSE;
    while (*p == L' ' || *p == L'\t')
        p++;
    if (*p == L'"')
        p++;
    len = wcslen(path);
    return _wcsnicmp(p, path, len) == 0;
}

/* ----------------------------------------------------------- the fixture */

/* Defined with the debug-log helpers below; the live-layer case reads the
 * packed app's log before those helpers appear. */
static char *read_debug_log(DWORD pid);

typedef struct fixture {
    bytes payload;
    p_value values[1];
    wchar_t reg_text[64];
    wchar_t probe[MAX_PATH * 2];
    wchar_t key[512];
    wchar_t live_new[MAX_PATH * 2];
    wchar_t real_exe[MAX_PATH * 2];
    wchar_t other_exe[MAX_PATH * 2];
    wchar_t work[MAX_PATH];
} fixture;

static BOOL fixture_build(fixture *f, const wchar_t *dir, const wchar_t *work)
{
    wchar_t path[MAX_PATH];

    memset(f, 0, sizeof(*f));
    wcsncpy_s(f->work, MAX_PATH, work, _TRUNCATE);
    if (!join_path(path, MAX_PATH, dir, L"payload_share.exe") ||
        !read_file_bytes(path, &f->payload))
        return FALSE;

    join_path(f->probe, MAX_PATH * 2, work, L"probe.txt");
    join_path(f->live_new, MAX_PATH * 2, work, LIVE_NEW_LEAF);
    join_path(f->real_exe, MAX_PATH * 2, work, L"helper_real.exe");
    join_path(f->other_exe, MAX_PATH * 2, work, L"helper_other.exe");
    swprintf_s(f->key, 512, L"HKLM\\Software\\CAgentShare%lu",
               (unsigned long)GetCurrentProcessId());
    wcsncpy_s(f->reg_text, 64, SHARE_REG_SEED, _TRUNCATE);

    f->values[0].key = f->key;
    f->values[0].name = L"Greeting";
    f->values[0].type = REG_SZ;
    f->values[0].data = f->reg_text;
    f->values[0].size = (DWORD)((wcslen(f->reg_text) + 1) * sizeof(wchar_t));

    /* The same binary three times on disk: the payload's own name in the
     * container, one copy the container also carries by its real path (the
     * fail-open target), and one the container does not carry at all (the
     * untouched-child control). */
    return write_whole_file(f->real_exe, f->payload.data, (DWORD)f->payload.size) &&
           write_whole_file(f->other_exe, f->payload.data, (DWORD)f->payload.size) &&
           write_whole_file(f->probe, SHARE_FILE_DISK, (DWORD)strlen(SHARE_FILE_DISK)) &&
           write_whole_file(f->live_new, LIVE_NEW_DISK, (DWORD)strlen(LIVE_NEW_DISK));
}

static void fixture_free(fixture *f)
{
    bytes_free(&f->payload);
}

/* The four-entry container every case uses. */
static void fixture_entries(fixture *f, p_entry *entries, size_t *count)
{
    entries[0].kind = CAG_CONTAINER_KIND_EXE;
    entries[0].path = SHARE_VPAYLOAD;
    entries[0].data = f->payload.data;
    entries[0].size = f->payload.size;

    entries[1].kind = CAG_CONTAINER_KIND_EXE;
    entries[1].path = SHARE_VHELPER;
    entries[1].data = f->payload.data;
    entries[1].size = f->payload.size;

    entries[2].kind = CAG_CONTAINER_KIND_EXE;
    entries[2].path = f->real_exe;
    entries[2].data = f->payload.data;
    entries[2].size = f->payload.size;

    entries[3].kind = CAG_CONTAINER_KIND_DATA;
    entries[3].path = f->probe;
    entries[3].data = SHARE_FILE_VIRTUAL;
    entries[3].size = strlen(SHARE_FILE_VIRTUAL);

    *count = 4;
}

/* ------------------------------------------------------------ pack variants */

static BOOL pack_share(fixture *f, const wchar_t *out, const wchar_t *stub, uint32_t flags)
{
    p_entry entries[4];
    size_t count = 0;

    fixture_entries(f, entries, &count);
    return pack_image(out, stub, entries, count, f->values, 1, flags);
}

/* --------------------------------------------------------------- the cases */

static void test_fixture_control(fixture *f)
{
    wchar_t cmd_text[TEST_CMD_MAX];
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    char value[512];

    info("=== control: the fixture on its own reads the real disk ===");

    swprintf_s(cmd_text, TEST_CMD_MAX, L"\"%ls\" --probe \"%ls\" \"%ls\"", f->other_exe,
               f->probe, f->key);
    if (!run_child(cmd_text, f->work, &out, &exit_code, NULL)) {
        failf("control: the fixture runs", "CreateProcess failed");
        return;
    }
    chk_long("control: the fixture exits with its own 37", (long)exit_code, SHARE_EXIT);
    chk_true("control: an unhooked process reads the disk copy of the probe file",
             value_text(out, "SHARE_FILE=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_DISK) == 0,
             "SHARE_FILE is not the disk copy");
    chk_true("control: an unhooked process sees no seeded registry value",
             value_text(out, "SHARE_REG=", value, sizeof(value)) &&
                 strcmp(value, "(missing)") == 0,
             "SHARE_REG is not missing");
    free(out);
}

static void test_attach_identity_and_snapshot(fixture *f, const wchar_t *stub)
{
    wchar_t pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    char value[4096];
    wchar_t wide[4096];
    long spawn_exit = -1;

    info("=== flag on: the child sees the parent's file and registry view ===");

    join_path(pack, MAX_PATH, f->work, L"share_on.exe");
    chk_true("pack: bit 5 container written",
             pack_share(f, pack, stub, CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES |
                                          CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT |
                                          CAG_CONTAINER_FLAG_DEBUG_LOG),
             "pack_image failed");

    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    chk_true("run: the packed exe command line was built", cmd.ok, "command line too long");
    if (!run_child(cmd.text, f->work, &out, &exit_code, NULL)) {
        failf("run: the packed exe started", "CreateProcess failed");
        return;
    }

    chk_long("flag on: the packed app exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);
    chk_true("flag on: the parent read the virtual probe file",
             value_text(out, "SHARE_PARENT_FILE=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_VIRTUAL) == 0,
             "SHARE_PARENT_FILE is not the virtual copy");
    chk_true("flag on: the parent read the seeded registry value",
             value_text(out, "SHARE_PARENT_REG=", value, sizeof(value)) &&
                 strcmp(value, "virtual-reg-ok") == 0,
             "SHARE_PARENT_REG missing");
    chk_true("flag on: the parent's own write landed in the store",
             has_text(out, "SHARE_PARENT_WROTE=ok"), "the parent could not write");
    chk_true("flag on: the parent's registry write landed in the store",
             has_text(out, "SHARE_PARENT_REGSET=ok"), "the parent could not set the value");

    /* 1. the same bytes in both processes, and the ones written after the
     * container was loaded -- that is the snapshot, not the container. */
    chk_true("flag on: the child reads the same virtual file bytes as the parent",
             value_text(out, "SHARE_FILE=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_VIRTUAL) == 0,
             "SHARE_FILE is not the virtual copy");
    chk_true("flag on: the child sees the file the parent wrote before the spawn",
             value_text(out, "SHARE_FILE2=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_WRITTEN) == 0,
             "SHARE_FILE2 is not the parent's write");
    chk_true("flag on: the child reads the same registry value as the parent",
             value_text(out, "SHARE_REG=", value, sizeof(value)) &&
                 strcmp(value, "virtual-reg-ok") == 0,
             "SHARE_REG is not the seeded value");
    chk_true("flag on: the child sees the registry value the parent set before the spawn",
             value_text(out, "SHARE_REG2=", value, sizeof(value)) &&
                 strcmp(value, "reg-parent-ok") == 0,
             "SHARE_REG2 is not the parent's value");

    /* 2. the virtual copy, not the disk copy of the same name. */
    chk_true("flag on: the same name on the real disk holds different bytes",
             file_text_is(f->probe, SHARE_FILE_DISK), "the disk fixture changed");
    chk_true("flag on: the child did NOT read the disk copy",
             value_text(out, "SHARE_FILE=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_DISK) != 0,
             "the child read the real disk");

    /* The child is our own stub, running the embedded image. Its process image
     * name must agree with GetModuleFileNameW: class 27 answers the NT form
     * (\Device\HarddiskVolumeN\... or, for a drive with no device, \??\Z:\...),
     * so the virtual path is the suffix. */
    chk_true("flag on: the child's process image name agrees with the virtual path",
             value_wide(out, "SHARE_KIMAGE=", wide, 4096) &&
                 ends_with_ci(wide, SHARE_VHELPER),
             "SHARE_KIMAGE does not name the virtual helper path");
    chk_true("flag on: the child reports the embedded image as its module",
             value_wide(out, "SHARE_MODULE=", wide, 4096) && wcscmp(wide, SHARE_VHELPER) == 0,
             "SHARE_MODULE is not Z:\\share\\helper.exe");
    chk_true("flag on: the child reports the spawning command line",
             value_wide(out, "SHARE_CMDLINE=", wide, 4096) &&
                 wcsstr(wide, L"--probe") != NULL && wcsstr(wide, SHARE_VHELPER) != NULL,
             "SHARE_CMDLINE is not the spawner's");
    chk_true("flag on: the child did not inherit the hand-off marker",
             value_text(out, "SHARE_MARKER=", value, sizeof(value)) &&
                 strcmp(value, "(null)") == 0,
             "CAG_CHILD_CONFIG survived into the payload");
    chk_true("flag on: the child replayed the snapshot",
             has_text(out, "store   : spawn snapshot replayed"), "no snapshot line");

    /* 7. the exit code crosses the detour. */
    chk_true("flag on: the parent got a child handle back from CreateProcess",
             value_long(out, "SPAWN_EXIT=", &spawn_exit), "no SPAWN_EXIT line");
    chk_long("flag on: the child's exit code (37) propagates through the detour",
             spawn_exit, SHARE_EXIT);

    /* One attach, one child: the re-exec did not recurse. */
    chk_long("flag on: exactly one child payload ran", count_lines(out, "SHARE_KIMAGE="), 1);
    chk_true("flag on: the payload ran to completion", has_text(out, "SHARE_DONE"), "no SHARE_DONE");
    free(out);
}

static void test_untouched_child(fixture *f, const wchar_t *stub)
{
    wchar_t pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    char value[4096];
    wchar_t wide[4096];
    long spawn_exit = -1;

    info("=== flag on, child not embedded: untouched, four independent signals ===");

    join_path(pack, MAX_PATH, f->work, L"share_on.exe");
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn ");
    cmd_quoted(&cmd, f->other_exe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child(cmd.text, f->work, &out, &exit_code, NULL)) {
        failf("untouched: the packed exe started", "CreateProcess failed");
        return;
    }

    chk_long("untouched: the packed app exits 0", (long)exit_code, 0);
    chk_true("untouched: signal 1 (file): the child does NOT see the virtual file",
             value_text(out, "SHARE_FILE=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_DISK) == 0,
             "SHARE_FILE is not the disk copy");
    chk_true("untouched: signal 2 (registry): the child sees no seeded value",
             value_text(out, "SHARE_REG=", value, sizeof(value)) &&
                 strcmp(value, "(missing)") == 0,
             "SHARE_REG is not missing");
    chk_true("untouched: signal 3 (module): the child's module is its own real path",
             value_wide(out, "SHARE_MODULE=", wide, 4096) &&
                 _wcsicmp(wide, f->other_exe) == 0,
             "SHARE_MODULE differs from the real exe");
    chk_true("untouched: signal 4 (command line): the child keeps the command line it was given",
             value_wide(out, "SHARE_CMDLINE=", wide, 4096) && cmdline_names(wide, f->other_exe) &&
                 wcsstr(wide, L"--probe") != NULL,
             "SHARE_CMDLINE is not the caller's");
    chk_true("untouched: the kernel image is the real exe, not the stub",
             value_wide(out, "SHARE_KIMAGE=", wide, 4096) &&
                 ends_with_ci(wide, L"helper_other.exe"),
             "SHARE_KIMAGE is not helper_other.exe");
    chk_true("untouched: no hand-off marker reached the child",
             value_text(out, "SHARE_MARKER=", value, sizeof(value)) &&
                 strcmp(value, "(null)") == 0,
             "CAG_CHILD_CONFIG was set");
    chk_true("untouched: the child ran and its exit code came back",
             value_long(out, "SPAWN_EXIT=", &spawn_exit) && spawn_exit == SHARE_EXIT,
             "SPAWN_EXIT missing or wrong");

    /* The only process that ran is the real one: no cagent.exe child. */
    chk_long("untouched: the detour created no stub child",
             count_lines(out, "SHARE_KIMAGE="), 1);

    /* The control: the same fixture, embedded, does see the environment. */
    {
        cmdline control;
        char *control_out = NULL;
        DWORD control_exit = (DWORD)-1;

        cmd_begin(&control, pack);
        cmd_raw(&control, L" --spawn ");
        cmd_quoted(&control, SHARE_VHELPER);
        cmd_raw(&control, L" ");
        cmd_quoted(&control, f->probe);
        cmd_raw(&control, L" ");
        cmd_quoted(&control, f->key);
        if (run_child(control.text, f->work, &control_out, &control_exit, NULL)) {
            char control_value[512];
            wchar_t control_wide[4096];

            chk_true("untouched: control -- the embedded image does see the virtual file",
                     value_text(control_out, "SHARE_FILE=", control_value,
                                sizeof(control_value)) &&
                         strcmp(control_value, SHARE_FILE_VIRTUAL) == 0,
                     "the control child did not see the virtual file");
            chk_true("untouched: control -- it reports the embedded path as its module",
                     value_wide(control_out, "SHARE_MODULE=", control_wide, 4096) &&
                         wcscmp(control_wide, SHARE_VHELPER) == 0,
                     "the control child's module differs");
            chk_true("untouched: control -- its command line names the embedded path",
                     value_wide(control_out, "SHARE_CMDLINE=", control_wide, 4096) &&
                         cmdline_names(control_wide, SHARE_VHELPER),
                     "the control child's command line differs");
        } else {
            failf("untouched: control -- the embedded image does see the virtual file",
                  "the control run did not start");
        }
        free(control_out);
    }
    free(out);
}

static void test_flag_clear(fixture *f, const wchar_t *stub)
{
    wchar_t pack[MAX_PATH];
    wchar_t log_path[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD pid = 0;
    char value[4096];
    wchar_t wide[4096];
    long spawn_exit = -1;
    bytes log;

    info("=== flag clear: no detour, no snapshot, the real disk ===");

    join_path(pack, MAX_PATH, f->work, L"share_off.exe");
    chk_true("pack: bit 5 clear container written",
             pack_share(f, pack, stub, CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES |
                                          CAG_CONTAINER_FLAG_DEBUG_LOG),
             "pack_image failed");

    /* An embedded path cannot be created at all without the detour: there is
     * no Z: drive. That is the direct proof that no hook was installed. */
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child(cmd.text, f->work, &out, &exit_code, &pid)) {
        failf("flag clear: the packed exe started", "CreateProcess failed");
        return;
    }
    chk_long("flag clear: the packed app exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);
    chk_true("flag clear: spawning the embedded path fails -- no detour is installed",
             value_text(out, "SPAWN_FAILED=", value, sizeof(value)) && is_not_found(value),
             "the spawn did not fail with a not-found error");

    /* %TEMP% is not expanded by swprintf; build the path from the environment. */
    {
        wchar_t temp[MAX_PATH];

        GetTempPathW(MAX_PATH, temp);
        swprintf_s(log_path, MAX_PATH, L"%sopenapppacker-%lu.log", temp, (unsigned long)pid);
    }
    if (read_file_bytes(log_path, &log)) {
        char *text = (char *)malloc(log.size + 1);

        if (text) {
            memcpy(text, log.data, log.size);
            text[log.size] = '\0';
            chk_true("flag clear: the debug log has no spawn detour line",
                     !has_text(text, "spawn detour installed"), "the detour was installed");
            chk_true("flag clear: the debug log has no spawn activity",
                     !has_text(text, "spawn   :"), "a spawn line appeared");
            chk_true("flag clear: no live-layer arena was created",
                     !has_text(text, "live    : created arena"), "an arena line appeared");
            chk_true("flag clear: the live layer is not mentioned at all",
                     !has_text(text, "live    :"), "the live layer ran with the bit clear");
            free(text);
        }
        bytes_free(&log);
        DeleteFileW(log_path);
    } else {
        failf("flag clear: the debug log was written", "cannot read the log");
    }
    free(out);

    /* The child that does run reads the real disk. */
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn ");
    cmd_quoted(&cmd, f->other_exe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    out = NULL;
    if (!run_child(cmd.text, f->work, &out, &exit_code, NULL)) {
        failf("flag clear: the second packed exe started", "CreateProcess failed");
        return;
    }
    chk_true("flag clear: the child reads the real disk",
             value_text(out, "SHARE_FILE=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_DISK) == 0,
             "SHARE_FILE is not the disk copy");
    chk_true("flag clear: the child's module is the real exe",
             value_wide(out, "SHARE_MODULE=", wide, 4096) &&
                 ends_with_ci(wide, L"helper_other.exe"),
             "SHARE_MODULE differs");
    chk_true("flag clear: no snapshot was replayed",
             !has_text(out, "spawn snapshot replayed"), "a snapshot line appeared");
    chk_true("flag clear: the child's exit code still comes back",
             value_long(out, "SPAWN_EXIT=", &spawn_exit) && spawn_exit == SHARE_EXIT,
             "SPAWN_EXIT missing or wrong");
    free(out);
}

/*
 * The live layer, end to end. One container, two runs:
 *
 *   with the layer    the parent writes <live-new> after the child has started
 *                     (the child signals "ready" and blocks, so the order is the
 *                     OS's, not a sleep's) and the child reads it; the child
 *                     writes <live-new>.child and the parent reads that; the
 *                     parent's write to the container's own probe file stays
 *                     invisible to the child, because the container is the
 *                     read-only layer above the shared one.
 *
 *   layer switched off  exactly the stage-1 behaviour: the child sees the disk
 *                     copy of <live-new> rather than the parent's write, and the
 *                     parent cannot see the child's file at all. That run is what
 *                     proves the first one is not passing by accident.
 */
static void test_live_files(fixture *f, const wchar_t *stub)
{
    wchar_t pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD pid = 0;
    char value[4096];
    long n = -1;
    char *log_text;

    info("=== live files: a parent's write after the child started, and the child's write back ===");

    join_path(pack, MAX_PATH, f->work, L"share_on.exe");
    chk_true("live: the bit 5 + write-redirection container is packed",
             pack_share(f, pack, stub, CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES |
                                          CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT |
                                          CAG_CONTAINER_FLAG_DEBUG_LOG),
             "pack_image failed");

    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --live-parent ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->live_new);
    chk_true("live: the command line was built", cmd.ok, "command line too long");
    if (!run_child(cmd.text, f->work, &out, &exit_code, &pid)) {
        failf("live: the packed exe started", "CreateProcess failed");
        return;
    }
    chk_long("live: the packed app exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);

    chk_true("live: the child started and announced itself",
             value_long(out, "LIVE_READY=", &n) && n == 1,
             "the ready event never arrived: the ordering is not established");
    chk_true("live: the parent's post-start write landed",
             has_text(out, "LIVE_PARENT_WROTE=ok"), "the parent could not write");
    chk_true("live: the parent's write to the container's own file landed",
             has_text(out, "LIVE_PARENT_OVERWROTE=ok"), "the parent could not write");
    chk_true("live: the child ran to completion",
             value_long(out, "LIVE_CHILD_EXIT=", &n) && n == 0, "LIVE_CHILD_EXIT is not 0");

    /* (a) the headline check: a write made after the child started. */
    chk_true("live (a): the child reads the file the parent wrote after it started",
             value_text(out, "LIVE_CHILD_NEW=", value, sizeof(value)) &&
                 strcmp(value, LIVE_PARENT_WRITE) == 0,
             "the child did not see the parent's write");
    chk_true("live (a): the same path on the real disk holds different bytes",
             file_text_is(f->live_new, LIVE_NEW_DISK), "the disk fixture changed");
    chk_true("live (c): the shared layer beats the real disk",
             value_text(out, "LIVE_CHILD_NEW=", value, sizeof(value)) &&
                 strcmp(value, LIVE_NEW_DISK) != 0,
             "the child read the disk copy");

    /* (b) a write the child makes. */
    chk_true("live (b): the parent reads the file the child wrote",
             value_text(out, "LIVE_PARENT_CHILD=", value, sizeof(value)) &&
                 strcmp(value, LIVE_CHILD_WRITE) == 0,
             "the parent did not see the child's write");
    chk_true("live: the writer reads its own bytes back",
             value_text(out, "LIVE_PARENT_OWN=", value, sizeof(value)) &&
                 strcmp(value, LIVE_PARENT_WRITE) == 0,
             "the writer does not see its own write");

    /* (c) precedence: the container's entry still wins over the shared write. */
    chk_true("live (c): the container entry still beats the shared write",
             value_text(out, "LIVE_CHILD_VIRTUAL=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_VIRTUAL) == 0,
             "the shared write shadowed the container's entry");

    log_text = read_debug_log(pid);
    chk_true("live: the parent's log says it created the arena",
             log_text && strstr(log_text, "live    : created arena") != NULL,
             log_text ? "the log has no arena line" : "the debug log could not be read");
    free(log_text);

    /* The child's own log says it joined the section it was told about: the
     * hand-off carried the id, and no injection was involved. */
    if (value_long(out, "LIVE_CHILD_PID=", &n) && n > 0) {
        char *child_log = read_debug_log((DWORD)n);

        chk_true("live: the child's log says it joined the same arena",
                 child_log && strstr(child_log, "live    : joined arena") != NULL,
                 child_log ? "the child's log has no join line"
                           : "the child's debug log could not be read");
        free(child_log);
    } else {
        failf("live: the child's log says it joined the same arena", "no child pid");
    }
    free(out);
    out = NULL;

    /* The control: the same pack, the layer switched off. This is what the
     * feature changes, measured on the same fixture. */
    info("--- control: the same pack with the live layer off ---");
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --live-parent ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->live_new);
    if (!run_child_env(cmd.text, f->work, L"CAG_SHARE_LIVE=0", &out, &exit_code, &pid)) {
        failf("live control: the packed exe started", "CreateProcess failed");
        return;
    }
    chk_long("live control: the packed app exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);
    chk_true("live control (before): the child sees the disk copy, not the parent's write",
             value_text(out, "LIVE_CHILD_NEW=", value, sizeof(value)) &&
                 strcmp(value, LIVE_NEW_DISK) == 0,
             "the child saw the parent's write without a shared layer");
    chk_true("live control (before): the parent cannot see the child's write",
             has_text(out, "LIVE_PARENT_CHILD=(missing"), "the parent saw the child's file");
    chk_true("live control: the container entry still wins in both worlds",
             value_text(out, "LIVE_CHILD_VIRTUAL=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_VIRTUAL) == 0,
             "the container entry changed");
    log_text = read_debug_log(pid);
    chk_true("live control: no arena was created",
             log_text && strstr(log_text, "live    : created arena") == NULL,
             log_text ? "an arena line appeared with the layer off"
                      : "the debug log could not be read");
    free(log_text);
    free(out);
}

/* Reads the packed app's debug log into a malloc'd string, or NULL. */
static char *read_debug_log(DWORD pid)
{
    wchar_t temp[MAX_PATH];
    wchar_t path[MAX_PATH];
    bytes b;
    char *text;

    GetTempPathW(MAX_PATH, temp);
    swprintf_s(path, MAX_PATH, L"%sopenapppacker-%lu.log", temp, (unsigned long)pid);
    if (!read_file_bytes(path, &b))
        return NULL;
    text = (char *)malloc(b.size + 1);
    if (text) {
        memcpy(text, b.data, b.size);
        text[b.size] = '\0';
    }
    bytes_free(&b);
    DeleteFileW(path);
    return text;
}

static void test_fail_open(fixture *f, const wchar_t *stub)
{
    wchar_t pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD pid = 0;
    char value[4096];
    wchar_t wide[4096];
    long spawn_exit = -1;
    static const struct {
        const wchar_t *setting;
        const char *name;
    } faults[] = {
        { L"CAG_SPAWN_FAULT=header", "corrupt header" },
        { L"CAG_SPAWN_FAULT=version", "version mismatch" },
    };
    size_t i;

    info("=== fail-open: a damaged hand-off falls through to the original CreateProcess ===");

    join_path(pack, MAX_PATH, f->work, L"share_on.exe");

    for (i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
        char label[160];

        /* (a) an embedded-only path: the fallback must run the caller's
         * CreateProcess untouched, and that call must fail with
         * ERROR_FILE_NOT_FOUND because there is no Z: drive. Our code
         * returning success would be the bug this catches. */
        cmd_begin(&cmd, pack);
        cmd_raw(&cmd, L" --spawn ");
        cmd_quoted(&cmd, SHARE_VHELPER);
        cmd_raw(&cmd, L" ");
        cmd_quoted(&cmd, f->probe);
        cmd_raw(&cmd, L" ");
        cmd_quoted(&cmd, f->key);
        out = NULL;
        if (!run_child_env(cmd.text, f->work, faults[i].setting, &out, &exit_code, &pid)) {
            failf("fail-open: the packed exe started", "CreateProcess failed");
            return;
        }
        sprintf_s(label, sizeof(label),
                  "fail-open (%s): the original CreateProcess ran with the caller's path",
                  faults[i].name);
        chk_true(label,
                 value_text(out, "SPAWN_FAILED=", value, sizeof(value)) && is_not_found(value),
                 "the spawn did not fail with a not-found error");
        sprintf_s(label, sizeof(label), "fail-open (%s): the app kept running", faults[i].name);
        chk_true(label, has_text(out, "SHARE_DONE") && exit_code == 0, "the app did not finish");
        {
            /* The failure must come from the verification, not from a plan that
             * never wanted to attach: the log names the reason. */
            char *log_text = read_debug_log(pid);

            sprintf_s(label, sizeof(label),
                      "fail-open (%s): verification refused the object and the detour "
                      "fell back", faults[i].name);
            chk_true(label,
                     log_text && strstr(log_text, "verify failed") != NULL &&
                         strstr(log_text, "fallback") != NULL,
                     log_text ? "the log has no verification failure"
                              : "the debug log could not be read");
            free(log_text);
        }
        free(out);

        /* (b) a path that exists on disk too: the fallback must produce a real
         * process, and that child must read the real disk (an attached child
         * would read the container's copy). */
        cmd_begin(&cmd, pack);
        cmd_raw(&cmd, L" --spawn ");
        cmd_quoted(&cmd, f->real_exe);
        cmd_raw(&cmd, L" ");
        cmd_quoted(&cmd, f->probe);
        cmd_raw(&cmd, L" ");
        cmd_quoted(&cmd, f->key);
        out = NULL;
        if (!run_child_env(cmd.text, f->work, faults[i].setting, &out, &exit_code, NULL)) {
            failf("fail-open: the second packed exe started", "CreateProcess failed");
            return;
        }
        sprintf_s(label, sizeof(label),
                  "fail-open (%s): the child still ran and exited 37", faults[i].name);
        chk_true(label,
                 value_long(out, "SPAWN_EXIT=", &spawn_exit) && spawn_exit == SHARE_EXIT,
                 "SPAWN_EXIT missing or wrong");
        sprintf_s(label, sizeof(label),
                  "fail-open (%s): that child is the real process, not the stub",
                  faults[i].name);
        chk_true(label,
                 value_wide(out, "SHARE_KIMAGE=", wide, 4096) &&
                     ends_with_ci(wide, L"helper_real.exe"),
                 "SHARE_KIMAGE is the stub");
        sprintf_s(label, sizeof(label),
                  "fail-open (%s): that child reads the real disk", faults[i].name);
        chk_true(label,
                 value_text(out, "SHARE_FILE=", value, sizeof(value)) &&
                     strcmp(value, SHARE_FILE_DISK) == 0,
                 "SHARE_FILE is not the disk copy");
        free(out);
    }

    /* (c) the same family of faults, seen from the child side: a marker that
     * names a section whose blob is not ours must not brick the packed exe. */
    {
        static const struct {
            uint32_t version;
            uint32_t header_size;
            const char *name;
        } blobs[] = {
            { 2u, 0x20u, "corrupt header" },
            { 99u, 0x68u, "version mismatch" },
        };
        size_t b;

        for (b = 0; b < sizeof(blobs) / sizeof(blobs[0]); b++) {
            wchar_t name[CAG_VPROC_NAME_CHARS];
            HANDLE section;
            void *view;
            BYTE *blob;
            char label[160];
            wchar_t env[600];

            swprintf_s(name, CAG_VPROC_NAME_CHARS,
                       L"Local\\cagent-vproc-%lu-%llx-1", (unsigned long)GetCurrentProcessId(),
                       (unsigned long long)GetTickCount64());
            section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0,
                                         CAG_VPROC_HEADER_V2_BYTES, name);
            if (!section) {
                failf("fail-open: a foreign launch section was created",
                      "CreateFileMapping failed (%lu)", (unsigned long)GetLastError());
                continue;
            }
            view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
            blob = (BYTE *)view;
            memset(blob, 0, CAG_VPROC_HEADER_V2_BYTES);
            /* magic and image bytes are plausible; the header is not. */
            memcpy(blob, "CXVP", 4);
            *(uint32_t *)(blob + 4) = blobs[b].version;
            *(uint32_t *)(blob + 8) = blobs[b].header_size;
            *(uint32_t *)(blob + 12) = 0;
            *(uint64_t *)(blob + 16) = 0x68;
            *(uint64_t *)(blob + 24) = 16;
            UnmapViewOfFile(view);

            swprintf_s(env, 600, L"CAG_CHILD_CONFIG=%ls", name);
            cmd_begin(&cmd, pack);
            cmd_raw(&cmd, L" --spawn ");
            cmd_quoted(&cmd, SHARE_VHELPER);
            cmd_raw(&cmd, L" ");
            cmd_quoted(&cmd, f->probe);
            cmd_raw(&cmd, L" ");
            cmd_quoted(&cmd, f->key);
            out = NULL;
            run_child_env(cmd.text, f->work, env, &out, &exit_code, NULL);
            sprintf_s(label, sizeof(label),
                      "fail-open (child side, %s): the packed exe warns and runs its own "
                      "container", blobs[b].name);
            chk_true(label,
                     has_text(out, "was not adopted") && has_text(out, "SHARE_PARENT_FILE="),
                     "the packed exe did not fall back to its own container");
            sprintf_s(label, sizeof(label),
                      "fail-open (child side, %s): it still exits with its own code",
                      blobs[b].name);
            chk_long(label, (long)exit_code, 0);
            free(out);
            CloseHandle(section);
        }
    }
}

static void test_recursion(fixture *f, const wchar_t *stub)
{
    wchar_t pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    long spawn_exit = -1;
    int generation;

    info("=== recursion: packed parent -> packed child -> child, bounded ===");

    join_path(pack, MAX_PATH, f->work, L"share_on.exe");

    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --chain 3 ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child(cmd.text, f->work, &out, &exit_code, NULL)) {
        failf("recursion: the packed exe started", "CreateProcess failed");
        return;
    }
    chk_long("recursion: a three-generation chain exits with the leaf's 37", (long)exit_code,
             SHARE_EXIT);
    chk_long("recursion: four generations ran (3, 2, 1, 0)", count_lines(out, "SHARE_GEN="), 4);
    generation = last_generation(out);
    chk_long("recursion: the chain reaches generation 0", generation, 0);
    chk_long("recursion: every generation saw the virtual environment",
             count_lines(out, "SHARE_FILE=virtual-copy"), 4);
    chk_long("recursion: no generation fell through to the disk copy",
             count_lines(out, "SHARE_FILE=disk-copy"), 0);
    chk_true("recursion: the exit code propagated through every level",
             value_long(out, "SPAWN_EXIT=", &spawn_exit) && spawn_exit == SHARE_EXIT,
             "SPAWN_EXIT missing or wrong");
    chk_true("recursion: no hang (the run completed)", has_text(out, "SHARE_DONE"), "no SHARE_DONE");
    free(out);
    out = NULL;

    /* A chain longer than the cap: generation CAG_SPAWN_MAX_DEPTH must pass its
     * own spawn through, so the store path no longer exists and the spawn
     * fails. The chain ends there instead of growing without bound. */
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --chain 20 ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child(cmd.text, f->work, &out, &exit_code, NULL)) {
        failf("recursion: the long chain started", "CreateProcess failed");
        return;
    }
    chk_long("recursion: the long chain is bounded by the depth cap",
             count_lines(out, "SHARE_GEN="), (long)CAG_SPAWN_MAX_DEPTH + 1);
    chk_long("recursion: it stops where depth CAG_SPAWN_MAX_DEPTH is reached",
             last_generation(out), 20 - (long)CAG_SPAWN_MAX_DEPTH);
    chk_long("recursion: every generation up to the cap saw the virtual environment",
             count_lines(out, "SHARE_FILE=virtual-copy"), (long)CAG_SPAWN_MAX_DEPTH + 1);
    chk_true("recursion: the generation at the cap fell back to the original CreateProcess",
             has_text(out, "SPAWN_FAILED="), "no SPAWN_FAILED at the cap");
    chk_true("recursion: it does not hang", has_text(out, "SHARE_DONE"), "no SHARE_DONE");
    free(out);
}

static void test_plan_and_table(void)
{
    wchar_t canon[CAG_SPAWN_PATH_CHARS];
    cag_spawn_decision decision;
    int i;
    int names = 0;

    info("=== the decision function and the entry-point table ===");

    chk_true("plan: no hooks installed means no attach",
             !cag_prochooks_installed() &&
                 cag_proc_spawn_plan(L"Z:\\share\\helper.exe", NULL, canon,
                                     CAG_SPAWN_PATH_CHARS) == CAG_SPAWN_PASS,
             "the plan attached without an install");
    chk_true("table: CreateProcessW is covered",
             cag_prochooks_target_count() >= 3 &&
                 strcmp(cag_prochooks_target_name(0), "CreateProcessW") == 0,
             "the first entry is not CreateProcessW");
    chk_true("table: CreateProcessA is covered",
             strcmp(cag_prochooks_target_name(1), "CreateProcessA") == 0,
             "the second entry is not CreateProcessA");
    chk_true("table: WinExec is covered",
             strcmp(cag_prochooks_target_name(2), "WinExec") == 0,
             "the third entry is not WinExec");
    for (i = 0; i < cag_prochooks_target_count(); i++) {
        if (cag_prochooks_target_hooked(i))
            names++;
        if (cag_prochooks_target_note(i) == NULL)
            failf("table: every entry carries a note", "entry %d has none", i);
    }
    chk_long("table: nothing is hooked before an install", names, 0);
    {
        int notes = 0;

        for (i = 0; i < cag_prochooks_target_count(); i++) {
            if (cag_prochooks_target_note(i) && cag_prochooks_target_note(i)[0])
                notes++;
        }
        chk_long("table: every entry has a documented note", notes,
                 cag_prochooks_target_count());
    }

    chk_true("deny: the built-in list refuses conhost.exe",
             cag_proc_attach_is_denied(L"conhost.exe"), "conhost.exe is not denied");
    chk_true("deny: it matches the file name, case-insensitively",
             cag_proc_attach_is_denied(L"C:\\Windows\\System32\\RUNDLL32.EXE"),
             "a full path was not matched");
    chk_true("deny: an ordinary name is not denied",
             !cag_proc_attach_is_denied(L"payload_share.exe"), "over-matched");
    chk_true("deny: a user entry can be added",
             cag_proc_attach_deny_add(L"skipme.exe") == CAG_OK &&
                 cag_proc_attach_is_denied(L"C:\\somewhere\\SkipMe.EXE"),
             "the added entry does not match");
    chk_true("deny: a user entry can be removed",
             cag_proc_attach_deny_remove(L"skipme.exe") == CAG_OK &&
                 !cag_proc_attach_is_denied(L"skipme.exe"),
             "the removed entry still matches");
    chk_true("deny: removing an entry that is not there reports not-found",
             cag_proc_attach_deny_remove(L"never-added.exe") == CAG_ERR_NOT_FOUND,
             "unexpected result");

    decision = cag_proc_spawn_plan(L"nosuchfile.exe", NULL, canon, CAG_SPAWN_PATH_CHARS);
    chk_true("plan: a bare name with no hooks is a pass",
             decision == CAG_SPAWN_PASS, "attached a bare name");
}

/* ------------------------------------------------- the spawn path's contract */

/*
 * CREATE_SUSPENDED. A caller that asks for it wants to configure the child
 * before it runs, so the child must be handed back suspended and the caller's
 * own ResumeThread must be the thing that starts it. The fixture reports the
 * ordering from three independent signals (an event the child sets as its first
 * act, the process still being alive, and ResumeThread's previous-count
 * return); the control is the same code with the flag clear.
 */
static void test_suspend_ordering(fixture *f, const wchar_t *stub)
{
    wchar_t pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    char value[4096];
    wchar_t wide[4096];
    long n = -1;

    info("=== CREATE_SUSPENDED: the child is handed back suspended and the caller starts it ===");

    join_path(pack, MAX_PATH, f->work, L"share_on.exe");

    /* Control: the same probe and the same check, flag clear. It proves the
     * "has it run yet" signal can see a running child. */
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn-running ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child(cmd.text, f->work, &out, &exit_code, NULL)) {
        failf("suspend: control started", "CreateProcess failed");
        return;
    }
    chk_long("suspend: control -- the packed app exits 0", (long)exit_code, 0);
    chk_true("suspend: control -- an unsuspended child has run before the check",
             value_long(out, "SUSPEND_EVENT_BEFORE=", &n) && n == 1,
             "the control child had not run: the probe cannot see a running child");
    chk_true("suspend: control -- its primary thread was not suspended",
             value_long(out, "SUSPEND_RESUME=", &n) && n == 0,
             "ResumeThread reported a suspend count on an unsuspended child");
    free(out);
    out = NULL;

    /* The case. */
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn-suspended ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child(cmd.text, f->work, &out, &exit_code, NULL)) {
        failf("suspend: the packed app started", "CreateProcess failed");
        return;
    }
    chk_long("suspend: the packed app exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);
    chk_true("suspend: the child had executed nothing when CreateProcess returned",
             value_long(out, "SUSPEND_EVENT_BEFORE=", &n) && n == 0,
             "the child ran before the caller resumed it");
    chk_true("suspend: the child was still alive, not an early exit",
             value_long(out, "SUSPEND_ALIVE=", &n) && n == 1,
             "the child was not alive after the call");
    chk_true("suspend: the caller's ResumeThread found it suspended (count 1)",
             value_long(out, "SUSPEND_RESUME=", &n) && n == 1,
             "the returned thread was not suspended once");
    chk_true("suspend: resuming it is what started it",
             value_long(out, "SUSPEND_EVENT_AFTER=", &n) && n == 1,
             "the child did not run after ResumeThread");
    chk_true("suspend: it ran to completion with its own exit code",
             value_long(out, "SUSPEND_EXIT=", &n) && n == SHARE_EXIT,
             "the child did not exit 37");
    chk_true("suspend: after the resume the virtual view was intact",
             value_text(out, "SHARE_FILE=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_VIRTUAL) == 0,
             "SHARE_FILE is not the virtual copy");
    chk_true("suspend: it was attached and adopted the virtual identity",
             value_wide(out, "SHARE_KIMAGE=", wide, 4096) &&
                 ends_with_ci(wide, SHARE_VHELPER),
             "SHARE_KIMAGE does not name the virtual helper path");
    chk_long("suspend: exactly one payload ran", count_lines(out, "SHARE_KIMAGE="), 1);
    chk_true("suspend: the watcher reported no failure for it",
             !has_text(out, "did not adopt the hand-off") &&
                 !has_text(out, "exited before it"),
             "a suspended-child diagnostic appeared");
    free(out);
}

/* A container EXE entry whose PE header names the other machine. */
static BOOL flip_payload_machine(fixture *f, bytes *out)
{
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS *nt;
    size_t off;

    out->data = (BYTE *)malloc(f->payload.size);
    out->size = 0;
    if (!out->data)
        return FALSE;
    memcpy(out->data, f->payload.data, f->payload.size);
    out->size = f->payload.size;

    dos = (IMAGE_DOS_HEADER *)out->data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > out->size) {
        bytes_free(out);
        return FALSE;
    }
    off = (size_t)dos->e_lfanew;
    nt = (IMAGE_NT_HEADERS *)(out->data + off);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        bytes_free(out);
        return FALSE;
    }
    nt->FileHeader.Machine = nt->FileHeader.Machine == IMAGE_FILE_MACHINE_I386
                                 ? IMAGE_FILE_MACHINE_AMD64
                                 : IMAGE_FILE_MACHINE_I386;
    return TRUE;
}

static BOOL pack_share_mismatch(fixture *f, const wchar_t *out, const wchar_t *stub,
                                uint32_t flags)
{
    p_entry entries[5];
    size_t count = 0;
    bytes patched;
    BOOL ok;

    if (!flip_payload_machine(f, &patched))
        return FALSE;
    fixture_entries(f, entries, &count);
    entries[4].kind = CAG_CONTAINER_KIND_EXE;
    entries[4].path = L"Z:\\share\\mismatch.exe";
    entries[4].data = patched.data;
    entries[4].size = patched.size;
    ok = pack_image(out, stub, entries, 5, f->values, 1, flags);
    bytes_free(&patched);
    return ok;
}

/*
 * STARTUPINFOEX. An attribute list carries things that change how the process
 * is created -- here a job it must belong to and a handle list that decides
 * exactly what it inherits. Dropping the list is not a cosmetic loss: the
 * child ends up outside the caller's job and inherits a different handle set.
 */
static void test_attribute_list(fixture *f, const wchar_t *stub)
{
    wchar_t pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD pid = 0;
    char value[4096];
    wchar_t wide[4096];
    long n = -1;

    info("=== STARTUPINFOEX: a PROC_THREAD_ATTRIBUTE list reaches the child intact ===");

    join_path(pack, MAX_PATH, f->work, L"share_on.exe");

    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn-attrs ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child(cmd.text, f->work, &out, &exit_code, &pid)) {
        failf("attrs: the packed app started", "CreateProcess failed");
        return;
    }
    chk_long("attrs: the packed app exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);
    chk_true("attrs: the payload's CreateProcess took the list",
             value_long(out, "ATTR_CREATE=", &n) && n == 1, "the spawn failed");
    chk_true("attrs: the job list put the child in the caller's job",
             value_long(out, "ATTR_JOB=", &n) && n == 1,
             "the returned process is not in the job the attribute named");
    chk_true("attrs: the child ran the requested image to completion",
             value_long(out, "ATTR_EXIT=", &n) && n == SHARE_EXIT,
             "ATTR_EXIT is not 37");
    chk_true("attrs: the listed handle crossed to the child",
             value_long(out, "ATTR_EVENT_LISTED=", &n) && n == 1,
             "the child did not signal the listed event");
    chk_true("attrs: the unlisted inheritable handle did NOT cross",
             value_long(out, "ATTR_EVENT_UNLISTED=", &n) && n == 0,
             "the child inherited and used a handle the list excluded");
    chk_true("attrs: the child could write to the listed handle",
             has_text(out, "SHARE_HANDLE_LISTED=ok"), "SHARE_HANDLE_LISTED is not ok");
    chk_true("attrs: the unlisted handle is not a handle in the child",
             has_text(out, "SHARE_HANDLE_UNLISTED=fail:6"),
             "the excluded handle was usable in the child");
    chk_true("attrs: the child was attached and saw the virtual view",
             value_text(out, "SHARE_FILE=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_VIRTUAL) == 0,
             "SHARE_FILE is not the virtual copy");
    chk_true("attrs: the attached child adopted the virtual identity",
             value_wide(out, "SHARE_KIMAGE=", wide, 4096) &&
                 ends_with_ci(wide, SHARE_VHELPER),
             "SHARE_KIMAGE does not name the virtual helper path");
    {
        char *log_text = read_debug_log(pid);

        chk_true("attrs: the debug log records that the caller's list was forwarded",
                 log_text && strstr(log_text, "caller's attribute list") != NULL,
                 log_text ? "the log does not mention the attribute list"
                          : "the debug log could not be read");
        free(log_text);
    }
    free(out);
    out = NULL;

    /* The fail-open half: a list the OS itself refuses must not turn into a
     * launch with the list quietly dropped. */
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn-attrs-bad ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child(cmd.text, f->work, &out, &exit_code, NULL)) {
        failf("attrs: the bad-list control started", "CreateProcess failed");
        return;
    }
    chk_long("attrs: the bad-list control exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);
    chk_true("attrs: the OS refused the caller's list, so no child was created",
             value_long(out, "ATTR_CREATE=", &n) && n == 0,
             "a child was created from an attribute list the OS rejects");
    chk_true("attrs: the refusal is the caller's own error, not a weakened launch",
             value_long(out, "ATTR_ERROR=", &n) && n != 0, "no error was reported");
    chk_true("attrs: the spawn said it refused instead of dropping the list",
             has_text(out, "with the caller's attribute list") &&
                 has_text(out, "falling back to the original CreateProcess"),
             "the attribute-list fallback was not announced");
    free(out);
}

/*
 * An unacknowledged child. The wait is bounded, the outcome is deliberate and
 * the diagnostic names the child, the reason and what was done:
 *
 *   - it never mapped the object: it is not running the requested image (it
 *     would run the packed exe's own container instead), so it is terminated
 *     and the caller's own CreateProcess runs -- fail open, loudly.
 *   - it adopted the object but the event never arrived: it is running the
 *     requested image, so it is kept, with a warning.
 *   - the image is the wrong bitness for this stub: the same fail-open path,
 *     with the mismatch named.
 */
static void test_unacked_child(fixture *f, const wchar_t *stub)
{
    wchar_t pack[MAX_PATH];
    wchar_t mismatch[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    char value[4096];
    long n = -1;

    info("=== unacknowledged child: bounded, diagnosed, and never a different program ===");

    join_path(pack, MAX_PATH, f->work, L"share_on.exe");
    join_path(mismatch, MAX_PATH, f->work, L"share_bits.exe");
    chk_true("unacked: the Bitness container was written",
             pack_share_mismatch(f, mismatch, stub, CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES |
                                                        CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT |
                                                        CAG_CONTAINER_FLAG_DEBUG_LOG),
             "pack_image failed");

    /* 1. The child dies before it can map the object. */
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child_env(cmd.text, f->work, L"CAG_SPAWN_FAULT=kill;CAG_SPAWN_ACK_MS=1500", &out,
                       &exit_code, NULL)) {
        failf("unacked: the packed app started", "CreateProcess failed");
        return;
    }
    chk_long("unacked: the packed app exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);
    chk_true("unacked: the caller's own CreateProcess ran and failed honestly",
             value_text(out, "SPAWN_FAILED=", value, sizeof(value)) && is_not_found(value),
             "the spawn did not fail with a not-found error");
    chk_true("unacked: the diagnostic names the child image",
             has_text(out, "spawn: child Z:\\share\\helper.exe"),
             "no diagnostic naming the child");
    chk_true("unacked: it names the reason (the object was never mapped)",
             has_text(out, "never mapped the hand-off object"), "the reason is not named");
    chk_true("unacked: it names the exit code and what was done",
             has_text(out, "exited with code") &&
                 has_text(out, "the child was terminated and the original CreateProcess runs"),
             "the action is not named");
    chk_true("unacked: the app kept running", has_text(out, "SHARE_DONE"), "no SHARE_DONE");
    free(out);
    out = NULL;

    /* 2. The child adopted the object; only the acknowledgement is lost. */
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn ");
    cmd_quoted(&cmd, SHARE_VHELPER);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child_env(cmd.text, f->work, L"CAG_SPAWN_FAULT=noack;CAG_SPAWN_ACK_MS=1500", &out,
                       &exit_code, NULL)) {
        failf("unacked: the second packed app started", "CreateProcess failed");
        return;
    }
    chk_long("unacked: adopted-but-unacked -- the packed app exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);
    chk_true("unacked: the child ran the requested image anyway",
             value_long(out, "SPAWN_EXIT=", &n) && n == SHARE_EXIT,
             "SPAWN_EXIT is not 37");
    chk_true("unacked: it kept the virtual view",
             value_text(out, "SHARE_FILE=", value, sizeof(value)) &&
                 strcmp(value, SHARE_FILE_VIRTUAL) == 0,
             "SHARE_FILE is not the virtual copy");
    chk_true("unacked: the diagnostic says it was adopted and kept",
             has_text(out, "adopted the hand-off but did not acknowledge") &&
                 has_text(out, "is kept"),
             "the adopted-but-unacknowledged case was not reported");
    free(out);
    out = NULL;

    /* 3. The image is the wrong bitness for this stub. */
    cmd_begin(&cmd, mismatch);
    cmd_raw(&cmd, L" --spawn ");
    cmd_quoted(&cmd, L"Z:\\share\\mismatch.exe");
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->probe);
    cmd_raw(&cmd, L" ");
    cmd_quoted(&cmd, f->key);
    if (!run_child(cmd.text, f->work, &out, &exit_code, NULL)) {
        failf("unacked: the bitness pack started", "CreateProcess failed");
        return;
    }
    chk_long("unacked: the bitness case exits 0", (long)exit_code, 0);
    if (getenv("SHARE_TEST_VERBOSE"))
        info("--- raw output ---\n%s", out);
    chk_true("unacked: the bitness case fails open for the caller",
             value_text(out, "SPAWN_FAILED=", value, sizeof(value)) && is_not_found(value),
             "the spawn did not fall back to the caller's CreateProcess");
    chk_true("unacked: the diagnostic names the machine mismatch",
             has_text(out, "cannot run the image") && has_text(out, "and this stub is"),
             "the bitness reason is not named");
    chk_true("unacked: it also names the child image and what was done",
             has_text(out, "spawn: child Z:\\share\\mismatch.exe") &&
                 has_text(out, "the child was terminated and the original CreateProcess runs"),
             "the image or the action is not named");
    chk_true("unacked: the app kept running after the bitness failure",
             has_text(out, "SHARE_DONE"), "no SHARE_DONE");
    free(out);
}

/* --------------------------------------------------------------------- main */

static void remove_work_files(const wchar_t *work)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;

    if (swprintf_s(pattern, MAX_PATH, L"%ls\\*", work) <= 0)
        return;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return;
    do {
        wchar_t path[MAX_PATH];

        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        if (swprintf_s(path, MAX_PATH, L"%ls\\%ls", work, fd.cFileName) > 0)
            DeleteFileW(path);
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    RemoveDirectoryW(work);
}

int main(void)
{
    wchar_t dir[MAX_PATH];
    wchar_t temp_root[MAX_PATH];
    wchar_t work[MAX_PATH];
    wchar_t stub[MAX_PATH];
    fixture f;
    DWORD pid = GetCurrentProcessId();
    unsigned long long tick = GetTickCount64();

    printf("test_sharedenv: share the virtual environment (header flag bit 5)\n");

    exe_dir(dir, MAX_PATH);
    if (!join_path(stub, MAX_PATH, dir, L"cagent.exe")) {
        printf("FAIL cannot build the stub path\n");
        return 1;
    }
    GetTempPathW(MAX_PATH, temp_root);
    if (swprintf_s(work, MAX_PATH, L"%scagent-share-%lu-%llu", temp_root,
                   (unsigned long)pid, tick) <= 0 ||
        !CreateDirectoryW(work, NULL)) {
        printf("FAIL cannot create the work directory (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }

    test_plan_and_table();

    if (!fixture_build(&f, dir, work)) {
        printf("FAIL cannot build the fixtures\n");
        remove_work_files(work);
        return 1;
    }

    test_fixture_control(&f);
    test_attach_identity_and_snapshot(&f, stub);
    test_live_files(&f, stub);
    test_untouched_child(&f, stub);
    test_flag_clear(&f, stub);
    test_fail_open(&f, stub);
    test_recursion(&f, stub);
    test_suspend_ordering(&f, stub);
    test_attribute_list(&f, stub);
    test_unacked_child(&f, stub);

    fixture_free(&f);
    DeleteFileW(f.probe);
    DeleteFileW(f.real_exe);
    DeleteFileW(f.other_exe);
    remove_work_files(work);

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    if (g_fail == 0)
        printf("PASS\n");
    else
        printf("FAIL\n");
    return g_fail == 0 ? 0 : 1;
}
