/*
 * test_virtualexe.c -- "run packed exe in virtual environment" (container
 * header flag bit 4), and the two launch-path invariants that are independent
 * of it.
 *
 * The suite packs containers byte by byte to the layout in
 * include/cagent/container_read.h -- there is no packer in this tree -- and
 * appends them to a copy of cagent.exe. It then runs the packed exe as a
 * child process and reads what the payload printed about itself:
 *
 *   bit 4 set
 *     * the launcher is not the payload: the payload's PID is the launcher's
 *       child PID, its parent is the launcher, and neither is the test;
 *     * the payload sees the packed exe's virtual path in
 *       GetModuleFileNameW(NULL) and the packed command line in
 *       GetCommandLineW();
 *     * the payload's own argv reaches it (and a kind 8 override replaces it);
 *     * file and registry virtualisation both work inside that child;
 *     * its exit code (37) is the launcher's exit code.
 *
 *   bit 4 clear
 *     * the payload runs in the process that was started -- same PID, parent
 *       is the test -- so the default inline path is unchanged;
 *     * `packed.exe alpha "beta gamma"` reaches the payload's argv by default,
 *       with no kind 8 entry (the pre-feature behaviour dropped it).
 *
 *   stale marker
 *     * CAG_CHILD_CONFIG naming a section that does not exist must not make a
 *       packed exe unlaunchable: the stub warns, reports not-found, and runs
 *       the ordinary path.
 *
 *   teardown (--peb-probe, in a child so a failure cannot poison the rest)
 *     * a native kind 8 override leaves PEB->ProcessParameters->CommandLine
 *       pointing at the true original buffer after cag_stub_run() returns, not
 *       at the freed override copy. The probe compares the pointer and text
 *       captured before the run with what is there afterwards.
 *
 * When a pre-change stub (cagent_<arch>_prefix.exe) is kept on the
 * maintainer's disk for parity work, the suite also packs the same flag-off
 * fixture with the old and the new stub and compares the container bytes and
 * the payload's full output. Nothing else depends on that file.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "child_bounded.h"
#include <winternl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/vfs.h"
#include "cagent/stub.h"
#include "cagent/container_read.h"

#define VPROC_VPATH      L"C:\\payload_vproc.exe"
#define VPROC_FILE       L"C:\\data\\vproc.txt"
#define VPROC_FILE_TEXT  "virtual-data-ok"
#define VPROC_REG_KEY    L"HKLM\\Software\\CAgentVProc"
#define VPROC_REG_TEXT   L"virtual-reg-ok"
#define VPROC_EXIT       37

#define TEST_CMD_MAX 4096

static int g_checks;
static int g_fail;

/*
 * The real write targets the payload is asked to touch. They carry the run
 * identity (pid + tick) and are handed to the payload through the environment,
 * so the "never reached the real disk/hive" assertions are about names this
 * run owns. A leftover from an earlier run can neither satisfy nor break them.
 */
static wchar_t g_write_file[MAX_PATH];
static wchar_t g_write_key[512];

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
    BOOL ok;

    out = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = WriteFile(out, data, size, &written, NULL) && written == size;
    CloseHandle(out);
    return ok;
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
    const wchar_t *name;   /* NULL = the key's default value */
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

/*
 * Writes `stub` + a container holding `count` entries (plus a kind 8 entry
 * when cmdline_text is non-NULL), `value_count` registry values and the end
 * marker. Offsets are absolute from the start of the packed file, as the
 * reader expects. Returns TRUE when the result also passes
 * cag_container_open().
 */
static BOOL pack_image(const wchar_t *out_path, const wchar_t *stub_path,
                       const p_entry *entries_in, size_t count,
                       const p_value *values, size_t value_count,
                       const wchar_t *cmdline_text, uint32_t flags)
{
    bytes stub;
    p_entry *entries = NULL;
    size_t entry_count = count + (cmdline_text ? 1u : 0u);
    uint32_t version = flags ? CAG_CONTAINER_VERSION : CAG_CONTAINER_VERSION_LEGACY;
    size_t meta;
    size_t cursor;
    size_t total;
    BYTE *buf = NULL;
    BYTE *p;
    size_t i;
    BOOL ok = FALSE;

    if (!read_file_bytes(stub_path, &stub))
        return FALSE;

    entries = (p_entry *)calloc(entry_count ? entry_count : 1, sizeof(*entries));
    if (!entries)
        goto done;
    for (i = 0; i < count; i++)
        entries[i] = entries_in[i];
    if (cmdline_text) {
        entries[count].kind = CAG_CONTAINER_KIND_COMMAND_LINE;
        entries[count].path = L"cmdline";
        entries[count].data = cmdline_text;
        entries[count].size = wcslen(cmdline_text) * sizeof(wchar_t);
    }

    meta = CAG_CONTAINER_HEADER_SIZE;
    for (i = 0; i < entry_count; i++) {
        meta += 8u + (wcslen(entries[i].path) + 1u) * sizeof(wchar_t) + 16u;
        if (version >= CAG_CONTAINER_VERSION)
            meta += 16u;
    }
    for (i = 0; i < value_count; i++) {
        size_t name_bytes = values[i].name ? (wcslen(values[i].name) + 1u) * sizeof(wchar_t) : 0;

        meta += 4u + (wcslen(values[i].key) + 1u) * sizeof(wchar_t) + 4u + name_bytes + 8u +
                values[i].size;
    }

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < entry_count; i++)
        cursor = align8_size(cursor + entries[i].size);
    total = cursor - stub.size + CAG_CONTAINER_END_SIZE;

    buf = (BYTE *)calloc(1, stub.size + total);
    if (!buf)
        goto done;
    memcpy(buf, stub.data, stub.size);

    p = buf + stub.size;
    put_u32(&p, CAG_CONTAINER_MAGIC);
    put_u32(&p, version);
    put_u32(&p, (uint32_t)entry_count);
    put_u32(&p, (uint32_t)value_count);
    put_u32(&p, 0u);                 /* payload index: entries[0] is the EXE */
    put_u32(&p, flags);

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < entry_count; i++) {
        size_t path_bytes = (wcslen(entries[i].path) + 1u) * sizeof(wchar_t);

        put_u32(&p, entries[i].kind);
        put_u32(&p, (uint32_t)path_bytes);
        memcpy(p, entries[i].path, path_bytes);
        p += path_bytes;
        put_u64(&p, (uint64_t)entries[i].size);
        put_u64(&p, (uint64_t)cursor);
        if (version >= CAG_CONTAINER_VERSION) {
            put_u32(&p, 0u);         /* not compressed */
            put_u32(&p, 0u);         /* reserved */
            put_u64(&p, (uint64_t)entries[i].size);
        }
        cursor = align8_size(cursor + entries[i].size);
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
    for (i = 0; i < entry_count; i++) {
        memcpy(buf + cursor, entries[i].data, entries[i].size);
        cursor = align8_size(cursor + entries[i].size);
    }

    p = buf + stub.size + total - CAG_CONTAINER_END_SIZE;
    put_u32(&p, CAG_CONTAINER_END_MAGIC);
    put_u64(&p, (uint64_t)total);

    /* Validate what was written with the same reader the stub uses. */
    {
        cag_container *check = NULL;

        if (cag_container_open(buf, stub.size + total, &check) == CAG_OK) {
            ok = cag_container_entry_count(check) == entry_count &&
                 cag_container_value_count(check) == value_count;
            cag_container_close(check);
        }
    }
    if (ok && out_path)
        ok = write_whole_file(out_path, buf, (DWORD)(stub.size + total));

done:
    free(buf);
    free(entries);
    bytes_free(&stub);
    return ok;
}

/* --------------------------------------------------------------- processes */

typedef struct cmdline {
    wchar_t text[TEST_CMD_MAX];
    size_t len;
    BOOL ok;
} cmdline;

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

/* Runs `text` (quoted exe + arguments), captures stdout+stderr, returns the
 * exit code and the PID of the process it started. */
static BOOL run_child(const wchar_t *text, const wchar_t *cwd, char **out_text,
                      DWORD *exit_code, DWORD *pid_out)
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

    mutable_cmd = (wchar_t *)malloc((wcslen(text) + 1) * sizeof(wchar_t));
    if (!mutable_cmd) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        if (nul != INVALID_HANDLE_VALUE)
            CloseHandle(nul);
        return FALSE;
    }
    wcscpy(mutable_cmd, text);

    if (!CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, cwd, &si,
                        &pi)) {
        info("  CreateProcess failed (%lu): %ls", (unsigned long)GetLastError(), text);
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

static BOOL value_ulong(const char *out, const char *key, unsigned long *dst)
{
    const char *v = line_starting(out, key);
    char *end = NULL;
    unsigned long n;

    if (!v)
        return FALSE;
    n = strtoul(v, &end, 10);
    if (end == v)
        return FALSE;
    *dst = n;
    return TRUE;
}

static BOOL has_text(const char *out, const char *needle)
{
    return out && strstr(out, needle) != NULL;
}

/* --------------------------------------------------------------- PEB probe */

static RTL_USER_PROCESS_PARAMETERS *process_parameters(void)
{
    PEB *peb = (PEB *)NtCurrentTeb()->ProcessEnvironmentBlock;

    return peb ? peb->ProcessParameters : NULL;
}

/*
 * Runs a native payload through the ordinary in-process stub with a kind 8
 * override and checks that the PEB's CommandLine is back on the true original
 * buffer afterwards. Prints its own PASS/FAIL lines; the parent only checks
 * the exit code and the final marker.
 */
static int peb_probe(void)
{
    RTL_USER_PROCESS_PARAMETERS *pp = process_parameters();
    UNICODE_STRING saved_cmd;
    UNICODE_STRING saved_image;
    wchar_t *cmd_text = NULL;
    wchar_t dir[MAX_PATH];
    wchar_t path[MAX_PATH];
    bytes payload;
    cag_vfs *vfs = NULL;
    cag_stub_opts opts;
    cag_result rc;
    int code = -1;
    int failures = 0;

    if (!pp) {
        printf("FAIL probe: no PEB ProcessParameters\n");
        return 1;
    }
    saved_cmd = pp->CommandLine;
    saved_image = pp->ImagePathName;
    cmd_text = _wcsdup(saved_cmd.Buffer ? saved_cmd.Buffer : L"");

    exe_dir(dir, MAX_PATH);
    if (!join_path(path, MAX_PATH, dir, L"payload_exe.exe") ||
        !read_file_bytes(path, &payload)) {
        printf("FAIL probe: cannot read payload_exe.exe\n");
        return 1;
    }

    vfs = cag_vfs_create();
    if (!vfs || cag_vfs_add_root_ex(vfs, L"C:", CAG_VFS_ROOT_OVERLAY) != CAG_OK ||
        cag_vfs_add_file(vfs, L"C:\\payload_exe.exe", payload.data, payload.size,
                         FILE_ATTRIBUTE_NORMAL) != CAG_OK) {
        printf("FAIL probe: cannot build the virtual store\n");
        bytes_free(&payload);
        if (vfs)
            cag_vfs_destroy(vfs);
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.vfs = vfs;
    opts.exe_image = payload.data;
    opts.exe_size = payload.size;
    opts.exe_virtual_path = L"C:\\payload_exe.exe";
    opts.command_line = L"C:\\payload_exe.exe --kind8-teardown";
    opts.exit_code = &code;

    rc = cag_stub_run(&opts);

    if (rc != CAG_OK || code != 0) {
        printf("FAIL probe: cag_stub_run rc=%d code=%d\n", (int)rc, code);
        failures++;
    } else {
        printf("PASS probe: cag_stub_run ran the native payload with a kind 8 override\n");
    }

    if (pp->CommandLine.Buffer == saved_cmd.Buffer) {
        printf("PASS probe: PEB CommandLine buffer is the true original after teardown\n");
    } else {
        printf("FAIL probe: PEB CommandLine buffer changed: %p -> %p\n",
               (void *)saved_cmd.Buffer, (void *)pp->CommandLine.Buffer);
        failures++;
    }
    if (cmd_text && pp->CommandLine.Buffer && wcscmp(cmd_text, pp->CommandLine.Buffer) == 0) {
        printf("PASS probe: the restored command line still reads as the original\n");
    } else {
        printf("FAIL probe: restored command line text differs: <%ls>\n",
               pp->CommandLine.Buffer ? pp->CommandLine.Buffer : L"(null)");
        failures++;
    }
    if (pp->ImagePathName.Buffer == saved_image.Buffer) {
        printf("PASS probe: PEB ImagePathName buffer restored too\n");
    } else {
        printf("FAIL probe: PEB ImagePathName buffer changed: %p -> %p\n",
               (void *)saved_image.Buffer, (void *)pp->ImagePathName.Buffer);
        failures++;
    }

    if (failures == 0)
        printf("PEB_CMDLINE_RESTORED\n");
    else
        printf("PEB_CMDLINE_DANGLING_OR_CHANGED\n");

    free(cmd_text);
    bytes_free(&payload);
    cag_vfs_destroy(vfs);
    return failures == 0 ? 0 : 1;
}

/* ---------------------------------------------------------------- fixture */

typedef struct fixture {
    bytes payload;
    bytes data_file;
    p_entry entries[2];
    p_value values[1];
    wchar_t reg_text[64];
} fixture;

static BOOL fixture_load(fixture *f, const wchar_t *dir)
{
    wchar_t path[MAX_PATH];

    memset(f, 0, sizeof(*f));
    if (!join_path(path, MAX_PATH, dir, L"payload_vproc.exe") ||
        !read_file_bytes(path, &f->payload))
        return FALSE;
    f->data_file.data = (BYTE *)_strdup(VPROC_FILE_TEXT);
    if (!f->data_file.data)
        return FALSE;
    f->data_file.size = strlen(VPROC_FILE_TEXT);

    f->entries[0].kind = CAG_CONTAINER_KIND_EXE;
    f->entries[0].path = VPROC_VPATH;
    f->entries[0].data = f->payload.data;
    f->entries[0].size = f->payload.size;
    f->entries[1].kind = CAG_CONTAINER_KIND_DATA;
    f->entries[1].path = VPROC_FILE;
    f->entries[1].data = f->data_file.data;
    f->entries[1].size = f->data_file.size;

    wcsncpy_s(f->reg_text, 64, VPROC_REG_TEXT, _TRUNCATE);
    f->values[0].key = VPROC_REG_KEY;
    f->values[0].name = L"Greeting";
    f->values[0].type = REG_SZ;
    f->values[0].data = f->reg_text;
    f->values[0].size = (DWORD)((wcslen(f->reg_text) + 1) * sizeof(wchar_t));
    return TRUE;
}

static void fixture_free(fixture *f)
{
    bytes_free(&f->payload);
    bytes_free(&f->data_file);
}

static void clean_write_targets(void)
{
    RegDeleteTreeW(HKEY_CURRENT_USER, g_write_key);
    DeleteFileW(g_write_file);
}

static BOOL write_targets_absent(void)
{
    HKEY key;

    if (GetFileAttributesW(g_write_file) != INVALID_FILE_ATTRIBUTES)
        return FALSE;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, g_write_key, 0, KEY_READ, &key) == ERROR_SUCCESS) {
        RegCloseKey(key);
        return FALSE;
    }
    return TRUE;
}

static unsigned long child_pid_from_output(const char *out)
{
    const char *p = out ? strstr(out, "virtual : child pid ") : NULL;

    return p ? strtoul(p + strlen("virtual : child pid "), NULL, 10) : 0;
}

/* ---------------------------------------------------------------- checks */

static void check_module_and_cmdline(const char *prefix, const char *out,
                                     const wchar_t *expect_cmdline)
{
    wchar_t wide[4096];
    char label[160];

    sprintf_s(label, sizeof(label), "%s: GetModuleFileNameW(NULL) is the packed exe's path",
              prefix);
    chk_true(label,
             value_wide(out, "VMODULE=", wide, 4096) && wcscmp(wide, VPROC_VPATH) == 0,
             "VMODULE missing or not C:\\payload_vproc.exe");

    sprintf_s(label, sizeof(label), "%s: GetCommandLineW() is the expected command line", prefix);
    chk_true(label,
             value_wide(out, "VCMDLINE=", wide, 4096) && wcscmp(wide, expect_cmdline) == 0,
             "VCMDLINE missing or different");
}

static void check_virtual_child_identity(const char *prefix, const char *out,
                                         DWORD launcher_pid)
{
    unsigned long payload_pid = 0;
    unsigned long payload_ppid = 0;
    unsigned long launcher_child = child_pid_from_output(out);
    char label[160];

    info("--- %s: launcher pid %lu, announced child pid %lu ---", prefix,
         (unsigned long)launcher_pid, launcher_child);

    sprintf_s(label, sizeof(label), "%s: the launcher announced its child process", prefix);
    chk_true(label, launcher_child != 0, "no 'virtual : child pid' line");

    sprintf_s(label, sizeof(label), "%s: VPID was reported", prefix);
    chk_true(label, value_ulong(out, "VPID=", &payload_pid), "no VPID line");

    sprintf_s(label, sizeof(label), "%s: the payload's PID is the launcher's child PID", prefix);
    chk_true(label, payload_pid != 0 && payload_pid == launcher_child, "PIDs differ");

    sprintf_s(label, sizeof(label), "%s: the payload is not the process the test started",
              prefix);
    chk_true(label, payload_pid != (unsigned long)launcher_pid, "same PID as the launcher");

    sprintf_s(label, sizeof(label), "%s: the payload is not the test process", prefix);
    chk_true(label, payload_pid != (unsigned long)GetCurrentProcessId(), "same PID as the test");

    sprintf_s(label, sizeof(label), "%s: the payload's parent is the launcher", prefix);
    chk_true(label,
             value_ulong(out, "VPPID=", &payload_ppid) &&
                 payload_ppid == (unsigned long)launcher_pid,
             "VPPID differs from the launcher");
}

static void check_inline_identity(const char *prefix, const char *out, DWORD launcher_pid)
{
    unsigned long payload_pid = 0;
    unsigned long payload_ppid = 0;
    char label[160];

    info("--- %s: process pid %lu ---", prefix, (unsigned long)launcher_pid);

    sprintf_s(label, sizeof(label), "%s: VPID was reported", prefix);
    chk_true(label, value_ulong(out, "VPID=", &payload_pid), "no VPID line");
    sprintf_s(label, sizeof(label), "%s: the payload ran in the process that was started",
              prefix);
    chk_true(label, payload_pid == (unsigned long)launcher_pid, "payload PID differs");
    sprintf_s(label, sizeof(label), "%s: the payload's parent is the test process", prefix);
    chk_true(label,
             value_ulong(out, "VPPID=", &payload_ppid) &&
                 payload_ppid == (unsigned long)GetCurrentProcessId(),
             "VPPID is not the test");
}

static void check_argv(const char *prefix, const char *out, unsigned long expect_argc,
                       const char *expect_1, const char *expect_2)
{
    unsigned long argc = 0;
    char value[1024];
    char label[160];

    sprintf_s(label, sizeof(label), "%s: the payload received %lu argv elements", prefix,
              expect_argc);
    chk_true(label, value_ulong(out, "VARGC=", &argc) && argc == expect_argc,
             "VARGC missing or different");
    sprintf_s(label, sizeof(label), "%s: argv[1] is <%s>", prefix, expect_1);
    chk_true(label,
             value_text(out, "VARGV[1]=", value, sizeof(value)) &&
                 strcmp(value, expect_1) == 0,
             "argv[1] missing or different");
    if (expect_argc < 3 || !expect_2)
        return;
    sprintf_s(label, sizeof(label), "%s: argv[2] is <%s>", prefix, expect_2);
    chk_true(label,
             value_text(out, "VARGV[2]=", value, sizeof(value)) &&
                 strcmp(value, expect_2) == 0,
             "argv[2] missing or different");
}

static void check_virtual_environment(const char *prefix, const char *out)
{
    char value[512];
    wchar_t wide[256];
    char label[160];

    sprintf_s(label, sizeof(label), "%s: the container's data file reads inside the payload",
              prefix);
    chk_true(label,
             value_text(out, "VFILE=", value, sizeof(value)) &&
                 strcmp(value, VPROC_FILE_TEXT) == 0,
             "VFILE missing or wrong");

    sprintf_s(label, sizeof(label), "%s: the seeded registry value reads inside the payload",
              prefix);
    chk_true(label,
             value_wide(out, "VREG=", wide, 256) && wcscmp(wide, VPROC_REG_TEXT) == 0,
             "VREG missing or wrong");

    sprintf_s(label, sizeof(label), "%s: a file write is redirected and reads back", prefix);
    chk_true(label,
             value_text(out, "VWRITE=", value, sizeof(value)) &&
                 strcmp(value, "written-by-payload") == 0,
             "VWRITE missing or wrong");

    sprintf_s(label, sizeof(label), "%s: a registry write is redirected and reads back", prefix);
    chk_true(label,
             value_wide(out, "VREGWRITE=", wide, 256) && wcscmp(wide, L"reg-written-ok") == 0,
             "VREGWRITE missing or wrong");

    sprintf_s(label, sizeof(label), "%s: the real file was never created", prefix);
    chk_long(label, GetFileAttributesW(g_write_file) == INVALID_FILE_ATTRIBUTES ? 1 : 0, 1);

    sprintf_s(label, sizeof(label), "%s: the real registry key was never created", prefix);
    chk_long(label, write_targets_absent() ? 1 : 0, 1);
}

/* --------------------------------------------------------------- the tests */

static void test_bit4_with_kind8(const wchar_t *work, const wchar_t *stub, const fixture *f)
{
    wchar_t pack[MAX_PATH];
    wchar_t leaf[MAX_PATH];
    wchar_t expected[512];
    const wchar_t *slash;
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD launcher_pid = 0;
    char value[4096];

    info("=== bit 4 + kind 8: launcher / child separation and payload identity ===");
    clean_write_targets();
    chk_long("bit4: precondition: the real write targets are absent",
             write_targets_absent() ? 1 : 0, 1);

    join_path(pack, MAX_PATH, work, L"vproc_bit4_kind8.exe");
    slash = wcsrchr(pack, L'\\');
    wcsncpy_s(leaf, MAX_PATH, slash ? slash + 1 : pack, _TRUNCATE);
    swprintf_s(expected, 512, L"C:\\payload_vproc.exe --from-pack %ls", leaf);

    chk_true("pack: bit 4 + kind 8 container written",
             pack_image(pack, stub, f->entries, 2, f->values, 1,
                        L"C:\\payload_vproc.exe --from-pack <ExeName>",
                        CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES |
                            CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE),
             "pack_image failed");

    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" alpha \"beta gamma\"");
    chk_true("run: the packed exe command line was built", cmd.ok, "command line too long");
    if (!run_child(cmd.text, work, &out, &exit_code, &launcher_pid)) {
        failf("run: the packed exe started", "CreateProcess failed");
        free(out);
        return;
    }

    chk_long("bit4: the launcher exits with the payload's exit code", (long)exit_code,
             VPROC_EXIT);
    chk_true("bit4: the launcher took the virtual-mode branch",
             has_text(out, "virtual : run-as-virtual-exe"), "no virtual-mode banner");
    chk_true("bit4: the payload ran to completion", has_text(out, "VPROC_DONE"),
             "no VPROC_DONE");
    chk_true("bit4: the launcher reported CAG_OK after the child returned",
             has_text(out, "stub result : CAG_OK"), "no CAG_OK");

    check_virtual_child_identity("bit4", out, launcher_pid);
    check_module_and_cmdline("bit4", out, expected);

    /* The kind 8 text was expanded by the launcher and must not expand again. */
    if (value_text(out, "VCMDLINE=", value, sizeof(value)))
        chk_true("bit4: the launcher's token expansion is final (no <ExeName> left)",
                 strstr(value, "<ExeName>") == NULL, "token still present");
    else
        failf("bit4: the launcher's token expansion is final (no <ExeName> left)",
              "no VCMDLINE");

    check_argv("bit4", out, 3, "--from-pack", NULL);
    {
        char narrow[512];
        char argv2[512];

        WideCharToMultiByte(CP_ACP, 0, leaf, -1, narrow, sizeof(narrow), NULL, NULL);
        chk_true("bit4: argv[2] is the packed exe's file name",
                 value_text(out, "VARGV[2]=", argv2, sizeof(argv2)) &&
                     strcmp(argv2, narrow) == 0,
                 "argv[2] differs");
    }
    check_virtual_environment("bit4", out);
    free(out);
}

static void test_bit4_own_argv(const wchar_t *work, const wchar_t *stub, const fixture *f)
{
    wchar_t pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD launcher_pid = 0;
    unsigned long payload_pid = 0;
    unsigned long payload_ppid = 0;

    info("=== bit 4, no kind 8: the packed exe's own argv reaches the payload ===");
    clean_write_targets();

    join_path(pack, MAX_PATH, work, L"vproc_bit4_args.exe");
    chk_true("pack: bit 4 without kind 8 written",
             pack_image(pack, stub, f->entries, 2, f->values, 1, NULL,
                        CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES |
                            CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE),
             "pack_image failed");

    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" alpha \"beta gamma\"");
    chk_true("run: the packed exe command line was built", cmd.ok, "command line too long");
    if (!run_child(cmd.text, work, &out, &exit_code, &launcher_pid)) {
        failf("run: the packed exe started", "CreateProcess failed");
        free(out);
        return;
    }

    chk_long("own-argv: the launcher exits with the payload's exit code", (long)exit_code,
             VPROC_EXIT);
    chk_true("own-argv: the payload ran in a child process",
             child_pid_from_output(out) != 0, "no child pid");
    chk_true("own-argv: VPID was reported", value_ulong(out, "VPID=", &payload_pid),
             "no VPID");
    chk_true("own-argv: the payload's PID is not the launcher's",
             payload_pid != 0 && payload_pid != (unsigned long)launcher_pid, "same PID");
    chk_true("own-argv: the payload's parent is the launcher",
             value_ulong(out, "VPPID=", &payload_ppid) &&
                 payload_ppid == (unsigned long)launcher_pid,
             "VPPID differs");
    check_module_and_cmdline("own-argv", out,
                             L"C:\\payload_vproc.exe alpha \"beta gamma\"");
    check_argv("own-argv", out, 3, "alpha", "beta gamma");
    chk_true("own-argv: the payload ran to completion", has_text(out, "VPROC_DONE"),
             "no VPROC_DONE");
    free(out);
}

static void test_default_inline(const wchar_t *work, const wchar_t *stub, const fixture *f)
{
    wchar_t pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD launcher_pid = 0;

    info("=== bit 4 clear: the default inline path is unchanged ===");
    clean_write_targets();
    chk_long("inline: precondition: the real write targets are absent",
             write_targets_absent() ? 1 : 0, 1);

    join_path(pack, MAX_PATH, work, L"vproc_inline.exe");
    chk_true("pack: default (no bit 4) container written",
             pack_image(pack, stub, f->entries, 2, f->values, 1, NULL,
                        CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES),
             "pack_image failed");

    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" alpha \"beta gamma\"");
    chk_true("run: the packed exe command line was built", cmd.ok, "command line too long");
    if (!run_child(cmd.text, work, &out, &exit_code, &launcher_pid)) {
        failf("run: the packed exe started", "CreateProcess failed");
        free(out);
        return;
    }

    chk_long("inline: the process exits with the payload's exit code", (long)exit_code,
             VPROC_EXIT);
    chk_true("inline: no virtual-mode branch was taken", !has_text(out, "virtual :"),
             "the re-exec branch ran");
    check_inline_identity("inline", out, launcher_pid);
    check_module_and_cmdline("inline", out,
                             L"C:\\payload_vproc.exe alpha \"beta gamma\"");
    check_argv("inline", out, 3, "alpha", "beta gamma");
    check_virtual_environment("inline", out);
    chk_true("inline: the stub reported CAG_OK", has_text(out, "stub result : CAG_OK"),
             "no CAG_OK");
    chk_true("inline: the payload ran to completion", has_text(out, "VPROC_DONE"),
             "no VPROC_DONE");
    free(out);
}

static void test_stale_marker(const wchar_t *work, const fixture *f)
{
    wchar_t inline_pack[MAX_PATH];
    wchar_t bit4_pack[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD launcher_pid = 0;
    unsigned long payload_pid = 0;

    info("=== stale CAG_CHILD_CONFIG: not-found, ordinary path, still launchable ===");
    (void)f;

    join_path(inline_pack, MAX_PATH, work, L"vproc_inline.exe");
    join_path(bit4_pack, MAX_PATH, work, L"vproc_bit4_args.exe");

    SetEnvironmentVariableW(L"CAG_CHILD_CONFIG",
                            L"Local\\cagent-vproc-0-0-does-not-exist");

    /* 1. Inline pack: child_boot() reads the marker, finds no section, warns
     *    and returns not-found; the ordinary packed path must run. */
    clean_write_targets();
    cmd_begin(&cmd, inline_pack);
    cmd_raw(&cmd, L" stale-one");
    if (!run_child(cmd.text, work, &out, &exit_code, &launcher_pid)) {
        failf("stale: the inline packed exe started", "CreateProcess failed");
        SetEnvironmentVariableW(L"CAG_CHILD_CONFIG", NULL);
        free(out);
        return;
    }
    chk_long("stale: an inline packed exe still exits with the payload's code",
             (long)exit_code, VPROC_EXIT);
    chk_true("stale: the stub reports the marker names no launch section",
             has_text(out, "names no launch section"), "no not-found warning");
    chk_true("stale: the payload still ran in-process",
             value_ulong(out, "VPID=", &payload_pid) &&
                 payload_pid == (unsigned long)launcher_pid,
             "payload PID differs");
    free(out);
    out = NULL;

    /* 2. Bit 4 pack: the launcher must strip the inherited marker, put its own
     *    section name in the child's environment, and still re-exec. */
    clean_write_targets();
    cmd_begin(&cmd, bit4_pack);
    cmd_raw(&cmd, L" stale-two");
    if (!run_child(cmd.text, work, &out, &exit_code, &launcher_pid)) {
        failf("stale: the bit 4 packed exe started", "CreateProcess failed");
        SetEnvironmentVariableW(L"CAG_CHILD_CONFIG", NULL);
        free(out);
        return;
    }
    chk_long("stale: a bit 4 packed exe still exits with the payload's code",
             (long)exit_code, VPROC_EXIT);
    chk_true("stale: the bit 4 payload still ran in a separate process",
             value_ulong(out, "VPID=", &payload_pid) && payload_pid != 0 &&
                 payload_pid != (unsigned long)launcher_pid,
             "payload PID is the launcher's");
    chk_true("stale: the bit 4 payload saw its virtual file", has_text(out, "VFILE="),
             "no VFILE");

    SetEnvironmentVariableW(L"CAG_CHILD_CONFIG", NULL);
    free(out);
}

static void test_peb_teardown(const wchar_t *dir)
{
    wchar_t self[MAX_PATH];
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;

    info("=== teardown: a native kind 8 override leaves no dangling PEB CommandLine ===");

    if (!join_path(self, MAX_PATH, dir, L"test_virtualexe.exe")) {
        failf("probe: the test can locate itself", "path too long");
        return;
    }
    cmd_begin(&cmd, self);
    cmd_raw(&cmd, L" --peb-probe");
    if (!run_child(cmd.text, dir, &out, &exit_code, NULL)) {
        failf("probe: the probe process started", "CreateProcess failed");
        free(out);
        return;
    }
    chk_long("probe: the in-process kind 8 run left the PEB restored", (long)exit_code, 0);
    chk_true("probe: it reported PEB_CMDLINE_RESTORED",
             has_text(out, "PEB_CMDLINE_RESTORED"), "marker missing");
    free(out);
}

static BOOL baseline_prefix(wchar_t *out, size_t cch)
{
    wchar_t dir[MAX_PATH];
    const wchar_t *arch = sizeof(void *) == 8 ? L"x64" : L"x86";

    exe_dir(dir, MAX_PATH);
    if (!swprintf_s(out, cch,
                    L"%s..\\..\\..\\..\\.analysis\\baseline_artifacts\\cagent_%s_prefix.exe",
                    dir, arch))
        return FALSE;
    return GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES;
}

/*
 * Drops the lines that legitimately differ between the pre-change stub and
 * this build: the container banner reports the stub's own byte size, the
 * CMDLINE/ARGV/CRTARGV lines carry exactly the argument fix this change
 * makes, and the loader lines report absolute addresses that depend on the
 * stub image's preferred base (which differs between the two prefixes).
 * Everything else must be byte-identical.
 */
static char *parity_normalize(const char *out)
{
    const char *line = out ? out : "";
    size_t cap = strlen(line) + 1;
    char *result = (char *)malloc(cap);
    size_t used = 0;

    if (!result)
        return NULL;
    result[0] = '\0';
    while (*line) {
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line + 1) : strlen(line);
        BOOL drop = FALSE;

        if (len >= 10 && strncmp(line, "container:", 10) == 0)
            drop = TRUE;               /* "... stub <size> bytes" */
        if (len >= 7 && strncmp(line, "CMDLINE", 7) == 0)
            drop = TRUE;
        if (len >= 4 && strncmp(line, "ARGV", 4) == 0)
            drop = TRUE;
        if (len >= 7 && strncmp(line, "CRTARGV", 7) == 0)
            drop = TRUE;
        if (len >= 7 && strncmp(line, "tlsmap:", 7) == 0)
            drop = TRUE;
        if (len >= 22 && strncmp(line, "modhooks: PEB identity", 22) == 0)
            drop = TRUE;
        if (len >= 18 && strncmp(line, "loader: loaded EXE", 18) == 0)
            drop = TRUE;
        if (!drop) {
            memcpy(result + used, line, len);
            used += len;
            result[used] = '\0';
        }
        line += len;
    }
    return result;
}

/*
 * Default-path parity: the same flag-off fixture packed with the pre-change
 * stub prefix and with the current one. The container structure must match
 * field for field (absolute offsets move only by the prefix-size delta); the
 * two packed exes are then run and their output compared after the two
 * intended differences are removed.
 */
static void test_default_parity(const wchar_t *work, const wchar_t *stub, const wchar_t *dir)
{
    wchar_t old_stub[MAX_PATH];
    wchar_t old_pack[MAX_PATH];
    wchar_t new_pack[MAX_PATH];
    wchar_t payload_path[MAX_PATH];
    bytes payload;
    p_entry entries[2];
    static const char parity_text[] = "parity-file";
    cmdline cmd;
    char *out_old = NULL;
    char *out_new = NULL;
    DWORD exit_old = (DWORD)-1;
    DWORD exit_new = (DWORD)-1;

    info("=== default path parity: pre-change stub vs this build (flag off) ===");

    if (!baseline_prefix(old_stub, MAX_PATH)) {
        info("  SKIP: no pre-change baseline prefix on disk");
        return;
    }

    join_path(payload_path, MAX_PATH, dir, L"payload_cmdline.exe");
    if (!read_file_bytes(payload_path, &payload)) {
        failf("parity: payload_cmdline.exe is readable", "read failed");
        return;
    }
    memset(entries, 0, sizeof(entries));
    entries[0].kind = CAG_CONTAINER_KIND_EXE;
    entries[0].path = L"C:\\payload_cmdline.exe";
    entries[0].data = payload.data;
    entries[0].size = payload.size;
    entries[1].kind = CAG_CONTAINER_KIND_DATA;
    entries[1].path = L"C:\\cmdline-probe.txt";
    entries[1].data = parity_text;
    entries[1].size = strlen(parity_text);

    join_path(old_pack, MAX_PATH, work, L"parity_old.exe");
    join_path(new_pack, MAX_PATH, work, L"parity_new.exe");

    if (!pack_image(old_pack, old_stub, entries, 2, NULL, 0, NULL, 0u) ||
        !pack_image(new_pack, stub, entries, 2, NULL, 0, NULL, 0u)) {
        failf("parity: both flag-off packs were written", "pack_image failed");
        bytes_free(&payload);
        return;
    }

    /* The container cannot be byte-identical: entry offsets are absolute from
     * the start of the packed file, so they move by exactly the prefix-size
     * delta. Everything else about the container must match field for field. */
    {
        bytes old_file, new_file;
        cag_container *old_c = NULL, *new_c = NULL;
        BOOL same_entries = FALSE;
        BOOL same_offsets = FALSE;

        if (read_file_bytes(old_pack, &old_file) && read_file_bytes(new_pack, &new_file)) {
            if (cag_container_open(old_file.data, old_file.size, &old_c) == CAG_OK &&
                cag_container_open(new_file.data, new_file.size, &new_c) == CAG_OK) {
                size_t old_prefix = cag_container_prefix_size(old_c);
                size_t new_prefix = cag_container_prefix_size(new_c);
                size_t old_count = cag_container_entry_count(old_c);
                size_t new_count = cag_container_entry_count(new_c);
                size_t i;

                info("  container: old %llu bytes (prefix %llu), new %llu bytes (prefix %llu)",
                     (unsigned long long)old_file.size, (unsigned long long)old_prefix,
                     (unsigned long long)new_file.size, (unsigned long long)new_prefix);

                same_entries = old_count == new_count && old_count == 2 &&
                               cag_container_value_count(old_c) ==
                                   cag_container_value_count(new_c);
                same_offsets = same_entries;
                for (i = 0; same_entries && i < old_count; i++) {
                    const cag_container_entry *a = cag_container_entry_at(old_c, i);
                    const cag_container_entry *b = cag_container_entry_at(new_c, i);
                    const void *ad = cag_container_entry_data(old_c, a);
                    const void *bd = cag_container_entry_data(new_c, b);

                    if (!a || !b || a->kind != b->kind || a->size != b->size ||
                        a->stored_size != b->stored_size || wcscmp(a->path, b->path) != 0 ||
                        (a->size && memcmp(ad, bd, (size_t)a->size) != 0)) {
                        same_entries = FALSE;
                        break;
                    }
                    /* Relative offset inside the container must be unchanged. */
                    if ((uint64_t)a->offset - (uint64_t)old_prefix !=
                        (uint64_t)b->offset - (uint64_t)new_prefix)
                        same_offsets = FALSE;
                }
            }
            cag_container_close(old_c);
            cag_container_close(new_c);
            bytes_free(&old_file);
            bytes_free(&new_file);
        }
        chk_true("parity: both flag-off packs carry the same entries and payload bytes",
                 same_entries, "containers differ");
        chk_true("parity: entry offsets differ only by the stub-prefix delta", same_offsets,
                 "an entry moved inside the container");
    }

    cmd_begin(&cmd, old_pack);
    cmd_raw(&cmd, L" one \"two three\"");
    if (!run_child(cmd.text, work, &out_old, &exit_old, NULL)) {
        failf("parity: the old-stub pack ran", "CreateProcess failed");
        bytes_free(&payload);
        return;
    }
    cmd_begin(&cmd, new_pack);
    cmd_raw(&cmd, L" one \"two three\"");
    if (!run_child(cmd.text, work, &out_new, &exit_new, NULL)) {
        failf("parity: the new-stub pack ran", "CreateProcess failed");
        free(out_old);
        bytes_free(&payload);
        return;
    }

    chk_long("parity: the old-stub pack exits 0", (long)exit_old, 0);
    chk_long("parity: the new-stub pack exits 0", (long)exit_new, 0);
    chk_true("parity: the payload ran in both", has_text(out_old, "CMDLINE_PAYLOAD_OK") &&
                 has_text(out_new, "CMDLINE_PAYLOAD_OK"), "marker missing");

    /* The pre-change stub dropped the packed exe's own arguments; this build
     * delivers them. That is a deliberate difference, asserted here, not a
     * regression hidden by the normalization below. */
    chk_true("parity: the old stub dropped the packed exe's argv (pre-fix behaviour)",
             out_old && strstr(out_old, "ARGV[1]") == NULL,
             "old output already carried arguments");
    {
        /* The old CMDLINE line must be exactly the virtual path. */
        char old_cmd[512];

        chk_true("parity: the old stub reported only the virtual path",
                 value_text(out_old, "CMDLINE  = ", old_cmd, sizeof(old_cmd)) &&
                     strcmp(old_cmd, "C:\\payload_cmdline.exe") == 0,
                 "old CMDLINE line differs");
    }
    chk_true("parity: the new stub delivers argv[1] and argv[2] unchanged",
             has_text(out_new, "ARGV[1]  = one") &&
                 has_text(out_new, "ARGV[2]  = two three") &&
                 has_text(out_new, "CRTARGV[1] = one") &&
                 has_text(out_new, "CRTARGV[2] = two three"),
             "new output is missing an argument");
    {
        char *norm_old = parity_normalize(out_old);
        char *norm_new = parity_normalize(out_new);
        BOOL same = norm_old && norm_new && strcmp(norm_old, norm_new) == 0;

        if (!same)
            info("  normalized stdout differs: old %llu bytes, new %llu bytes",
                 (unsigned long long)(norm_old ? strlen(norm_old) : 0),
                 (unsigned long long)(norm_new ? strlen(norm_new) : 0));
        chk_true("parity: stdout is identical apart from the stub size and the argv fix", same,
                 "stdout differs beyond the two intended changes");
        free(norm_old);
        free(norm_new);
    }
    chk_true("parity: neither pack took the virtual-mode branch",
             !has_text(out_old, "virtual :") && !has_text(out_new, "virtual :"),
             "re-exec appeared");

    free(out_old);
    free(out_new);
    bytes_free(&payload);
}

/* --------------------------------------------------------------------- main */

static void cleanup_work_dir(const wchar_t *work)
{
    static const wchar_t *leaves[] = { L"vproc_bit4_kind8.exe", L"vproc_bit4_args.exe",
                                       L"vproc_inline.exe", L"parity_old.exe",
                                       L"parity_new.exe" };
    size_t i;

    for (i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++) {
        wchar_t path[MAX_PATH];

        if (join_path(path, MAX_PATH, work, leaves[i]))
            DeleteFileW(path);
    }
    RemoveDirectoryW(work);
}

int main(int argc, char **argv)
{
    wchar_t dir[MAX_PATH];
    wchar_t temp_root[MAX_PATH];
    wchar_t work[MAX_PATH];
    wchar_t stub[MAX_PATH];
    fixture f;
    DWORD pid = GetCurrentProcessId();
    unsigned long long tick = GetTickCount64();

    if (argc > 1 && strcmp(argv[1], "--peb-probe") == 0)
        return peb_probe();

    printf("test_virtualexe: run-as-virtual-exe (header flag bit 4)\n");

    exe_dir(dir, MAX_PATH);
    if (!join_path(stub, MAX_PATH, dir, L"cagent.exe")) {
        printf("FAIL cannot build the stub path\n");
        return 1;
    }
    GetTempPathW(MAX_PATH, temp_root);
    if (swprintf_s(work, MAX_PATH, L"%scagent-vproc-%lu-%llu", temp_root,
                   (unsigned long)pid, tick) <= 0 ||
        !CreateDirectoryW(work, NULL)) {
        printf("FAIL cannot create the work directory (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }

    if (swprintf_s(g_write_file, MAX_PATH, L"C:\\vproc-write-%lu-%llu.txt",
                   (unsigned long)pid, tick) <= 0 ||
        swprintf_s(g_write_key, 512, L"Software\\CAgentVProcWrite-%lu-%llu",
                   (unsigned long)pid, tick) <= 0) {
        printf("FAIL cannot build the write-target names\n");
        cleanup_work_dir(work);
        return 1;
    }
    SetEnvironmentVariableW(L"CAG_VPROC_WRITE_FILE", g_write_file);
    SetEnvironmentVariableW(L"CAG_VPROC_WRITE_KEY", g_write_key);

    if (!fixture_load(&f, dir)) {
        printf("FAIL cannot read payload_vproc.exe\n");
        SetEnvironmentVariableW(L"CAG_VPROC_WRITE_FILE", NULL);
        SetEnvironmentVariableW(L"CAG_VPROC_WRITE_KEY", NULL);
        cleanup_work_dir(work);
        return 1;
    }

    test_bit4_with_kind8(work, stub, &f);
    test_bit4_own_argv(work, stub, &f);
    test_default_inline(work, stub, &f);
    test_stale_marker(work, &f);
    test_peb_teardown(dir);
    test_default_parity(work, stub, dir);

    fixture_free(&f);
    SetEnvironmentVariableW(L"CAG_VPROC_WRITE_FILE", NULL);
    SetEnvironmentVariableW(L"CAG_VPROC_WRITE_KEY", NULL);
    clean_write_targets();
    cleanup_work_dir(work);

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    if (g_fail == 0)
        printf("PASS\n");
    else
        printf("FAIL\n");
    return g_fail == 0 ? 0 : 1;
}
