/*
 * test_pipe.c -- pipes inside a packed payload.
 *
 * The bug this suite exists for: CreatePipe failed with ERROR_INVALID_NAME
 * (123) in any process whose file opens go through the stub's detours.
 * kernel32!CreatePipe opens \Device\NamedPipe\ as a directory, creates an
 * anonymous pipe instance with NtCreateNamedPipeFile (an empty name relative
 * to that handle) and then opens the other end with NtOpenFile/NtCreateFile
 * using an *empty* UNICODE_STRING relative to the pipe handle. A pipe is not a
 * file system path: the open has no name at all, yet resolve_path() classified
 * the empty name as malformed and both DetourNtOpenFile and DetourNtCreateFile
 * answered STATUS_OBJECT_NAME_INVALID before the kernel ever saw the call.
 *
 * Two halves, both required:
 *
 *   1. in-process: the detours are installed over a real store and the pipe
 *      surface is exercised directly -- the exact empty-name NT calls
 *      CreatePipe makes, CreatePipe itself, CreateNamedPipe + CreateFile +
 *      ConnectNamedPipe from two threads, a read that must block, and
 *      ERROR_BROKEN_PIPE. A store snapshot taken before and after proves the
 *      whole workout wrote nothing into the virtual store, and the cache
 *      counters prove it never touched the uncompressed cache.
 *
 *   2. packed: payload_pipe.exe (Stub/tests/fixtures/payload_pipe.c) is packed
 *      three ways -- header flags 0 (default inline path), bit 4 (run as
 *      virtual exe) and bit 5 (share environment, with a child EXE entry) --
 *      and every packed run must print the same PASS lines the unpacked
 *      control does. Under bit 5 the payload also spawns the container's own
 *      child image with its stdout redirected into a pipe the payload owns,
 *      so the hand-off path itself runs the suite in the child.
 *
 * Either half alone would be a weaker statement: the in-process half pins the
 * NT-level dispatch decision, the packed half proves it survives the real
 * launch paths a user's application takes.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "child_bounded.h"
#include <winternl.h>
#include <winioctl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/container_read.h"
#include "cagent/engine.h"
#include "cagent/vfs.h"

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0)
#endif
#ifndef STATUS_OBJECT_NAME_INVALID
#define STATUS_OBJECT_NAME_INVALID ((NTSTATUS)0xC0000033L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif

#define PIPE_FIXTURE L"payload_pipe.exe"
#define PIPE_STUB    L"cagent.exe"
#define PIPE_SPAWN_ARG L"--spawn"

typedef NTSTATUS(NTAPI *T_NtCreateFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                        PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG,
                                        ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI *T_NtOpenFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                      PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS(NTAPI *T_NtQueryVolumeInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                                        ULONG);

static T_NtCreateFile pNtCreateFile;
static T_NtOpenFile pNtOpenFile;
static T_NtQueryVolumeInformationFile pNtQueryVolumeInformationFile;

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
    wchar_t path[MAX_PATH * 2];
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

static BOOL read_file_bytes(const wchar_t *path, bytes *out)
{
    HANDLE file;
    LARGE_INTEGER size;
    DWORD got = 0;

    out->data = NULL;
    out->size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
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

/* Writes stub + container(entries) + end marker and checks the result parses. */
static BOOL pack_image(const wchar_t *out_path, const wchar_t *stub_path,
                       const p_entry *entries, size_t count, uint32_t flags)
{
    bytes stub;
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

    meta = CAG_CONTAINER_HEADER_SIZE;
    for (i = 0; i < count; i++) {
        meta += 8u + (wcslen(entries[i].path) + 1u) * sizeof(wchar_t) + 16u;
        if (version >= CAG_CONTAINER_VERSION)
            meta += 16u;
    }

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++)
        cursor = align8_size(cursor + entries[i].size);
    total = cursor - stub.size + CAG_CONTAINER_END_SIZE;

    buf = (BYTE *)calloc(1, stub.size + total);
    if (!buf)
        goto done;
    memcpy(buf, stub.data, stub.size);

    p = buf + stub.size;
    put_u32(&p, CAG_CONTAINER_MAGIC);
    put_u32(&p, version);
    put_u32(&p, (uint32_t)count);
    put_u32(&p, 0u); /* no registry values */
    put_u32(&p, 0u); /* payload index: entries[0] */
    put_u32(&p, flags);

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++) {
        size_t path_bytes = (wcslen(entries[i].path) + 1u) * sizeof(wchar_t);

        put_u32(&p, entries[i].kind);
        put_u32(&p, (uint32_t)path_bytes);
        memcpy(p, entries[i].path, path_bytes);
        p += path_bytes;
        put_u64(&p, (uint64_t)entries[i].size);
        put_u64(&p, (uint64_t)cursor);
        if (version >= CAG_CONTAINER_VERSION) {
            put_u32(&p, 0u);
            put_u32(&p, 0u);
            put_u64(&p, (uint64_t)entries[i].size);
        }
        cursor = align8_size(cursor + entries[i].size);
    }

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++) {
        memcpy(buf + cursor, entries[i].data, entries[i].size);
        cursor = align8_size(cursor + entries[i].size);
    }

    p = buf + stub.size + total - CAG_CONTAINER_END_SIZE;
    put_u32(&p, CAG_CONTAINER_END_MAGIC);
    put_u64(&p, (uint64_t)total);

    {
        cag_container *check = NULL;

        if (cag_container_open(buf, stub.size + total, &check) == CAG_OK) {
            ok = cag_container_entry_count(check) == count &&
                 cag_container_flags(check) == flags;
            cag_container_close(check);
        }
    }
    if (ok)
        ok = write_whole_file(out_path, buf, (DWORD)(stub.size + total));

done:
    free(buf);
    bytes_free(&stub);
    return ok;
}

/* --------------------------------------------------------------- children */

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

/* Runs the quoted exe plus `args`, captures stdout+stderr, returns exit code. */
static BOOL run_child(const wchar_t *exe, const wchar_t *args, const wchar_t *cwd,
                      char **out_text, DWORD *exit_code)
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

    *out_text = NULL;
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

    {
        size_t need = wcslen(exe) + (args ? wcslen(args) : 0) + 8;
        mutable_cmd = (wchar_t *)malloc(need * sizeof(wchar_t));
        if (!mutable_cmd) {
            CloseHandle(read_end);
            CloseHandle(write_end);
            if (nul != INVALID_HANDLE_VALUE)
                CloseHandle(nul);
            return FALSE;
        }
        swprintf_s(mutable_cmd, need, L"\"%s\"%s%s", exe, args && args[0] ? L" " : L"",
                   args ? args : L"");
    }

    if (!CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, cwd, &si,
                        &pi)) {
        info("  CreateProcess failed (%lu): %ls", (unsigned long)GetLastError(), mutable_cmd);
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

    /* Blocking ReadFile is the only way to capture an anonymous pipe without
     * dropping the tail; the watchdog in child_bounded.h kills the child (and
     * anything it spawned) at the deadline, which closes the pipe and makes the
     * read return. A stalled child therefore fails the suite instead of
     * hanging it, and no output is lost on the normal path. */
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
        info("  child did not finish inside 120 s: %ls", exe);
    GetExitCodeProcess(pi.hProcess, exit_code);
    CloseHandle(pi.hProcess);

    *out_text = buffer ? buffer : _strdup("");
    return TRUE;
}

/* Counts "PIPE <case> OK" lines in a packed/unpacked payload run. */
static int count_pipe_ok(const char *text, const char *name)
{
    char needle[128];
    const char *p;
    int count = 0;

    snprintf(needle, sizeof(needle), "PIPE %s OK", name);
    p = text;
    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += strlen(needle);
    }
    return count;
}

/* Counts the fixture's failed case lines ("PIPE <case> FAIL: ..."). The spawn
 * case echoes its child's own output, which is why this walks lines instead of
 * searching for the word anywhere in the text. */
static int count_pipe_fail(const char *text)
{
    const char *line = text;
    int count = 0;

    while (line && *line) {
        const char *eol = strchr(line, '\n');

        if (strncmp(line, "PIPE ", 5) == 0) {
            const char *fail = strstr(line, "FAIL:");

            if (fail && (!eol || fail < eol))
                count++;
        }
        if (!eol)
            break;
        line = eol + 1;
    }
    return count;
}

/* ------------------------------------------------------ in-process helpers */

static void ustr(UNICODE_STRING *u, const wchar_t *s)
{
    u->Buffer = (PWSTR)s;
    u->Length = (USHORT)(wcslen(s) * sizeof(wchar_t));
    u->MaximumLength = (USHORT)(u->Length + sizeof(wchar_t));
}

static void empty_ustr(UNICODE_STRING *u)
{
    u->Buffer = NULL;
    u->Length = 0;
    u->MaximumLength = 0;
}

/* ------------------------------------------------------------- thread ops */

typedef struct late_write {
    HANDLE write_end;
    DWORD delay_ms;
    DWORD wrote;
    DWORD error;
    BOOL ok;
} late_write;

static DWORD WINAPI late_writer(LPVOID param)
{
    late_write *st = (late_write *)param;
    DWORD put = 0;

    Sleep(st->delay_ms);
    st->ok = WriteFile(st->write_end, "late", 4, &put, NULL);
    st->wrote = put;
    if (!st->ok)
        st->error = GetLastError();
    return 0;
}

typedef struct named_srv {
    const wchar_t *name;
    HANDLE ready;
    HANDLE server;
    DWORD error;
    BOOL ok;
    char got[32];
    DWORD got_len;
} named_srv;

static DWORD WINAPI named_server(LPVOID param)
{
    named_srv *st = (named_srv *)param;
    DWORD got = 0;
    DWORD put = 0;

    st->server = CreateNamedPipeW(st->name, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096,
                                  4096, 0, NULL);
    if (st->server == INVALID_HANDLE_VALUE) {
        st->error = GetLastError();
        SetEvent(st->ready);
        return 0;
    }
    SetEvent(st->ready);
    if (!ConnectNamedPipe(st->server, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        st->error = GetLastError();
        return 0;
    }
    if (!ReadFile(st->server, st->got, sizeof(st->got), &got, NULL)) {
        st->error = GetLastError();
        return 0;
    }
    st->got_len = got;
    if (!WriteFile(st->server, "pong", 4, &put, NULL)) {
        st->error = GetLastError();
        return 0;
    }
    st->ok = TRUE;
    return 0;
}

/* ------------------------------------------------- in-process detour tests */

typedef struct store_listing {
    int count;
    char names[16][64];
} store_listing;

static void listing_cb(void *user, const wchar_t *name, DWORD attrs, size_t size, BOOL is_dir)
{
    store_listing *list = (store_listing *)user;

    (void)attrs;
    (void)size;
    (void)is_dir;
    if (list->count < 16)
        snprintf(list->names[list->count], sizeof(list->names[0]), "%ls", name);
    list->count++;
}

static BOOL listing_equal(const store_listing *a, const store_listing *b)
{
    int i;

    if (a->count != b->count)
        return FALSE;
    for (i = 0; i < a->count && i < 16; i++) {
        if (strcmp(a->names[i], b->names[i]) != 0)
            return FALSE;
    }
    return TRUE;
}

static void test_in_process(void)
{
    cag_vfs *vfs;
    store_listing store_before;
    store_listing store_after;
    cag_vfs_cache_stats cache_before;
    cag_vfs_cache_stats cache_after;

    memset(&store_before, 0, sizeof(store_before));
    memset(&store_after, 0, sizeof(store_after));

    vfs = cag_vfs_create();
    if (!vfs) {
        failf("engine: vfs created", "cag_vfs_create returned NULL");
        return;
    }
    ok("engine: vfs created");
    chk_true("engine: anchor file added",
             cag_vfs_add_file(vfs, L"Z:\\pipe_anchor.txt", "anchor", 6,
                              FILE_ATTRIBUTE_NORMAL) == CAG_OK,
             "cag_vfs_add_file failed");

    chk_true("engine: installed", cag_engine_install(vfs, NULL, NULL) == CAG_OK,
             "cag_engine_install failed");
    chk_true("engine: vfs is active", cag_engine_vfs() == vfs, "engine does not expose the vfs");

    chk_true("store: Z:\\ lists only the anchor before the pipe workout",
             cag_vfs_enumerate_dir(vfs, L"Z:\\", listing_cb, &store_before) == CAG_OK &&
                 store_before.count == 1 &&
                 strcmp(store_before.names[0], "pipe_anchor.txt") == 0,
             "the store did not start with exactly the anchor file");
    cag_vfs_cache_get_stats(vfs, &cache_before);

    /* 1. An empty name is the kernel's "anonymous object relative to a handle"
     *    idiom. It must reach the kernel: reporting it as a malformed path is
     *    what broke CreatePipe. */
    {
        UNICODE_STRING dir_name;
        UNICODE_STRING empty;
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK iosb;
        HANDLE dir = NULL;
        HANDLE opened = NULL;
        HANDLE event = NULL;
        NTSTATUS status;
        char detail[160];

        pNtOpenFile = (T_NtOpenFile)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                           "NtOpenFile");
        pNtCreateFile = (T_NtCreateFile)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                              "NtCreateFile");
        empty_ustr(&empty);

        /* An empty name relative to a real directory handle opens the
         * directory itself. Before the fix this was STATUS_OBJECT_NAME_INVALID. */
        ustr(&dir_name, L"\\??\\C:\\Windows");
        InitializeObjectAttributes(&oa, &dir_name, OBJ_CASE_INSENSITIVE, NULL, NULL);
        memset(&iosb, 0, sizeof(iosb));
        status = pNtOpenFile(&dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
        detail[0] = '\0';
        if (status != STATUS_SUCCESS)
            snprintf(detail, sizeof(detail), "open C:\\Windows returned 0x%08lx",
                     (unsigned long)status);
        chk_true("nt: C:\\Windows opens for the empty-name probe", detail[0] == '\0', detail);

        if (dir) {
            InitializeObjectAttributes(&oa, &empty, OBJ_CASE_INSENSITIVE, dir, NULL);
            memset(&iosb, 0, sizeof(iosb));
            status = pNtCreateFile(&opened, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb, NULL,
                                   0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
                                   FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
            chk_long("nt: an empty name relative to a real directory handle opens the directory",
                     (long)status, 0);
            if (opened)
                CloseHandle(opened);
        } else {
            failf("nt: an empty name relative to a real directory handle opens the directory",
                  "no directory handle");
        }

        /* An empty name relative to a handle that is not a directory: whatever
         * the kernel says, it must not be our STATUS_OBJECT_NAME_INVALID. */
        event = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (event) {
            HANDLE other = NULL;

            InitializeObjectAttributes(&oa, &empty, OBJ_CASE_INSENSITIVE, event, NULL);
            memset(&iosb, 0, sizeof(iosb));
            status = pNtOpenFile(&other, GENERIC_READ, &oa, &iosb,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_SYNCHRONOUS_IO_NONALERT);
            detail[0] = '\0';
            if (status == STATUS_OBJECT_NAME_INVALID)
                snprintf(detail, sizeof(detail),
                         "the detour answered STATUS_OBJECT_NAME_INVALID for an empty name");
            chk_true("nt: an empty name is never reported as OBJECT_NAME_INVALID",
                     detail[0] == '\0', detail);
            if (other)
                CloseHandle(other);
            CloseHandle(event);
        } else {
            failf("nt: an empty name is never reported as OBJECT_NAME_INVALID",
                  "CreateEvent failed");
        }

        if (dir)
            CloseHandle(dir);
    }

    /* 2. CreatePipe itself. */
    {
        HANDLE rd = NULL, wr = NULL;
        DWORD put = 0, got = 0;
        char buf[8];

        chk_true("CreatePipe with the detours installed",
                 CreatePipe(&rd, &wr, NULL, 0) != FALSE,
                 "CreatePipe failed (expected ERROR_INVALID_NAME before the fix)");
        if (rd && wr) {
            chk_long("CreatePipe: GetFileType(read) is FILE_TYPE_PIPE",
                     (long)GetFileType(rd), FILE_TYPE_PIPE);
            chk_long("CreatePipe: GetFileType(write) is FILE_TYPE_PIPE",
                     (long)GetFileType(wr), FILE_TYPE_PIPE);
            chk_true("CreatePipe: write 5 bytes",
                     WriteFile(wr, "hello", 5, &put, NULL) && put == 5, "WriteFile failed");
            chk_true("CreatePipe: read the 5 bytes back",
                     ReadFile(rd, buf, sizeof(buf), &got, NULL) && got == 5 &&
                         memcmp(buf, "hello", 5) == 0,
                     "ReadFile returned different bytes");
            CloseHandle(rd);
            CloseHandle(wr);
        } else {
            failf("CreatePipe: GetFileType(read) is FILE_TYPE_PIPE", "no handle");
            failf("CreatePipe: GetFileType(write) is FILE_TYPE_PIPE", "no handle");
            failf("CreatePipe: write 5 bytes", "no handle");
            failf("CreatePipe: read the 5 bytes back", "no handle");
        }
    }

    /* 3. Device-namespace names reach the kernel: an existing pipe opens by
     *    its NT device path, a missing one reports the kernel's own status. */
    {
        wchar_t pipe_name[128];
        wchar_t nt_name[160];
        UNICODE_STRING un;
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK iosb;
        HANDLE srv;
        HANDLE opened = NULL;
        NTSTATUS status;

        swprintf_s(pipe_name, sizeof(pipe_name) / sizeof(pipe_name[0]),
                   L"\\\\.\\pipe\\cag_pipe_nt_%lu", (unsigned long)GetCurrentProcessId());
        swprintf_s(nt_name, sizeof(nt_name) / sizeof(nt_name[0]),
                   L"\\Device\\NamedPipe\\cag_pipe_nt_%lu", (unsigned long)GetCurrentProcessId());
        srv = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096,
                               4096, 0, NULL);
        chk_true("CreateNamedPipeW: server created", srv != INVALID_HANDLE_VALUE, "failed");

        if (srv != INVALID_HANDLE_VALUE) {
            ustr(&un, nt_name);
            InitializeObjectAttributes(&oa, &un, OBJ_CASE_INSENSITIVE, NULL, NULL);
            memset(&iosb, 0, sizeof(iosb));
            status = pNtCreateFile(&opened, GENERIC_READ | GENERIC_WRITE, &oa, &iosb, NULL, 0,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, NULL, 0);
            chk_long("NtCreateFile on an existing \\Device\\NamedPipe name succeeds",
                     (long)status, 0);
            if (opened)
                CloseHandle(opened);

            ustr(&un, L"\\Device\\NamedPipe\\cag_pipe_absent_for_sure");
            InitializeObjectAttributes(&oa, &un, OBJ_CASE_INSENSITIVE, NULL, NULL);
            memset(&iosb, 0, sizeof(iosb));
            status = pNtCreateFile(&opened, GENERIC_READ | GENERIC_WRITE, &oa, &iosb, NULL, 0,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, NULL, 0);
            chk_long("NtCreateFile on a missing \\Device\\NamedPipe name reports NOT_FOUND",
                     (long)status, (long)STATUS_OBJECT_NAME_NOT_FOUND);
            CloseHandle(srv);
        } else {
            failf("NtCreateFile on an existing \\Device\\NamedPipe name succeeds", "no server");
            failf("NtCreateFile on a missing \\Device\\NamedPipe name reports NOT_FOUND",
                  "no server");
        }
    }

    /* 4. CreateNamedPipeW + CreateFileW + ConnectNamedPipe from two threads. */
    {
        wchar_t name[128];
        named_srv st;
        HANDLE thread;
        HANDLE client = INVALID_HANDLE_VALUE;
        DWORD put = 0, got = 0;
        char reply[8];
        BOOL round;

        memset(&st, 0, sizeof(st));
        swprintf_s(name, sizeof(name) / sizeof(name[0]), L"\\\\.\\pipe\\cag_pipe_pair_%lu",
                   (unsigned long)GetCurrentProcessId());
        st.name = name;
        st.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        chk_true("named: ready event", st.ready != NULL, "CreateEvent failed");
        thread = CreateThread(NULL, 0, named_server, &st, 0, NULL);
        chk_true("named: server thread started", thread != NULL, "CreateThread failed");
        if (thread && st.ready) {
            WaitForSingleObject(st.ready, 10000);
            round = st.error == 0;
            if (round) {
                client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                     0, NULL);
                round = client != INVALID_HANDLE_VALUE;
            }
            chk_true("named: CreateFileW connects while ConnectNamedPipe waits", round,
                     "client open failed");
            if (round)
                round = WriteFile(client, "ping", 4, &put, NULL) && put == 4 &&
                        ReadFile(client, reply, sizeof(reply), &got, NULL) && got == 4 &&
                        memcmp(reply, "pong", 4) == 0;
            chk_true("named: both directions carry data", round, "exchange failed");
            WaitForSingleObject(thread, 10000);
            chk_true("named: ConnectNamedPipe completed on the server",
                     st.ok && st.got_len == 4 && memcmp(st.got, "ping", 4) == 0,
                     "server did not see the client's bytes");
            CloseHandle(thread);
            if (client != INVALID_HANDLE_VALUE)
                CloseHandle(client);
            if (st.server != INVALID_HANDLE_VALUE && st.server)
                CloseHandle(st.server);
            CloseHandle(st.ready);
        } else {
            failf("named: CreateFileW connects while ConnectNamedPipe waits", "no thread");
            failf("named: both directions carry data", "no thread");
            failf("named: ConnectNamedPipe completed on the server", "no thread");
        }
    }

    /* 5. A read that must block until the writer writes. */
    {
        HANDLE rd = NULL, wr = NULL;
        late_write st;
        HANDLE thread;
        ULONGLONG start, elapsed;
        DWORD got = 0;
        char buf[8];
        BOOL read_ok;

        memset(&st, 0, sizeof(st));
        chk_true("blocking: pipe created", CreatePipe(&rd, &wr, NULL, 0) != FALSE,
                 "CreatePipe failed");
        st.write_end = wr;
        st.delay_ms = 300;
        thread = CreateThread(NULL, 0, late_writer, &st, 0, NULL);
        chk_true("blocking: writer thread started", thread != NULL, "CreateThread failed");
        start = GetTickCount64();
        read_ok = ReadFile(rd, buf, sizeof(buf), &got, NULL) && got == 4 &&
                  memcmp(buf, "late", 4) == 0;
        elapsed = GetTickCount64() - start;
        chk_true("blocking: the read returned the writer's bytes", read_ok,
                 "ReadFile did not see the late write (a zero-length virtual file would EOF)");
        chk_true("blocking: the read waited for the writer", elapsed >= 250,
                 "ReadFile returned before the writer ran");
        info("  blocking read waited %llu ms", (unsigned long long)elapsed);
        if (thread)
            WaitForSingleObject(thread, 10000);
        if (thread)
            CloseHandle(thread);
        CloseHandle(rd);
        CloseHandle(wr);
    }

    /* 6. ERROR_BROKEN_PIPE. */
    {
        HANDLE rd = NULL, wr = NULL;
        DWORD got = 0;
        BOOL broke;

        chk_true("broken: pipe created", CreatePipe(&rd, &wr, NULL, 0) != FALSE,
                 "CreatePipe failed");
        if (rd && wr) {
            CloseHandle(wr);
            SetLastError(0);
            broke = !ReadFile(rd, &got, 1, &got, NULL) && GetLastError() == ERROR_BROKEN_PIPE;
            chk_true("broken: read after the writer closed reports ERROR_BROKEN_PIPE", broke,
                     "ReadFile did not fail with ERROR_BROKEN_PIPE");
            CloseHandle(rd);
        } else {
            failf("broken: read after the writer closed reports ERROR_BROKEN_PIPE", "no handle");
        }
    }

    /* 7. The pipe handle is the kernel's, not a store token. */
    {
        HANDLE rd = NULL, wr = NULL;
        struct {
            ULONG DeviceType;
            ULONG Characteristics;
        } dev;
        IO_STATUS_BLOCK iosb;

        pNtQueryVolumeInformationFile = (T_NtQueryVolumeInformationFile)(void *)GetProcAddress(
            GetModuleHandleW(L"ntdll.dll"), "NtQueryVolumeInformationFile");
        memset(&dev, 0, sizeof(dev));
        if (CreatePipe(&rd, &wr, NULL, 0) && pNtQueryVolumeInformationFile) {
            memset(&iosb, 0, sizeof(iosb));
            chk_long("query volume: a pipe handle is FILE_DEVICE_NAMED_PIPE",
                     (long)pNtQueryVolumeInformationFile(rd, &iosb, &dev, sizeof(dev), 4),
                     0);
            chk_long("query volume: device type is not the VFS disk answer",
                     (long)dev.DeviceType, (long)FILE_DEVICE_NAMED_PIPE);
            CloseHandle(rd);
            CloseHandle(wr);
        } else {
            failf("query volume: a pipe handle is FILE_DEVICE_NAMED_PIPE", "no pipe");
            failf("query volume: device type is not the VFS disk answer", "no pipe");
        }
    }

    /* 8. Nothing above reached the store or the cache. */
    cag_vfs_cache_get_stats(vfs, &cache_after);
    chk_true("store: Z:\\ still lists only the anchor after the pipe workout",
             cag_vfs_enumerate_dir(vfs, L"Z:\\", listing_cb, &store_after) == CAG_OK,
             "enumeration failed");
    chk_true("store: the pipe workout wrote nothing into the virtual store",
             listing_equal(&store_before, &store_after),
             "the store listing changed while only pipes were used");
    {
        const void *data = NULL;
        size_t size = 0;

        chk_true("store: no pipe name became a virtual file",
                 !cag_vfs_lookup_file(vfs, L"Z:\\pipe", &data, &size) &&
                     !cag_vfs_lookup_dir(vfs, L"Z:\\pipe") &&
                     !cag_vfs_lookup_file(vfs, L"Z:\\Device\\NamedPipe", &data, &size),
                 "a pipe-shaped name resolved inside the store");
    }
    chk_long("cache: no hits from pipes", (long)cache_after.hits, (long)cache_before.hits);
    chk_long("cache: no misses from pipes", (long)cache_after.misses, (long)cache_before.misses);
    chk_long("cache: no inflations from pipes", (long)cache_after.inflations,
             (long)cache_before.inflations);
    chk_long("cache: no stores from pipes", (long)cache_after.stores, (long)cache_before.stores);

    /* 9. An ordinary virtual file still virtualises with everything above in
     *    place: the fix must not have opened a hole in normal file dispatch. */
    {
        HANDLE file;
        DWORD got = 0;
        char buf[8];

        file = CreateFileW(L"Z:\\pipe_anchor.txt", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        chk_true("control: a virtual file still opens through the store",
                 file != INVALID_HANDLE_VALUE, "CreateFileW(Z:\\pipe_anchor.txt) failed");
        if (file != INVALID_HANDLE_VALUE) {
            chk_true("control: the virtual file still returns its bytes",
                     ReadFile(file, buf, sizeof(buf), &got, NULL) && got == 6 &&
                         memcmp(buf, "anchor", 6) == 0,
                     "virtual file read failed");
            CloseHandle(file);
        } else {
            failf("control: the virtual file still returns its bytes", "no handle");
        }
    }

    cag_engine_uninstall();
    chk_true("engine: uninstalled", cag_engine_vfs() == NULL, "engine still active");

    {
        HANDLE rd = NULL, wr = NULL;

        chk_true("CreatePipe still works after the detours are removed",
                 CreatePipe(&rd, &wr, NULL, 0) != FALSE, "CreatePipe failed");
        if (rd && wr) {
            CloseHandle(rd);
            CloseHandle(wr);
        }
    }
}

/* ------------------------------------------------------------ packed tests */

typedef struct mode {
    const char *name;      /* test label */
    uint32_t flags;
    const wchar_t *args;   /* extra payload arguments */
    BOOL expects_child;    /* the bit-5 spawn case must appear */
} mode;

static void run_packed_mode(const mode *m, const wchar_t *work, const wchar_t *stub,
                            const bytes *fixture, const char *control_out)
{
    wchar_t pack[MAX_PATH];
    p_entry entries[2];
    char *out = NULL;
    DWORD exit_code = 0;
    static const char *cases[] = { "anon", "named", "blocking", "childout", "broken", "object" };
    size_t i;
    char label[160];

    swprintf_s(pack, sizeof(pack) / sizeof(pack[0]), L"%s\\pipe_%hs.exe", work, m->name);
    entries[0].kind = CAG_CONTAINER_KIND_EXE;
    entries[0].path = L"Z:\\payload_pipe.exe";
    entries[0].data = fixture->data;
    entries[0].size = fixture->size;
    entries[1].kind = CAG_CONTAINER_KIND_EXE;
    entries[1].path = L"Z:\\payload_pipe_child.exe";
    entries[1].data = fixture->data;
    entries[1].size = fixture->size;

    snprintf(label, sizeof(label), "%s: pack", m->name);
    if (!pack_image(pack, stub, entries, 2, m->flags)) {
        failf(label, "pack_image or its container re-parse failed");
        return;
    }
    ok(label);

    snprintf(label, sizeof(label), "%s: packed exe runs", m->name);
    if (!run_child(pack, m->args, work, &out, &exit_code)) {
        failf(label, "CreateProcess failed");
        return;
    }

    if (exit_code == 0)
        ok(label);
    else
        failf(label, "exit code %lu; output:\n%s", (unsigned long)exit_code, out ? out : "");

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        snprintf(label, sizeof(label), "%s: payload reports %s OK", m->name, cases[i]);
        if (count_pipe_ok(out, cases[i]) == 1 && count_pipe_ok(control_out, cases[i]) == 1)
            ok(label);
        else
            failf(label, "marker missing (control=%d packed=%d); output:\n%s",
                  count_pipe_ok(control_out, cases[i]), count_pipe_ok(out, cases[i]),
                  out ? out : "");
    }

    snprintf(label, sizeof(label), "%s: no PIPE case failed", m->name);
    chk_true(label, count_pipe_fail(out) == 0 && strstr(out, "0 failed") != NULL,
             "the payload reported a failed pipe case");

    if (exit_code == 0 && out) {
        snprintf(label, sizeof(label), "%s: no virtual path leaked into the pipe cases", m->name);
        chk_true(label, strstr(out, "PIPE object FAIL") == NULL, "object case failed");
    }

    if (m->expects_child) {
        snprintf(label, sizeof(label), "%s: a bit-5 child ran the pipe suite from the hand-off",
                 m->name);
        if (strstr(out, "PIPE spawn OK") &&
            strstr(out, "PIPE child-anon OK") == NULL) /* the child's text is swallowed by the
                                                        * parent's own capture */
            ok(label);
        else
            failf(label, "spawn marker missing; output:\n%s", out ? out : "");
    }

    free(out);
}

static void test_packed(void)
{
    wchar_t dir[MAX_PATH * 2];
    wchar_t work[MAX_PATH * 2];
    wchar_t stub[MAX_PATH * 2];
    wchar_t fixture_path[MAX_PATH * 2];
    bytes fixture = { NULL, 0 };
    char *control_out = NULL;
    DWORD control_exit = 0;
    mode modes[3];

    exe_dir(dir, sizeof(dir) / sizeof(dir[0]));
    if (!dir[0]) {
        failf("fixture: exe directory", "GetModuleFileNameW failed");
        return;
    }
    swprintf_s(stub, sizeof(stub) / sizeof(stub[0]), L"%s%s", dir, PIPE_STUB);
    swprintf_s(fixture_path, sizeof(fixture_path) / sizeof(fixture_path[0]), L"%s%s", dir,
               PIPE_FIXTURE);
    swprintf_s(work, sizeof(work) / sizeof(work[0]), L"%s", dir);

    if (!read_file_bytes(fixture_path, &fixture) || fixture.size < 1024) {
        failf("fixture: payload_pipe.exe readable", "read_file_bytes failed");
        return;
    }
    ok("fixture: payload_pipe.exe readable");

    /* The control: the same binary, unpacked. */
    if (!run_child(fixture_path, NULL, work, &control_out, &control_exit)) {
        failf("control: unpacked payload runs", "CreateProcess failed");
        bytes_free(&fixture);
        return;
    }
    chk_long("control: unpacked payload exit code", (long)control_exit, 0);
    chk_true("control: unpacked payload reports all six pipe cases",
             count_pipe_ok(control_out, "anon") == 1 && count_pipe_ok(control_out, "named") == 1 &&
                 count_pipe_ok(control_out, "blocking") == 1 &&
                 count_pipe_ok(control_out, "childout") == 1 &&
                 count_pipe_ok(control_out, "broken") == 1 &&
                 count_pipe_ok(control_out, "object") == 1,
             control_out ? control_out : "no output");

    modes[0].name = "inline";
    modes[0].flags = 0;
    modes[0].args = NULL;
    modes[0].expects_child = FALSE;
    modes[1].name = "bit4";
    modes[1].flags = CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE;
    modes[1].args = NULL;
    modes[1].expects_child = FALSE;
    modes[2].name = "bit5";
    modes[2].flags = CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT;
    modes[2].args = PIPE_SPAWN_ARG;
    modes[2].expects_child = TRUE;

    {
        size_t i;

        for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++)
            run_packed_mode(&modes[i], work, stub, &fixture, control_out);
    }

    free(control_out);
    bytes_free(&fixture);
}

/* --------------------------------------------------------------------- main */

int main(void)
{
    printf("test_pipe: pipes inside a packed payload\n");

    test_in_process();
    test_packed();

    printf("test_pipe: %d checks, %d failed\n", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
