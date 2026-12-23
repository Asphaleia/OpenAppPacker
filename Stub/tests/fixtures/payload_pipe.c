/*
 * payload_pipe.c -- pipes from inside a packed payload.
 *
 * The fixture runs the same pipe surface a real application uses, prints one
 * machine-readable line per case and exits non-zero when any case failed. It
 * is deliberately free of any test scaffolding: test_pipe.c packs this exact
 * binary and requires the packed run to print the same PASS lines the unpacked
 * control does, under the default inline path, under bit 4 (run as virtual exe)
 * and under bit 5 (share environment with children).
 *
 * Cases:
 *
 *   anon      CreatePipe, GetFileType on both ends, write 5 bytes, PeekNamedPipe
 *             byte count, read them back byte for byte.
 *   named     CreateNamedPipeW + CreateFileW + ConnectNamedPipe driven from two
 *             threads, one message in each direction.
 *   blocking  a ReadFile that must block until a writer thread writes 300 ms
 *             later: an anonymous pipe is not a zero-length virtual file, so it
 *             cannot answer EOF immediately.
 *   childout  a real child process (cmd.exe) whose stdout is a pipe this payload
 *             owns, read back to its last byte and checked for the marker.
 *   broken    ERROR_BROKEN_PIPE on read after the write end closes.
 *   object    the pipe handle answers as a pipe object, not as a virtual file:
 *             NtQueryVolumeInformationFile says FILE_DEVICE_NAMED_PIPE and
 *             GetFinalPathNameByHandleW names a pipe, never a virtual path.
 *   spawn     (--spawn only) a child image the container carries is created
 *             with its stdout redirected into a pipe this payload owns; this is
 *             the bit-5 hand-off path. Skipped without --spawn.
 *
 * The child half of the --spawn case runs with --child and repeats anon,
 * blocking and broken, so a broken detour in the child cannot hide behind the
 * parent's success.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0)
#endif

#define PIPE_SPAWN_PATH L"Z:\\payload_pipe_child.exe --child"

static int g_checks;
static int g_fail;
static const char *g_prefix = "PIPE ";

static void line(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

static void result(const char *name, BOOL ok, const char *detail)
{
    g_checks++;
    if (ok) {
        line("%s%s OK", g_prefix, name);
        return;
    }
    g_fail++;
    line("%s%s FAIL: %s", g_prefix, name, detail ? detail : "failed");
}

/* ------------------------------------------------------------ threads --- */

typedef struct block_state {
    HANDLE read_end;
    HANDLE write_end;
    HANDLE written;      /* auto-reset event: the writer is about to write */
    DWORD  delay_ms;
    DWORD  written_bytes;
    DWORD  write_error;
    BOOL   write_ok;
} block_state;

static DWORD WINAPI late_writer(LPVOID param)
{
    block_state *st = (block_state *)param;
    DWORD put = 0;

    Sleep(st->delay_ms);
    SetEvent(st->written);
    st->write_ok = WriteFile(st->write_end, "late", 4, &put, NULL);
    st->written_bytes = put;
    if (!st->write_ok)
        st->write_error = GetLastError();
    return 0;
}

typedef struct named_state {
    const wchar_t *name;
    HANDLE ready;       /* manual-reset: the server pipe exists */
    HANDLE connected;   /* auto-reset: ConnectNamedPipe returned */
    HANDLE server;
    DWORD  error;
    BOOL   ok;
    char   got[64];
    DWORD  got_len;
} named_state;

static DWORD WINAPI named_server(LPVOID param)
{
    named_state *st = (named_state *)param;
    DWORD got = 0;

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
    SetEvent(st->connected);
    /* Read the client's greeting, then answer it. */
    if (!ReadFile(st->server, st->got, sizeof(st->got), &got, NULL)) {
        st->error = GetLastError();
        return 0;
    }
    st->got_len = got;
    {
        DWORD put = 0;
        if (!WriteFile(st->server, "pong", 4, &put, NULL)) {
            st->error = GetLastError();
            return 0;
        }
    }
    st->ok = TRUE;
    return 0;
}

/* Drains a pipe to EOF into `buf` (always NUL-terminated), discarding what
 * does not fit so a chatty child can never block on a full pipe. */
static size_t read_all(HANDLE r, char *buf, size_t cap)
{
    size_t used = 0;
    char chunk[4096];

    if (cap == 0)
        return 0;
    for (;;) {
        DWORD got = 0;

        if (!ReadFile(r, chunk, sizeof(chunk), &got, NULL) || got == 0)
            break;
        if (used + got >= cap - 1) {
            size_t room = cap - 1 - used;

            if (room) {
                memcpy(buf + used, chunk, room);
                used += room;
            }
        } else {
            memcpy(buf + used, chunk, got);
            used += got;
        }
    }
    buf[used] = '\0';
    return used;
}

/* --------------------------------------------------------------- cases --- */

static void case_anon(void)
{
    HANDLE r = NULL, w = NULL;
    DWORD type_r = 0xffffffffu, type_w = 0xffffffffu;
    DWORD got = 0, put = 0;
    DWORD avail = 0;
    char buf[16];
    char detail[160];
    BOOL ok;

    detail[0] = '\0';
    ok = CreatePipe(&r, &w, NULL, 0);
    if (!ok) {
        snprintf(detail, sizeof(detail), "CreatePipe failed, error %lu",
                 (unsigned long)GetLastError());
        result("anon", FALSE, detail);
        return;
    }
    type_r = GetFileType(r);
    type_w = GetFileType(w);
    ok = type_r == FILE_TYPE_PIPE && type_w == FILE_TYPE_PIPE;
    if (!ok)
        snprintf(detail, sizeof(detail), "GetFileType read=0x%lx write=0x%lx",
                 (unsigned long)type_r, (unsigned long)type_w);
    if (ok) {
        ok = WriteFile(w, "hello", 5, &put, NULL) && put == 5;
        if (!ok)
            snprintf(detail, sizeof(detail), "WriteFile put=%lu error=%lu", (unsigned long)put,
                     (unsigned long)GetLastError());
    }
    if (ok) {
        ok = PeekNamedPipe(r, NULL, 0, NULL, &avail, NULL) && avail == 5;
        if (!ok)
            snprintf(detail, sizeof(detail), "PeekNamedPipe avail=%lu error=%lu",
                     (unsigned long)avail, (unsigned long)GetLastError());
    }
    if (ok) {
        memset(buf, 0, sizeof(buf));
        ok = ReadFile(r, buf, sizeof(buf), &got, NULL) && got == 5 && memcmp(buf, "hello", 5) == 0;
        if (!ok)
            snprintf(detail, sizeof(detail), "ReadFile got=%lu error=%lu", (unsigned long)got,
                     (unsigned long)GetLastError());
    }
    CloseHandle(r);
    CloseHandle(w);
    result("anon", ok, detail);
}

static void case_named(void)
{
    wchar_t name[128];
    named_state st;
    HANDLE thread;
    HANDLE client = INVALID_HANDLE_VALUE;
    DWORD put = 0, got = 0;
    char server_reply[16];
    char detail[200];

    detail[0] = '\0';
    memset(&st, 0, sizeof(st));
    swprintf_s(name, sizeof(name) / sizeof(name[0]), L"\\\\.\\pipe\\cag_pipe_payload_%lu",
               (unsigned long)GetCurrentProcessId());
    st.name = name;
    st.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    st.connected = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!st.ready || !st.connected) {
        snprintf(detail, sizeof(detail), "CreateEvent failed, error %lu",
                 (unsigned long)GetLastError());
        if (st.ready)
            CloseHandle(st.ready);
        if (st.connected)
            CloseHandle(st.connected);
        result("named", FALSE, detail);
        return;
    }

    thread = CreateThread(NULL, 0, named_server, &st, 0, NULL);
    if (!thread) {
        snprintf(detail, sizeof(detail), "CreateThread failed, error %lu",
                 (unsigned long)GetLastError());
        CloseHandle(st.ready);
        CloseHandle(st.connected);
        result("named", FALSE, detail);
        return;
    }

    WaitForSingleObject(st.ready, 10000);
    if (st.error) {
        snprintf(detail, sizeof(detail), "CreateNamedPipeW failed, error %lu",
                 (unsigned long)st.error);
    } else {
        client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (client == INVALID_HANDLE_VALUE) {
            snprintf(detail, sizeof(detail), "CreateFileW(pipe) failed, error %lu",
                     (unsigned long)GetLastError());
        } else if (!WriteFile(client, "ping", 4, &put, NULL) || put != 4) {
            snprintf(detail, sizeof(detail), "client WriteFile error %lu",
                     (unsigned long)GetLastError());
        } else if (!ReadFile(client, server_reply, sizeof(server_reply), &got, NULL) || got != 4 ||
                   memcmp(server_reply, "pong", 4) != 0) {
            snprintf(detail, sizeof(detail), "client ReadFile got=%lu error=%lu",
                     (unsigned long)got, (unsigned long)GetLastError());
        }
    }

    WaitForSingleObject(thread, 10000);
    CloseHandle(thread);
    if (client != INVALID_HANDLE_VALUE)
        CloseHandle(client);
    if (st.server != INVALID_HANDLE_VALUE && st.server)
        CloseHandle(st.server);
    CloseHandle(st.ready);
    CloseHandle(st.connected);

    if (detail[0] == '\0' && (!st.ok || st.got_len != 4 || memcmp(st.got, "ping", 4) != 0)) {
        snprintf(detail, sizeof(detail), "server ok=%d got=%lu error=%lu", (int)st.ok,
                 (unsigned long)st.got_len, (unsigned long)st.error);
    }
    result("named", detail[0] == '\0', detail);
}

static void case_blocking(void)
{
    HANDLE r = NULL, w = NULL;
    block_state st;
    HANDLE thread;
    ULONGLONG start, elapsed;
    DWORD got = 0;
    char buf[16];
    char detail[200];

    memset(&st, 0, sizeof(st));
    detail[0] = '\0';
    if (!CreatePipe(&r, &w, NULL, 0)) {
        snprintf(detail, sizeof(detail), "CreatePipe failed, error %lu",
                 (unsigned long)GetLastError());
        result("blocking", FALSE, detail);
        return;
    }
    st.read_end = r;
    st.write_end = w;
    st.written = CreateEventW(NULL, FALSE, FALSE, NULL);
    st.delay_ms = 300;
    thread = CreateThread(NULL, 0, late_writer, &st, 0, NULL);
    if (!thread || !st.written) {
        snprintf(detail, sizeof(detail), "CreateThread/event failed, error %lu",
                 (unsigned long)GetLastError());
        CloseHandle(r);
        CloseHandle(w);
        if (thread)
            CloseHandle(thread);
        if (st.written)
            CloseHandle(st.written);
        result("blocking", FALSE, detail);
        return;
    }

    /* The writer has not run yet; this read must wait for it. */
    start = GetTickCount64();
    memset(buf, 0, sizeof(buf));
    if (!ReadFile(r, buf, sizeof(buf), &got, NULL)) {
        snprintf(detail, sizeof(detail), "ReadFile failed, error %lu",
                 (unsigned long)GetLastError());
    } else if (got != 4 || memcmp(buf, "late", 4) != 0) {
        snprintf(detail, sizeof(detail), "ReadFile got=%lu text=\"%.*s\"", (unsigned long)got,
                 (int)got, buf);
    }
    elapsed = GetTickCount64() - start;

    WaitForSingleObject(thread, 10000);
    CloseHandle(thread);
    CloseHandle(st.written);
    CloseHandle(r);
    CloseHandle(w);

    if (detail[0] == '\0' && elapsed < 250)
        snprintf(detail, sizeof(detail), "read returned after %llu ms, before the writer",
                 (unsigned long long)elapsed);
    if (detail[0] == '\0')
        line("PIPE blocking waited %llu ms", (unsigned long long)elapsed);
    result("blocking", detail[0] == '\0', detail);
}

static void case_childout(void)
{
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE r = NULL, w = NULL;
    wchar_t comspec[MAX_PATH];
    wchar_t cmd[MAX_PATH + 64];
    char *buf;
    BOOL ok;
    DWORD status = 0;
    char detail[256];
    static char output[32768];

    detail[0] = '\0';
    buf = output;
    buf[0] = '\0';
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&r, &w, &sa, 0)) {
        snprintf(detail, sizeof(detail), "CreatePipe failed, error %lu",
                 (unsigned long)GetLastError());
        result("childout", FALSE, detail);
        return;
    }
    if (!SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0)) {
        snprintf(detail, sizeof(detail), "SetHandleInformation failed, error %lu",
                 (unsigned long)GetLastError());
        CloseHandle(r);
        CloseHandle(w);
        result("childout", FALSE, detail);
        return;
    }

    if (GetEnvironmentVariableW(L"ComSpec", comspec, MAX_PATH) == 0)
        wcscpy_s(comspec, MAX_PATH, L"C:\\Windows\\System32\\cmd.exe");
    swprintf_s(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%s\" /c echo cag-pipe-stdout", comspec);

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = w;
    si.hStdError = w;
    memset(&pi, 0, sizeof(pi));

    ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    if (!ok) {
        snprintf(detail, sizeof(detail), "CreateProcess failed, error %lu",
                 (unsigned long)GetLastError());
        CloseHandle(r);
        CloseHandle(w);
        result("childout", FALSE, detail);
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(w); /* the child holds the only writer: the read ends at EOF */

    read_all(r, buf, 32768);
    CloseHandle(r);
    WaitForSingleObject(pi.hProcess, 15000);
    GetExitCodeProcess(pi.hProcess, &status);
    CloseHandle(pi.hProcess);

    if (!strstr(buf, "cag-pipe-stdout"))
        snprintf(detail, sizeof(detail), "child output was \"%.200s\" (exit %lu)", buf,
                 (unsigned long)status);
    else if (status != 0)
        snprintf(detail, sizeof(detail), "child exit %lu", (unsigned long)status);
    result("childout", detail[0] == '\0', detail);
}

static void case_broken(void)
{
    HANDLE r = NULL, w = NULL;
    DWORD got = 0, err = 0;
    char detail[160];

    detail[0] = '\0';
    if (!CreatePipe(&r, &w, NULL, 0)) {
        snprintf(detail, sizeof(detail), "CreatePipe failed, error %lu",
                 (unsigned long)GetLastError());
        result("broken", FALSE, detail);
        return;
    }
    CloseHandle(w);
    if (ReadFile(r, detail, 1, &got, NULL)) {
        snprintf(detail, sizeof(detail), "ReadFile reported success with %lu bytes",
                 (unsigned long)got);
    } else {
        err = GetLastError();
        if (err != ERROR_BROKEN_PIPE)
            snprintf(detail, sizeof(detail), "ReadFile error %lu, expected ERROR_BROKEN_PIPE",
                     (unsigned long)err);
    }
    CloseHandle(r);
    result("broken", detail[0] == '\0', detail);
}

static void case_object(void)
{
    typedef NTSTATUS(NTAPI *T_NtQueryVolumeInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                                            ULONG);
    typedef struct {
        ULONG DeviceType;
        ULONG Characteristics;
    } fs_device_information;
    T_NtQueryVolumeInformationFile query_volume;
    HANDLE r = NULL, w = NULL, srv = INVALID_HANDLE_VALUE, cli = INVALID_HANDLE_VALUE;
    IO_STATUS_BLOCK iosb;
    fs_device_information dev;
    wchar_t pname[128];
    char detail[256];

    detail[0] = '\0';
    query_volume = (T_NtQueryVolumeInformationFile)(void *)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQueryVolumeInformationFile");

    /*
     * A pipe handle must answer as a named-pipe device. A store handle is an
     * event token and the VFS answers FILE_DEVICE_DISK for it, so this is the
     * difference between "the kernel owns this handle" and "a virtual file".
     */
    if (!CreatePipe(&r, &w, NULL, 0)) {
        snprintf(detail, sizeof(detail), "CreatePipe failed, error %lu",
                 (unsigned long)GetLastError());
    } else {
        memset(&iosb, 0, sizeof(iosb));
        memset(&dev, 0, sizeof(dev));
        if (!query_volume ||
            query_volume(r, &iosb, &dev, sizeof(dev), 4 /* FileFsDeviceInformation */) !=
                STATUS_SUCCESS) {
            snprintf(detail, sizeof(detail), "query volume (anonymous) failed (0x%08lx)",
                     (unsigned long)iosb.Status);
        } else if (dev.DeviceType != FILE_DEVICE_NAMED_PIPE) {
            snprintf(detail, sizeof(detail),
                     "anonymous pipe DeviceType=0x%lx, expected FILE_DEVICE_NAMED_PIPE",
                     (unsigned long)dev.DeviceType);
        }
    }

    if (detail[0] == '\0') {
        swprintf_s(pname, sizeof(pname) / sizeof(pname[0]), L"\\\\.\\pipe\\cag_pipe_obj_%lu",
                   (unsigned long)GetCurrentProcessId());
        srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096,
                               4096, 0, NULL);
        if (srv == INVALID_HANDLE_VALUE) {
            snprintf(detail, sizeof(detail), "CreateNamedPipeW failed, error %lu",
                     (unsigned long)GetLastError());
        } else {
            cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0,
                              NULL);
            if (cli == INVALID_HANDLE_VALUE) {
                snprintf(detail, sizeof(detail), "CreateFileW(pipe) failed, error %lu",
                         (unsigned long)GetLastError());
            } else {
                memset(&iosb, 0, sizeof(iosb));
                memset(&dev, 0, sizeof(dev));
                if (!query_volume ||
                    query_volume(cli, &iosb, &dev, sizeof(dev), 4) != STATUS_SUCCESS) {
                    snprintf(detail, sizeof(detail), "query volume (named) failed (0x%08lx)",
                             (unsigned long)iosb.Status);
                } else if (dev.DeviceType != FILE_DEVICE_NAMED_PIPE) {
                    snprintf(detail, sizeof(detail),
                             "named pipe DeviceType=0x%lx, expected FILE_DEVICE_NAMED_PIPE",
                             (unsigned long)dev.DeviceType);
                } else if (GetFileType(cli) != FILE_TYPE_PIPE) {
                    snprintf(detail, sizeof(detail), "named pipe GetFileType=0x%lx",
                             (unsigned long)GetFileType(cli));
                }
            }
        }
    }

    if (cli != INVALID_HANDLE_VALUE)
        CloseHandle(cli);
    if (srv != INVALID_HANDLE_VALUE)
        CloseHandle(srv);
    if (r)
        CloseHandle(r);
    if (w)
        CloseHandle(w);
    result("object", detail[0] == '\0', detail);
}

/* ---------------------------------------------------------------- spawn --- */

static void case_spawn(void)
{
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE r = NULL, w = NULL;
    wchar_t cmd[512];
    static char buf[32768];
    DWORD status = 0;
    BOOL ok;
    char detail[256];

    detail[0] = '\0';
    buf[0] = '\0';
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&r, &w, &sa, 0)) {
        snprintf(detail, sizeof(detail), "CreatePipe failed, error %lu",
                 (unsigned long)GetLastError());
        result("spawn", FALSE, detail);
        return;
    }
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);

    wcscpy_s(cmd, sizeof(cmd) / sizeof(cmd[0]), PIPE_SPAWN_PATH);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = w;
    si.hStdError = w;
    memset(&pi, 0, sizeof(pi));

    ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    if (!ok) {
        snprintf(detail, sizeof(detail), "CreateProcess(%ls) failed, error %lu",
                 PIPE_SPAWN_PATH, (unsigned long)GetLastError());
        CloseHandle(r);
        CloseHandle(w);
        result("spawn", FALSE, detail);
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(w);

    read_all(r, buf, 32768);
    CloseHandle(r);
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &status);
    CloseHandle(pi.hProcess);

    if (status != 0)
        snprintf(detail, sizeof(detail), "child exit %lu", (unsigned long)status);
    else if (!strstr(buf, "PIPE child-anon OK"))
        snprintf(detail, sizeof(detail), "child output was \"%.400s\"", buf);
    else if (!strstr(buf, "PIPE child-broken OK"))
        snprintf(detail, sizeof(detail), "child output was \"%.400s\"", buf);
    if (detail[0] == '\0')
        line("PIPE spawn child said: %.400s", buf);
    result("spawn", detail[0] == '\0', detail);
}

/* ----------------------------------------------------------------- main --- */

int main(int argc, char **argv)
{
    BOOL child = FALSE;
    BOOL spawn = FALSE;
    int i;

    for (i = 1; i < argc; i++) {
        if (_stricmp(argv[i], "--child") == 0)
            child = TRUE;
        else if (_stricmp(argv[i], "--spawn") == 0)
            spawn = TRUE;
    }

    line("PIPE image %s", child ? "child" : "payload");

    if (child) {
        /* Distinct markers so a parent can tell its own checks from the
         * child's: "PIPE child-anon OK" cannot be confused with "PIPE anon OK". */
        g_prefix = "PIPE child-";
        case_anon();
        case_blocking();
        case_broken();
        line("PIPE child SUMMARY %d checks, %d failed", g_checks, g_fail);
        return g_fail == 0 ? 0 : 1;
    }

    case_anon();
    case_named();
    case_blocking();
    case_childout();
    case_broken();
    case_object();
    if (spawn)
        case_spawn();

    line("PIPE SUMMARY %d checks, %d failed", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
