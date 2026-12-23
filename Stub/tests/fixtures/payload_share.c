/*
 * payload_share.c -- the probe a child-sharing test packs into a container.
 *
 * One binary, three modes, so a test can put the same program on both sides of
 * the spawn and compare what each process sees:
 *
 *   --probe <file> <key>
 *       Prints what this process sees, one value per line, and exits 37:
 *         SHARE_PID, SHARE_KIMAGE (the process image name from
 *         NtQueryInformationProcess class 27: it must agree with
 *         GetModuleFileNameW), SHARE_MODULE (GetModuleFileNameW), SHARE_CMDLINE,
 *         SHARE_MARKER (CAG_CHILD_CONFIG), SHARE_FILE (<file>), SHARE_FILE2
 *         (<file>.parent), SHARE_REG (<key>\Greeting), SHARE_REG2
 *         (<key>\Parent), SHARE_ARGV (argv[1]), SHARE_DONE.
 *
 *   --spawn <exe> <file> <key>
 *       Reads <file>/<key>, writes <file>.parent and <key>\Parent, then
 *       spawns `"<exe>" --probe <file> <key>` with inherited stdio, waits, and
 *       prints SPAWN_OK=<pid> / SPAWN_FAILED=<error> plus SPAWN_EXIT=<code>.
 *       Exits 0 unless it could not read the probe file.
 *
 *   --chain <n> <exe> <file> <key>
 *       Prints SHARE_GEN=<n> and, while n > 0, spawns `"<exe>" --chain <n-1>
 *       ...`, waits, and exits with the child's code. Generation 0 exits 37.
 *       A spawn that fails (the depth cap made the parent pass through, and
 *       the store path does not exist on disk) prints SPAWN_FAILED and still
 *       exits 37, so a bounded chain unwinds cleanly.
 *
 *   --live-parent <exe> <file> <newname>
 *       The live-layer headline: a write the parent makes *after* the child has
 *       started, and a write the child makes that the parent must see.
 *
 *         parent: create the ready/go events, spawn
 *                 `"<exe>" --live-child <file> <newname> <ready> <go>`,
 *                 wait for ready (the child is now running and blocked),
 *                 write <newname> = "parent-after-start" (a path the container
 *                 does not carry and the disk holds different bytes for) and
 *                 <file> = "parent-overwrite" (the container *does* carry that
 *                 one, so the child must keep seeing the container's bytes),
 *                 set go, wait for the child, then read what the child wrote.
 *
 *         child:  set ready, wait for go, read <newname> and <file>, write
 *                 <newname>.child, exit 37.
 *
 *       Prints LIVE_READY, LIVE_PARENT_OWN, LIVE_PARENT_CHILD, LIVE_CHILD_NEW,
 *       LIVE_CHILD_VIRTUAL, LIVE_CHILD_WROTE, LIVE_CHILD_EXIT. The events are
 *       the barrier: no sleep decides the order, so the parent's write is
 *       provably after the child's start and the child's read is provably after
 *       the parent's write.
 *
 *   --live-child <file> <newname> <ready> <go>
 *       The child half of --live-parent.
 *
 *   --spawn-suspended <exe> <file> <key>
 *       Starts `"<exe>" --probe-suspend ...` with CREATE_SUSPENDED, waits
 *       SUSPEND_WINDOW_MS (10 s), reports whether the child ran (SUSPEND_EVENT_BEFORE, an event
 *       the child sets as its first act), whether it is still alive, what the
 *       caller's own ResumeThread returned (SUSPEND_RESUME: 1 means it was
 *       suspended), whether it then ran (SUSPEND_EVENT_AFTER) and its exit
 *       code. --spawn-running is the same code with the flag clear, so the
 *       ordering signal can be shown to be real rather than structural.
 *
 *   --spawn-attrs <exe> <file> <key>
 *       Starts `"<exe>" --probe-handles ...` through a STARTUPINFOEXW whose
 *       attribute list carries a job (PROC_THREAD_ATTRIBUTE_JOB_LIST) and a
 *       handle list (PROC_THREAD_ATTRIBUTE_HANDLE_LIST). Reports ATTR_JOB, the
 *       child's exit code, and whether the listed event was signalled while the
 *       unlisted one was not. --spawn-attrs-bad puts a non-inheritable handle
 *       in the list, which the OS refuses.
 *
 *   --probe-handles <file> <key> <listed> <unlisted>
 *       Signals each inherited handle number and reports which worked, then
 *       prints the normal probe output.
 *
 * The kernel image path is the one fact a child cannot fake: an attached child
 * is another copy of cagent.exe (the payload is mapped into it), while a child
 * the detour left alone is the real image the caller named.
 */

#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SHARE_EXIT 37

static void to_wide(const char *text, wchar_t *out, size_t cch)
{
    out[0] = L'\0';
    if (!text || !text[0])
        return;
    MultiByteToWideChar(CP_ACP, 0, text, -1, out, (int)cch);
}

/* ProcessImageFileName (27): the kernel's idea of the image, not the PEB's. */
static void print_kernel_image(void)
{
    unsigned char buffer[2048];
    UNICODE_STRING *name = (UNICODE_STRING *)buffer;
    ULONG needed = 0;
    NTSTATUS status;

    memset(buffer, 0, sizeof(buffer));
    status = NtQueryInformationProcess(GetCurrentProcess(), 27, buffer, sizeof(buffer),
                                       &needed);
    if (status < 0 || !name->Buffer || name->Length == 0) {
        printf("SHARE_KIMAGE=<error:%ld>\n", (long)status);
        return;
    }
    printf("SHARE_KIMAGE=%ls\n", name->Buffer);
}

static void print_module(void)
{
    wchar_t path[32768];

    path[0] = L'\0';
    if (!GetModuleFileNameW(NULL, path, (DWORD)(sizeof(path) / sizeof(path[0]))))
        wcscpy_s(path, 32768, L"<error>");
    printf("SHARE_MODULE=%ls\n", path);
}

static void print_marker(void)
{
    wchar_t value[512];

    value[0] = L'\0';
    if (!GetEnvironmentVariableW(L"CAG_CHILD_CONFIG", value, 512) || !value[0])
        printf("SHARE_MARKER=(null)\n");
    else
        printf("SHARE_MARKER=%ls\n", value);
}

/* Reads a whole file and prints its bytes (trimmed of trailing CR/LF). */
static void print_file(const wchar_t *path, const char *label)
{
    HANDLE file;
    char text[512];
    DWORD got = 0;

    memset(text, 0, sizeof(text));
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        printf("%s=(missing:%lu)\n", label, (unsigned long)GetLastError());
        return;
    }
    if (!ReadFile(file, text, sizeof(text) - 1, &got, NULL))
        got = 0;
    CloseHandle(file);
    while (got > 0 && (text[got - 1] == '\n' || text[got - 1] == '\r'))
        text[--got] = '\0';
    printf("%s=%s\n", label, text);
}

static void print_value(const wchar_t *key_path, const wchar_t *value_name, const char *label)
{
    HKEY key;
    wchar_t text[512];
    DWORD type = 0;
    DWORD bytes = sizeof(text);
    const wchar_t *sub = key_path;

    /* The container carries the full "HKLM\..." spelling; the Win32 API wants
     * the path relative to the root. */
    if (wcsncmp(sub, L"HKLM\\", 5) == 0)
        sub += 5;
    else if (wcsncmp(sub, L"HKEY_LOCAL_MACHINE\\", 19) == 0)
        sub += 19;

    memset(text, 0, sizeof(text));
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        printf("%s=(missing)\n", label);
        return;
    }
    if (RegQueryValueExW(key, value_name, NULL, &type, (BYTE *)text, &bytes) !=
            ERROR_SUCCESS ||
        type != REG_SZ)
        printf("%s=(missing)\n", label);
    else
        printf("%s=%ls\n", label, text);
    RegCloseKey(key);
}

static BOOL write_file(const wchar_t *path, const char *text)
{
    HANDLE file;
    DWORD written = 0;
    BOOL ok;

    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                       NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = WriteFile(file, text, (DWORD)strlen(text), &written, NULL) && written == strlen(text);
    CloseHandle(file);
    return ok;
}

static BOOL write_value(const wchar_t *key_path, const wchar_t *name, const wchar_t *text)
{
    HKEY key;
    DWORD disposition = 0;
    BOOL ok = FALSE;
    const wchar_t *sub = key_path;

    if (wcsncmp(sub, L"HKLM\\", 5) == 0)
        sub += 5;
    else if (wcsncmp(sub, L"HKEY_LOCAL_MACHINE\\", 19) == 0)
        sub += 19;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL,
                        &key, &disposition) != ERROR_SUCCESS)
        return FALSE;
    if (RegSetValueExW(key, name, 0, REG_SZ, (const BYTE *)text,
                       (DWORD)((wcslen(text) + 1) * sizeof(wchar_t))) == ERROR_SUCCESS)
        ok = TRUE;
    RegCloseKey(key);
    return ok;
}

/* Appends `text` to `cmd` with CommandLineToArgvW's quoting rules. */
static void append_quoted(wchar_t *cmd, size_t cch, const wchar_t *text)
{
    size_t used = wcslen(cmd);

#define SHARE_PUT(ch)                    \
    do {                                 \
        if (used + 1 < cch)              \
            cmd[used++] = (ch);          \
        cmd[used] = L'\0';               \
    } while (0)

    SHARE_PUT(L'"');
    while (*text) {
        size_t backslashes = 0;
        size_t i;

        while (*text == L'\\') {
            backslashes++;
            text++;
        }
        if (*text == L'"') {
            for (i = 0; i < backslashes * 2 + 1; i++)
                SHARE_PUT(L'\\');
            SHARE_PUT(L'"');
            text++;
        } else if (*text == L'\0') {
            /* The closing quote would escape a trailing backslash. */
            for (i = 0; i < backslashes * 2; i++)
                SHARE_PUT(L'\\');
        } else {
            for (i = 0; i < backslashes; i++)
                SHARE_PUT(L'\\');
            SHARE_PUT(*text);
            text++;
        }
    }
    SHARE_PUT(L'"');
#undef SHARE_PUT
}

/*
 * Starts `app` with `cmd` and the caller's own stdio, waits for it, and prints
 * the outcome. Returns the child's exit code, or -1 when it did not start.
 */
static int spawn_and_wait(const wchar_t *app, const wchar_t *cmd)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    wchar_t *mutable_cmd;
    DWORD exit_code = (DWORD)-1;

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (out && out != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = out;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }

    mutable_cmd = _wcsdup(cmd);
    if (!mutable_cmd) {
        printf("SPAWN_FAILED=0\n");
        return -1;
    }
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(app, mutable_cmd, NULL, NULL,
                        si.dwFlags == STARTF_USESTDHANDLES, 0, NULL, NULL, &si, &pi)) {
        printf("SPAWN_FAILED=%lu\n", (unsigned long)GetLastError());
        free(mutable_cmd);
        return -1;
    }
    free(mutable_cmd);
    CloseHandle(pi.hThread);

    /* Print only after the child is done: the child inherits this stdout, so a
     * line written while it runs could interleave with its own output. */
    if (WaitForSingleObject(pi.hProcess, 60000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, (DWORD)-1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    printf("SPAWN_OK=%lu\n", (unsigned long)pi.dwProcessId);
    printf("SPAWN_EXIT=%ld\n", (long)exit_code);
    return (int)exit_code;
}

/* Everything a probe prints about the process it runs in. Shared by the plain
 * probe and by the two probes that also test something specific. */
static void probe_report(const wchar_t *file, const wchar_t *key)
{
    wchar_t parent[MAX_PATH * 2];

    printf("SHARE_PID=%lu\n", (unsigned long)GetCurrentProcessId());
    print_kernel_image();
    print_module();
    printf("SHARE_CMDLINE=%ls\n", GetCommandLineW());
    print_marker();
    print_file(file, "SHARE_FILE");
    swprintf_s(parent, MAX_PATH * 2, L"%ls.parent", file);
    print_file(parent, "SHARE_FILE2");
    print_value(key, L"Greeting", "SHARE_REG");
    print_value(key, L"Parent", "SHARE_REG2");
}

/*
 * Starts `app` suspended and proves, in order, that it has not run yet, that
 * the caller's ResumeThread is what starts it, and that it then produces its
 * normal output. The "has it run" signal is a named event the child sets as
 * its first act: a file write would land in the child's virtual store and the
 * parent could not see it.
 */
/* How long the "has it run yet" check waits: long enough that a running child
 * of this stub has certainly reached its first statement. */
/* Ten seconds: a running child's first-act event must be observed even when the
 * host is busy; the suspended case waits the same window and proves nothing ran. */
#define SUSPEND_WINDOW_MS 10000u

static int spawn_suspended(const wchar_t *app, const wchar_t *cmd, const wchar_t *event_name,
                           BOOL suspend)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE ev;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    wchar_t *mutable_cmd;
    DWORD exit_code = (DWORD)-1;
    DWORD resumed;
    DWORD before;
    DWORD alive;
    DWORD after;

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (out && out != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = out;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }
    ev = CreateEventW(NULL, TRUE, FALSE, event_name);
    if (!ev) {
        printf("SUSPEND_EVENT=create-failed:%lu\n", (unsigned long)GetLastError());
        printf("SHARE_DONE\n");
        return 1;
    }

    mutable_cmd = _wcsdup(cmd);
    if (!mutable_cmd) {
        printf("SPAWN_FAILED=0\n");
        CloseHandle(ev);
        printf("SHARE_DONE\n");
        return 1;
    }
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(app, mutable_cmd, NULL, NULL, TRUE,
                        suspend ? CREATE_SUSPENDED : 0, NULL, NULL, &si, &pi)) {
        printf("SPAWN_FAILED=%lu\n", (unsigned long)GetLastError());
        free(mutable_cmd);
        CloseHandle(ev);
        printf("SHARE_DONE\n");
        return 1;
    }
    free(mutable_cmd);

    /*
     * The whole point: after CreateProcess returned, with a window long enough
     * that a running child would certainly have reached its first statement,
     * nothing of the child may have executed. Nothing is printed yet -- the
     * child shares this stdout, and a line written while it runs could
     * interleave with its own output.
     */
    before = WaitForSingleObject(ev, SUSPEND_WINDOW_MS) == WAIT_OBJECT_0 ? 1 : 0;
    alive = GetExitCodeProcess(pi.hProcess, &exit_code) && exit_code == STILL_ACTIVE ? 1 : 0;

    resumed = ResumeThread(pi.hThread);
    after = WaitForSingleObject(ev, 15000) == WAIT_OBJECT_0 ? 1 : 0;

    if (WaitForSingleObject(pi.hProcess, 60000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, (DWORD)-1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    GetExitCodeProcess(pi.hProcess, &exit_code);

    printf("SUSPEND_EVENT_BEFORE=%lu\n", (unsigned long)before);
    printf("SUSPEND_ALIVE=%lu\n", (unsigned long)alive);
    printf("SUSPEND_RESUME=%ld\n", (long)resumed);
    printf("SUSPEND_FLAG=%d\n", suspend ? 1 : 0);
    printf("SUSPEND_EVENT_AFTER=%lu\n", (unsigned long)after);
    printf("SUSPEND_EXIT=%ld\n", (long)exit_code);
    printf("SPAWN_OK=%lu\n", (unsigned long)pi.dwProcessId);
    printf("SHARE_DONE\n");

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);
    return 0;
}

/* One attribute list, two attributes: a job the child must be placed in and a
 * handle list that must decide exactly what crosses. `bad_list` puts a
 * non-inheritable handle in the list, which CreateProcess itself rejects. */
static int spawn_with_attributes(const wchar_t *app, const wchar_t *file, const wchar_t *key,
                                 BOOL bad_list)
{
    STARTUPINFOEXW ex;
    PROCESS_INFORMATION pi;
    SIZE_T size = 0;
    LPPROC_THREAD_ATTRIBUTE_LIST list = NULL;
    HANDLE job = NULL;
    HANDLE listed = NULL;   /* inheritable, in the handle list */
    HANDLE unlisted = NULL; /* inheritable, deliberately not in it */
    HANDLE refused = NULL;  /* not inheritable: the bad list puts this one in */
    HANDLE io[3];
    HANDLE handles[6];
    DWORD handle_count = 0;
    SECURITY_ATTRIBUTES sa;
    wchar_t cmd[8192];
    wchar_t hex[64];
    wchar_t *mutable_cmd = NULL;
    DWORD exit_code = (DWORD)-1;
    BOOL ok;
    DWORD error = 0;
    size_t i;

    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;

    listed = CreateEventW(&sa, TRUE, FALSE, NULL);
    unlisted = CreateEventW(&sa, TRUE, FALSE, NULL);
    refused = CreateEventW(NULL, TRUE, FALSE, NULL);
    job = CreateJobObjectW(NULL, NULL);
    if (!listed || !unlisted || !refused || !job) {
        printf("ATTR_CREATE=setup-failed:%lu\n", (unsigned long)GetLastError());
        printf("SHARE_DONE\n");
        return 1;
    }

    io[0] = GetStdHandle(STD_INPUT_HANDLE);
    io[1] = GetStdHandle(STD_OUTPUT_HANDLE);
    io[2] = GetStdHandle(STD_ERROR_HANDLE);

    handles[handle_count++] = listed;
    for (i = 0; i < 3; i++) {
        size_t j;
        BOOL seen = FALSE;

        for (j = 0; j < handle_count; j++) {
            if (handles[j] == io[i])
                seen = TRUE;
        }
        if (!seen)
            handles[handle_count++] = io[i];
    }
    if (bad_list)
        handles[handle_count++] = refused;

    memset(&ex, 0, sizeof(ex));
    ex.StartupInfo.cb = sizeof(ex);
    ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    ex.StartupInfo.hStdInput = io[0];
    ex.StartupInfo.hStdOutput = io[1];
    ex.StartupInfo.hStdError = io[2];

    InitializeProcThreadAttributeList(NULL, 2, 0, &size);
    list = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(size ? size : 1);
    if (!list || !InitializeProcThreadAttributeList(list, 2, 0, &size)) {
        printf("ATTR_CREATE=list-failed:%lu\n", (unsigned long)GetLastError());
        printf("SHARE_DONE\n");
        return 1;
    }
    if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, &job, sizeof(job),
                                   NULL, NULL)) {
        printf("ATTR_CREATE=job-update-failed:%lu\n", (unsigned long)GetLastError());
        printf("SHARE_DONE\n");
        return 1;
    }
    if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles,
                                   (SIZE_T)handle_count * sizeof(HANDLE), NULL, NULL)) {
        printf("ATTR_CREATE=handle-update-failed:%lu\n", (unsigned long)GetLastError());
        printf("SHARE_DONE\n");
        return 1;
    }
    ex.lpAttributeList = list;

    /* The child learns the two handle numbers on its command line, the way a
     * real caller using a handle list would pass them on. */
    cmd[0] = L'\0';
    append_quoted(cmd, 8192, app);
    wcscat_s(cmd, 8192, L" --probe-handles ");
    append_quoted(cmd, 8192, file);
    wcscat_s(cmd, 8192, L" ");
    append_quoted(cmd, 8192, key);
    swprintf_s(hex, 64, L" %llx %llx", (unsigned long long)(ULONG_PTR)listed,
               (unsigned long long)(ULONG_PTR)unlisted);
    wcscat_s(cmd, 8192, hex);

    mutable_cmd = _wcsdup(cmd);
    memset(&pi, 0, sizeof(pi));
    ok = mutable_cmd &&
         CreateProcessW(app, mutable_cmd, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT, NULL,
                        NULL, (STARTUPINFOW *)&ex, &pi);
    if (!ok)
        error = GetLastError();
    free(mutable_cmd);
    printf("ATTR_CREATE=%d\n", ok ? 1 : 0);
    if (!ok) {
        printf("ATTR_ERROR=%lu\n", (unsigned long)error);
        printf("SHARE_DONE\n");
        DeleteProcThreadAttributeList(list);
        free(list);
        CloseHandle(job);
        CloseHandle(listed);
        CloseHandle(unlisted);
        CloseHandle(refused);
        return 0;
    }

    {
        BOOL in_job = FALSE;

        if (IsProcessInJob(pi.hProcess, job, &in_job))
            printf("ATTR_JOB=%d\n", in_job ? 1 : 0);
        else
            printf("ATTR_JOB=query-failed:%lu\n", (unsigned long)GetLastError());
    }

    CloseHandle(pi.hThread);
    if (WaitForSingleObject(pi.hProcess, 60000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, (DWORD)-1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    GetExitCodeProcess(pi.hProcess, &exit_code);
    printf("ATTR_EXIT=%ld\n", (long)exit_code);
    printf("ATTR_EVENT_LISTED=%d\n",
           WaitForSingleObject(listed, 0) == WAIT_OBJECT_0 ? 1 : 0);
    printf("ATTR_EVENT_UNLISTED=%d\n",
           WaitForSingleObject(unlisted, 0) == WAIT_OBJECT_0 ? 1 : 0);
    printf("SPAWN_OK=%lu\n", (unsigned long)pi.dwProcessId);
    printf("SHARE_DONE\n");

    CloseHandle(pi.hProcess);
    DeleteProcThreadAttributeList(list);
    free(list);
    CloseHandle(job);
    CloseHandle(listed);
    CloseHandle(unlisted);
    CloseHandle(refused);
    return 0;
}

/*
 * The live-layer handshake.
 *
 * Two named events are the barrier. The child signals `ready` as its first act
 * and then blocks on `go`; the parent waits for `ready`, does its writes, and
 * only then sets `go`. Nothing here sleeps, so "the parent's write happened
 * after the child started" and "the child's read happened after the write" are
 * orderings the OS enforces, not hopes.
 */
static BOOL live_start_child(const wchar_t *app, const wchar_t *cmd, PROCESS_INFORMATION *pi)
{
    STARTUPINFOW si;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    wchar_t *mutable_cmd;
    BOOL ok;

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (out && out != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = out;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }
    mutable_cmd = _wcsdup(cmd);
    if (!mutable_cmd)
        return FALSE;
    memset(pi, 0, sizeof(*pi));
    ok = CreateProcessW(app, mutable_cmd, NULL, NULL, si.dwFlags == STARTF_USESTDHANDLES, 0,
                        NULL, NULL, &si, pi);
    free(mutable_cmd);
    return ok;
}

/* The child half: it is running, it says so, and it waits for the all-clear. */
static int live_child_main(const wchar_t *file, const wchar_t *newname, const wchar_t *ready_name,
                           const wchar_t *go_name)
{
    HANDLE ready;
    HANDLE go;
    wchar_t child_file[MAX_PATH * 2];

    ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, ready_name);
    if (ready) {
        SetEvent(ready);
        CloseHandle(ready);
    } else {
        printf("LIVE_CHILD_READY=failed:%lu\n", (unsigned long)GetLastError());
        return 1;
    }

    go = OpenEventW(SYNCHRONIZE, FALSE, go_name);
    if (!go) {
        printf("LIVE_CHILD_GO=failed:%lu\n", (unsigned long)GetLastError());
        return 1;
    }
    printf("LIVE_CHILD_GO=%ld\n",
           (long)(WaitForSingleObject(go, 30000) == WAIT_OBJECT_0 ? 1 : 0));
    CloseHandle(go);

    /* Everything the child prints happens after the parent's writes (it was
     * blocked on `go` until then), so the two processes never interleave on the
     * inherited pipe. */
    printf("LIVE_CHILD_PID=%lu\n", (unsigned long)GetCurrentProcessId());
    print_file(newname, "LIVE_CHILD_NEW");
    print_file(file, "LIVE_CHILD_VIRTUAL");
    swprintf_s(child_file, MAX_PATH * 2, L"%ls.child", newname);
    printf("LIVE_CHILD_WROTE=%s\n", write_file(child_file, "child-write") ? "ok" : "failed");
    printf("SHARE_DONE\n");
    return 0;
}

/* The parent half. */
static int live_parent_main(const wchar_t *app, const wchar_t *file, const wchar_t *newname)
{
    wchar_t ready_name[256];
    wchar_t go_name[256];
    wchar_t cmd[8192];
    wchar_t child_file[MAX_PATH * 2];
    HANDLE ready;
    HANDLE go;
    PROCESS_INFORMATION pi;
    DWORD exit_code = (DWORD)-1;
    DWORD ready_hit;

    swprintf_s(ready_name, 256, L"Local\\live-ready-%lu", (unsigned long)GetCurrentProcessId());
    swprintf_s(go_name, 256, L"Local\\live-go-%lu", (unsigned long)GetCurrentProcessId());

    ready = CreateEventW(NULL, TRUE, FALSE, ready_name);
    go = CreateEventW(NULL, TRUE, FALSE, go_name);
    if (!ready || !go) {
        printf("LIVE_READY=create-failed:%lu\n", (unsigned long)GetLastError());
        if (ready)
            CloseHandle(ready);
        if (go)
            CloseHandle(go);
        return 1;
    }

    cmd[0] = L'\0';
    append_quoted(cmd, 8192, app);
    wcscat_s(cmd, 8192, L" --live-child ");
    append_quoted(cmd, 8192, file);
    wcscat_s(cmd, 8192, L" ");
    append_quoted(cmd, 8192, newname);
    wcscat_s(cmd, 8192, L" ");
    append_quoted(cmd, 8192, ready_name);
    wcscat_s(cmd, 8192, L" ");
    append_quoted(cmd, 8192, go_name);

    if (!live_start_child(app, cmd, &pi)) {
        printf("LIVE_SPAWN_FAILED=%lu\n", (unsigned long)GetLastError());
        CloseHandle(ready);
        CloseHandle(go);
        return 1;
    }
    CloseHandle(pi.hThread);

    /* The child is running and blocked: from here on every write is "after the
     * child started". */
    ready_hit = WaitForSingleObject(ready, 30000) == WAIT_OBJECT_0 ? 1 : 0;
    printf("LIVE_READY=%lu\n", (unsigned long)ready_hit);

    printf("LIVE_PARENT_WROTE=%s\n",
           write_file(newname, "parent-after-start") ? "ok" : "failed");
    printf("LIVE_PARENT_OVERWROTE=%s\n",
           write_file(file, "parent-overwrite") ? "ok" : "failed");

    SetEvent(go);

    if (WaitForSingleObject(pi.hProcess, 60000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, (DWORD)-1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    GetExitCodeProcess(pi.hProcess, &exit_code);
    printf("LIVE_CHILD_EXIT=%ld\n", (long)exit_code);

    /* What the parent sees of the child's write, and of its own. */
    swprintf_s(child_file, MAX_PATH * 2, L"%ls.child", newname);
    print_file(child_file, "LIVE_PARENT_CHILD");
    print_file(newname, "LIVE_PARENT_OWN");
    printf("SHARE_DONE\n");

    CloseHandle(pi.hProcess);
    CloseHandle(ready);
    CloseHandle(go);
    return 0;
}

int main(int argc, char **argv)
{
    wchar_t file[MAX_PATH * 2];
    wchar_t key[512];

    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc >= 4 && strcmp(argv[1], "--probe") == 0) {
        to_wide(argv[2], file, MAX_PATH * 2);
        to_wide(argv[3], key, 512);

        probe_report(file, key);
        printf("SHARE_ARGV=%s\n", argc >= 5 ? argv[4] : "");
        printf("SHARE_DONE\n");
        return SHARE_EXIT;
    }

    /* The suspend probe: set the parent's event, then behave like --probe. */
    if (argc >= 5 && strcmp(argv[1], "--probe-suspend") == 0) {
        wchar_t event_name[256];
        HANDLE ev;

        to_wide(argv[2], file, MAX_PATH * 2);
        to_wide(argv[3], key, 512);
        to_wide(argv[4], event_name, 256);

        ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, event_name);
        if (ev) {
            SetEvent(ev);
            CloseHandle(ev);
        }
        probe_report(file, key);
        printf("SHARE_DONE\n");
        return SHARE_EXIT;
    }

    /* The handle-list probe: the listed event must be settable, the unlisted
     * one must not even be a handle. Both values are inherited handle numbers
     * passed on the command line, which is how a real caller would use a
     * handle list. */
    if (argc >= 6 && strcmp(argv[1], "--probe-handles") == 0) {
        HANDLE listed = (HANDLE)(ULONG_PTR)strtoull(argv[4], NULL, 16);
        HANDLE unlisted = (HANDLE)(ULONG_PTR)strtoull(argv[5], NULL, 16);

        to_wide(argv[2], file, MAX_PATH * 2);
        to_wide(argv[3], key, 512);

        if (SetEvent(listed))
            printf("SHARE_HANDLE_LISTED=ok\n");
        else
            printf("SHARE_HANDLE_LISTED=fail:%lu\n", (unsigned long)GetLastError());

        SetLastError(0);
        if (SetEvent(unlisted))
            printf("SHARE_HANDLE_UNLISTED=ok\n");
        else
            printf("SHARE_HANDLE_UNLISTED=fail:%lu\n", (unsigned long)GetLastError());

        probe_report(file, key);
        printf("SHARE_DONE\n");
        return SHARE_EXIT;
    }

    if (argc >= 5 && strcmp(argv[1], "--live-parent") == 0) {
        wchar_t exe[MAX_PATH * 2];
        wchar_t live_file[MAX_PATH * 2];
        wchar_t newname[MAX_PATH * 2];

        to_wide(argv[2], exe, MAX_PATH * 2);
        to_wide(argv[3], live_file, MAX_PATH * 2);
        to_wide(argv[4], newname, MAX_PATH * 2);
        return live_parent_main(exe, live_file, newname);
    }

    if (argc >= 6 && strcmp(argv[1], "--live-child") == 0) {
        wchar_t live_file[MAX_PATH * 2];
        wchar_t newname[MAX_PATH * 2];
        wchar_t ready_name[256];
        wchar_t go_name[256];

        to_wide(argv[2], live_file, MAX_PATH * 2);
        to_wide(argv[3], newname, MAX_PATH * 2);
        to_wide(argv[4], ready_name, 256);
        to_wide(argv[5], go_name, 256);
        return live_child_main(live_file, newname, ready_name, go_name);
    }

    if (argc >= 4 && (strcmp(argv[1], "--spawn-suspended") == 0 ||
                      strcmp(argv[1], "--spawn-running") == 0)) {
        wchar_t exe[MAX_PATH * 2];
        wchar_t cmd[8192];
        wchar_t event_name[256];
        BOOL suspend = strcmp(argv[1], "--spawn-suspended") == 0;

        to_wide(argv[2], exe, MAX_PATH * 2);
        to_wide(argv[3], file, MAX_PATH * 2);
        to_wide(argv[4], key, 512);
        swprintf_s(event_name, 256, L"Local\\share-ran-%lu", (unsigned long)GetCurrentProcessId());

        cmd[0] = L'\0';
        append_quoted(cmd, 8192, exe);
        wcscat_s(cmd, 8192, L" --probe-suspend ");
        append_quoted(cmd, 8192, file);
        wcscat_s(cmd, 8192, L" ");
        append_quoted(cmd, 8192, key);
        wcscat_s(cmd, 8192, L" ");
        append_quoted(cmd, 8192, event_name);

        return spawn_suspended(exe, cmd, event_name, suspend);
    }

    if (argc >= 4 && (strcmp(argv[1], "--spawn-attrs") == 0 ||
                      strcmp(argv[1], "--spawn-attrs-bad") == 0)) {
        wchar_t exe[MAX_PATH * 2];
        BOOL bad = strcmp(argv[1], "--spawn-attrs-bad") == 0;

        to_wide(argv[2], exe, MAX_PATH * 2);
        to_wide(argv[3], file, MAX_PATH * 2);
        to_wide(argv[4], key, 512);

        return spawn_with_attributes(exe, file, key, bad);
    }

    if (argc >= 4 && strcmp(argv[1], "--spawn") == 0) {
        wchar_t exe[MAX_PATH * 2];
        wchar_t parent_file[MAX_PATH * 2];
        wchar_t cmd[8192];

        to_wide(argv[2], exe, MAX_PATH * 2);
        to_wide(argv[3], file, MAX_PATH * 2);
        to_wide(argv[4], key, 512);

        printf("SHARE_PARENT_PID=%lu\n", (unsigned long)GetCurrentProcessId());
        print_file(file, "SHARE_PARENT_FILE");
        print_value(key, L"Greeting", "SHARE_PARENT_REG");

        swprintf_s(parent_file, MAX_PATH * 2, L"%ls.parent", file);
        printf("SHARE_PARENT_WROTE=%s\n",
               write_file(parent_file, "parent-write-ok") ? "ok" : "failed");
        printf("SHARE_PARENT_REGSET=%s\n",
               write_value(key, L"Parent", L"reg-parent-ok") ? "ok" : "failed");

        swprintf_s(cmd, 8192, L"");
        append_quoted(cmd, 8192, exe);
        wcscat_s(cmd, 8192, L" --probe ");
        append_quoted(cmd, 8192, file);
        wcscat_s(cmd, 8192, L" ");
        append_quoted(cmd, 8192, key);

        spawn_and_wait(exe, cmd);
        printf("SHARE_DONE\n");
        return 0;
    }

    if (argc >= 6 && strcmp(argv[1], "--chain") == 0) {
        int generation = atoi(argv[2]);
        wchar_t exe[MAX_PATH * 2];
        wchar_t cmd[8192];
        wchar_t tail[64];
        int code;

        to_wide(argv[3], exe, MAX_PATH * 2);
        to_wide(argv[4], file, MAX_PATH * 2);
        to_wide(argv[5], key, 512);

        printf("SHARE_GEN=%d PID=%lu\n", generation, (unsigned long)GetCurrentProcessId());
        /* Every generation proves it still sees the shared environment. */
        print_kernel_image();
        print_module();
        print_file(file, "SHARE_FILE");
        print_value(key, L"Greeting", "SHARE_REG");
        if (generation <= 0) {
            printf("SHARE_DONE\n");
            return SHARE_EXIT;
        }
        cmd[0] = L'\0';
        append_quoted(cmd, 8192, exe);
        swprintf_s(tail, 64, L" --chain %d ", generation - 1);
        wcscat_s(cmd, 8192, tail);
        /* The next generation gets the image path as an argument too, so every
         * generation's argv layout is identical to the first one's. */
        append_quoted(cmd, 8192, exe);
        wcscat_s(cmd, 8192, L" ");
        append_quoted(cmd, 8192, file);
        wcscat_s(cmd, 8192, L" ");
        append_quoted(cmd, 8192, key);

        code = spawn_and_wait(exe, cmd);
        printf("SHARE_DONE\n");
        return code < 0 ? SHARE_EXIT : code;
    }

    printf("usage: payload_share --probe <file> <key>\n");
    return 2;
}
