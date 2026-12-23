/*
 * payload_vproc.c -- identity probe for the run-as-virtual-exe mode.
 *
 * It is packed into a container as the payload and prints everything the
 * launcher/child split is supposed to get right, one value per line:
 *
 *   VPID=<pid>            this process's own PID
 *   VPPID=<pid>           its parent PID (Toolhelp32)
 *   VMODULE=<path>        GetModuleFileNameW(NULL)
 *   VCMDLINE=<text>       GetCommandLineW()
 *   VARGC=<n>             the CRT's argc
 *   VARGV[i]=<text>       every CRT argv element
 *   VFILE=<text>          C:\data\vproc.txt (a container DATA entry)
 *   VREG=<text>           HKLM\Software\CAgentVProc Greeting (a seeded value)
 *   VWRITE=<text>         what the write-target file reads back after a write
 *   VREGWRITE=<text>      what the write-target key reads back
 *   VPROC_DONE
 *
 * The two write targets are named by the test through CAG_VPROC_WRITE_FILE and
 * CAG_VPROC_WRITE_KEY, so each run uses a name of its own and a leftover from
 * an earlier run can never be mistaken for this run's write. The defaults keep
 * the fixture usable by hand.
 *
 * The write probes only mean anything when the pack carries
 * CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES: the file must land in the store and
 * the registry value in the registry store, never on the real disk or hive
 * (the test checks both from outside).
 *
 * It always exits 37: the exit code is the payload's, and the test asserts the
 * launcher propagates it.
 */

#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

static DWORD parent_pid(void)
{
    HANDLE snapshot;
    PROCESSENTRY32W entry;
    DWORD self = GetCurrentProcessId();
    DWORD parent = 0;

    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;
    memset(&entry, 0, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == self) {
                parent = entry.th32ParentProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return parent;
}

static void write_targets(wchar_t *file, size_t file_cch, wchar_t *key, size_t key_cch)
{
    if (!GetEnvironmentVariableW(L"CAG_VPROC_WRITE_FILE", file, (DWORD)file_cch))
        wcsncpy_s(file, file_cch, L"C:\\vproc-write-test.txt", _TRUNCATE);
    if (!GetEnvironmentVariableW(L"CAG_VPROC_WRITE_KEY", key, (DWORD)key_cch))
        wcsncpy_s(key, key_cch, L"Software\\CAgentVProcWrite", _TRUNCATE);
}

static void print_module(void)
{
    wchar_t path[32768];

    path[0] = L'\0';
    if (GetModuleFileNameW(NULL, path, (DWORD)(sizeof(path) / sizeof(path[0]))) == 0)
        wcscpy_s(path, 32768, L"<error>");
    printf("VMODULE=%ls\n", path);
}

static void print_command_line(void)
{
    printf("VCMDLINE=%ls\n", GetCommandLineW());
}

static void print_argv(int argc, char **argv)
{
    int i;

    printf("VARGC=%d\n", argc);
    for (i = 0; i < argc; i++)
        printf("VARGV[%d]=%s\n", i, argv[i]);
}

static void read_virtual_file(void)
{
    HANDLE file;
    char text[256];
    DWORD got = 0;

    memset(text, 0, sizeof(text));
    file = CreateFileW(L"C:\\data\\vproc.txt", GENERIC_READ, FILE_SHARE_READ, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        printf("VFILE=<missing:%lu>\n", (unsigned long)GetLastError());
        return;
    }
    if (!ReadFile(file, text, sizeof(text) - 1, &got, NULL))
        got = 0;
    CloseHandle(file);
    while (got > 0 && (text[got - 1] == '\n' || text[got - 1] == '\r'))
        text[--got] = '\0';
    printf("VFILE=%s\n", text);
}

static void read_virtual_registry(void)
{
    HKEY key;
    wchar_t text[256];
    DWORD type = 0;
    DWORD bytes = sizeof(text);

    memset(text, 0, sizeof(text));
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\CAgentVProc", 0, KEY_READ, &key) !=
        ERROR_SUCCESS) {
        printf("VREG=<missing>\n");
        return;
    }
    if (RegQueryValueExW(key, L"Greeting", NULL, &type, (BYTE *)text, &bytes) != ERROR_SUCCESS ||
        type != REG_SZ)
        printf("VREG=<missing>\n");
    else
        printf("VREG=%ls\n", text);
    RegCloseKey(key);
}

static void write_virtual_file(void)
{
    static const char payload_text[] = "written-by-payload";
    wchar_t path[1024];
    wchar_t default_key[512];
    HANDLE file;
    DWORD written = 0;
    char text[256];
    DWORD got = 0;

    write_targets(path, 1024, default_key, 512);
    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        printf("VWRITE=<create-failed:%lu>\n", (unsigned long)GetLastError());
        return;
    }
    WriteFile(file, payload_text, (DWORD)strlen(payload_text), &written, NULL);
    CloseHandle(file);

    memset(text, 0, sizeof(text));
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        printf("VWRITE=<reopen-failed:%lu>\n", (unsigned long)GetLastError());
        return;
    }
    ReadFile(file, text, sizeof(text) - 1, &got, NULL);
    CloseHandle(file);
    text[got] = '\0';
    printf("VWRITE=%s\n", text);
}

static void write_virtual_registry(void)
{
    static const wchar_t value[] = L"reg-written-ok";
    wchar_t path[1024];
    wchar_t key_path[512];
    HKEY key;
    DWORD disposition = 0;
    wchar_t text[256];
    DWORD type = 0;
    DWORD bytes = sizeof(text);

    write_targets(path, 1024, key_path, 512);
    if (RegCreateKeyExW(HKEY_CURRENT_USER, key_path, 0, NULL, 0,
                        KEY_READ | KEY_WRITE, NULL, &key, &disposition) != ERROR_SUCCESS) {
        printf("VREGWRITE=<create-failed>\n");
        return;
    }
    if (RegSetValueExW(key, L"Written", 0, REG_SZ, (const BYTE *)value,
                       (DWORD)sizeof(value)) != ERROR_SUCCESS) {
        printf("VREGWRITE=<set-failed>\n");
        RegCloseKey(key);
        return;
    }
    memset(text, 0, sizeof(text));
    if (RegQueryValueExW(key, L"Written", NULL, &type, (BYTE *)text, &bytes) != ERROR_SUCCESS ||
        type != REG_SZ)
        printf("VREGWRITE=<query-failed>\n");
    else
        printf("VREGWRITE=%ls\n", text);
    RegCloseKey(key);
}

int main(int argc, char **argv)
{
    printf("VPID=%lu\n", (unsigned long)GetCurrentProcessId());
    printf("VPPID=%lu\n", (unsigned long)parent_pid());
    print_module();
    print_command_line();
    print_argv(argc, argv);

    read_virtual_file();
    read_virtual_registry();
    write_virtual_file();
    write_virtual_registry();

    printf("VPROC_DONE\n");
    fflush(stdout);
    return 37;
}
