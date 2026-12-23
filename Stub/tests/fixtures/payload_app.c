/*
 * Native payload for the CAgent stub integration test.
 *
 * Runs as an in-memory image: CAgent has put it at Z:\payload_app.exe, its
 * helper DLL at Z:\payload.dll, a data file at Z:\data\config.txt and a
 * virtual registry key at HKLM\Software\CAgentDemo. Nothing it reads exists on
 * disk, and it must not notice.
 *
 * Every check has its own exit code so a failure names itself.
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define NATIVE_EXIT_CONFIG_OPEN   1
#define NATIVE_EXIT_CONFIG_READ   2
#define NATIVE_EXIT_CONFIG_TEXT   3
#define NATIVE_EXIT_DLL_LOAD      4
#define NATIVE_EXIT_DLL_PROC      5
#define NATIVE_EXIT_DLL_CALL      10
#define NATIVE_EXIT_REG_OPEN      6
#define NATIVE_EXIT_REG_VALUE     7
#define NATIVE_EXIT_PASSTHROUGH   8
#define NATIVE_EXIT_IMAGE_PATH    9

typedef int (*cag_add_fn)(int, int);

static int fail(int code, const char *what)
{
    printf("NATIVE_FAIL(%d): %s\n", code, what);
    fflush(stdout);
    return code;
}

int main(void)
{
    HANDLE file;
    DWORD read = 0;
    char text[256];
    HMODULE dll;
    cag_add_fn add;
    HKEY key;
    DWORD type = 0;
    DWORD size = sizeof(wchar_t) * 256;
    wchar_t value[256];
    LSTATUS status;
    wchar_t self[MAX_PATH];
    DWORD n;
    HANDLE passthrough;

    printf("NATIVE_START\n");
    fflush(stdout);

    /* --- virtual data file: Z:\data\config.txt ------------------------ */
    file = CreateFileW(L"Z:\\data\\config.txt", GENERIC_READ, FILE_SHARE_READ, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return fail(NATIVE_EXIT_CONFIG_OPEN, "CreateFileW(Z:\\data\\config.txt)");
    if (!ReadFile(file, text, sizeof(text) - 1, &read, NULL)) {
        CloseHandle(file);
        return fail(NATIVE_EXIT_CONFIG_READ, "ReadFile(Z:\\data\\config.txt)");
    }
    CloseHandle(file);
    text[read] = '\0';
    if (strcmp(text, "cfg=42\n") != 0)
        return fail(NATIVE_EXIT_CONFIG_TEXT, "config.txt content is not cfg=42\\n");
    printf("NATIVE_CONFIG_OK\n");
    fflush(stdout);

    /* --- virtual DLL load + export call -------------------------------- */
    dll = LoadLibraryW(L"Z:\\payload.dll");
    if (!dll)
        return fail(NATIVE_EXIT_DLL_LOAD, "LoadLibraryW(Z:\\payload.dll)");
    add = (cag_add_fn)(void *)GetProcAddress(dll, "cag_payload_add");
    printf("NATIVE_DLL_HANDLE dll=%p add=%p lasterror=%lu\n", (void *)dll, (void *)add,
           (unsigned long)GetLastError());
    fflush(stdout);
    if (!add)
        return fail(NATIVE_EXIT_DLL_PROC, "GetProcAddress(cag_payload_add)");
    if (add(2, 3) != 5)
        return fail(NATIVE_EXIT_DLL_CALL, "cag_payload_add(2,3) != 5");
    printf("NATIVE_DLL_OK\n");
    fflush(stdout);

    /* --- virtual registry ---------------------------------------------- */
    status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\CAgentDemo", 0, KEY_READ, &key);
    if (status != ERROR_SUCCESS)
        return fail(NATIVE_EXIT_REG_OPEN, "RegOpenKeyExW(HKLM\\Software\\CAgentDemo)");
    status = RegQueryValueExW(key, L"Greeting", NULL, &type, (LPBYTE)value, &size);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS || type != REG_SZ || wcscmp(value, L"hello-registry") != 0)
        return fail(NATIVE_EXIT_REG_VALUE, "Greeting value is not hello-registry");
    printf("NATIVE_REG_OK\n");
    fflush(stdout);

    /* --- passthrough: a real file must still open ---------------------- */
    passthrough = CreateFileW(L"C:\\Windows\\win.ini", GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (passthrough == INVALID_HANDLE_VALUE)
        return fail(NATIVE_EXIT_PASSTHROUGH, "CreateFileW(C:\\Windows\\win.ini)");
    CloseHandle(passthrough);
    printf("NATIVE_PASSTHROUGH_OK\n");
    fflush(stdout);

    /* --- PEB identity --------------------------------------------------- */
    n = GetModuleFileNameW(NULL, self, (DWORD)(sizeof(self) / sizeof(self[0])));
    if (n == 0 || _wcsicmp(self, L"Z:\\payload_app.exe") != 0)
        return fail(NATIVE_EXIT_IMAGE_PATH, "GetModuleFileNameW(NULL) != Z:\\payload_app.exe");
    printf("NATIVE_IMAGE_PATH_OK\n");
    fflush(stdout);

    printf("NATIVE_OK\n");
    fflush(stdout);
    return 0;
}
