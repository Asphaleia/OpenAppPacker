/*
 * Native payload for the C: alias (overlay) test.
 *
 * CAgent puts it at C:\Program Files\CAGTest\payload_alias_app.exe, its helper
 * DLL at C:\Program Files\CAGTest\payload.dll, a data file at
 * C:\Program Files\CAGTest\data\config.txt and a virtual registry key at
 * HKLM\Software\CAgentDemo. C: is a real drive, so the store overlays it: the
 * payload must read its own virtual files as C:\ paths while the real C:\
 * filesystem keeps working.
 *
 * Every check has its own exit code so a failure names itself.
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define ALIAS_EXE_PATH L"C:\\Program Files\\CAGTest\\payload_alias_app.exe"
#define ALIAS_DLL_PATH L"C:\\Program Files\\CAGTest\\payload.dll"
#define ALIAS_CFG_PATH L"C:\\Program Files\\CAGTest\\data\\config.txt"

#define ALIAS_EXIT_IMAGE_PATH   1
#define ALIAS_EXIT_IMAGE_OPEN   2
#define ALIAS_EXIT_IMAGE_READ   3
#define ALIAS_EXIT_CONFIG_OPEN  4
#define ALIAS_EXIT_CONFIG_READ  5
#define ALIAS_EXIT_CONFIG_TEXT  6
#define ALIAS_EXIT_DLL_LOAD     7
#define ALIAS_EXIT_DLL_PROC     8
#define ALIAS_EXIT_DLL_CALL     9
#define ALIAS_EXIT_REG_OPEN     10
#define ALIAS_EXIT_REG_VALUE    11
#define ALIAS_EXIT_PASSTHROUGH  12

typedef int (*cag_add_fn)(int, int);

static int fail(int code, const char *what)
{
    printf("ALIAS_FAIL(%d): %s\n", code, what);
    fflush(stdout);
    return code;
}

int main(void)
{
    wchar_t self[512];
    DWORD n;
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
    HANDLE passthrough;

    printf("ALIAS_START\n");
    fflush(stdout);

    /* --- module identity: the C:\ path the stub was given --------------- */
    n = GetModuleFileNameW(NULL, self, (DWORD)(sizeof(self) / sizeof(self[0])));
    printf("ALIAS_IMAGE_PATH %ls\n", n ? self : L"<none>");
    fflush(stdout);
    if (n == 0 || _wcsicmp(self, ALIAS_EXE_PATH) != 0)
        return fail(ALIAS_EXIT_IMAGE_PATH, "GetModuleFileNameW(NULL) != C:\\Program Files\\CAGTest\\payload_alias_app.exe");
    printf("ALIAS_IMAGE_PATH_OK\n");
    fflush(stdout);

    /* --- its own image is readable through the overlay ------------------ */
    file = CreateFileW(ALIAS_EXE_PATH, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return fail(ALIAS_EXIT_IMAGE_OPEN, "CreateFileW(own virtual C: path)");
    {
        unsigned char mz[2] = { 0, 0 };

        if (!ReadFile(file, mz, sizeof(mz), &read, NULL) || read != sizeof(mz)) {
            CloseHandle(file);
            return fail(ALIAS_EXIT_IMAGE_READ, "ReadFile(own image)");
        }
        CloseHandle(file);
        if (mz[0] != 'M' || mz[1] != 'Z')
            return fail(ALIAS_EXIT_IMAGE_READ, "own image does not start with MZ");
    }
    printf("ALIAS_IMAGE_OPEN_OK\n");
    fflush(stdout);

    /* --- virtual data file ---------------------------------------------- */
    file = CreateFileW(ALIAS_CFG_PATH, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return fail(ALIAS_EXIT_CONFIG_OPEN, "CreateFileW(C:\\Program Files\\CAGTest\\data\\config.txt)");
    if (!ReadFile(file, text, sizeof(text) - 1, &read, NULL)) {
        CloseHandle(file);
        return fail(ALIAS_EXIT_CONFIG_READ, "ReadFile(config.txt)");
    }
    CloseHandle(file);
    text[read] = '\0';
    if (strcmp(text, "cfg=42\n") != 0)
        return fail(ALIAS_EXIT_CONFIG_TEXT, "config.txt content is not cfg=42\\n");
    printf("ALIAS_CONFIG_OK\n");
    fflush(stdout);

    /* --- virtual DLL load + export call --------------------------------- */
    dll = LoadLibraryW(ALIAS_DLL_PATH);
    if (!dll)
        return fail(ALIAS_EXIT_DLL_LOAD, "LoadLibraryW(C:\\Program Files\\CAGTest\\payload.dll)");
    add = (cag_add_fn)(void *)GetProcAddress(dll, "cag_payload_add");
    printf("ALIAS_DLL_HANDLE dll=%p add=%p lasterror=%lu\n", (void *)dll, (void *)add,
           (unsigned long)GetLastError());
    fflush(stdout);
    if (!add)
        return fail(ALIAS_EXIT_DLL_PROC, "GetProcAddress(cag_payload_add)");
    if (add(2, 3) != 5)
        return fail(ALIAS_EXIT_DLL_CALL, "cag_payload_add(2,3) != 5");
    printf("ALIAS_DLL_OK\n");
    fflush(stdout);

    /* --- virtual registry ----------------------------------------------- */
    status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\CAgentDemo", 0, KEY_READ, &key);
    if (status != ERROR_SUCCESS)
        return fail(ALIAS_EXIT_REG_OPEN, "RegOpenKeyExW(HKLM\\Software\\CAgentDemo)");
    status = RegQueryValueExW(key, L"Greeting", NULL, &type, (LPBYTE)value, &size);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS || type != REG_SZ || wcscmp(value, L"hello-registry") != 0)
        return fail(ALIAS_EXIT_REG_VALUE, "Greeting value is not hello-registry");
    printf("ALIAS_REG_OK\n");
    fflush(stdout);

    /* --- passthrough: a real C:\ file must still open -------------------- */
    passthrough = CreateFileW(L"C:\\Windows\\win.ini", GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (passthrough == INVALID_HANDLE_VALUE)
        return fail(ALIAS_EXIT_PASSTHROUGH, "CreateFileW(C:\\Windows\\win.ini)");
    CloseHandle(passthrough);
    printf("ALIAS_PASSTHROUGH_OK\n");
    fflush(stdout);

    printf("ALIAS_OK\n");
    fflush(stdout);
    return 0;
}
