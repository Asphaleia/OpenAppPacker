/*
 * test_loader.c -- real end-to-end checks for the CAgent in-memory loader.
 *
 * Fixtures (payload_exe.exe / payload.dll) are built next to this binary; the
 * directory is derived from GetModuleFileNameW(NULL) so the test can be started
 * from any working directory.
 *
 * T1: manual-map payload_exe.exe from a buffer, run it in-process, prove the
 *     host survives, the exit code is captured and the payload sees
 *     Z:\payload_exe.exe as its own image path (the payload prints
 *     PAYLOAD_EXE_RUNNING / PAYLOAD_IMAGE_PATH=... / PAYLOAD_OK itself).
 * T2: map payload.dll from a buffer, call its exports, and prove the
 *     module-identity hooks answer for it (GetModuleHandleW,
 *     GetModuleHandleExW FROM_ADDRESS, GetModuleFileNameW).
 * T3: free the mapped DLL and map it again -- unregister/re-register works.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>
#include <windows.h>

#include "cagent/cag.h"
#include "cagent/loader.h"

#define VIRTUAL_EXE_PATH L"Z:\\payload_exe.exe"
#define VIRTUAL_DLL_PATH L"Z:\\payload.dll"

static int g_passed;
static int g_failed;

static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    fflush(stdout);
    if (ok)
        g_passed++;
    else
        g_failed++;
}

static void fixture_path(wchar_t *out, size_t cch, const wchar_t *name)
{
    wchar_t dir[MAX_PATH] = {0};
    wchar_t *slash;
    DWORD n;

    out[0] = L'\0';
    n = GetModuleFileNameW(NULL, dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        return;
    slash = wcsrchr(dir, L'\\');
    if (slash)
        slash[1] = L'\0';
    else
        dir[0] = L'\0';
    swprintf_s(out, cch, L"%s%s", dir, name);
}

static unsigned char *read_whole_file(const wchar_t *path, size_t *out_size)
{
    HANDLE file;
    LARGE_INTEGER size;
    unsigned char *data;
    DWORD read = 0;

    *out_size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        printf("  cannot open %ls (error %lu)\n", path, GetLastError());
        return NULL;
    }
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 64 * 1024 * 1024) {
        printf("  cannot size %ls\n", path);
        CloseHandle(file);
        return NULL;
    }

    data = (unsigned char *)malloc((size_t)size.QuadPart);
    if (!data) {
        CloseHandle(file);
        return NULL;
    }
    if (!ReadFile(file, data, (DWORD)size.QuadPart, &read, NULL) ||
        read != (DWORD)size.QuadPart) {
        printf("  short read on %ls\n", path);
        free(data);
        CloseHandle(file);
        return NULL;
    }

    CloseHandle(file);
    *out_size = (size_t)size.QuadPart;
    return data;
}

/* ------------------------------------------------- T1: EXE in memory ------ */

static void test_exe(void)
{
    wchar_t path[MAX_PATH];
    size_t size = 0;
    unsigned char *image;
    cag_exe *exe = NULL;
    cag_result rc;
    int code;

    fixture_path(path, MAX_PATH, L"payload_exe.exe");
    image = read_whole_file(path, &size);
    check("T1.fixture_payload_exe", image != NULL && size > 0);
    if (!image)
        return;

    rc = cag_exe_load(image, size, VIRTUAL_EXE_PATH, &exe);
    free(image);
    check("T1.exe_load", rc == CAG_OK && exe != NULL);
    if (rc != CAG_OK || !exe) {
        printf("  cag_exe_load -> %d\n", (int)rc);
        return;
    }

    check("T1.module_base",
          cag_exe_module_base(exe) != NULL &&
          ((uintptr_t)cag_exe_module_base(exe) & 0xFFF) == 0);

    check("T1.peb_image_base", GetModuleHandleW(NULL) == cag_exe_module_base(exe));

    {
        wchar_t reported[MAX_PATH] = {0};
        DWORD n = GetModuleFileNameW(NULL, reported, MAX_PATH);

        check("T1.peb_image_path",
              n > 0 && _wcsicmp(reported, VIRTUAL_EXE_PATH) == 0);
        printf("  GetModuleFileNameW(NULL) before run: %ls\n", reported);
    }

    /* GetCommandLineW is not hooked: this proves the PEB fixup itself. */
    check("T1.peb_command_line",
          _wcsicmp(GetCommandLineW(), VIRTUAL_EXE_PATH) == 0);
    printf("  GetCommandLineW() before run: %ls\n", GetCommandLineW());

    printf("-- payload console output (begin) --\n");
    fflush(stdout);

    code = cag_exe_run(exe);

    printf("-- payload console output (end), cag_exe_run -> %d --\n", code);
    fflush(stdout);

    check("T1.run_returns_zero", code == 0);
    check("T1.host_survived_run", 1);

    cag_exe_free(exe);
    printf("-- cag_exe_free done, host still running --\n");
    fflush(stdout);

    {
        wchar_t after[MAX_PATH] = {0};
        DWORD n = GetModuleFileNameW(NULL, after, MAX_PATH);

        check("T1.host_image_path_restored",
              n > 0 && _wcsicmp(after, VIRTUAL_EXE_PATH) != 0);
    }
    check("T1.host_command_line_restored",
          _wcsicmp(GetCommandLineW(), VIRTUAL_EXE_PATH) != 0);
}

/* ------------------------------------------------- T4: relocated EXE ------ */

/*
 * The preferred ImageBase is often free in a test host, which hides the
 * relocation path. Occupy it first so the mapper must pick another base and
 * apply base relocations, then run the image again.
 */
static void test_exe_relocated(void)
{
    wchar_t path[MAX_PATH];
    size_t size = 0, blocker_size;
    unsigned char *image;
    PIMAGE_DOS_HEADER dos;
    PIMAGE_NT_HEADERS nt;
    uintptr_t preferred;
    void *blocker;
    cag_exe *exe = NULL;
    cag_result rc;
    int code;

    fixture_path(path, MAX_PATH, L"payload_exe.exe");
    image = read_whole_file(path, &size);
    check("T4.fixture_payload_exe", image != NULL && size > 0);
    if (!image)
        return;

    dos = (PIMAGE_DOS_HEADER)image;
    nt = (PIMAGE_NT_HEADERS)(image + dos->e_lfanew);
    preferred = (uintptr_t)nt->OptionalHeader.ImageBase;
    blocker_size = nt->OptionalHeader.SizeOfImage;

    blocker = VirtualAlloc((LPVOID)preferred, blocker_size,
                           MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    /*
     * The preferred base is already taken in some runs -- most often by this
     * very test binary, which is linked at 0x400000 as well. That is not a
     * failure: the point of the test is that the image runs when it *cannot*
     * be mapped where it wants to be, and in that case it already cannot.
     */
    if (!blocker)
        printf("  preferred base 0x%p already in use; relocation is forced anyway\n",
               (void *)preferred);

    rc = cag_exe_load(image, size, VIRTUAL_EXE_PATH, &exe);
    free(image);
    check("T4.exe_load_elsewhere",
          rc == CAG_OK && exe != NULL &&
          (uintptr_t)cag_exe_module_base(exe) != preferred);
    if (rc != CAG_OK || !exe) {
        printf("  cag_exe_load -> %d\n", (int)rc);
        if (blocker)
            VirtualFree(blocker, 0, MEM_RELEASE);
        return;
    }

    printf("-- relocated payload output (begin) --\n");
    fflush(stdout);
    code = cag_exe_run(exe);
    printf("-- relocated payload output (end), cag_exe_run -> %d --\n", code);
    fflush(stdout);

    check("T4.relocated_run_returns_zero", code == 0);

    cag_exe_free(exe);
    if (blocker)
        VirtualFree(blocker, 0, MEM_RELEASE);
}

/* ------------------------------------------------- T2/T3: DLL in memory --- */

static void test_dll(void)
{
    wchar_t path[MAX_PATH];
    size_t size = 0;
    unsigned char *image;
    HMODULE h = NULL;
    cag_result rc;
    int (*add)(int, int);
    int (*mul)(int, int);
    const char *(*tag)(void);

    fixture_path(path, MAX_PATH, L"payload.dll");
    image = read_whole_file(path, &size);
    check("T2.fixture_payload_dll", image != NULL && size > 0);
    if (!image)
        return;

    rc = cag_dll_load(image, size, VIRTUAL_DLL_PATH, &h);
    check("T2.dll_load", rc == CAG_OK && h != NULL);
    if (rc != CAG_OK || !h) {
        printf("  cag_dll_load -> %d\n", (int)rc);
        free(image);
        return;
    }

    add = (int (*)(int, int))(uintptr_t)cag_dll_get_proc(h, "cag_payload_add");
    mul = (int (*)(int, int))(uintptr_t)cag_dll_get_proc(h, "cag_payload_mul");
    tag = (const char *(*)(void))(uintptr_t)cag_dll_get_proc(h, "cag_payload_tag");

    check("T2.exports_resolved", add != NULL && mul != NULL && tag != NULL);
    check("T2.add(2,3)==5", add != NULL && add(2, 3) == 5);
    check("T2.mul(6,7)==42", mul != NULL && mul(6, 7) == 42);
    check("T2.tag==payload-dll", tag != NULL && strcmp(tag(), "payload-dll") == 0);

    check("T2.get_module_handle_by_name", GetModuleHandleW(L"payload.dll") == h);
    check("T2.get_module_handle_ansi", GetModuleHandleA("PAYLOAD.DLL") == h);
    check("T2.get_module_handle_by_basename_no_ext",
          GetModuleHandleW(L"payload") == h);

    {
        HMODULE owner = NULL;
        BOOL ok = GetModuleHandleExW(0, L"payload.dll", &owner);

        check("T2.get_module_handle_ex_by_name", ok && owner == h);
    }

    {
        HMODULE owner = NULL;
        BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                     (LPCWSTR)(uintptr_t)add, &owner);

        check("T2.get_module_handle_ex_from_address", ok && owner == h);
        if (!ok || owner != h)
            printf("  GetModuleHandleExW -> %d owner=%p h=%p err=%lu\n",
                   (int)ok, (void *)owner, (void *)h, GetLastError());
    }

    {
        /* Addresses outside every mapped module must keep the native behaviour. */
        HMODULE owner = NULL;
        BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                     (LPCWSTR)(uintptr_t)&check, &owner);

        check("T2.get_module_handle_ex_passthrough",
              ok && owner == GetModuleHandleW(NULL));
    }

    {
        wchar_t reported[MAX_PATH] = {0};
        DWORD n = GetModuleFileNameW(h, reported, MAX_PATH);

        check("T2.module_file_name",
              n == (DWORD)wcslen(VIRTUAL_DLL_PATH) &&
              _wcsicmp(reported, VIRTUAL_DLL_PATH) == 0);
        if (_wcsicmp(reported, VIRTUAL_DLL_PATH) != 0)
            printf("  GetModuleFileNameW -> %ls\n", reported);
        else
            printf("  GetModuleFileNameW(h) -> %ls\n", reported);
    }

    {
        char reported[MAX_PATH] = {0};
        DWORD n = GetModuleFileNameA(h, reported, MAX_PATH);

        check("T2.module_file_name_ansi",
              n == (DWORD)strlen("Z:\\payload.dll") &&
              _stricmp(reported, "Z:\\payload.dll") == 0);
        printf("  GetModuleFileNameA(h) -> %s\n", reported);
        fflush(stdout);
    }

    /* ------------------------------------------------------------- T3 ---- */
    cag_dll_free(h);
    check("T3.free_unregisters_module", GetModuleHandleW(L"payload.dll") == NULL);

    {
        HMODULE again = NULL;
        int (*add2)(int, int);

        rc = cag_dll_load(image, size, VIRTUAL_DLL_PATH, &again);
        check("T3.reload", rc == CAG_OK && again != NULL);
        if (rc == CAG_OK && again) {
            add2 = (int (*)(int, int))(uintptr_t)cag_dll_get_proc(again, "cag_payload_add");
            check("T3.reload_exports", add2 != NULL && add2(10, 20) == 30);
            check("T3.reload_module_identity", GetModuleHandleW(L"payload.dll") == again);
            cag_dll_free(again);
        }
    }

    free(image);
}

int main(void)
{
    cag_result rc;

    printf("CAgent loader test\n");
    fflush(stdout);

    /* The agent installs these once at start-up. */
    rc = cag_loader_install_hooks();
    check("T0.install_module_identity_hooks", rc == CAG_OK);

    test_exe();
    test_exe_relocated();
    test_dll();

    cag_loader_uninstall_hooks();

    printf("\n%d passed, %d failed\n", g_passed, g_failed);
    if (g_failed == 0) {
        printf("ALL PASS\n");
        return 0;
    }
    return 1;
}
