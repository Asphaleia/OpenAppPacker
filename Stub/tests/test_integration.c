/*
 * test_integration.c -- end-to-end proof for the CAgent stub.
 *
 * For each payload (native C EXE and .NET managed EXE):
 *   1. copy the fixture(s) from the build output into a fresh temp directory,
 *   2. read every byte into memory,
 *   3. DELETE the temp directory and every file in it,
 *   4. build the virtual file system (Z:) and the virtual registry from the
 *      in-memory bytes only,
 *   5. cag_stub_run() the payload with hooks live,
 *   6. after the run, prove the hooks are gone and that the real registry was
 *      never touched.
 *
 * Because step 3 happens before step 5, a payload that succeeds proves nothing
 * was extracted to disk: there is nothing left to read.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/vfs.h"
#include "cagent/reg.h"
#include "cagent/stub.h"
#include "cagent/engine.h"
#include "cagent/loader.h"
#include "cagent/close_hub.h"

#define V_EXE        L"Z:\\payload_app.exe"
#define V_MANAGED    L"Z:\\managed_integration.exe"
#define V_DLL        L"Z:\\payload.dll"
#define V_BOOTSTRAP  L"Z:\\clr_bootstrap.dll"
#define V_CONFIG     L"Z:\\data\\config.txt"

static int g_failures;

static void raw_log(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    int n;
    DWORD written = 0;
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0 && err && err != INVALID_HANDLE_VALUE)
        WriteFile(err, buf, (DWORD)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1), &written,
                  NULL);
}

/* An unhandled fault would otherwise only show up as a process exit code. */
static LONG WINAPI crash_filter(EXCEPTION_POINTERS *ep)
{
    HMODULE mod = NULL;
    char name[MAX_PATH];

    name[0] = '\0';
    if (ep && ep->ExceptionRecord) {
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)ep->ExceptionRecord->ExceptionAddress, &mod) &&
            mod)
            GetModuleFileNameA(mod, name, sizeof(name));
        printf("EXCEPTION code=0x%08lx address=%p module=%s\n",
               (unsigned long)ep->ExceptionRecord->ExceptionCode,
               ep->ExceptionRecord->ExceptionAddress, name[0] ? name : "<unknown>");
        fflush(stdout);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

static void check(BOOL ok, const char *fmt, ...)
{
    va_list ap;

    if (ok) {
        fputs("PASS: ", stdout);
    } else {
        g_failures++;
        fputs("FAIL: ", stdout);
    }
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

/* ------------------------------------------------------------------ files */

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
    return swprintf_s(out, cch, L"%s%s", dir, name) > 0;
}

static unsigned char *read_whole_file(const wchar_t *path, size_t *out_size)
{
    HANDLE file;
    LARGE_INTEGER size;
    unsigned char *data;
    DWORD read = 0;

    *out_size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        info("  cannot open %ls (error %lu)", path, (unsigned long)GetLastError());
        return NULL;
    }
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 64 * 1024 * 1024) {
        info("  cannot size %ls", path);
        CloseHandle(file);
        return NULL;
    }
    data = (unsigned char *)malloc((size_t)size.QuadPart);
    if (!data) {
        CloseHandle(file);
        return NULL;
    }
    if (!ReadFile(file, data, (DWORD)size.QuadPart, &read, NULL) || read != (DWORD)size.QuadPart) {
        info("  short read on %ls", path);
        free(data);
        CloseHandle(file);
        return NULL;
    }
    CloseHandle(file);
    *out_size = (size_t)size.QuadPart;
    return data;
}

static BOOL copy_file(const wchar_t *src, const wchar_t *dst)
{
    size_t size = 0;
    unsigned char *data = read_whole_file(src, &size);
    HANDLE out;
    DWORD written = 0;
    BOOL ok;

    if (!data)
        return FALSE;
    out = CreateFileW(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE) {
        free(data);
        return FALSE;
    }
    ok = WriteFile(out, data, (DWORD)size, &written, NULL) && written == (DWORD)size;
    CloseHandle(out);
    free(data);
    return ok;
}

static BOOL dir_exists(const wchar_t *path)
{
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY);
}

/* --------------------------------------------------------------- registry */

/* Read HKLM\Software\CAgentDemo through the real (unhooked) API. */
static BOOL real_demo_key_exists(void)
{
    HKEY key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\CAgentDemo", 0, KEY_READ, &key) ==
        ERROR_SUCCESS) {
        RegCloseKey(key);
        return TRUE;
    }
    return FALSE;
}

static BOOL install_demo_registry(cag_reg *reg)
{
    static const wchar_t text[] = L"hello-registry";

    return cag_reg_add_value(reg, L"HKLM\\Software\\CAgentDemo", L"Greeting", REG_SZ, text,
                             (DWORD)(sizeof(text)), 0) == CAG_OK;
}

/* ------------------------------------------------------------------- runs */

typedef struct payload {
    const wchar_t *virtual_path;
    const void *image;
    size_t size;
    const char *label;
} payload;

static void run_payload(cag_vfs *vfs, cag_reg *reg, const payload *p)
{
    cag_stub_opts opts;
    cag_result rc;
    int code = 0x7FFFFFFF;

    memset(&opts, 0, sizeof(opts));
    opts.vfs = vfs;
    opts.exe_image = p->image;
    opts.exe_size = p->size;
    opts.exe_virtual_path = p->virtual_path;
    opts.reg = reg;
    opts.exit_code = &code;

    info("--- %s: cag_stub_run(%ls) ---", p->label, p->virtual_path);
    rc = cag_stub_run(&opts);

    check(rc == CAG_OK, "%s: cag_stub_run returned CAG_OK (got %d)", p->label, (int)rc);
    check(code == 0, "%s: payload exit code == 0 (got %d)", p->label, code);

    /* Hooks must be fully gone: tests (and callers) run sequentially in one
     * process and the next stub has to be able to install them again. */
    check(!cag_close_hub_installed(), "%s: shared NtClose detour removed", p->label);
    check(cag_engine_vfs() == NULL, "%s: file engine uninstalled", p->label);
    check(GetFileAttributesW(p->virtual_path) == INVALID_FILE_ATTRIBUTES,
          "%s: virtual namespace gone after the run", p->label);
    check(!real_demo_key_exists(), "%s: real HKLM\\Software\\CAgentDemo still absent",
          p->label);
}

static void remove_staged_dir(const wchar_t *dir)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;

    if (swprintf_s(pattern, MAX_PATH, L"%ls\\*", dir) <= 0)
        return;
    find = FindFirstFileW(pattern, &fd);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            wchar_t path[MAX_PATH];

            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                continue;
            if (swprintf_s(path, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName) > 0)
                DeleteFileW(path);
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }
    RemoveDirectoryW(dir);
}

int main(void)
{
    wchar_t bin_dir[MAX_PATH];
    wchar_t temp_root[MAX_PATH];
    wchar_t temp_dir[MAX_PATH];
    wchar_t src[4][MAX_PATH];
    wchar_t dst[4][MAX_PATH];
    static const wchar_t *names[4] = { L"payload_app.exe", L"managed_integration.exe",
                                       L"payload.dll", L"clr_bootstrap.dll" };
    unsigned char *bytes[4] = { NULL, NULL, NULL, NULL };
    size_t sizes[4] = { 0, 0, 0, 0 };
    static const char config_text[] = "cfg=42\n";
    cag_vfs *vfs = NULL;
    cag_reg *reg = NULL;
    payload native_payload;
    payload managed_payload;
    int i;
    BOOL ok = TRUE;

    printf("CAgent stub integration test\n");
    fflush(stdout);
    SetUnhandledExceptionFilter(crash_filter);

    check(!real_demo_key_exists(),
          "precondition: real HKLM\\Software\\CAgentDemo does not exist");

    exe_dir(bin_dir, MAX_PATH);

    if (GetTempPathW((DWORD)(sizeof(temp_root) / sizeof(temp_root[0])), temp_root) == 0) {
        printf("FAIL: GetTempPathW\n");
        return 1;
    }
    if (swprintf_s(temp_dir, MAX_PATH, L"%scagent-int-%lu-%llu", temp_root,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64()) <= 0) {
        printf("FAIL: temp dir name\n");
        return 1;
    }
    if (!CreateDirectoryW(temp_dir, NULL)) {
        printf("FAIL: CreateDirectoryW(%ls) error %lu\n", temp_dir,
               (unsigned long)GetLastError());
        return 1;
    }
    info("temp dir: %ls", temp_dir);

    /* 1. copy the fixtures out of the build output, 2. read them, 3. delete. */
    for (i = 0; i < 4; i++) {
        if (!join_path(src[i], MAX_PATH, bin_dir, names[i]) ||
            !join_path(dst[i], MAX_PATH, temp_dir, names[i])) {
            printf("FAIL: path construction for %ls\n", names[i]);
            remove_staged_dir(temp_dir);
            return 1;
        }
        if (!copy_file(src[i], dst[i])) {
            printf("FAIL: copy %ls -> %ls\n", src[i], dst[i]);
            remove_staged_dir(temp_dir);
            return 1;
        }
        bytes[i] = read_whole_file(dst[i], &sizes[i]);
        if (!bytes[i]) {
            printf("FAIL: read %ls\n", dst[i]);
            remove_staged_dir(temp_dir);
            return 1;
        }
        info("  staged %-26ls %8llu bytes", names[i], (unsigned long long)sizes[i]);
    }

    for (i = 0; i < 4; i++) {
        if (!DeleteFileW(dst[i])) {
            printf("FAIL: DeleteFileW(%ls) error %lu\n", dst[i],
                   (unsigned long)GetLastError());
            remove_staged_dir(temp_dir);
            return 1;
        }
    }
    if (!RemoveDirectoryW(temp_dir)) {
        printf("FAIL: RemoveDirectoryW(%ls) error %lu\n", temp_dir,
               (unsigned long)GetLastError());
        remove_staged_dir(temp_dir);
        return 1;
    }
    check(!dir_exists(temp_dir), "temp directory deleted before any payload runs");
    for (i = 0; i < 4; i++)
        check(GetFileAttributesW(dst[i]) == INVALID_FILE_ATTRIBUTES,
              "staged copy %ls is gone from disk", names[i]);

    /* 4. build the virtual world from the in-memory bytes only. */
    vfs = cag_vfs_create();
    reg = cag_reg_create();
    check(vfs != NULL, "cag_vfs_create");
    check(reg != NULL, "cag_reg_create");
    if (!vfs || !reg)
        goto cleanup;

    ok = cag_vfs_add_file(vfs, V_EXE, bytes[0], sizes[0], FILE_ATTRIBUTE_NORMAL) == CAG_OK &&
         cag_vfs_add_file(vfs, V_MANAGED, bytes[1], sizes[1], FILE_ATTRIBUTE_NORMAL) == CAG_OK &&
         cag_vfs_add_file(vfs, V_DLL, bytes[2], sizes[2], FILE_ATTRIBUTE_NORMAL) == CAG_OK &&
         cag_vfs_add_file(vfs, V_BOOTSTRAP, bytes[3], sizes[3], FILE_ATTRIBUTE_NORMAL) == CAG_OK &&
         cag_vfs_add_file(vfs, V_CONFIG, config_text, sizeof(config_text) - 1,
                          FILE_ATTRIBUTE_NORMAL) == CAG_OK;
    check(ok, "virtual file system populated (payload, managed payload, dll, bootstrap, data)");
    if (!ok)
        goto cleanup;

    check(cag_stub_image_is_managed(bytes[1], sizes[1]), "managed_integration.exe detected as managed");
    check(!cag_stub_image_is_managed(bytes[0], sizes[0]), "payload_app.exe detected as native");

    check(install_demo_registry(reg), "virtual registry populated (HKLM\\Software\\CAgentDemo)");
    if (g_failures)
        goto cleanup;

    /* 5. native payload. */
    memset(&native_payload, 0, sizeof(native_payload));
    native_payload.virtual_path = V_EXE;
    native_payload.image = bytes[0];
    native_payload.size = sizes[0];
    native_payload.label = "native";
    run_payload(vfs, reg, &native_payload);

    /* Managed payload: the CLR starts here, keeps running after the stub
     * returns, and is reused by any later managed stub in this process. */
    memset(&managed_payload, 0, sizeof(managed_payload));
    managed_payload.virtual_path = V_MANAGED;
    managed_payload.image = bytes[1];
    managed_payload.size = sizes[1];
    managed_payload.label = "managed";
    run_payload(vfs, reg, &managed_payload);

    /* 6. nothing was extracted at any point. */
    check(!dir_exists(temp_dir), "temp directory still absent after both payloads");
    check(GetFileAttributesW(L"Z:\\managed_integration.exe") == INVALID_FILE_ATTRIBUTES,
          "virtual namespace gone after the managed run");

cleanup:
    for (i = 0; i < 4; i++)
        free(bytes[i]);
    if (reg)
        cag_reg_destroy(reg);
    if (vfs)
        cag_vfs_destroy(vfs);

    if (g_failures == 0) {
        printf("\nALL PASS\n");
        return 0;
    }
    printf("\nFAILED: %d check(s)\n", g_failures);
    return 1;
}
