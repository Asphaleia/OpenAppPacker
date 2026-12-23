/*
 * CAgent CLR host test.
 *
 * Runs entirely in-process (no child processes):
 *   1. cag_clr_execute(clr_bootstrap.dll, "CagClr.Bootstrap", "Run",
 *                      <abs path to managed_payload.exe>) -> exit 0
 *   2. same with managed_payload_exit7.exe                 -> exit 7
 *   3. cag_clr_version() reports the runtime that got loaded.
 *
 * The managed payloads' stdout is captured in-process (the CLR's Console uses
 * the process STD_OUTPUT_HANDLE, so redirecting the handle before the first
 * managed write captures it) and asserted on, which proves the payload really
 * executed and not just that an exit code came back.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "cagent/cag.h"
#include "cagent/clr.h"

static int g_failures;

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

static void print_wide(const char *label, const wchar_t *value)
{
    char *utf8 = cag_wide_to_utf8_dup(value);
    printf("%s%s\n", label, utf8 ? utf8 : "<null>");
    free(utf8);
}

static BOOL join_path(wchar_t *out, size_t cch, const wchar_t *dir, const wchar_t *name)
{
    return swprintf_s(out, cch, L"%s\\%s", dir, name) > 0;
}

static BOOL file_exists(const wchar_t *path)
{
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

static void report_fixture(const wchar_t *path)
{
    HANDLE h;
    LARGE_INTEGER size;

    print_wide("fixture: ", path);
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        printf("fixture: <unreadable, error %lu>\n", (unsigned long)GetLastError());
        return;
    }
    if (GetFileSizeEx(h, &size))
        printf("fixture size: %lld bytes\n", (long long)size.QuadPart);
    CloseHandle(h);
}

/* ------------------------------------------------------------------ */
/* in-process stdout capture                                           */
/* ------------------------------------------------------------------ */

typedef struct capture {
    HANDLE  file;
    HANDLE  saved_std;
    int     saved_fd;
    int     fd;
    BOOL    active;
    wchar_t path[MAX_PATH];
} capture;

static BOOL capture_begin(capture *cap)
{
    wchar_t tmp[MAX_PATH];
    DWORD n;

    memset(cap, 0, sizeof(*cap));
    cap->file = INVALID_HANDLE_VALUE;
    cap->saved_fd = -1;
    cap->fd = -1;

    n = GetTempPathW(MAX_PATH, tmp);
    if (n == 0 || n >= MAX_PATH)
        return FALSE;
    if (GetTempFileNameW(tmp, L"cag", 0, cap->path) == 0)
        return FALSE;

    cap->file = CreateFileW(cap->path, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, NULL);
    if (cap->file == INVALID_HANDLE_VALUE)
        return FALSE;

    cap->saved_std = GetStdHandle(STD_OUTPUT_HANDLE);
    cap->saved_fd = _dup(1);
    if (cap->saved_fd < 0)
        goto fail;

    /* _open_osfhandle takes ownership of the handle (closed with cap->fd). */
    cap->fd = _open_osfhandle((intptr_t)cap->file, _O_WRONLY | _O_TEXT);
    if (cap->fd < 0)
        goto fail;

    if (_dup2(cap->fd, 1) != 0)
        goto fail;
    SetStdHandle(STD_OUTPUT_HANDLE, cap->file);
    setvbuf(stdout, NULL, _IONBF, 0);
    cap->active = TRUE;
    return TRUE;

fail:
    if (cap->fd >= 0)
        _close(cap->fd);
    else if (cap->file != INVALID_HANDLE_VALUE)
        CloseHandle(cap->file);
    if (cap->saved_fd >= 0)
        _close(cap->saved_fd);
    DeleteFileW(cap->path);
    cap->file = INVALID_HANDLE_VALUE;
    return FALSE;
}

static void capture_end(capture *cap, char *out, size_t outsz)
{
    HANDLE h;

    out[0] = 0;
    if (!cap->active) {
        if (cap->file != INVALID_HANDLE_VALUE)
            CloseHandle(cap->file);
        DeleteFileW(cap->path);
        return;
    }

    fflush(stdout);
    SetStdHandle(STD_OUTPUT_HANDLE, cap->saved_std);
    _dup2(cap->saved_fd, 1);
    _close(cap->saved_fd);
    _close(cap->fd); /* closes cap->file */
    cap->saved_fd = -1;
    cap->fd = -1;
    setvbuf(stdout, NULL, _IONBF, 0);

    h = CreateFileW(cap->path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD read = 0;
        if (ReadFile(h, out, (DWORD)(outsz - 1), &read, NULL)) {
            DWORD i, j;
            out[read] = 0;
            /* The capture file was opened in text mode; drop CR so the dump
             * below does not turn CRLF into CRCRLF. */
            for (i = 0, j = 0; i < read; ++i) {
                if (out[i] != '\r')
                    out[j++] = out[i];
            }
            out[j] = 0;
        }
        CloseHandle(h);
    }
    DeleteFileW(cap->path);
    cap->active = FALSE;
}

/* ------------------------------------------------------------------ */

static void run_case(const wchar_t *bootstrap, const wchar_t *payload, const char *label,
                     DWORD *exit_code, cag_result *result)
{
    wchar_t type_name[] = L"CagClr.Bootstrap";
    wchar_t method_name[] = L"Run";
    DWORD code = 0xFFFFFFFF;
    char *payload_utf8 = cag_wide_to_utf8_dup(payload);

    printf("execute[%s]: CagClr.Bootstrap::Run(\"%s\")\n", label,
           payload_utf8 ? payload_utf8 : "<null>");
    free(payload_utf8);
    fflush(stdout);

    *result = cag_clr_execute(bootstrap, type_name, method_name, payload, &code);
    *exit_code = code;
}

int main(int argc, char **argv)
{
    wchar_t dir[MAX_PATH];
    wchar_t bootstrap[MAX_PATH];
    wchar_t payload[MAX_PATH];
    wchar_t payload7[MAX_PATH];
    wchar_t version[64];
    cag_result rc, vrc, rc1, rc2;
    DWORD code1 = 0xFFFFFFFF, code2 = 0xFFFFFFFF;
    DWORD n;
    char captured[16384];
    capture cap;
    BOOL have_capture;
    BOOL force_legacy = FALSE;
    wchar_t *slash;
    int i;

    for (i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--legacy"))
            force_legacy = TRUE;
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("usage: test_clr [--legacy]\n"
                   "  --legacy  force the CorBindToRuntimeEx path (CAG_CLR_FORCE_LEGACY=1)\n");
            return 0;
        } else {
            printf("unknown argument: %s\n", argv[i]);
            return 1;
        }
    }
    if (force_legacy)
        SetEnvironmentVariableW(L"CAG_CLR_FORCE_LEGACY", L"1");

    n = GetModuleFileNameW(NULL, dir, (DWORD)(sizeof(dir) / sizeof(dir[0])));
    if (n == 0 || n >= sizeof(dir) / sizeof(dir[0])) {
        printf("FAIL: GetModuleFileNameW failed (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    slash = wcsrchr(dir, L'\\');
    if (!slash) {
        printf("FAIL: cannot determine test directory from \"%ls\"\n", dir);
        return 1;
    }
    *slash = 0;

    printf("CAgent CLR host test%s\n",
           force_legacy ? " [--legacy: forcing the CorBindToRuntimeEx path]" : "");
    print_wide("test dir: ", dir);
    fflush(stdout);

    if (!join_path(bootstrap, MAX_PATH, dir, L"clr_bootstrap.dll") ||
        !join_path(payload, MAX_PATH, dir, L"managed_payload.exe") ||
        !join_path(payload7, MAX_PATH, dir, L"managed_payload_exit7.exe")) {
        printf("FAIL: fixture path construction failed\n");
        return 1;
    }

    if (!file_exists(bootstrap) || !file_exists(payload) || !file_exists(payload7)) {
        printf("FAIL: managed fixtures missing next to the test executable\n");
        print_wide("  expected bootstrap: ", bootstrap);
        print_wide("  expected payload:   ", payload);
        print_wide("  expected payload7:  ", payload7);
        printf("  (CMake builds them with csc.exe; check the build output)\n");
        return 1;
    }

    report_fixture(bootstrap);
    report_fixture(payload);
    report_fixture(payload7);

    /* Before any CLR is loaded there is no runtime version to report. */
    memset(version, 0, sizeof(version));
    vrc = cag_clr_version(version, sizeof(version) / sizeof(version[0]));
    check(vrc == CAG_ERR_NOT_IMPLEMENTED,
          "cag_clr_version() before start returns CAG_ERR_NOT_IMPLEMENTED (got %d)", (int)vrc);

    /* Argument validation. */
    rc = cag_clr_execute(NULL, L"CagClr.Bootstrap", L"Run", payload, NULL);
    check(rc == CAG_ERR_INVALID_ARG,
          "cag_clr_execute(NULL assembly) returns CAG_ERR_INVALID_ARG (got %d)", (int)rc);

    /* Capture managed stdout for both runs (the CLR caches Console.Out on the
     * std handle after the first write, so one window covers both). */
    have_capture = capture_begin(&cap);
    if (!have_capture)
        printf("WARN: in-process stdout capture unavailable; marker text will only be visible "
               "on the console\n");

    run_case(bootstrap, payload, "payload", &code1, &rc1);
    run_case(bootstrap, payload7, "payload-exit7", &code2, &rc2);

    memset(version, 0, sizeof(version));
    vrc = cag_clr_version(version, sizeof(version) / sizeof(version[0]));

    fflush(stdout);

    /* Stop the runtime while the capture handle is still open: the CLR may
     * flush Console.Out during shutdown. */
    cag_clr_shutdown();
    capture_end(&cap, captured, sizeof(captured));

    printf("\n--- results ---\n");
    check(rc1 == CAG_OK, "cag_clr_execute(managed_payload.exe) == CAG_OK (got %d)", (int)rc1);
    check(code1 == 0, "managed_payload.exe exit code == 0 (got %lu)", (unsigned long)code1);
    check(rc2 == CAG_OK, "cag_clr_execute(managed_payload_exit7.exe) == CAG_OK (got %d)",
          (int)rc2);
    check(code2 == 7, "managed_payload_exit7.exe exit code == 7 (got %lu)",
          (unsigned long)code2);

    check(vrc == CAG_OK, "cag_clr_version() after start == CAG_OK (got %d)", (int)vrc);
    if (vrc == CAG_OK) {
        print_wide("loaded CLR version: ", version);
        check(version[0] == L'v', "reported runtime version looks like a CLR version");
        check(wcsstr(version, L"v4.0.") != NULL || wcsstr(version, L"v2.0.") != NULL,
              "reported runtime version is a .NET Framework runtime");
    }

    printf("CLR backend: %s\n",
           cag_clr_backend_used() == CAG_CLR_BACKEND_METAHOST ? "metahost (ICLRMetaHost)" :
           cag_clr_backend_used() == CAG_CLR_BACKEND_LEGACY   ? "legacy (CorBindToRuntimeEx)" :
                                                                "none");

    if (have_capture) {
        printf("\n--- managed payload stdout (captured in-process) ---\n%s", captured);
        printf("--- end managed payload stdout ---\n");
        check(strstr(captured, "MANAGED_PAYLOAD_OK") != NULL,
              "managed payload printed MANAGED_PAYLOAD_OK");
        check(strstr(captured, "MANAGED_PAYLOAD_EXIT7") != NULL,
              "exit-7 payload printed MANAGED_PAYLOAD_EXIT7");
    }

    if (g_failures == 0) {
        printf("\nALL PASS\n");
        return 0;
    }
    printf("\nFAILED: %d check(s)\n", g_failures);
    return 1;
}
