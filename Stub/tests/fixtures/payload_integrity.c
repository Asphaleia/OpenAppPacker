/*
 * Integrity payload for the CAgent stub.
 *
 * Runs as an in-memory image whose only file is Z:\payload_integrity.exe in the
 * virtual store. It proves that the virtual file is byte-faithful enough for
 * real integrity checks:
 *
 *   1. opens its own module path (GetModuleFileNameW(NULL)),
 *   2. hashes the bytes with BCryptHash (SHA-256),
 *   3. compares the digest with Z:\integrity.txt staged by the test,
 *   4. calls WinVerifyTrust(GENERIC_VERIFY_V2, WTD_UI_NONE, WTD_REVOKE_NONE)
 *      on the same path and prints the status it really returned,
 *   5. hashes the same handle with CryptCATAdminCalcHashFromFileHandle.
 *
 * Nothing is short-circuited: every status printed is the API's own. Distinct
 * exit codes name each failure.
 */

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define INTEGRITY_EXIT_OK            0
#define INTEGRITY_EXIT_MODULE_PATH   2
#define INTEGRITY_EXIT_OPEN          3
#define INTEGRITY_EXIT_READ          4
#define INTEGRITY_EXIT_HASH          5
#define INTEGRITY_EXIT_DIGEST_FILE   6
#define INTEGRITY_EXIT_MISMATCH      7
#define INTEGRITY_EXIT_WINTRUST      8
#define INTEGRITY_EXIT_WINTRUST_FILE 9
#define INTEGRITY_EXIT_CAT           10
#define INTEGRITY_EXIT_FILE_TYPE     11

typedef LONG(WINAPI *PFN_WinVerifyTrust)(HWND, GUID *, LPVOID);
typedef BOOL(WINAPI *PFN_CryptCATAdminCalcHashFromFileHandle)(HANDLE, DWORD *, BYTE *, DWORD);

static int fail(int code, const char *what)
{
    printf("INTEGRITY_FAIL(%d): %s (gle=%lu)\n", code, what, (unsigned long)GetLastError());
    fflush(stdout);
    return code;
}

static void hex_encode(const BYTE *bytes, DWORD count, char *out)
{
    static const char digits[] = "0123456789abcdef";
    DWORD i;

    for (i = 0; i < count; i++) {
        out[i * 2] = digits[bytes[i] >> 4];
        out[i * 2 + 1] = digits[bytes[i] & 0x0F];
    }
    out[count * 2] = '\0';
}

static BOOL sha256(const void *data, size_t size, BYTE digest[32])
{
    BCRYPT_ALG_HANDLE alg = NULL;
    NTSTATUS status;

    status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (status < 0)
        return FALSE;
    status = BCryptHash(alg, NULL, 0, (PUCHAR)data, (ULONG)size, digest, 32);
    BCryptCloseAlgorithmProvider(alg, 0);
    return status >= 0;
}

static BOOL read_all(HANDLE file, BYTE **out, size_t *out_size)
{
    LARGE_INTEGER size;
    BYTE *data;
    DWORD got = 0;

    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 || size.QuadPart > 128 * 1024 * 1024)
        return FALSE;
    data = (BYTE *)malloc((size_t)size.QuadPart + 1);
    if (!data)
        return FALSE;
    if (size.QuadPart > 0 &&
        (!ReadFile(file, data, (DWORD)size.QuadPart, &got, NULL) || got != (DWORD)size.QuadPart)) {
        free(data);
        return FALSE;
    }
    data[size.QuadPart] = 0;
    *out = data;
    *out_size = (size_t)size.QuadPart;
    return TRUE;
}

static BOOL read_expected_digest(wchar_t *hex, size_t hex_cch)
{
    HANDLE file;
    BYTE *text;
    size_t size;
    char *start;
    size_t len = 0;

    file = CreateFileW(L"Z:\\integrity.txt", GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    if (!read_all(file, &text, &size)) {
        CloseHandle(file);
        return FALSE;
    }
    CloseHandle(file);

    start = (char *)text;
    while (size && (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n')) {
        start++;
        size--;
    }
    while (size && len + 1 < hex_cch) {
        char c = start[len];

        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            break;
        hex[len++] = (wchar_t)(unsigned char)c;
    }
    hex[len] = L'\0';
    free(text);
    return len != 0;
}

int main(void)
{
    wchar_t module_path[MAX_PATH * 4];
    DWORD path_len;
    HANDLE self;
    BYTE *image = NULL;
    size_t image_size = 0;
    BYTE digest[32];
    char digest_hex[65];
    wchar_t expected[128];
    HMODULE wintrust;
    PFN_WinVerifyTrust verify;
    PFN_CryptCATAdminCalcHashFromFileHandle cat_hash;
    WINTRUST_DATA wd;
    WINTRUST_FILE_INFO fi;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG trust_status;
    DWORD hash_len = 0;
    BYTE hash[64];
    char hash_hex[129];

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("INTEGRITY_START\n");

    /* 1. own module path */
    path_len = GetModuleFileNameW(NULL, module_path,
                                  (DWORD)(sizeof(module_path) / sizeof(module_path[0])));
    if (path_len == 0 || path_len >= sizeof(module_path) / sizeof(module_path[0]))
        return fail(INTEGRITY_EXIT_MODULE_PATH, "GetModuleFileNameW(NULL)");
    printf("INTEGRITY_MODULE %ls\n", module_path);

    /* 2. open and read the file behind that path */
    self = CreateFileW(module_path, GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (self == INVALID_HANDLE_VALUE)
        return fail(INTEGRITY_EXIT_OPEN, "CreateFileW(module path)");
    if (GetFileType(self) != FILE_TYPE_DISK) {
        CloseHandle(self);
        return fail(INTEGRITY_EXIT_FILE_TYPE, "GetFileType(self) != FILE_TYPE_DISK");
    }
    if (!read_all(self, &image, &image_size)) {
        CloseHandle(self);
        return fail(INTEGRITY_EXIT_READ, "read module bytes");
    }
    printf("INTEGRITY_SIZE %llu\n", (unsigned long long)image_size);

    /* 3. SHA-256 over the bytes actually read through the handle */
    if (!sha256(image, image_size, digest)) {
        CloseHandle(self);
        free(image);
        return fail(INTEGRITY_EXIT_HASH, "BCryptHash(SHA-256)");
    }
    hex_encode(digest, 32, digest_hex);
    printf("INTEGRITY_SELF_SHA256 %s\n", digest_hex);

    if (!read_expected_digest(expected, sizeof(expected) / sizeof(expected[0]))) {
        CloseHandle(self);
        free(image);
        return fail(INTEGRITY_EXIT_DIGEST_FILE, "read Z:\\integrity.txt");
    }
    printf("INTEGRITY_EXPECTED_SHA256 %ls\n", expected);

    if (_wcsicmp(expected, L"") == 0) {
        /* an empty staged digest is never valid */
        CloseHandle(self);
        free(image);
        return fail(INTEGRITY_EXIT_DIGEST_FILE, "staged digest is empty");
    }
    {
        wchar_t computed[65];
        size_t i;

        for (i = 0; i < 64; i++)
            computed[i] = (wchar_t)(unsigned char)digest_hex[i];
        computed[64] = L'\0';
        if (_wcsicmp(expected, computed) != 0) {
            printf("INTEGRITY_HASH_MISMATCH\n");
            CloseHandle(self);
            free(image);
            return INTEGRITY_EXIT_MISMATCH;
        }
    }
    printf("INTEGRITY_HASH_OK\n");

    /* 4. real Authenticode verification of the same virtual path */
    wintrust = LoadLibraryW(L"wintrust.dll");
    verify = wintrust ? (PFN_WinVerifyTrust)(void *)GetProcAddress(wintrust, "WinVerifyTrust")
                      : NULL;
    if (!verify) {
        CloseHandle(self);
        free(image);
        return fail(INTEGRITY_EXIT_WINTRUST, "LoadLibrary/GetProcAddress WinVerifyTrust");
    }

    memset(&fi, 0, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = module_path;
    fi.hFile = NULL;
    memset(&wd, 0, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    trust_status = verify(NULL, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    verify(NULL, &action, &wd);
    printf("INTEGRITY_WINTRUST 0x%08lx\n", (unsigned long)trust_status);

    /* The fixture is unsigned, so TRUST_E_NOSIGNATURE is the correct answer.
     * What must not happen is "I could not read the file" while the bytes are
     * sitting right there: that would mean the virtual handle is unusable to
     * wintrust. */
    if (trust_status == (LONG)0x80092003 /* CRYPT_E_FILE_ERROR */ ||
        trust_status == (LONG)0x80070002 /* ERROR_FILE_NOT_FOUND */ ||
        trust_status == (LONG)0x80070003 /* ERROR_PATH_NOT_FOUND */ ||
        trust_status == (LONG)0x80070005 /* ERROR_ACCESS_DENIED */) {
        CloseHandle(self);
        free(image);
        return fail(INTEGRITY_EXIT_WINTRUST_FILE, "WinVerifyTrust could not read the file");
    }

    /* 5. catalog hash over the same open handle */
    cat_hash = (PFN_CryptCATAdminCalcHashFromFileHandle)(void *)GetProcAddress(
        wintrust, "CryptCATAdminCalcHashFromFileHandle");
    if (!cat_hash) {
        CloseHandle(self);
        free(image);
        return fail(INTEGRITY_EXIT_CAT, "GetProcAddress CryptCATAdminCalcHashFromFileHandle");
    }
    SetLastError(0);
    if (!cat_hash(self, &hash_len, NULL, 0) && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        CloseHandle(self);
        free(image);
        return fail(INTEGRITY_EXIT_CAT, "CryptCATAdminCalcHashFromFileHandle(size)");
    }
    if (hash_len == 0 || hash_len > sizeof(hash)) {
        CloseHandle(self);
        free(image);
        return fail(INTEGRITY_EXIT_CAT, "catalog hash length out of range");
    }
    memset(hash, 0, sizeof(hash));
    if (!cat_hash(self, &hash_len, hash, 0)) {
        CloseHandle(self);
        free(image);
        return fail(INTEGRITY_EXIT_CAT, "CryptCATAdminCalcHashFromFileHandle(hash)");
    }
    hex_encode(hash, hash_len, hash_hex);
    printf("INTEGRITY_CAT_HASH %s\n", hash_hex);

    CloseHandle(self);
    free(image);
    printf("INTEGRITY_OK\n");
    return INTEGRITY_EXIT_OK;
}
