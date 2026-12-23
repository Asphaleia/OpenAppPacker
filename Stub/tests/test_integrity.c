/*
 * test_integrity.c -- integrity-check compatibility of the virtual store.
 *
 * Three kinds of evidence, all produced by real Windows components running
 * against virtual files:
 *
 *   A. Handle quality. A token handle is not a kernel file object, but every
 *      question an integrity checker asks of it must have a faithful answer:
 *      GetFileType -> FILE_TYPE_DISK, FileBasicInfo/FileStandardInfo/FileIdInfo
 *      through GetFileInformationByHandleEx, GetFinalPathNameByHandleW, the
 *      legacy GetFileInformationByHandle, NtQueryObject identity, and
 *      CreateFileMapping/MapViewOfFile over the bytes.
 *
 *   B. Signed binary. A genuinely signed system binary is read into memory,
 *      staged as Z:\signed.exe, and verified twice: once from its real path
 *      and once from the virtual path. WinVerifyTrust's statuses must be
 *      identical, a trusted real status must stay trusted virtually, and
 *      CryptCATAdminCalcHashFromFileHandle must produce the same Authenticode
 *      page hash from both handles. A single flipped byte in a second virtual
 *      copy must make the signature fail: that is what proves the check reads
 *      our bytes instead of echoing a cached answer.
 *
 *   C. Self-hash payload. payload_integrity.exe runs as an in-memory image,
 *      opens its own module path, hashes itself with BCryptHash, compares the
 *      digest against Z:\integrity.txt, calls WinVerifyTrust on itself and
 *      hashes itself with CryptCATAdminCalcHashFromFileHandle. A second run
 *      with a deliberately wrong digest must fail with its mismatch exit code,
 *      proving the comparison is live.
 *
 * The virtual namespace is Z:, which is not a mounted drive here.
 */

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/vfs.h"
#include "cagent/engine.h"
#include "cagent/stub.h"
#include "cagent/close_hub.h"

#define V_QUALITY  L"Z:\\quality.bin"
#define V_SIGNED   L"Z:\\signed.exe"
#define V_TAMPERED L"Z:\\tampered.exe"
#define V_PAYLOAD  L"Z:\\payload_integrity.exe"
#define V_DIGEST   L"Z:\\integrity.txt"

/* payload_integrity.c exit codes (kept in sync with the fixture). */
#define PAYLOAD_EXIT_OK       0
#define PAYLOAD_EXIT_MISMATCH 7

#define QUALITY_SIZE 65536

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
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return NULL;
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 128 * 1024 * 1024) {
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
        free(data);
        CloseHandle(file);
        return NULL;
    }
    CloseHandle(file);
    *out_size = (size_t)size.QuadPart;
    return data;
}

static void hex_encode(const unsigned char *bytes, size_t count, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < count; i++) {
        out[i * 2] = digits[bytes[i] >> 4];
        out[i * 2 + 1] = digits[bytes[i] & 0x0F];
    }
    out[count * 2] = '\0';
}

static BOOL sha256_file_bytes(const void *data, size_t size, char out_hex[65])
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BYTE digest[32];
    NTSTATUS status;

    status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (status < 0)
        return FALSE;
    status = BCryptHash(alg, NULL, 0, (PUCHAR)data, (ULONG)size, digest, sizeof(digest));
    BCryptCloseAlgorithmProvider(alg, 0);
    if (status < 0)
        return FALSE;
    hex_encode(digest, sizeof(digest), out_hex);
    return TRUE;
}

/* ------------------------------------------------------- wintrust wrappers */

typedef LONG(WINAPI *PFN_WinVerifyTrustW)(HWND, GUID *, LPVOID);
typedef BOOL(WINAPI *PFN_CryptCATAdminCalcHashFromFileHandle)(HANDLE, DWORD *, BYTE *, DWORD);

static PFN_WinVerifyTrustW g_winverifytrust;
static BOOL g_wintrust_loaded;

static BOOL load_wintrust(void)
{
    HMODULE module;

    if (g_wintrust_loaded)
        return g_winverifytrust != NULL;
    g_wintrust_loaded = TRUE;
    module = LoadLibraryW(L"wintrust.dll");
    if (!module)
        return FALSE;
    g_winverifytrust = (PFN_WinVerifyTrustW)(void *)GetProcAddress(module, "WinVerifyTrust");
    return g_winverifytrust != NULL;
}

/* Real WinVerifyTrust, generic verify, no UI, no revocation fetches. */
static LONG verify_file(const wchar_t *path)
{
    WINTRUST_DATA data;
    WINTRUST_FILE_INFO file_info;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status;

    if (!load_wintrust()) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return (LONG)0x80004005; /* E_FAIL */
    }
    memset(&file_info, 0, sizeof(file_info));
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path;
    memset(&data, 0, sizeof(data));
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    status = g_winverifytrust(NULL, &action, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    g_winverifytrust(NULL, &action, &data);
    return status;
}

static BOOL catalog_hash_handle(HANDLE file, BYTE *hash, DWORD *hash_len)
{
    HMODULE module;
    PFN_CryptCATAdminCalcHashFromFileHandle fn;
    DWORD need = 0;

    module = LoadLibraryW(L"wintrust.dll");
    if (!module)
        return FALSE;
    fn = (PFN_CryptCATAdminCalcHashFromFileHandle)(void *)GetProcAddress(
        module, "CryptCATAdminCalcHashFromFileHandle");
    if (!fn)
        return FALSE;
    SetLastError(0);
    if (!fn(file, &need, NULL, 0) && GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return FALSE;
    if (need == 0 || need > 64)
        return FALSE;
    memset(hash, 0, 64);
    if (!fn(file, &need, hash, 0))
        return FALSE;
    *hash_len = need;
    return TRUE;
}

/* ------------------------------------------------------------ handle checks */

static void test_handle_quality(void)
{
    cag_vfs *vfs;
    unsigned char *pattern;
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE file2 = INVALID_HANDLE_VALUE;
    LARGE_INTEGER size;
    FILE_BASIC_INFO basic;
    FILE_STANDARD_INFO standard;
    FILE_ID_INFO id1, id2;
    BY_HANDLE_FILE_INFORMATION legacy;
    wchar_t path[512];
    DWORD path_len;
    HANDLE mapping;
    const unsigned char *view;
    size_t i;
    BOOL ok;

    info("--- A. handle quality on a token handle ---");

    pattern = (unsigned char *)malloc(QUALITY_SIZE);
    if (!pattern) {
        check(FALSE, "allocate quality pattern");
        return;
    }
    for (i = 0; i < QUALITY_SIZE; i++)
        pattern[i] = (unsigned char)((i * 131u + 17u) & 0xFFu);

    vfs = cag_vfs_create();
    check(vfs != NULL, "cag_vfs_create (handle quality)");
    if (!vfs) {
        free(pattern);
        return;
    }
    check(cag_vfs_add_file(vfs, V_QUALITY, pattern, QUALITY_SIZE, FILE_ATTRIBUTE_NORMAL) == CAG_OK,
          "stage Z:\\quality.bin");
    check(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "engine install");

    file = CreateFileW(V_QUALITY, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(file != INVALID_HANDLE_VALUE, "open virtual file (handle %p)", (void *)file);
    if (file == INVALID_HANDLE_VALUE)
        goto done;

    check(GetFileType(file) == FILE_TYPE_DISK, "GetFileType(token) == FILE_TYPE_DISK (got %lu)",
          (unsigned long)GetFileType(file));

    size.QuadPart = 0;
    check(GetFileSizeEx(file, &size) && size.QuadPart == QUALITY_SIZE,
          "GetFileSizeEx == %d (got %lld)", QUALITY_SIZE, (long long)size.QuadPart);

    memset(&basic, 0, sizeof(basic));
    check(GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof(basic)),
          "GetFileInformationByHandleEx(FileBasicInfo)");
    check((basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0,
          "FileBasicInfo says not a directory");

    memset(&standard, 0, sizeof(standard));
    check(GetFileInformationByHandleEx(file, FileStandardInfo, &standard, sizeof(standard)),
          "GetFileInformationByHandleEx(FileStandardInfo)");
    check(standard.EndOfFile.QuadPart == QUALITY_SIZE && !standard.Directory &&
              standard.NumberOfLinks >= 1,
          "FileStandardInfo size/dir/links (%lld, dir=%d, links=%lu)",
          (long long)standard.EndOfFile.QuadPart, (int)standard.Directory,
          (unsigned long)standard.NumberOfLinks);

    memset(&id1, 0, sizeof(id1));
    check(GetFileInformationByHandleEx(file, FileIdInfo, &id1, sizeof(id1)),
          "GetFileInformationByHandleEx(FileIdInfo)");
    ok = FALSE;
    for (i = 0; i < sizeof(id1.FileId.Identifier); i++) {
        if (id1.FileId.Identifier[i])
            ok = TRUE;
    }
    check(id1.VolumeSerialNumber != 0 && ok, "FileIdInfo has a volume serial and a file id");

    file2 = CreateFileW(V_QUALITY, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    memset(&id2, 0, sizeof(id2));
    check(file2 != INVALID_HANDLE_VALUE &&
              GetFileInformationByHandleEx(file2, FileIdInfo, &id2, sizeof(id2)) &&
              id2.VolumeSerialNumber == id1.VolumeSerialNumber &&
              memcmp(&id2.FileId, &id1.FileId, sizeof(id1.FileId)) == 0,
          "FileIdInfo is stable across opens");

    /* FileIdInfo's 64-bit volume id must agree with the 32-bit serial that
     * NtQueryVolumeInformationFile(FileFsVolumeInformation) reports. */
    {
        typedef NTSTATUS(NTAPI *T_NtQueryVolumeInformationFile)(HANDLE, PIO_STATUS_BLOCK,
                                                                PVOID, ULONG, ULONG);
        typedef struct vol_info {
            LARGE_INTEGER VolumeCreationTime;
            ULONG VolumeSerialNumber;
        } vol_info;
        T_NtQueryVolumeInformationFile query_volume =
            (T_NtQueryVolumeInformationFile)(void *)GetProcAddress(
                GetModuleHandleW(L"ntdll.dll"), "NtQueryVolumeInformationFile");
        BYTE volume_buffer[128];
        IO_STATUS_BLOCK ios;
        NTSTATUS status = (NTSTATUS)0xC0000001L;
        ULONG serial = 0;

        memset(volume_buffer, 0, sizeof(volume_buffer));
        memset(&ios, 0, sizeof(ios));
        if (query_volume)
            status = query_volume(file, &ios, volume_buffer, sizeof(volume_buffer),
                                  1 /* FileFsVolumeInformation */);
        if (status == 0) {
            vol_info *vi = (vol_info *)volume_buffer;

            serial = vi->VolumeSerialNumber;
        }
        check(status == 0 && serial != 0 && serial == (ULONG)id1.VolumeSerialNumber,
              "volume serial matches FileIdInfo (0x%08lx vs 0x%016llx)", (unsigned long)serial,
              (unsigned long long)id1.VolumeSerialNumber);
    }

    path_len = GetFinalPathNameByHandleW(file, path, 512, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    check(path_len == 18 && _wcsicmp(path, L"\\\\?\\Z:\\quality.bin") == 0,
          "GetFinalPathNameByHandleW == \\\\?\\Z:\\quality.bin (got %lu: <%ls>)",
          (unsigned long)path_len, path);

    path_len = GetFinalPathNameByHandleW(file, path, 512, FILE_NAME_NORMALIZED | VOLUME_NAME_NONE);
    check(path_len == 12 && _wcsicmp(path, L"\\quality.bin") == 0,
          "GetFinalPathNameByHandleW(VOLUME_NAME_NONE) == \\quality.bin (got <%ls>)", path);

    path_len = GetFinalPathNameByHandleW(file, path, 4, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    check(path_len == 19 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetFinalPathNameByHandleW(small buffer) reports required length %lu",
          (unsigned long)path_len);

    memset(&legacy, 0, sizeof(legacy));
    check(GetFileInformationByHandle(file, &legacy) &&
              legacy.nFileSizeHigh == 0 && legacy.nFileSizeLow == QUALITY_SIZE,
          "GetFileInformationByHandle size");
    check(legacy.nFileIndexHigh != 0 || legacy.nFileIndexLow != 0,
          "GetFileInformationByHandle file index");

    mapping = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    check(mapping != NULL, "CreateFileMapping over the token (error %lu)",
          (unsigned long)GetLastError());
    if (mapping) {
        view = (const unsigned char *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        check(view != NULL, "MapViewOfFile over the token (error %lu)",
              (unsigned long)GetLastError());
        if (view) {
            check(memcmp(view, pattern, QUALITY_SIZE) == 0, "mapped bytes match the store");
            UnmapViewOfFile(view);
        }
        CloseHandle(mapping);
    }

    /* NtQueryObject identity: the handle presents itself as a file with the
     * virtual path, not as the event token it really is. */
    {
        typedef NTSTATUS(NTAPI *T_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        T_NtQueryObject query_object = (T_NtQueryObject)(void *)GetProcAddress(
            GetModuleHandleW(L"ntdll.dll"), "NtQueryObject");

        if (query_object) {
            BYTE buffer[1024];
            ULONG returned = 0;
            UNICODE_STRING *name = (UNICODE_STRING *)buffer;

            memset(buffer, 0, sizeof(buffer));
            {
                static const wchar_t expected_name[] = L"\\??\\Z:\\quality.bin";

                check(query_object(file, 1 /* ObjectNameInformation */, buffer, sizeof(buffer),
                                   &returned) == 0 &&
                          name->Length == wcslen(expected_name) * sizeof(wchar_t) &&
                          memcmp(name->Buffer, expected_name, name->Length) == 0,
                      "NtQueryObject(ObjectNameInformation) is the virtual NT path");
            }

            memset(buffer, 0, sizeof(buffer));
            check(query_object(file, 2 /* ObjectTypeInformation */, buffer, sizeof(buffer),
                               &returned) == 0 &&
                      name->Length == 4 * sizeof(wchar_t) &&
                      memcmp(name->Buffer, L"File", 4 * sizeof(wchar_t)) == 0,
                  "NtQueryObject(ObjectTypeInformation) is File");

            memset(buffer, 0, sizeof(buffer));
            check(query_object(file, 0 /* ObjectBasicInformation */, buffer, sizeof(buffer),
                               &returned) == 0 && returned >= 96,
                  "NtQueryObject(ObjectBasicInformation) answers a 96-byte record");
        } else {
            check(FALSE, "resolve NtQueryObject");
        }
    }

done:
    if (file2 != INVALID_HANDLE_VALUE)
        CloseHandle(file2);
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);
    cag_engine_uninstall();
    cag_vfs_destroy(vfs);
    free(pattern);
}

/* --------------------------------------------------------- signed binaries */

static BOOL system32_path(wchar_t *out, size_t cch, const wchar_t *name)
{
    wchar_t windows[MAX_PATH];
    UINT n = GetWindowsDirectoryW(windows, MAX_PATH);

    if (n == 0 || n >= MAX_PATH)
        wcscpy_s(windows, MAX_PATH, L"C:\\Windows");
    return swprintf_s(out, cch, L"%s\\System32\\%s", windows, name) > 0;
}

/*
 * Pick a genuinely signed system binary. Preference goes to one whose real
 * WinVerifyTrust status is success; notepad.exe is the documented fallback so
 * the equality test still runs on a machine with no trusted sample.
 */
static const wchar_t *pick_signed_binary(wchar_t *path, size_t cch, LONG *real_status,
                                         BOOL *trusted)
{
    static const wchar_t *candidates[] = { L"msvcp140.dll", L"detoured.dll", L"hal.dll",
                                           L"mfc100.dll", L"notepad.exe" };
    static wchar_t fallback[MAX_PATH * 2];
    BOOL have_fallback = FALSE;
    size_t i;

    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        LONG status;

        if (!system32_path(path, cch, candidates[i]))
            continue;
        if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES)
            continue;
        status = verify_file(path);
        if (!have_fallback) {
            wcscpy_s(fallback, MAX_PATH * 2, path);
            have_fallback = TRUE;
        }
        info("  candidate %ls: WinVerifyTrust 0x%08lx", path, (unsigned long)status);
        if (status == 0) {
            *real_status = status;
            *trusted = TRUE;
            return path;
        }
    }
    if (have_fallback) {
        wcscpy_s(path, cch, fallback);
        *real_status = verify_file(path);
        *trusted = FALSE;
        return path;
    }
    return NULL;
}

static void test_signed_binary(void)
{
    wchar_t real_path[MAX_PATH * 2];
    LONG real_status = 0;
    LONG virtual_status;
    LONG tampered_status;
    BOOL trusted = FALSE;
    const wchar_t *chosen;
    unsigned char *real_bytes;
    unsigned char *tampered_bytes;
    size_t real_size = 0;
    cag_vfs *vfs = NULL;
    HANDLE real_file = INVALID_HANDLE_VALUE;
    HANDLE virtual_file = INVALID_HANDLE_VALUE;
    HANDLE tampered_file = INVALID_HANDLE_VALUE;
    BYTE real_hash[64], virtual_hash[64], tampered_hash[64];
    DWORD real_hash_len = 0, virtual_hash_len = 0, tampered_hash_len = 0;
    char real_hex[129], virtual_hex[129], tampered_hex[129];
    wchar_t final_path[512];
    DWORD final_len;
    LARGE_INTEGER real_size_q, virtual_size_q;

    info("--- B. signed system binary: real vs virtual ---");

    chosen = pick_signed_binary(real_path, MAX_PATH * 2, &real_status, &trusted);
    check(chosen != NULL, "found a system binary to compare");
    if (!chosen)
        return;

    info("  using %ls (real WinVerifyTrust 0x%08lx, trusted=%d)", real_path,
         (unsigned long)real_status, (int)trusted);
    check(trusted, "the chosen system binary verifies as trusted on the real path");

    real_bytes = read_whole_file(real_path, &real_size);
    check(real_bytes != NULL && real_size > 0, "read the signed binary (%llu bytes)",
          (unsigned long long)real_size);
    if (!real_bytes)
        return;

    tampered_bytes = (unsigned char *)malloc(real_size);
    if (tampered_bytes) {
        memcpy(tampered_bytes, real_bytes, real_size);
        /* A byte in the DOS stub: part of the Authenticode header hash, and it
         * cannot stop the PE from parsing. */
        tampered_bytes[0x40] ^= 0xFF;
    }

    vfs = cag_vfs_create();
    check(vfs != NULL, "cag_vfs_create (signed binary)");
    if (!vfs) {
        free(real_bytes);
        free(tampered_bytes);
        return;
    }
    check(cag_vfs_add_file(vfs, V_SIGNED, real_bytes, real_size, FILE_ATTRIBUTE_NORMAL) == CAG_OK,
          "stage Z:\\signed.exe (%llu bytes)", (unsigned long long)real_size);
    if (tampered_bytes) {
        check(cag_vfs_add_file(vfs, V_TAMPERED, tampered_bytes, real_size,
                               FILE_ATTRIBUTE_NORMAL) == CAG_OK,
              "stage Z:\\tampered.exe (one byte changed)");
    }
    check(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "engine install (signed binary)");

    /* The core assertion: the same bytes, the same trust answer. */
    virtual_status = verify_file(V_SIGNED);
    info("  WinVerifyTrust(real)    = 0x%08lx", (unsigned long)real_status);
    info("  WinVerifyTrust(virtual) = 0x%08lx", (unsigned long)virtual_status);
    check(virtual_status == real_status,
          "WinVerifyTrust(Z:\\signed.exe) equals WinVerifyTrust(real)");
    if (trusted)
        check(virtual_status == 0, "the trusted real signature is trusted virtually too");

    real_file = CreateFileW(real_path, GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    virtual_file = CreateFileW(V_SIGNED, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    check(real_file != INVALID_HANDLE_VALUE && virtual_file != INVALID_HANDLE_VALUE,
          "open real and virtual copies of the signed binary");
    if (real_file == INVALID_HANDLE_VALUE || virtual_file == INVALID_HANDLE_VALUE)
        goto done;

    check(GetFileType(virtual_file) == FILE_TYPE_DISK,
          "signed virtual handle GetFileType == FILE_TYPE_DISK");

    real_size_q.QuadPart = 0;
    virtual_size_q.QuadPart = 0;
    check(GetFileSizeEx(real_file, &real_size_q) && GetFileSizeEx(virtual_file, &virtual_size_q) &&
              real_size_q.QuadPart == virtual_size_q.QuadPart,
          "real and virtual file sizes match (%lld)", (long long)real_size_q.QuadPart);

    final_len = GetFinalPathNameByHandleW(virtual_file, final_path, 512,
                                          FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    check(final_len == 17 && _wcsicmp(final_path, L"\\\\?\\Z:\\signed.exe") == 0,
          "GetFinalPathNameByHandleW(signed) == \\\\?\\Z:\\signed.exe (got <%ls>)", final_path);

    check(catalog_hash_handle(real_file, real_hash, &real_hash_len),
          "CryptCATAdminCalcHashFromFileHandle on the real handle");
    check(catalog_hash_handle(virtual_file, virtual_hash, &virtual_hash_len),
          "CryptCATAdminCalcHashFromFileHandle on the virtual handle");
    if (real_hash_len && virtual_hash_len) {
        hex_encode(real_hash, real_hash_len, real_hex);
        hex_encode(virtual_hash, virtual_hash_len, virtual_hex);
        info("  catalog hash real    = %s", real_hex);
        info("  catalog hash virtual = %s", virtual_hex);
        check(real_hash_len == virtual_hash_len &&
                  memcmp(real_hash, virtual_hash, real_hash_len) == 0,
              "catalog page hash real == virtual");
    }

    if (tampered_bytes) {
        tampered_file = CreateFileW(V_TAMPERED, GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        tampered_status = verify_file(V_TAMPERED);
        info("  WinVerifyTrust(tampered) = 0x%08lx", (unsigned long)tampered_status);
        check(tampered_status != real_status,
              "a single flipped byte breaks the virtual signature (0x%08lx != 0x%08lx)",
              (unsigned long)tampered_status, (unsigned long)real_status);

        if (tampered_file != INVALID_HANDLE_VALUE &&
            catalog_hash_handle(tampered_file, tampered_hash, &tampered_hash_len) &&
            real_hash_len == tampered_hash_len) {
            hex_encode(tampered_hash, tampered_hash_len, tampered_hex);
            info("  catalog hash tampered = %s", tampered_hex);
            check(memcmp(tampered_hash, real_hash, real_hash_len) != 0,
                  "catalog page hash changes when the bytes change");
        } else {
            check(FALSE, "catalog hash of the tampered copy");
        }
    }

done:
    if (tampered_file != INVALID_HANDLE_VALUE)
        CloseHandle(tampered_file);
    if (virtual_file != INVALID_HANDLE_VALUE)
        CloseHandle(virtual_file);
    if (real_file != INVALID_HANDLE_VALUE)
        CloseHandle(real_file);
    cag_engine_uninstall();
    cag_vfs_destroy(vfs);
    free(real_bytes);
    free(tampered_bytes);
}

/* ------------------------------------------------- self-hash payload (stub) */

static void stage_digest(cag_vfs *vfs, const char *hex)
{
    char text[80];

    snprintf(text, sizeof(text), "%s\r\n", hex);
    check(cag_vfs_add_file(vfs, V_DIGEST, text, strlen(text), FILE_ATTRIBUTE_NORMAL) == CAG_OK,
          "stage Z:\\integrity.txt = %s", hex);
}

static int run_self_hash_payload(const unsigned char *exe, size_t exe_size, const char *digest_hex,
                                 const char *label)
{
    cag_vfs *vfs;
    int exit_code = 0x7FFFFFFF;
    cag_stub_opts opts;
    cag_result rc;

    vfs = cag_vfs_create();
    check(vfs != NULL, "%s: cag_vfs_create", label);
    if (!vfs)
        return -1;
    check(cag_vfs_add_file(vfs, V_PAYLOAD, exe, exe_size, FILE_ATTRIBUTE_NORMAL) == CAG_OK,
          "%s: stage Z:\\payload_integrity.exe", label);
    stage_digest(vfs, digest_hex);

    memset(&opts, 0, sizeof(opts));
    opts.vfs = vfs;
    opts.exe_image = exe;
    opts.exe_size = exe_size;
    opts.exe_virtual_path = V_PAYLOAD;
    opts.exit_code = &exit_code;

    info("--- %s: cag_stub_run(Z:\\payload_integrity.exe) ---", label);
    rc = cag_stub_run(&opts);
    check(rc == CAG_OK, "%s: cag_stub_run returned CAG_OK (got %d)", label, (int)rc);
    check(cag_engine_vfs() == NULL, "%s: file engine uninstalled", label);
    check(!cag_close_hub_installed(), "%s: shared NtClose detour removed", label);
    check(GetFileAttributesW(V_PAYLOAD) == INVALID_FILE_ATTRIBUTES,
          "%s: virtual namespace gone after the run", label);

    cag_vfs_destroy(vfs);
    return exit_code;
}

static void test_self_hash_payload(void)
{
    wchar_t bin_dir[MAX_PATH];
    wchar_t fixture[MAX_PATH];
    unsigned char *exe;
    size_t exe_size = 0;
    char digest_hex[65];
    char wrong_hex[65];
    int exit_code;

    info("--- C. self-hash payload through the stub ---");

    exe_dir(bin_dir, MAX_PATH);
    check(join_path(fixture, MAX_PATH, bin_dir, L"payload_integrity.exe"),
          "locate payload_integrity.exe");
    exe = read_whole_file(fixture, &exe_size);
    check(exe != NULL && exe_size > 0, "read payload_integrity.exe (%llu bytes)",
          (unsigned long long)exe_size);
    if (!exe)
        return;

    check(sha256_file_bytes(exe, exe_size, digest_hex), "SHA-256 of the fixture bytes");
    info("  fixture SHA-256 = %s", digest_hex);

    exit_code = run_self_hash_payload(exe, exe_size, digest_hex, "self-hash");
    check(exit_code == PAYLOAD_EXIT_OK,
          "self-hash payload exits %d (got %d)", PAYLOAD_EXIT_OK, exit_code);

    /* Negative control: a wrong staged digest must fail the payload. */
    memset(wrong_hex, '0', 64);
    wrong_hex[64] = '\0';
    if (strcmp(wrong_hex, digest_hex) == 0)
        wrong_hex[0] = '1';
    exit_code = run_self_hash_payload(exe, exe_size, wrong_hex, "digest mismatch");
    check(exit_code == PAYLOAD_EXIT_MISMATCH,
          "wrong staged digest exits %d (got %d)", PAYLOAD_EXIT_MISMATCH, exit_code);

    free(exe);
}

/* -------------------------------------------------------------------- main */

int main(void)
{
    printf("CAgent integrity compatibility test\n");
    fflush(stdout);
    SetUnhandledExceptionFilter(crash_filter);

    test_handle_quality();
    test_signed_binary();
    test_self_hash_payload();

    if (g_failures == 0) {
        printf("\nALL PASS\n");
        return 0;
    }
    printf("\nFAILED: %d check(s)\n", g_failures);
    return 1;
}
