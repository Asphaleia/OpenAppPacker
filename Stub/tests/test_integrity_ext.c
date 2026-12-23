/*
 * test_integrity_ext.c -- a virtual process must survive the file/mapping/
 * section//signature questions a real integrity checker asks about it, under
 * all three ways a payload can run:
 *
 *   default      header flags 0           payload inline in the started process
 *   bit 4 (0x10) run-as-virtual-exe       payload in a separate child process
 *   bit 5 (0x20) share-environment        payload inline, and a child it spawns
 *                                         runs from a handed-over store snapshot
 *
 * The fixture (payload_integrity_ext.exe) validates its own image and an
 * embedded data file from inside the virtual process and prints what each API
 * really returned: file type, size, volume serial and file index (two opens),
 * SHA-256 of the bytes ReadFile returned, SHA-256 of the mapped view,
 * NtQuerySection sizes for a whole section and for one created with a smaller
 * explicit MaximumSize, the SEC_IMAGE section's size and ImageFileSize,
 * WinVerifyTrust's status and the catalog page hash.
 *
 * The test does not hard-code expected values: before it runs any packed exe it
 * writes the same bytes to real files and asks the real Windows components the
 * same questions, then requires the virtual answers to match. That is the only
 * definition of "consistent" that does not just re-implement the stub's own
 * assumptions: the virtual file path, the mapped view, the section and the
 * signature answer must agree with each other AND with the file on disk.
 *
 * The signature half is deliberately not faked: the fixture is unsigned, so
 * WinVerifyTrust must answer exactly what it answers for the real unsigned
 * copy (TRUST_E_NOSIGNATURE), and the source gate that no product source
 * references WinVerifyTrust/CryptCATAdmin is re-run here.
 */

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include "child_bounded.h"
#include <bcrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/container_read.h"

#define VPATH_EXE  L"Z:\\payload_integrity_ext.exe"
#define VPATH_DATA L"Z:\\integrity_data.bin"
#define DATA_SIZE  70000u
#define PARTIAL    4096u

#define EXIT_OK 0

static int g_checks;
static int g_fail;

/* ------------------------------------------------------------- reporting */

static void check(BOOL ok, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    if (ok) {
        fputs("PASS: ", stdout);
    } else {
        g_fail++;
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

/* ---------------------------------------------------------- small helpers */

typedef struct bytes {
    BYTE *data;
    size_t size;
} bytes;

static void bytes_free(bytes *b)
{
    free(b->data);
    b->data = NULL;
    b->size = 0;
}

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

static BOOL read_file_bytes(const wchar_t *path, bytes *out)
{
    HANDLE file;
    LARGE_INTEGER size;
    DWORD got = 0;

    out->data = NULL;
    out->size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 128 * 1024 * 1024) {
        CloseHandle(file);
        return FALSE;
    }
    out->data = (BYTE *)malloc((size_t)size.QuadPart);
    if (!out->data) {
        CloseHandle(file);
        return FALSE;
    }
    if (!ReadFile(file, out->data, (DWORD)size.QuadPart, &got, NULL) ||
        got != (DWORD)size.QuadPart) {
        bytes_free(out);
        CloseHandle(file);
        return FALSE;
    }
    out->size = (size_t)size.QuadPart;
    CloseHandle(file);
    return TRUE;
}

static BOOL write_file_bytes(const wchar_t *path, const void *data, DWORD size)
{
    HANDLE out;
    DWORD written = 0;
    BOOL ok;

    out = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = WriteFile(out, data, size, &written, NULL) && written == size;
    CloseHandle(out);
    return ok;
}

static BOOL sha256_hex(const void *data, size_t size, char out[65])
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BYTE digest[32];
    NTSTATUS status;
    int i;

    status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (status < 0)
        return FALSE;
    status = BCryptHash(alg, NULL, 0, (PUCHAR)data, (ULONG)size, digest, sizeof(digest));
    BCryptCloseAlgorithmProvider(alg, 0);
    if (status < 0)
        return FALSE;
    for (i = 0; i < 32; i++)
        sprintf_s(out + i * 2, (size_t)(65 - i * 2), "%02x", digest[i]);
    return TRUE;
}

static unsigned long long round_up_page(unsigned long long v)
{
    return (v + 0xFFFull) & ~0xFFFull;
}

static void make_data(BYTE *p, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        p[i] = (BYTE)(((i * 37u) ^ (i >> 7) * 101u) + 11u);
}

/* ------------------------------------------------------ Win32 / real answers */

typedef NTSTATUS(NTAPI *PFN_NtCreateSection)(PHANDLE, ACCESS_MASK, PVOID, PLARGE_INTEGER,
                                             ULONG, ULONG, HANDLE);
typedef NTSTATUS(NTAPI *PFN_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef LONG(WINAPI *PFN_WinVerifyTrust)(HWND, GUID *, LPVOID);
typedef BOOL(WINAPI *PFN_CryptCATAdminCalcHashFromFileHandle)(HANDLE, DWORD *, BYTE *, DWORD);

typedef struct sec_basic {
    PVOID BaseAddress;
    ULONG Attributes;
    LARGE_INTEGER Size;
} sec_basic;

typedef struct sec_image {
    PVOID TransferAddress;
    ULONG ZeroBits;
    SIZE_T MaximumStackSize;
    SIZE_T CommittedStackSize;
    ULONG SubSystemType;
    USHORT SubSystemMinorVersion;
    USHORT SubSystemMajorVersion;
    ULONG GpValue;
    USHORT ImageCharacteristics;
    USHORT DllCharacteristics;
    USHORT Machine;
    BOOLEAN ImageContainsCode;
    UCHAR ImageFlags;
    ULONG LoaderFlags;
    ULONG ImageFileSize;
    ULONG CheckSum;
} sec_image;

#ifndef SEC_IMAGE
#define SEC_IMAGE 0x01000000
#endif
#ifndef SECTION_ALL_ACCESS
#define SECTION_ALL_ACCESS 0x000F001FL
#endif

static PFN_NtCreateSection g_nt_create;
static PFN_NtQuerySection g_nt_query;

static BOOL load_ntapi(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    if (!ntdll)
        return FALSE;
    g_nt_create = (PFN_NtCreateSection)(void *)GetProcAddress(ntdll, "NtCreateSection");
    g_nt_query = (PFN_NtQuerySection)(void *)GetProcAddress(ntdll, "NtQuerySection");
    return g_nt_create != NULL && g_nt_query != NULL;
}

static LONG verify_file(const wchar_t *path, DWORD *gle)
{
    HMODULE module;
    PFN_WinVerifyTrust fn;
    WINTRUST_DATA data;
    WINTRUST_FILE_INFO file_info;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status;

    if (gle)
        *gle = 0;
    module = LoadLibraryW(L"wintrust.dll");
    if (!module)
        return (LONG)0x80004005;
    fn = (PFN_WinVerifyTrust)(void *)GetProcAddress(module, "WinVerifyTrust");
    if (!fn)
        return (LONG)0x80004005;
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
    SetLastError(0);
    status = fn(NULL, &action, &data);
    if (gle)
        *gle = GetLastError();
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    fn(NULL, &action, &data);
    return status;
}

static BOOL catalog_hash(HANDLE file, BYTE *hash, DWORD *hash_len)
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

/* What real Windows says about a real file of the same bytes. */
typedef struct real_facts {
    LONG verify;
    DWORD verify_gle;
    NTSTATUS image_status;
    ULONGLONG image_size;
    ULONG image_attrs;
    ULONG image_filesize;
    NTSTATUS data_status;
    ULONGLONG data_size;
    ULONG data_attrs;
    NTSTATUS partial_status;
    ULONGLONG partial_size;
    NTSTATUS big_status;
    ULONGLONG map_region;
    ULONGLONG partial_region;
    DWORD cat_len;
    char cat_hex[129];
    char sha[65];
    char prefix_sha[65];
} real_facts;

static void probe_real_facts(const wchar_t *path, const bytes *known, real_facts *f)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE mapping = NULL;
    HANDLE section = NULL;
    sec_basic basic;
    sec_image image;
    SIZE_T returned = 0;
    LARGE_INTEGER max_size;
    NTSTATUS status;
    const BYTE *view;
    MEMORY_BASIC_INFORMATION mbi;
    BYTE hash[64];
    DWORD hash_len = 0;

    memset(f, 0, sizeof(*f));
    f->image_status = (NTSTATUS)0xDEADBEEF;
    f->data_status = (NTSTATUS)0xDEADBEEF;
    f->partial_status = (NTSTATUS)0xDEADBEEF;
    f->big_status = (NTSTATUS)0xDEADBEEF;
    f->verify = verify_file(path, &f->verify_gle);

    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return;

    if (catalog_hash(file, hash, &hash_len)) {
        f->cat_len = hash_len;
        hex_encode(hash, hash_len, f->cat_hex);
    }

    mapping = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (mapping) {
        view = (const BYTE *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        if (view) {
            if (VirtualQuery(view, &mbi, sizeof(mbi)))
                f->map_region = (ULONGLONG)mbi.RegionSize;
            UnmapViewOfFile(view);
        }
        CloseHandle(mapping);
    }

    /* whole section, MaximumSize = 0 */
    status = g_nt_create(&section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_COMMIT,
                         file);
    f->data_status = status;
    if (status == 0) {
        memset(&basic, 0, sizeof(basic));
        if (g_nt_query(section, 0, &basic, sizeof(basic), &returned) == 0) {
            f->data_size = (ULONGLONG)basic.Size.QuadPart;
            f->data_attrs = basic.Attributes;
        }
        CloseHandle(section);
    }

    /* section with an explicit smaller MaximumSize */
    max_size.QuadPart = (LONGLONG)PARTIAL;
    status = g_nt_create(&section, SECTION_ALL_ACCESS, NULL, &max_size, PAGE_READONLY,
                         SEC_COMMIT, file);
    f->partial_status = status;
    if (status == 0) {
        memset(&basic, 0, sizeof(basic));
        if (g_nt_query(section, 0, &basic, sizeof(basic), &returned) == 0)
            f->partial_size = (ULONGLONG)basic.Size.QuadPart;
        view = (const BYTE *)MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
        if (view) {
            if (VirtualQuery(view, &mbi, sizeof(mbi)))
                f->partial_region = (ULONGLONG)mbi.RegionSize;
            UnmapViewOfFile(view);
        }
        CloseHandle(section);
    }
    /* diagnostics: what a mid-file MaximumSize reports, and one above the
     * file's size (the kernel refuses that one) */
    {
        static const unsigned long long probes[] = { 65536ull };
        size_t pi;

        for (pi = 0; pi < sizeof(probes) / sizeof(probes[0]); pi++) {
            LARGE_INTEGER probe_size;
            HANDLE probe_section = NULL;

            probe_size.QuadPart = (LONGLONG)probes[pi];
            status = g_nt_create(&probe_section, SECTION_ALL_ACCESS, NULL, &probe_size,
                                 PAGE_READONLY, SEC_COMMIT, file);
            if (status == 0) {
                sec_basic pb;

                memset(&pb, 0, sizeof(pb));
                if (g_nt_query(probe_section, 0, &pb, sizeof(pb), &returned) == 0)
                    info("  probe MaximumSize=%llu -> Size=%lld attrs=0x%08lx",
                         probes[pi], (long long)pb.Size.QuadPart, pb.Attributes);
                CloseHandle(probe_section);
            } else {
                info("  probe MaximumSize=%llu -> status 0x%08lx", probes[pi],
                     (unsigned long)status);
            }
        }

        {
            LARGE_INTEGER over;
            HANDLE over_section = NULL;

            over.QuadPart = (LONGLONG)known->size + 0x2000;
            f->big_status = g_nt_create(&over_section, SECTION_ALL_ACCESS, NULL, &over,
                                        PAGE_READONLY, SEC_COMMIT, file);
            if (over_section)
                CloseHandle(over_section);
            info("  probe MaximumSize=%llu (above the file) -> status 0x%08lx",
                 (unsigned long long)over.QuadPart, (unsigned long)f->big_status);
        }
    }

    /* SEC_IMAGE: succeeds for a PE, refused for anything else */
    section = NULL;
    status = g_nt_create(&section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE,
                         file);
    f->image_status = status;
    if (status == 0) {
        memset(&basic, 0, sizeof(basic));
        if (g_nt_query(section, 0, &basic, sizeof(basic), &returned) == 0) {
            f->image_size = (ULONGLONG)basic.Size.QuadPart;
            f->image_attrs = basic.Attributes;
        }
        memset(&image, 0, sizeof(image));
        if (g_nt_query(section, 1, &image, sizeof(image), &returned) == 0)
            f->image_filesize = image.ImageFileSize;
        CloseHandle(section);
    } else if (section) {
        CloseHandle(section);
    }

    /* the test already knows the bytes; hash them for the comparisons */
    if (known && known->data) {
        sha256_hex(known->data, known->size, f->sha);
        if (known->size >= PARTIAL)
            sha256_hex(known->data, PARTIAL, f->prefix_sha);
    }

    CloseHandle(file);
}

/* ---------------------------------------------------------- container pack */

typedef struct p_entry {
    uint32_t kind;
    const wchar_t *path;
    const void *data;
    size_t size;
} p_entry;

static void put_u32(BYTE **pp, uint32_t v)
{
    memcpy(*pp, &v, sizeof(v));
    *pp += sizeof(v);
}

static void put_u64(BYTE **pp, uint64_t v)
{
    memcpy(*pp, &v, sizeof(v));
    *pp += sizeof(v);
}

static size_t align8_size(size_t v)
{
    return (v + 7u) & ~(size_t)7u;
}

static BOOL pack_image(const wchar_t *out_path, const wchar_t *stub_path,
                       const p_entry *entries, size_t count, uint32_t flags)
{
    bytes stub;
    uint32_t version = flags ? CAG_CONTAINER_VERSION : CAG_CONTAINER_VERSION_LEGACY;
    size_t meta;
    size_t cursor;
    size_t total;
    BYTE *buf = NULL;
    BYTE *p;
    size_t i;
    BOOL ok = FALSE;

    if (!read_file_bytes(stub_path, &stub))
        return FALSE;

    meta = CAG_CONTAINER_HEADER_SIZE;
    for (i = 0; i < count; i++) {
        meta += 8u + (wcslen(entries[i].path) + 1u) * sizeof(wchar_t) + 16u;
        if (version >= CAG_CONTAINER_VERSION)
            meta += 16u;
    }

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++)
        cursor = align8_size(cursor + entries[i].size);
    total = cursor - stub.size + CAG_CONTAINER_END_SIZE;

    buf = (BYTE *)calloc(1, stub.size + total);
    if (!buf)
        goto done;
    memcpy(buf, stub.data, stub.size);

    p = buf + stub.size;
    put_u32(&p, CAG_CONTAINER_MAGIC);
    put_u32(&p, version);
    put_u32(&p, (uint32_t)count);
    put_u32(&p, 0u); /* no registry values */
    put_u32(&p, 0u); /* payload index: entries[0] is the EXE */
    put_u32(&p, flags);

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++) {
        size_t path_bytes = (wcslen(entries[i].path) + 1u) * sizeof(wchar_t);

        put_u32(&p, entries[i].kind);
        put_u32(&p, (uint32_t)path_bytes);
        memcpy(p, entries[i].path, path_bytes);
        p += path_bytes;
        put_u64(&p, (uint64_t)entries[i].size);
        put_u64(&p, (uint64_t)cursor);
        if (version >= CAG_CONTAINER_VERSION) {
            put_u32(&p, 0u); /* not compressed */
            put_u32(&p, 0u); /* reserved */
            put_u64(&p, (uint64_t)entries[i].size);
        }
        cursor = align8_size(cursor + entries[i].size);
    }

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++) {
        memcpy(buf + cursor, entries[i].data, entries[i].size);
        cursor = align8_size(cursor + entries[i].size);
    }

    p = buf + stub.size + total - CAG_CONTAINER_END_SIZE;
    put_u32(&p, CAG_CONTAINER_END_MAGIC);
    put_u64(&p, (uint64_t)total);

    {
        cag_container *check = NULL;

        if (cag_container_open(buf, stub.size + total, &check) == CAG_OK) {
            ok = cag_container_entry_count(check) == count;
            cag_container_close(check);
        }
    }
    if (ok)
        ok = write_file_bytes(out_path, buf, (DWORD)(stub.size + total));

done:
    free(buf);
    bytes_free(&stub);
    return ok;
}

/* --------------------------------------------------------------- processes */

static BOOL append_output(char **buf, size_t *len, size_t *cap, const char *data, size_t n)
{
    if (*len + n + 1 > *cap) {
        size_t new_cap = *cap ? *cap : 8192;
        char *grown;

        while (new_cap < *len + n + 1)
            new_cap *= 2;
        grown = (char *)realloc(*buf, new_cap);
        if (!grown)
            return FALSE;
        *buf = grown;
        *cap = new_cap;
    }
    memcpy(*buf + *len, data, n);
    *len += n;
    (*buf)[*len] = '\0';
    return TRUE;
}

static BOOL run_child(const wchar_t *text, const wchar_t *cwd, char **out_text,
                      DWORD *exit_code, DWORD *pid_out)
{
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE read_end = NULL;
    HANDLE write_end = NULL;
    HANDLE nul;
    wchar_t *mutable_cmd;
    char *buffer = NULL;
    size_t len = 0;
    size_t cap = 0;
    cag_child_bounds bounds;

    *out_text = NULL;
    *exit_code = (DWORD)-1;
    if (pid_out)
        *pid_out = 0;

    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&read_end, &write_end, &sa, 0))
        return FALSE;
    if (!SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        return FALSE;
    }

    nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                      OPEN_EXISTING, 0, NULL);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul;
    si.hStdOutput = write_end;
    si.hStdError = write_end;
    memset(&pi, 0, sizeof(pi));

    mutable_cmd = (wchar_t *)malloc((wcslen(text) + 1) * sizeof(wchar_t));
    if (!mutable_cmd) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        if (nul != INVALID_HANDLE_VALUE)
            CloseHandle(nul);
        return FALSE;
    }
    wcscpy(mutable_cmd, text);

    if (!CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, cwd,
                        &si, &pi)) {
        info("  CreateProcess failed (%lu): %ls", (unsigned long)GetLastError(), text);
        free(mutable_cmd);
        CloseHandle(read_end);
        CloseHandle(write_end);
        if (nul != INVALID_HANDLE_VALUE)
            CloseHandle(nul);
        return FALSE;
    }
    free(mutable_cmd);
    CloseHandle(write_end);
    CloseHandle(pi.hThread);
    if (nul != INVALID_HANDLE_VALUE)
        CloseHandle(nul);

    cag_child_bounds_begin(&bounds, pi.hProcess, 120000);

    /* Blocking ReadFile preserves the tail; the watchdog kills the child at
     * the deadline, closing the pipe and making this read return. */
    for (;;) {
        char chunk[4096];
        DWORD got = 0;

        if (!ReadFile(read_end, chunk, sizeof(chunk), &got, NULL) || got == 0)
            break;
        if (!append_output(&buffer, &len, &cap, chunk, got))
            break;
    }
    CloseHandle(read_end);

    if (!cag_child_bounds_end(&bounds, 120000))
        info("  child did not finish inside 120 s: %ls", text);
    GetExitCodeProcess(pi.hProcess, exit_code);
    if (pid_out)
        *pid_out = pi.dwProcessId;
    CloseHandle(pi.hProcess);

    *out_text = buffer ? buffer : _strdup("");
    return TRUE;
}

/* ------------------------------------------------------------ output parse */

typedef struct iext_block {
    char role[16];
    unsigned long pid;
    char path[512];
    int open_ok;
    unsigned long open_err;
    unsigned long type;
    long long size;
    unsigned long attr;
    unsigned long vol;
    unsigned long long idx;
    unsigned long long fsize;
    unsigned long long fid;
    unsigned long long vser;
    unsigned long long idx2;
    unsigned long vol2;
    long long size2;
    char shafile[65];
    char shamap[65];
    char prefixhash[65];
    int mapok;
    unsigned long long mapregion;
    unsigned long long mapbytes;
    int agree;
    int datasec;
    unsigned long datasec_err;
    unsigned long long secsize;
    unsigned long secattr;
    int sizeagree;
    int partialsec;
    unsigned long partialsec_err;
    unsigned long long partialsize;
    char partialhash[65];
    unsigned long long partialregion;
    int bigsec;
    unsigned long bigstatus;
    int pe;
    unsigned long long peimage;
    int imgsec;
    unsigned long imgstatus;
    unsigned long long imgsize;
    unsigned long imgattr;
    unsigned long imgfilesize;
    unsigned long verify;
    unsigned long verifygle;
    unsigned long catlen;
    char cat[129];
    int done;
} iext_block;

#define MAX_BLOCKS 8

static iext_block g_blocks[MAX_BLOCKS];
static int g_block_count;

static void block_reset(iext_block *b, const char *role)
{
    memset(b, 0, sizeof(*b));
    strncpy_s(b->role, sizeof(b->role), role, _TRUNCATE);
}

static void block_set(iext_block *b, const char *key, const char *value)
{
    if (strcmp(key, "PID") == 0)
        b->pid = strtoul(value, NULL, 10);
    else if (strcmp(key, "PATH") == 0)
        strncpy_s(b->path, sizeof(b->path), value, _TRUNCATE);
    else if (strcmp(key, "OPEN") == 0)
        b->open_ok = atoi(value);
    else if (strcmp(key, "OPENERR") == 0)
        b->open_err = strtoul(value, NULL, 10);
    else if (strcmp(key, "TYPE") == 0)
        b->type = strtoul(value, NULL, 10);
    else if (strcmp(key, "SIZE") == 0)
        b->size = _strtoi64(value, NULL, 10);
    else if (strcmp(key, "ATTR") == 0)
        b->attr = strtoul(value, NULL, 0);
    else if (strcmp(key, "VOL") == 0)
        b->vol = strtoul(value, NULL, 0);
    else if (strcmp(key, "IDX") == 0)
        b->idx = _strtoui64(value, NULL, 0);
    else if (strcmp(key, "FSIZE") == 0)
        b->fsize = _strtoui64(value, NULL, 0);
    else if (strcmp(key, "FID") == 0)
        b->fid = _strtoui64(value, NULL, 0);
    else if (strcmp(key, "VSER") == 0)
        b->vser = _strtoui64(value, NULL, 0);
    else if (strcmp(key, "IDX2") == 0)
        b->idx2 = _strtoui64(value, NULL, 0);
    else if (strcmp(key, "VOL2") == 0)
        b->vol2 = strtoul(value, NULL, 0);
    else if (strcmp(key, "SIZE2") == 0)
        b->size2 = _strtoi64(value, NULL, 10);
    else if (strcmp(key, "SHAFILE") == 0)
        strncpy_s(b->shafile, sizeof(b->shafile), value, _TRUNCATE);
    else if (strcmp(key, "SHAMAP") == 0)
        strncpy_s(b->shamap, sizeof(b->shamap), value, _TRUNCATE);
    else if (strcmp(key, "PREFIXHASH") == 0)
        strncpy_s(b->prefixhash, sizeof(b->prefixhash), value, _TRUNCATE);
    else if (strcmp(key, "MAPOK") == 0)
        b->mapok = atoi(value);
    else if (strcmp(key, "MAPREGION") == 0)
        b->mapregion = _strtoui64(value, NULL, 10);
    else if (strcmp(key, "MAPBYTES") == 0)
        b->mapbytes = _strtoui64(value, NULL, 10);
    else if (strcmp(key, "AGREE") == 0)
        b->agree = atoi(value);
    else if (strcmp(key, "DATASEC") == 0)
        b->datasec = atoi(value);
    else if (strcmp(key, "DATASECERR") == 0)
        b->datasec_err = strtoul(value, NULL, 0);
    else if (strcmp(key, "SECSIZE") == 0)
        b->secsize = _strtoui64(value, NULL, 10);
    else if (strcmp(key, "SECATTR") == 0)
        b->secattr = strtoul(value, NULL, 0);
    else if (strcmp(key, "SIZEAGREE") == 0)
        b->sizeagree = atoi(value);
    else if (strcmp(key, "PARTIALSEC") == 0)
        b->partialsec = atoi(value);
    else if (strcmp(key, "PARTIALSECERR") == 0)
        b->partialsec_err = strtoul(value, NULL, 0);
    else if (strcmp(key, "PARTIALSIZE") == 0)
        b->partialsize = _strtoui64(value, NULL, 10);
    else if (strcmp(key, "PARTIALHASH") == 0)
        strncpy_s(b->partialhash, sizeof(b->partialhash), value, _TRUNCATE);
    else if (strcmp(key, "PARTIALREGION") == 0)
        b->partialregion = _strtoui64(value, NULL, 10);
    else if (strcmp(key, "BIGSEC") == 0)
        b->bigsec = atoi(value);
    else if (strcmp(key, "BIGSTATUS") == 0)
        b->bigstatus = strtoul(value, NULL, 0);
    else if (strcmp(key, "PE") == 0)
        b->pe = atoi(value);
    else if (strcmp(key, "PESIZEOFIMAGE") == 0)
        b->peimage = _strtoui64(value, NULL, 10);
    else if (strcmp(key, "IMGSEC") == 0)
        b->imgsec = atoi(value);
    else if (strcmp(key, "IMGSTATUS") == 0)
        b->imgstatus = strtoul(value, NULL, 0);
    else if (strcmp(key, "IMGSIZE") == 0)
        b->imgsize = _strtoui64(value, NULL, 10);
    else if (strcmp(key, "IMGATTR") == 0)
        b->imgattr = strtoul(value, NULL, 0);
    else if (strcmp(key, "IMGFILESIZE") == 0)
        b->imgfilesize = strtoul(value, NULL, 10);
    else if (strcmp(key, "VERIFY") == 0)
        b->verify = strtoul(value, NULL, 0);
    else if (strcmp(key, "GLE") == 0)
        b->verifygle = strtoul(value, NULL, 10);
    else if (strcmp(key, "CATLEN") == 0)
        b->catlen = strtoul(value, NULL, 10);
    else if (strcmp(key, "CAT") == 0)
        strncpy_s(b->cat, sizeof(b->cat), value, _TRUNCATE);
}

/* Splits the fixture's stdout into blocks. Returns the number of blocks. */
static int parse_blocks(const char *out)
{
    const char *line = out ? out : "";
    iext_block *current = NULL;

    g_block_count = 0;
    memset(g_blocks, 0, sizeof(g_blocks));

    while (*line) {
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        char text[1024];
        size_t copy = len < sizeof(text) - 1 ? len : sizeof(text) - 1;
        size_t n;

        memcpy(text, line, copy);
        text[copy] = '\0';
        while (copy && (text[copy - 1] == '\r'))
            text[--copy] = '\0';

        if (strncmp(text, "IEXT_BEGIN", 10) == 0) {
            char *role = text + 10;

            while (*role == ' ')
                role++;
            if (g_block_count < MAX_BLOCKS) {
                current = &g_blocks[g_block_count++];
                block_reset(current, role);
            } else {
                current = NULL;
            }
        } else if (strncmp(text, "IEXT_END", 8) == 0) {
            if (current)
                current->done = 1;
            current = NULL;
        } else if (current && strncmp(text, "IEXT ", 5) == 0) {
            char *body = text + 5;
            char *save = NULL;
            char *token;

            for (token = strtok_s(body, " \t", &save); token;
                 token = strtok_s(NULL, " \t", &save)) {
                char *eq = strchr(token, '=');

                if (!eq)
                    continue;
                *eq = '\0';
                block_set(current, token, eq + 1);
            }
        }

        n = len;
        line += n;
        if (*line == '\n')
            line++;
    }
    return g_block_count;
}

static iext_block *block_at(const char *role, int occurrence)
{
    int i;

    for (i = 0; i < g_block_count; i++) {
        if (strcmp(g_blocks[i].role, role) == 0) {
            if (occurrence == 0)
                return &g_blocks[i];
            occurrence--;
        }
    }
    return NULL;
}

static int block_count_role(const char *role)
{
    int i, n = 0;

    for (i = 0; i < g_block_count; i++)
        if (strcmp(g_blocks[i].role, role) == 0)
            n++;
    return n;
}

/* ------------------------------------------------------------- checking */

static void check_block(const char *prefix, const iext_block *b, const wchar_t *expect_path,
                        unsigned long long expect_size, const char *expect_sha,
                        const char *expect_prefix_sha, unsigned long long stub_size,
                        BOOL is_image, const real_facts *rf)
{
    char label[256];
    char path_utf8[512];
    unsigned long long want_sec = round_up_page(expect_size);

    WideCharToMultiByte(CP_ACP, 0, expect_path, -1, path_utf8, sizeof(path_utf8), NULL, NULL);

    sprintf_s(label, sizeof(label), "%s: the block was printed", prefix);
    check(b != NULL, "%s", label);
    if (!b)
        return;

    sprintf_s(label, sizeof(label), "%s: PATH is %s", prefix, path_utf8);
    check(strcmp(b->path, path_utf8) == 0, "%s (got <%s>)", label, b->path);

    sprintf_s(label, sizeof(label), "%s: CreateFileW on the virtual path", prefix);
    check(b->open_ok == 1, "%s (OPEN=%d OPENERR=%lu)", label, b->open_ok, b->open_err);

    sprintf_s(label, sizeof(label), "%s: GetFileType is FILE_TYPE_DISK", prefix);
    check(b->type == FILE_TYPE_DISK, "%s (got %lu)", label, b->type);

    sprintf_s(label, sizeof(label), "%s: GetFileSizeEx is the payload's size, not the stub's",
              prefix);
    check(b->size == (long long)expect_size, "%s (got %lld, expected %llu, stub %llu)", label,
          b->size, expect_size, stub_size);

    sprintf_s(label, sizeof(label), "%s: the size is not the stub's size", prefix);
    check((unsigned long long)b->size != stub_size, "%s (%lld vs stub %llu)", label, b->size,
          stub_size);

    sprintf_s(label, sizeof(label), "%s: GetFileInformationByHandle size agrees", prefix);
    check(b->fsize == expect_size, "%s (got %llu)", label, b->fsize);

    sprintf_s(label, sizeof(label), "%s: the second open reports the same size", prefix);
    check(b->size2 == (long long)expect_size, "%s (got %lld)", label, b->size2);

    sprintf_s(label, sizeof(label), "%s: the file index is stable across two opens", prefix);
    check(b->idx != 0 && b->idx == b->idx2, "%s (0x%016llx vs 0x%016llx)", label, b->idx,
          b->idx2);

    sprintf_s(label, sizeof(label), "%s: the volume serial is stable across two opens", prefix);
    check(b->vol != 0 && b->vol == b->vol2, "%s (0x%08lx vs 0x%08lx)", label, b->vol, b->vol2);

    sprintf_s(label, sizeof(label), "%s: FileIdInfo's file id matches the legacy index", prefix);
    check(b->fid != 0 && b->fid == b->idx, "%s (FileId 0x%016llx, index 0x%016llx)", label,
          b->fid, b->idx);

    sprintf_s(label, sizeof(label), "%s: FileIdInfo's 64-bit serial carries the 32-bit one",
              prefix);
    check((ULONG)b->vser == b->vol && b->vser != 0, "%s (0x%016llx vs 0x%08lx)", label, b->vser,
          b->vol);

    sprintf_s(label, sizeof(label), "%s: the attributes describe a normal file", prefix);
    check(b->attr == FILE_ATTRIBUTE_NORMAL, "%s (0x%08lx)", label, b->attr);

    sprintf_s(label, sizeof(label), "%s: SHA-256 of the bytes ReadFile returned", prefix);
    check(strcmp(b->shafile, expect_sha) == 0, "%s (got %s, expected %s)", label, b->shafile,
          expect_sha);

    sprintf_s(label, sizeof(label), "%s: CreateFileMapping + MapViewOfFile", prefix);
    check(b->mapok == 1, "%s (MAPOK=%d)", label, b->mapok);

    sprintf_s(label, sizeof(label), "%s: SHA-256 of the mapped view equals the file's", prefix);
    check(strcmp(b->shamap, expect_sha) == 0 && b->agree == 1,
          "%s (map %s, file %s, AGREE=%d)", label, b->shamap, b->shafile, b->agree);

    sprintf_s(label, sizeof(label), "%s: the view covered the whole file", prefix);
    check(b->mapbytes == expect_size, "%s (got %llu)", label, b->mapbytes);

    sprintf_s(label, sizeof(label), "%s: the view region is the page-rounded size", prefix);
    check(b->mapregion == want_sec && b->mapregion == rf->map_region,
          "%s (got %llu, want %llu, real %llu)", label, b->mapregion, want_sec,
          rf->map_region);

    sprintf_s(label, sizeof(label), "%s: a section from the virtual file is queryable", prefix);
    check(b->datasec == 1, "%s (DATASEC=%d DATASECERR=0x%08lx)", label, b->datasec,
          b->datasec_err);

    sprintf_s(label, sizeof(label), "%s: the section reports the file's exact size", prefix);
    check(b->secsize == expect_size && b->secsize == rf->data_size,
          "%s (got %llu, want %llu, real %llu)", label, b->secsize, expect_size, rf->data_size);

    sprintf_s(label, sizeof(label), "%s: the fixture's own size agreement flag", prefix);
    check(b->sizeagree == 1, "%s (SIZEAGREE=%d)", label, b->sizeagree);

    sprintf_s(label, sizeof(label), "%s: a section with a smaller MaximumSize is built", prefix);
    check(b->partialsec == 1, "%s (PARTIALSEC=%d PARTIALSECERR=0x%08lx)", label, b->partialsec,
          b->partialsec_err);

    sprintf_s(label, sizeof(label), "%s: the smaller section reports the requested size", prefix);
    check(b->partialsize == (unsigned long long)PARTIAL, "%s (got %llu, want %u)", label,
          b->partialsize, PARTIAL);

    sprintf_s(label, sizeof(label), "%s: the smaller MaximumSize matches real Windows", prefix);
    check(b->partialsize == rf->partial_size, "%s (virtual %llu, real %llu)", label,
          b->partialsize, rf->partial_size);

    sprintf_s(label, sizeof(label), "%s: the first mapped page still holds the file's bytes",
              prefix);
    check(strcmp(b->partialhash, expect_prefix_sha) == 0, "%s (got %s, expected %s)", label,
          b->partialhash, expect_prefix_sha);

    sprintf_s(label, sizeof(label), "%s: the smaller view's region matches real Windows", prefix);
    check(b->partialregion == rf->partial_region, "%s (virtual %llu, real %llu)", label,
          b->partialregion, rf->partial_region);

    sprintf_s(label, sizeof(label), "%s: a MaximumSize above the file is refused", prefix);
    /*
     * Both refuse. The virtual code is the one the forward path of
     * DetourNtCreateSection returns for a token handle (hooks_ntfile.c owns
     * that decision), so only the failure itself is asserted here; the two
     * codes are printed for the record.
     */
    check(b->bigsec == 0 && rf->big_status != 0,
          "%s (virtual 0x%08lx, real 0x%08lx)", label, b->bigstatus,
          (unsigned long)rf->big_status);

    sprintf_s(label, sizeof(label), "%s: PE detection agrees", prefix);
    check(b->pe == (is_image ? 1 : 0), "%s (PE=%d)", label, b->pe);

    if (is_image) {
        sprintf_s(label, sizeof(label), "%s: an image section is built from the virtual file",
                  prefix);
        check(b->imgsec == 1, "%s (IMGSEC=%d status=0x%08lx)", label, b->imgsec, b->imgstatus);

        sprintf_s(label, sizeof(label), "%s: the image section reports SizeOfImage", prefix);
        check(b->imgsize == b->peimage && b->imgsize != 0, "%s (section %llu, PE header %llu)",
              label, b->imgsize, b->peimage);

        sprintf_s(label, sizeof(label), "%s: the image section reports SizeOfImage like Windows",
                  prefix);
        check(b->imgsize == rf->image_size, "%s (virtual %llu, real %llu)", label, b->imgsize,
              rf->image_size);

        sprintf_s(label, sizeof(label), "%s: the image section carries SEC_IMAGE", prefix);
        check((b->imgattr & SEC_IMAGE) != 0, "%s (attrs 0x%08lx)", label, b->imgattr);

        sprintf_s(label, sizeof(label), "%s: ImageFileSize is the virtual file's size", prefix);
        check((unsigned long long)b->imgfilesize == expect_size &&
                  b->imgfilesize == rf->image_filesize,
              "%s (virtual %lu, file %llu, real %lu)", label, b->imgfilesize, expect_size,
              rf->image_filesize);
    } else {
        sprintf_s(label, sizeof(label), "%s: SEC_IMAGE is refused for a non-image", prefix);
        check(b->imgsec == 0 && b->imgstatus == (unsigned long)rf->image_status,
              "%s (IMGSEC=%d status=0x%08lx, real 0x%08lx)", label, b->imgsec, b->imgstatus,
              (unsigned long)rf->image_status);
    }

    sprintf_s(label, sizeof(label), "%s: WinVerifyTrust answers like it does for the real file",
              prefix);
    check(b->verify == (unsigned long)rf->verify, "%s (virtual 0x%08lx, real 0x%08lx)", label,
          b->verify, (unsigned long)rf->verify);

    sprintf_s(label, sizeof(label), "%s: the signature answer is not a read failure", prefix);
    check(b->verify != 0x80092003UL && b->verify != 0x80070002UL && b->verify != 0x80070003UL &&
              b->verify != 0x80070005UL,
          "%s (0x%08lx GLE=%lu)", label, b->verify, b->verifygle);

    sprintf_s(label, sizeof(label), "%s: the catalog page hash equals the real file's", prefix);
    check(b->catlen == rf->cat_len && strcmp(b->cat, rf->cat_hex) == 0,
          "%s (virtual %s, real %s)", label, b->cat, rf->cat_hex);
}

/* ------------------------------------------------------------- real probes */

typedef struct fixture {
    bytes payload;
    bytes data;
    char payload_sha[65];
    char data_sha[65];
    char payload_prefix_sha[65];
    char data_prefix_sha[65];
    unsigned long long stub_size;
    wchar_t payload_real[MAX_PATH];
    wchar_t data_real[MAX_PATH];
    real_facts payload_facts;
    real_facts data_facts;
} fixture;

/* --------------------------------------------------------------- the modes */

typedef struct mode_spec {
    const char *label;
    uint32_t flags;
    BOOL spawn;
    int expect_blocks; /* per role */
} mode_spec;

static void run_mode(const wchar_t *work, const wchar_t *stub, const fixture *f,
                     const mode_spec *m)
{
    wchar_t pack[MAX_PATH];
    wchar_t cmd[4096];
    p_entry entries[2];
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD launcher_pid = 0;
    char prefix[64];
    iext_block *self1, *data1, *self2 = NULL, *data2 = NULL;
    int blocks;
    int fail_before = g_fail;

    info("=== %s: header flags 0x%08lx%s ===", m->label, (unsigned long)m->flags,
         m->spawn ? " (payload spawns a child)" : "");

    swprintf_s(pack, MAX_PATH, L"%ls\\integrity_bin_%hs.exe", work, m->label);
    entries[0].kind = CAG_CONTAINER_KIND_EXE;
    entries[0].path = VPATH_EXE;
    entries[0].data = f->payload.data;
    entries[0].size = f->payload.size;
    entries[1].kind = CAG_CONTAINER_KIND_DATA;
    entries[1].path = VPATH_DATA;
    entries[1].data = f->data.data;
    entries[1].size = f->data.size;

    sprintf_s(prefix, sizeof(prefix), "%s: pack", m->label);
    check(pack_image(pack, stub, entries, 2, m->flags), "%s (flags 0x%08lx)", prefix,
          (unsigned long)m->flags);

    swprintf_s(cmd, 4096, L"\"%ls\"%ls", pack, m->spawn ? L" --spawn" : L"");
    sprintf_s(prefix, sizeof(prefix), "%s: run", m->label);
    if (!run_child(cmd, work, &out, &exit_code, &launcher_pid)) {
        check(FALSE, "%s (CreateProcess failed)", prefix);
        free(out);
        return;
    }

    sprintf_s(prefix, sizeof(prefix), "%s: process", m->label);
    check(exit_code == EXIT_OK, "%s exits %d (got %lu)", prefix, EXIT_OK,
          (unsigned long)exit_code);

    blocks = parse_blocks(out);
    sprintf_s(prefix, sizeof(prefix), "%s: output", m->label);
    check(blocks == m->expect_blocks * 2, "%s carried %d block(s), expected %d", prefix, blocks,
          m->expect_blocks * 2);

    if (g_fail != fail_before) {
        info("--- %s raw output ---", m->label);
        info("%s", out ? out : "");
    }

    /* the launch mode really was the one this case claims */
    sprintf_s(prefix, sizeof(prefix), "%s: launch mode", m->label);
    if (m->flags & CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE) {
        check(out && strstr(out, "virtual : run-as-virtual-exe") != NULL,
              "%s took the run-as-virtual-exe branch", prefix);
    } else {
        check(out && strstr(out, "virtual :") == NULL, "%s stayed inline", prefix);
    }
    if (m->spawn) {
        const char *spawn_line = out ? strstr(out, "IEXT_SPAWN ok=1") : NULL;

        check(spawn_line != NULL && strstr(spawn_line, "exit=0") != NULL,
              "%s the payload spawned a child that exited 0", prefix);
    }

    self1 = block_at("self", 0);
    data1 = block_at("data", 0);
    if (m->expect_blocks > 1) {
        self2 = block_at("self", 1);
        data2 = block_at("data", 1);
    }

    sprintf_s(prefix, sizeof(prefix), "%s: self", m->label);
    check_block(prefix, self1, VPATH_EXE, f->payload.size, f->payload_sha,
                f->payload_prefix_sha, f->stub_size, TRUE, &f->payload_facts);
    sprintf_s(prefix, sizeof(prefix), "%s: data", m->label);
    check_block(prefix, data1, VPATH_DATA, f->data.size, f->data_sha, f->data_prefix_sha,
                f->stub_size, FALSE, &f->data_facts);

    if (self2 || data2) {
        sprintf_s(prefix, sizeof(prefix), "%s: child self", m->label);
        check_block(prefix, self2, VPATH_EXE, f->payload.size, f->payload_sha,
                    f->payload_prefix_sha, f->stub_size, TRUE, &f->payload_facts);
        sprintf_s(prefix, sizeof(prefix), "%s: child data", m->label);
        check_block(prefix, data2, VPATH_DATA, f->data.size, f->data_sha, f->data_prefix_sha,
                    f->stub_size, FALSE, &f->data_facts);
    }

    if (self1) {
        info("  section attributes: virtual 0x%08lx, real 0x%08lx (SEC_FILE is 0x%08lx)",
             self1->secattr, f->payload_facts.data_attrs, (unsigned long)SEC_FILE);
        if (data1)
            info("  data section attributes: virtual 0x%08lx, real 0x%08lx", data1->secattr,
                 f->data_facts.data_attrs);
        info("  verify status: virtual 0x%08lx, real 0x%08lx", self1->verify,
             (unsigned long)f->payload_facts.verify);
    }

    /* the two virtual files are distinct nodes on one volume */
    sprintf_s(prefix, sizeof(prefix), "%s: identity", m->label);
    check(self1 && data1 && self1->vol == data1->vol && self1->vol != 0,
          "%s both files report the same volume serial (0x%08lx / 0x%08lx)", prefix,
          self1 ? self1->vol : 0, data1 ? data1->vol : 0);
    check(self1 && data1 && self1->idx != data1->idx,
          "%s the two files have different file indices (0x%016llx / 0x%016llx)", prefix,
          self1 ? self1->idx : 0, data1 ? data1->idx : 0);

    /* which process each block came from */
    sprintf_s(prefix, sizeof(prefix), "%s: pids", m->label);
    if (m->flags & CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE) {
        check(self1 && self1->pid != 0 && self1->pid != launcher_pid,
              "%s the payload is a different process from the launcher (%lu vs %lu)", prefix,
              self1 ? self1->pid : 0, (unsigned long)launcher_pid);
    } else {
        check(self1 && self1->pid == launcher_pid,
              "%s the payload runs in the process that was started (%lu)", prefix,
              self1 ? self1->pid : 0);
    }
    if (m->spawn) {
        check(self2 && self2->pid != 0 && self2->pid != launcher_pid &&
                  (!self1 || self2->pid != self1->pid),
              "%s the spawned child really is another process (%lu -> %lu)", prefix,
              self1 ? self1->pid : 0, self2 ? self2->pid : 0);
    }

    free(out);
}

/* ------------------------------------------------- security invariant scan */

static BOOL tree_has_trust_reference(const wchar_t *dir, int *hits)
{
    WIN32_FIND_DATAW fd;
    HANDLE find;
    wchar_t pattern[MAX_PATH];

    if (!swprintf_s(pattern, MAX_PATH, L"%s*", dir))
        return FALSE;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return FALSE;
    do {
        wchar_t child[MAX_PATH];
        DWORD attr = fd.dwFileAttributes;

        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if (!swprintf_s(child, MAX_PATH, L"%s%s", dir, fd.cFileName))
            continue;
        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            if (!swprintf_s(child, MAX_PATH, L"%s%s\\", dir, fd.cFileName))
                continue;
            tree_has_trust_reference(child, hits);
        } else {
            HANDLE file = CreateFileW(child, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

            if (file != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER size;
                char *text = NULL;
                DWORD got = 0;

                if (GetFileSizeEx(file, &size) && size.QuadPart > 0 &&
                    size.QuadPart < 4 * 1024 * 1024) {
                    text = (char *)malloc((size_t)size.QuadPart + 1);
                    if (text && ReadFile(file, text, (DWORD)size.QuadPart, &got, NULL) &&
                        got == (DWORD)size.QuadPart) {
                        text[got] = '\0';
                        /* Any API that can answer a trust question counts, not just
                         * the two we use in tests: a hook on CryptQueryObject,
                         * SignerVerify or the Softpub policy providers would forge a
                         * signature answer just as effectively. */
                        if (strstr(text, "WinVerifyTrust") || strstr(text, "CryptCATAdmin") ||
                            strstr(text, "CryptQueryObject") || strstr(text, "SignerVerify") ||
                            strstr(text, "SoftpubAuthenticode"))
                            (*hits)++;
                    }
                }
                free(text);
                CloseHandle(file);
            }
        }
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    return TRUE;
}

static void test_security_gate(const wchar_t *bin_dir)
{
    wchar_t root[MAX_PATH];
    wchar_t src[MAX_PATH];
    wchar_t inc[MAX_PATH];
    int hits = 0;

    info("=== security invariant: no product source forges trust ===");

    if (!swprintf_s(root, MAX_PATH, L"%s..\\..\\..\\", bin_dir) ||
        !swprintf_s(src, MAX_PATH, L"%ssrc\\", root) ||
        !swprintf_s(inc, MAX_PATH, L"%sinclude\\", root)) {
        check(FALSE, "security: the source tree path was built");
        return;
    }
    if (GetFileAttributesW(src) == INVALID_FILE_ATTRIBUTES) {
        info("  note: %ls not present; source scan skipped", src);
        return;
    }
    tree_has_trust_reference(src, &hits);
    tree_has_trust_reference(inc, &hits);
    check(hits == 0,
          "security: Stub/src and Stub/include reference WinVerifyTrust/CryptCATAdmin %d time(s)",
          hits);
}

/* -------------------------------------------------------------------- main */

static void remove_work_files(const wchar_t *work)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;

    if (swprintf_s(pattern, MAX_PATH, L"%ls\\*", work) <= 0)
        return;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return;
    do {
        wchar_t path[MAX_PATH];

        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        if (swprintf_s(path, MAX_PATH, L"%ls\\%ls", work, fd.cFileName) > 0)
            DeleteFileW(path);
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    RemoveDirectoryW(work);
}

int main(void)
{
    wchar_t dir[MAX_PATH];
    wchar_t stub[MAX_PATH];
    wchar_t temp_root[MAX_PATH];
    wchar_t work[MAX_PATH];
    wchar_t fixture_path[MAX_PATH];
    fixture f;
    mode_spec modes[3];
    unsigned long long stub_size = 0;
    DWORD pid = GetCurrentProcessId();
    unsigned long long tick = GetTickCount64();

    printf("test_integrity_ext: a virtual process under an integrity check\n");
    fflush(stdout);

    if (!load_ntapi()) {
        printf("FAIL: ntdll NtCreateSection/NtQuerySection not resolvable\n");
        return 1;
    }

    exe_dir(dir, MAX_PATH);
    if (!join_path(stub, MAX_PATH, dir, L"cagent.exe") ||
        !join_path(fixture_path, MAX_PATH, dir, L"payload_integrity_ext.exe")) {
        printf("FAIL: cannot build the fixture paths\n");
        return 1;
    }
    {
        bytes stub_bytes;

        if (read_file_bytes(stub, &stub_bytes)) {
            stub_size = stub_bytes.size;
            bytes_free(&stub_bytes);
        }
    }

    GetTempPathW(MAX_PATH, temp_root);
    if (swprintf_s(work, MAX_PATH, L"%scagent-intext-%lu-%llu", temp_root,
                   (unsigned long)pid, tick) <= 0 ||
        !CreateDirectoryW(work, NULL)) {
        printf("FAIL: cannot create the work directory (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }

    memset(&f, 0, sizeof(f));
    if (!read_file_bytes(fixture_path, &f.payload)) {
        printf("FAIL: cannot read payload_integrity_ext.exe\n");
        remove_work_files(work);
        return 1;
    }
    f.data.size = DATA_SIZE;
    f.data.data = (BYTE *)malloc(DATA_SIZE);
    if (!f.data.data) {
        printf("FAIL: cannot allocate the data fixture\n");
        bytes_free(&f.payload);
        remove_work_files(work);
        return 1;
    }
    make_data(f.data.data, f.data.size);

    sha256_hex(f.payload.data, f.payload.size, f.payload_sha);
    sha256_hex(f.data.data, f.data.size, f.data_sha);
    sha256_hex(f.payload.data, PARTIAL, f.payload_prefix_sha);
    sha256_hex(f.data.data, PARTIAL, f.data_prefix_sha);
    f.stub_size = stub_size;

    info("payload_integrity_ext.exe: %llu bytes, SHA-256 %s", (unsigned long long)f.payload.size,
         f.payload_sha);
    info("embedded data file      : %llu bytes, SHA-256 %s", (unsigned long long)f.data.size,
         f.data_sha);
    check(f.payload.size != stub_size,
          "the payload and the stub are different binaries (%llu vs %llu bytes)",
          (unsigned long long)f.payload.size, stub_size);

    /* real copies, and the answers real Windows gives about them */
    join_path(f.payload_real, MAX_PATH, work, L"real_payload.exe");
    join_path(f.data_real, MAX_PATH, work, L"real_data.bin");
    check(write_file_bytes(f.payload_real, f.payload.data, (DWORD)f.payload.size),
          "wrote the real payload copy");
    check(write_file_bytes(f.data_real, f.data.data, (DWORD)f.data.size),
          "wrote the real data copy");

    info("--- real Windows, same bytes on disk ---");
    probe_real_facts(f.payload_real, &f.payload, &f.payload_facts);
    probe_real_facts(f.data_real, &f.data, &f.data_facts);
    info("  payload: verify=0x%08lx imageStatus=0x%08lx imageSize=%llu imageFileSize=%lu "
         "imageAttrs=0x%08lx dataSize=%llu dataAttrs=0x%08lx partialSize=%llu mapRegion=%llu",
         (unsigned long)f.payload_facts.verify, (unsigned long)f.payload_facts.image_status,
         f.payload_facts.image_size, f.payload_facts.image_filesize,
         f.payload_facts.image_attrs, f.payload_facts.data_size,
         f.payload_facts.data_attrs, f.payload_facts.partial_size,
         f.payload_facts.map_region);
    info("  data   : verify=0x%08lx imageStatus=0x%08lx dataSize=%llu partialSize=%llu "
         "mapRegion=%llu",
         (unsigned long)f.data_facts.verify, (unsigned long)f.data_facts.image_status,
         f.data_facts.data_size, f.data_facts.partial_size, f.data_facts.map_region);

    check(f.payload_facts.image_status == 0, "the real payload is a loadable image (SEC_IMAGE)");
    check(f.data_facts.image_status != 0, "the real data file is refused as an image (0x%08lx)",
          (unsigned long)f.data_facts.image_status);
    check(f.payload_facts.verify != 0,
          "the real unsigned payload does not verify (0x%08lx)",
          (unsigned long)f.payload_facts.verify);
    check(f.payload_facts.cat_len != 0 && f.data_facts.cat_len != 0,
          "the real copies produce catalog page hashes (%lu, %lu)",
          (unsigned long)f.payload_facts.cat_len, (unsigned long)f.data_facts.cat_len);
    check(f.payload_facts.data_status == 0 && f.data_facts.data_status == 0 &&
              f.payload_facts.partial_status == 0 && f.data_facts.partial_status == 0,
          "the real copies answer as sections (whole 0x%08lx/0x%08lx, partial 0x%08lx/0x%08lx)",
          (unsigned long)f.payload_facts.data_status, (unsigned long)f.data_facts.data_status,
          (unsigned long)f.payload_facts.partial_status,
          (unsigned long)f.data_facts.partial_status);

    modes[0].label = "inline";
    modes[0].flags = 0;
    modes[0].spawn = FALSE;
    modes[0].expect_blocks = 1;
    modes[1].label = "bit4";
    modes[1].flags = CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE;
    modes[1].spawn = FALSE;
    modes[1].expect_blocks = 1;
    modes[2].label = "bit5";
    modes[2].flags = CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT;
    modes[2].spawn = TRUE;
    modes[2].expect_blocks = 2;

    run_mode(work, stub, &f, &modes[0]);
    run_mode(work, stub, &f, &modes[1]);
    run_mode(work, stub, &f, &modes[2]);

    test_security_gate(dir);

    DeleteFileW(f.payload_real);
    DeleteFileW(f.data_real);
    bytes_free(&f.payload);
    bytes_free(&f.data);
    remove_work_files(work);

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    if (g_fail == 0)
        printf("PASS\n");
    else
        printf("FAIL\n");
    return g_fail == 0 ? 0 : 1;
}
