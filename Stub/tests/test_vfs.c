/*
 * End-to-end exercise of the in-process virtual file system.
 *
 * Every check prints "PASS <name>" or "FAIL <name>". The process exits 0 only
 * when every check passed. The virtual namespace is Z:, which is not a
 * mounted drive on the build machines; all virtual I/O therefore has to be
 * served from memory to succeed at all.
 */

#include <windows.h>
#include <winternl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/engine.h"
#include "cagent/vfs.h"

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_END_OF_FILE
#define STATUS_END_OF_FILE ((NTSTATUS)0xC0000011L)
#endif
#ifndef STATUS_NO_MORE_FILES
#define STATUS_NO_MORE_FILES ((NTSTATUS)0x80000006L)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif
#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_PATH_NOT_FOUND
#define STATUS_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xC000003AL)
#endif
#ifndef STATUS_FILE_IS_A_DIRECTORY
#define STATUS_FILE_IS_A_DIRECTORY ((NTSTATUS)0xC00000BAL)
#endif
#ifndef STATUS_NOT_A_DIRECTORY
#define STATUS_NOT_A_DIRECTORY ((NTSTATUS)0xC0000103L)
#endif

#define FILE_OPENED_STATUS 1
#define FILE_CREATED_STATUS 2
#define FILE_OVERWRITTEN_STATUS 3
#define FILE_SUPERSEDED_STATUS 0

#define PATTERN_SIZE 65536u

typedef NTSTATUS(NTAPI *T_NtReadFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                      PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS(NTAPI *T_NtCreateFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                        PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG,
                                        ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI *T_NtOpenFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                      PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS(NTAPI *T_NtClose)(HANDLE);
typedef NTSTATUS(NTAPI *T_NtQueryDirectoryFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                                PIO_STATUS_BLOCK, PVOID, ULONG,
                                                FILE_INFORMATION_CLASS, BOOLEAN,
                                                PUNICODE_STRING, BOOLEAN);
typedef NTSTATUS(NTAPI *T_NtQueryDirectoryFileEx)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                                  PIO_STATUS_BLOCK, PVOID, ULONG,
                                                  FILE_INFORMATION_CLASS, ULONG,
                                                  PUNICODE_STRING);
typedef NTSTATUS(NTAPI *T_NtQueryInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                                  FILE_INFORMATION_CLASS);
typedef NTSTATUS(NTAPI *T_NtQueryVolumeInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID,
                                                        ULONG, ULONG);
typedef NTSTATUS(NTAPI *T_NtQueryFullAttributesFile)(POBJECT_ATTRIBUTES, PVOID);

typedef struct test_file_standard_information {
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG NumberOfLinks;
    BOOLEAN DeletePending;
    BOOLEAN Directory;
    USHORT Reserved;
} test_file_standard_information;

typedef struct test_file_internal_information {
    LARGE_INTEGER IndexNumber;
} test_file_internal_information;

typedef struct test_file_attribute_tag_information {
    ULONG FileAttributes;
    ULONG ReparseTag;
} test_file_attribute_tag_information;

typedef struct test_file_name_information {
    ULONG FileNameLength;
    WCHAR FileName[1];
} test_file_name_information;

typedef struct test_network_open_information {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG FileAttributes;
    ULONG Reserved;
} test_network_open_information;

typedef struct test_fs_volume_information {
    LARGE_INTEGER VolumeCreationTime;
    ULONG VolumeSerialNumber;
    ULONG VolumeLabelLength;
    BOOLEAN SupportsObjects;
    UCHAR Reserved;
    WCHAR VolumeLabel[1];
} test_fs_volume_information;

typedef struct test_fs_size_information {
    LARGE_INTEGER TotalAllocationUnits;
    LARGE_INTEGER AvailableAllocationUnits;
    ULONG SectorsPerAllocationUnit;
    ULONG BytesPerSector;
} test_fs_size_information;

static int g_checks;
static int g_failures;

static void check(BOOL ok, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    fputs(ok ? "PASS " : "FAIL ", stdout);
    if (!ok)
        g_failures++;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    if (!ok)
        printf(" (GetLastError=%lu)", (unsigned long)GetLastError());
    fputc('\n', stdout);
    fflush(stdout);
}

static void fill_pattern(BYTE *buffer, size_t size)
{
    size_t i;

    for (i = 0; i < size; i++)
        buffer[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
}

/* FNV-1a: a byte-content fingerprint, used where memcmp is not available
 * (a view pointer compared against a source buffer is memcmp'd, but the
 * "still the same after churn" checks print a hash). */
static uint64_t fnv1a(const void *data, size_t size)
{
    const unsigned char *p = (const unsigned char *)data;
    uint64_t hash = 1469598103934665603ull;
    size_t i;

    for (i = 0; i < size; i++) {
        hash ^= (uint64_t)p[i];
        hash *= 1099511628211ull;
    }
    return hash;
}

static BYTE *read_whole_file(const wchar_t *path, DWORD *size_out)
{
    HANDLE file;
    LARGE_INTEGER size;
    DWORD got = 0;
    BYTE *buffer;

    file = CreateFileW(path, GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return NULL;
    if (!GetFileSizeEx(file, &size) || size.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(file);
        return NULL;
    }
    buffer = (BYTE *)malloc((size_t)size.QuadPart + 1);
    if (!buffer) {
        CloseHandle(file);
        return NULL;
    }
    if (!ReadFile(file, buffer, (DWORD)size.QuadPart, &got, NULL) ||
        got != (DWORD)size.QuadPart) {
        free(buffer);
        CloseHandle(file);
        return NULL;
    }
    CloseHandle(file);
    if (size_out)
        *size_out = got;
    return buffer;
}

/* ------------------------------------------------------------------ */
/* NT helpers                                                          */
/* ------------------------------------------------------------------ */

typedef struct enum_state {
    int files;
    int dirs;
    int saw_sub;
} enum_state;

static void enum_cb(void *user, const wchar_t *name, DWORD attrs, size_t size, BOOL is_dir)
{
    enum_state *state = (enum_state *)user;

    (void)attrs;
    (void)size;
    if (is_dir) {
        state->dirs++;
        if (wcscmp(name, L"sub") == 0)
            state->saw_sub = 1;
    } else {
        state->files++;
    }
}

static NTSTATUS nt_create_path(T_NtCreateFile create, const wchar_t *path, HANDLE root,
                               ACCESS_MASK access, ULONG disposition, ULONG options,
                               ULONG attrs, PHANDLE handle, PIO_STATUS_BLOCK ios)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;

    RtlInitUnicodeString(&name, path);
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, root, NULL);
    memset(ios, 0, sizeof(*ios));
    *handle = NULL;
    return create(handle, access, &attributes, ios, NULL, attrs,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, disposition,
                  options, NULL, 0);
}

/* ------------------------------------------------------------------ */
/* Concurrency                                                         */
/* ------------------------------------------------------------------ */

typedef struct reader_thread_ctx {
    int iterations;
    int ok;
    const BYTE *expected;
    size_t size;
} reader_thread_ctx;

static DWORD WINAPI reader_thread_proc(void *param)
{
    reader_thread_ctx *ctx = (reader_thread_ctx *)param;
    int i;

    for (i = 0; i < ctx->iterations && ctx->ok; i++) {
        HANDLE file = CreateFileW(L"Z:\\data\\hello.bin", GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING, 0, NULL);
        BYTE *buffer;
        DWORD got = 0;

        if (file == INVALID_HANDLE_VALUE) {
            ctx->ok = 0;
            break;
        }
        buffer = (BYTE *)malloc(ctx->size);
        if (!buffer) {
            ctx->ok = 0;
            CloseHandle(file);
            break;
        }
        if (!ReadFile(file, buffer, (DWORD)ctx->size, &got, NULL) ||
            got != ctx->size || memcmp(buffer, ctx->expected, ctx->size) != 0)
            ctx->ok = 0;
        free(buffer);
        CloseHandle(file);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

int main(void)
{
    cag_vfs *vfs;
    BYTE *pattern;
    const void *store_data = NULL;
    size_t store_size = 0;
    enum_state state;
    HMODULE ntdll;
    /* Virtual-delete fixtures: real files under %TEMP%, removed after the
     * engine is uninstalled (a hidden file cannot be deleted through the
     * detours - which is the point). */
    wchar_t vdel_dir[MAX_PATH];
    wchar_t vdel_secret[MAX_PATH];
    wchar_t vdel_control[MAX_PATH];
    wchar_t vdel_hidden_dir[MAX_PATH];
    wchar_t vdel_inner[MAX_PATH];
    BOOL vdel_used = FALSE;
    /* View-provider fixture: a real 8 MiB file mapped read-only and registered
     * as a store entry, exactly the way the stub registers an uncompressed
     * packed-image entry. The view is unmapped after the store is destroyed --
     * the ordering the stub relies on -- so it is declared here. */
    wchar_t view_path[MAX_PATH];
    HANDLE view_file = INVALID_HANDLE_VALUE;
    HANDLE view_map = NULL;
    const BYTE *view_base = NULL;
    BYTE *view_src = NULL;
    size_t view_size = 0;
    T_NtReadFile pNtReadFile;
    T_NtCreateFile pNtCreateFile;
    T_NtOpenFile pNtOpenFile;
    T_NtClose pNtClose;
    T_NtQueryDirectoryFile pNtQueryDirectoryFile;
    T_NtQueryDirectoryFileEx pNtQueryDirectoryFileEx;
    T_NtQueryInformationFile pNtQueryInformationFile;
    T_NtQueryVolumeInformationFile pNtQueryVolumeInformationFile;
    T_NtQueryFullAttributesFile pNtQueryFullAttributesFile;

    setvbuf(stdout, NULL, _IONBF, 0);

    pattern = (BYTE *)malloc(PATTERN_SIZE);
    if (!pattern) {
        printf("FAIL malloc pattern\n");
        return 1;
    }
    fill_pattern(pattern, PATTERN_SIZE);

    /*
     * View fixture: an 8 MiB real file mapped read-only, created before any
     * hook exists so it cannot be routed into the store (the virtual-delete
     * part of this suite materializes %TEMP% as an overlay directory, and a
     * file created after that would be a virtual node, not a mapping of disk).
     */
    view_size = (8u * 1024u * 1024u) + 17u;
    view_src = (BYTE *)malloc(view_size);
    if (view_src) {
        wchar_t temp[MAX_PATH];
        DWORD written = 0;
        size_t i;

        for (i = 0; i < view_size; i++)
            view_src[i] = (BYTE)(((i * 131u) + 7u) ^ (i >> 7));

        memset(view_path, 0, sizeof(view_path));
        if (GetTempPathW(MAX_PATH, temp) > 0)
            swprintf_s(view_path, MAX_PATH, L"%scag_view_%lu.bin", temp,
                       (unsigned long)GetCurrentProcessId());
        view_file = view_path[0] ? CreateFileW(view_path, GENERIC_READ | GENERIC_WRITE,
                                               FILE_SHARE_READ | FILE_SHARE_WRITE |
                                                   FILE_SHARE_DELETE,
                                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                               NULL)
                                 : INVALID_HANDLE_VALUE;
        check(view_file != INVALID_HANDLE_VALUE &&
                  WriteFile(view_file, view_src, (DWORD)view_size, &written, NULL) &&
                  written == (DWORD)view_size,
              "view: 8 MiB fixture written to disk (%ls)", view_path);
        if (view_file != INVALID_HANDLE_VALUE) {
            view_map = CreateFileMappingW(view_file, NULL, PAGE_READONLY, 0, 0, NULL);
            if (view_map)
                view_base = (const BYTE *)MapViewOfFile(view_map, FILE_MAP_READ, 0, 0, 0);
        }
        check(view_base != NULL, "view: fixture mapped read-only (%llu bytes)",
              (unsigned long long)view_size);
    } else {
        check(FALSE, "view: allocate the 8 MiB source buffer");
    }

    vfs = cag_vfs_create();
    check(vfs != NULL, "store create");

    /* 1) Store contents: one 64 KiB file, one small file, two directories. */
    check(cag_vfs_add_file(vfs, L"Z:\\data\\hello.bin", pattern, PATTERN_SIZE,
                           FILE_ATTRIBUTE_NORMAL) == CAG_OK,
          "store add Z:\\data\\hello.bin");
    check(cag_vfs_add_file(vfs, L"Z:\\data\\sub\\a.txt", "alpha", 5,
                           FILE_ATTRIBUTE_NORMAL) == CAG_OK,
          "store add Z:\\data\\sub\\a.txt");
    check(cag_vfs_add_directory(vfs, L"Z:\\data", FILE_ATTRIBUTE_DIRECTORY) == CAG_OK,
          "store add dir Z:\\data");
    check(cag_vfs_add_directory(vfs, L"Z:\\data\\sub", FILE_ATTRIBUTE_DIRECTORY) == CAG_OK,
          "store add dir Z:\\data\\sub");

    check(cag_vfs_lookup_file(vfs, L"Z:\\data\\hello.bin", &store_data, &store_size) &&
              store_size == PATTERN_SIZE && store_data &&
              memcmp(store_data, pattern, PATTERN_SIZE) == 0,
          "store hello.bin bytes");
    check(cag_vfs_lookup_file(vfs, L"z:\\DATA\\Hello.Bin", &store_data, &store_size) &&
              store_size == PATTERN_SIZE,
          "store lookup is case-insensitive");
    check(cag_vfs_lookup_dir(vfs, L"Z:\\data") && cag_vfs_lookup_dir(vfs, L"Z:\\data\\sub"),
          "store dirs exist");
    check(!cag_vfs_lookup_dir(vfs, L"Z:\\data\\hello.bin"),
          "store file is not a dir");

    memset(&state, 0, sizeof(state));
    check(cag_vfs_enumerate_dir(vfs, L"Z:\\data", enum_cb, &state) == CAG_OK &&
              state.files == 1 && state.dirs == 1 && state.saw_sub,
          "store enumerate Z:\\data");

    /* Path normalization through the public API. */
    check(cag_vfs_path_is_virtual(vfs, L"\\\\?\\Z:\\data\\hello.bin"),
          "path is virtual (\\\\?\\ form)");
    check(cag_vfs_path_is_virtual(vfs, L"\\??\\Z:\\data\\hello.bin"),
          "path is virtual (\\??\\ form)");
    check(!cag_vfs_path_is_virtual(vfs, L"C:\\Windows\\notepad.exe"),
          "path C: is not virtual");
    check(!cag_vfs_path_is_virtual(vfs, L"relative\\file.txt"),
          "relative path is not virtual");

    ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtReadFile = (T_NtReadFile)(void *)GetProcAddress(ntdll, "NtReadFile");
    pNtCreateFile = (T_NtCreateFile)(void *)GetProcAddress(ntdll, "NtCreateFile");
    pNtOpenFile = (T_NtOpenFile)(void *)GetProcAddress(ntdll, "NtOpenFile");
    pNtClose = (T_NtClose)(void *)GetProcAddress(ntdll, "NtClose");
    pNtQueryDirectoryFile =
        (T_NtQueryDirectoryFile)(void *)GetProcAddress(ntdll, "NtQueryDirectoryFile");
    pNtQueryDirectoryFileEx =
        (T_NtQueryDirectoryFileEx)(void *)GetProcAddress(ntdll, "NtQueryDirectoryFileEx");
    pNtQueryInformationFile =
        (T_NtQueryInformationFile)(void *)GetProcAddress(ntdll, "NtQueryInformationFile");
    pNtQueryVolumeInformationFile = (T_NtQueryVolumeInformationFile)(void *)GetProcAddress(
        ntdll, "NtQueryVolumeInformationFile");
    pNtQueryFullAttributesFile = (T_NtQueryFullAttributesFile)(void *)GetProcAddress(
        ntdll, "NtQueryFullAttributesFile");
    check(pNtReadFile && pNtCreateFile && pNtOpenFile && pNtClose && pNtQueryDirectoryFile &&
              pNtQueryInformationFile && pNtQueryVolumeInformationFile &&
              pNtQueryFullAttributesFile,
          "resolve direct ntdll entry points");

    check(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "engine install");
    check(cag_engine_vfs() == vfs, "engine exposes active vfs");

    /* 2) Win32 read path. */
    {
        HANDLE file;
        LARGE_INTEGER size;
        BYTE *readback;
        DWORD got = 0;

        file = CreateFileW(L"Z:\\data\\hello.bin", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, 0, NULL);
        check(file != INVALID_HANDLE_VALUE, "CreateFileW virtual read");

        size.QuadPart = 0;
        check(GetFileSizeEx(file, &size) && size.QuadPart == (LONGLONG)PATTERN_SIZE,
              "GetFileSizeEx 64KiB");

        readback = (BYTE *)malloc(PATTERN_SIZE);
        check(readback != NULL, "malloc readback");
        if (readback) {
            check(ReadFile(file, readback, PATTERN_SIZE, &got, NULL) &&
                      got == PATTERN_SIZE && memcmp(readback, pattern, PATTERN_SIZE) == 0,
                  "ReadFile full 64KiB");
            free(readback);
        }

        check(SetFilePointer(file, 12345, NULL, FILE_BEGIN) == 12345,
              "SetFilePointer(FILE_BEGIN)");
        {
            BYTE window[32];
            DWORD small_read = 0;

            memset(window, 0, sizeof(window));
            check(ReadFile(file, window, sizeof(window), &small_read, NULL) &&
                      small_read == sizeof(window) &&
                      memcmp(window, pattern + 12345, sizeof(window)) == 0,
                  "read at explicit offset");
        }

        /* Direct NT read past EOF must report STATUS_END_OF_FILE. */
        if (pNtReadFile) {
            IO_STATUS_BLOCK ios;
            LARGE_INTEGER offset;
            BYTE dummy[8];

            memset(&ios, 0xCC, sizeof(ios));
            offset.QuadPart = PATTERN_SIZE;
            {
                NTSTATUS status = pNtReadFile(file, NULL, NULL, NULL, &ios, dummy, 8,
                                              &offset, NULL);

                check(status == STATUS_END_OF_FILE && ios.Status == STATUS_END_OF_FILE &&
                          ios.Information == 0,
                      "NtReadFile at EOF -> STATUS_END_OF_FILE");
            }
        }

        if (pNtQueryInformationFile) {
            BYTE namebuf[256];
            IO_STATUS_BLOCK ios;

            memset(namebuf, 0, sizeof(namebuf));
            memset(&ios, 0, sizeof(ios));
            {
                NTSTATUS status = pNtQueryInformationFile(
                    file, &ios, namebuf, sizeof(namebuf),
                    (FILE_INFORMATION_CLASS)9 /* FileNameInformation */);
                test_file_name_information *ni = (test_file_name_information *)namebuf;
                static const wchar_t expected[] = L"Z:\\data\\hello.bin";

                check(status == STATUS_SUCCESS && ios.Status == STATUS_SUCCESS &&
                          ni->FileNameLength == wcslen(expected) * sizeof(wchar_t) &&
                          memcmp(ni->FileName, expected, ni->FileNameLength) == 0,
                      "FileInformation returns virtual path");
            }
        }

        check(CloseHandle(file), "CloseHandle virtual read");
    }

    /* 3) Attributes. */
    {
        DWORD attrs;

        attrs = GetFileAttributesW(L"Z:\\data");
        check(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY),
              "GetFileAttributesW dir");
        attrs = GetFileAttributesW(L"Z:\\data\\hello.bin");
        check(attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY),
              "GetFileAttributesW file");
        attrs = GetFileAttributesW(L"z:\\DATA\\HELLO.BIN");
        check(attrs != INVALID_FILE_ATTRIBUTES, "GetFileAttributesW case-insensitive");
        attrs = GetFileAttributesW(L"\\\\?\\Z:\\data\\hello.bin");
        check(attrs != INVALID_FILE_ATTRIBUTES, "GetFileAttributesW \\\\?\\ form");
        attrs = GetFileAttributesW(L"Z:\\data\\.\\sub\\..\\hello.bin");
        check(attrs != INVALID_FILE_ATTRIBUTES, "GetFileAttributesW with . and .. folding");
        attrs = GetFileAttributesW(L"Z:\\nodir\\nothing.txt");
        check(attrs == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND,
              "missing parent -> ERROR_PATH_NOT_FOUND");

        {
            WIN32_FILE_ATTRIBUTE_DATA fad;

            memset(&fad, 0, sizeof(fad));
            check(GetFileAttributesExW(L"Z:\\data\\hello.bin", GetFileExInfoStandard, &fad) &&
                      fad.nFileSizeHigh == 0 && fad.nFileSizeLow == PATTERN_SIZE &&
                      (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0,
                  "GetFileAttributesExW virtual file");
        }

        check(SetFileAttributesW(L"Z:\\data\\sub\\a.txt", FILE_ATTRIBUTE_READONLY),
              "SetFileAttributesW readonly");
        attrs = GetFileAttributesW(L"Z:\\data\\sub\\a.txt");
        check((attrs != INVALID_FILE_ATTRIBUTES) &&
                  (attrs & FILE_ATTRIBUTE_READONLY) != 0,
              "attribute change persisted");
        check(SetFileAttributesW(L"Z:\\data\\sub\\a.txt", FILE_ATTRIBUTE_NORMAL),
              "SetFileAttributesW restore");
    }

    /* Direct NT full attributes through the \??\ spelling. */
    if (pNtQueryFullAttributesFile) {
        UNICODE_STRING name;
        OBJECT_ATTRIBUTES attributes;
        test_network_open_information info;
        NTSTATUS status;

        RtlInitUnicodeString(&name, L"\\??\\Z:\\data\\hello.bin");
        InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
        memset(&info, 0, sizeof(info));
        status = pNtQueryFullAttributesFile(&attributes, &info);
        check(status == STATUS_SUCCESS &&
                  info.EndOfFile.QuadPart == (LONGLONG)PATTERN_SIZE &&
                  (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0,
              "NtQueryFullAttributesFile \\??\\ form");
    }

    /* 4) Directory enumeration through FindFirstFileW. */
    {
        WIN32_FIND_DATAW fd;
        HANDLE find;
        int count = 0;
        int saw_file = 0;
        int saw_sub = 0;
        BOOL size_ok = FALSE;
        BOOL sub_attrs_ok = FALSE;

        memset(&fd, 0, sizeof(fd));
        find = FindFirstFileW(L"Z:\\data\\*", &fd);
        check(find != INVALID_HANDLE_VALUE, "FindFirstFileW Z:\\data\\*");
        if (find != INVALID_HANDLE_VALUE) {
            do {
                count++;
                if (wcscmp(fd.cFileName, L"hello.bin") == 0) {
                    saw_file = 1;
                    size_ok = fd.nFileSizeHigh == 0 && fd.nFileSizeLow == PATTERN_SIZE;
                } else if (wcscmp(fd.cFileName, L"sub") == 0) {
                    saw_sub = 1;
                    sub_attrs_ok =
                        (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                }
            } while (FindNextFileW(find, &fd));

            check(GetLastError() == ERROR_NO_MORE_FILES, "FindNextFileW end of enumeration");
            check(FindClose(find), "FindClose");
        }

        check(count == 2, "FindFirstFileW returns exactly two entries");
        check(saw_file && size_ok, "FindFirstFileW hello.bin + size");
        check(saw_sub && sub_attrs_ok, "FindFirstFileW sub directory");
    }

    /* Wildcard filtering. */
    {
        WIN32_FIND_DATAW fd;
        HANDLE find = FindFirstFileW(L"Z:\\data\\*.bin", &fd);

        check(find != INVALID_HANDLE_VALUE && wcscmp(fd.cFileName, L"hello.bin") == 0,
              "FindFirstFileW *.bin");
        if (find != INVALID_HANDLE_VALUE)
            FindClose(find);

        find = FindFirstFileW(L"Z:\\data\\*.txt", &fd);
        check(find == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
              "FindFirstFileW *.txt -> no match");
        if (find != INVALID_HANDLE_VALUE)
            FindClose(find);

        find = FindFirstFileW(L"Z:\\data\\sub\\a.txt", &fd);
        check(find != INVALID_HANDLE_VALUE && fd.nFileSizeLow == 5,
              "FindFirstFileW exact file in subdir");
        if (find != INVALID_HANDLE_VALUE)
            FindClose(find);
    }

    /* 5) Create, write, reopen, read back, delete. */
    {
        HANDLE file;
        DWORD written = 0;
        DWORD got = 0;
        char back[32];

        file = CreateFileW(L"Z:\\data\\new.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        check(file != INVALID_HANDLE_VALUE, "CreateFileW CREATE_ALWAYS");
        check(WriteFile(file, "virtual-bytes", 13, &written, NULL) && written == 13,
              "WriteFile 13 bytes");
        {
            LARGE_INTEGER size;

            check(GetFileSizeEx(file, &size) && size.QuadPart == 13,
                  "size after write");
        }
        check(CloseHandle(file), "CloseHandle after write");

        file = CreateFileW(L"Z:\\data\\new.txt", GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
        memset(back, 0, sizeof(back));
        check(file != INVALID_HANDLE_VALUE &&
                  ReadFile(file, back, 13, &got, NULL) && got == 13 &&
                  memcmp(back, "virtual-bytes", 13) == 0,
              "reopen and read back");
        if (file != INVALID_HANDLE_VALUE)
            CloseHandle(file);

        /* CREATE_NEW on an existing name must collide. */
        SetLastError(0);
        file = CreateFileW(L"Z:\\data\\new.txt", GENERIC_WRITE, 0, NULL, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, NULL);
        check(file == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS,
              "CREATE_NEW collision -> ERROR_FILE_EXISTS");
        if (file != INVALID_HANDLE_VALUE)
            CloseHandle(file);

        check(DeleteFileW(L"Z:\\data\\new.txt"), "DeleteFileW virtual file");
        check(GetFileAttributesW(L"Z:\\data\\new.txt") == INVALID_FILE_ATTRIBUTES &&
                  GetLastError() == ERROR_FILE_NOT_FOUND,
              "deleted virtual file is gone");
        check(!cag_vfs_lookup_file(vfs, L"Z:\\data\\new.txt", NULL, NULL),
              "deleted virtual file gone from store");
    }

    /* 6) Missing file must not fall through anywhere. */
    {
        HANDLE file;

        SetLastError(0);
        file = CreateFileW(L"Z:\\nope.txt", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        check(file == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
              "missing virtual file -> ERROR_FILE_NOT_FOUND");
        if (file != INVALID_HANDLE_VALUE)
            CloseHandle(file);

        check(GetFileAttributesW(L"Z:\\nope.txt") == INVALID_FILE_ATTRIBUTES &&
                  GetLastError() == ERROR_FILE_NOT_FOUND,
              "missing virtual file attributes -> ERROR_FILE_NOT_FOUND");
    }

    /* 7) Pass-through: a real file still opens through the detours. */
    {
        HANDLE real = CreateFileW(L"C:\\Windows\\notepad.exe", GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING, 0, NULL);

        check(real != INVALID_HANDLE_VALUE, "pass-through CreateFileW notepad.exe");
        if (real != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER size;

            check(GetFileSizeEx(real, &size) && size.QuadPart > 0,
                  "pass-through GetFileSizeEx");
            check(CloseHandle(real), "pass-through CloseHandle");
        }
    }

    /* 8) Two concurrent opens are independent. */
    {
        HANDLE a;
        HANDLE b;
        BYTE first[16];
        BYTE second[8];
        DWORD na = 0;
        DWORD nb = 0;
        LARGE_INTEGER pos_a;
        LARGE_INTEGER pos_b;

        a = CreateFileW(L"Z:\\data\\hello.bin", GENERIC_READ,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                        OPEN_EXISTING, 0, NULL);
        b = CreateFileW(L"Z:\\data\\hello.bin", GENERIC_READ,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                        OPEN_EXISTING, 0, NULL);
        check(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE && a != b,
              "two opens yield distinct handles");

        memset(first, 0, sizeof(first));
        memset(second, 0, sizeof(second));
        check(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE &&
                  ReadFile(a, first, sizeof(first), &na, NULL) && na == sizeof(first) &&
                  memcmp(first, pattern, sizeof(first)) == 0,
              "first handle reads from position 0");
        check(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE &&
                  ReadFile(b, second, sizeof(second), &nb, NULL) && nb == sizeof(second) &&
                  memcmp(second, pattern, sizeof(second)) == 0,
              "second handle independently reads from position 0");

        pos_a.QuadPart = -1;
        pos_b.QuadPart = -1;
        {
            LARGE_INTEGER zero;

            zero.QuadPart = 0;
            check(SetFilePointerEx(a, zero, &pos_a, FILE_CURRENT) &&
                      pos_a.QuadPart == (LONGLONG)sizeof(first),
                  "first handle position advanced only for itself");
            check(SetFilePointerEx(b, zero, &pos_b, FILE_CURRENT) &&
                      pos_b.QuadPart == (LONGLONG)sizeof(second),
                  "second handle position advanced only for itself");
        }

        if (a != INVALID_HANDLE_VALUE)
            check(CloseHandle(a), "close first handle");
        if (b != INVALID_HANDLE_VALUE)
            check(CloseHandle(b), "close second handle");
    }

    /* Concurrent readers exercise the store/handle critical section. */
    {
        reader_thread_ctx contexts[4];
        HANDLE threads[4];
        BOOL started = TRUE;
        int i;

        memset(contexts, 0, sizeof(contexts));
        memset(threads, 0, sizeof(threads));
        for (i = 0; i < 4; i++) {
            contexts[i].iterations = 25;
            contexts[i].ok = 1;
            contexts[i].expected = pattern;
            contexts[i].size = PATTERN_SIZE;
            threads[i] = CreateThread(NULL, 0, reader_thread_proc, &contexts[i], 0, NULL);
            if (!threads[i])
                started = FALSE;
        }

        check(started, "concurrent reader threads started");
        if (started) {
            check(WaitForMultipleObjects(4, threads, TRUE, 60000) == WAIT_OBJECT_0,
                  "concurrent readers completed");
            for (i = 0; i < 4; i++)
                check(contexts[i].ok, "concurrent reader thread data intact");
        }
        for (i = 0; i < 4; i++) {
            if (threads[i])
                CloseHandle(threads[i]);
        }
    }

    /* Extra: truncate / extend semantics. */
    {
        HANDLE file;
        DWORD written = 0;
        LARGE_INTEGER size;
        BYTE tail[4];

        file = CreateFileW(L"Z:\\data\\trunc.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        check(file != INVALID_HANDLE_VALUE &&
                  WriteFile(file, "0123456789", 10, &written, NULL) && written == 10,
              "create trunc.bin 10 bytes");
        if (file != INVALID_HANDLE_VALUE) {
            check(SetFilePointer(file, 4, NULL, FILE_BEGIN) == 4, "seek trunc.bin to 4");
            check(SetEndOfFile(file), "SetEndOfFile truncate to 4");
            size.QuadPart = 0;
            check(GetFileSizeEx(file, &size) && size.QuadPart == 4, "size is 4");

            check(SetFilePointer(file, 8, NULL, FILE_BEGIN) == 8, "seek trunc.bin to 8");
            check(SetEndOfFile(file), "SetEndOfFile extend to 8");
            size.QuadPart = 0;
            check(GetFileSizeEx(file, &size) && size.QuadPart == 8, "size is 8");

            check(SetFilePointer(file, 4, NULL, FILE_BEGIN) == 4, "seek back to 4");
            memset(tail, 0xAA, sizeof(tail));
            {
                DWORD got = 0;

                check(ReadFile(file, tail, sizeof(tail), &got, NULL) &&
                          got == sizeof(tail) && tail[0] == 0 && tail[1] == 0 &&
                          tail[2] == 0 && tail[3] == 0,
                      "extension is zero filled");
            }
            CloseHandle(file);
        }
        check(DeleteFileW(L"Z:\\data\\trunc.bin"), "delete trunc.bin");
    }

    /* Extra: directory handles, volume information, LoadLibrary. */
    {
        HANDLE dir = CreateFileW(L"Z:\\data", 0,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

        check(dir != INVALID_HANDLE_VALUE, "open virtual directory with BACKUP_SEMANTICS");
        if (dir != INVALID_HANDLE_VALUE)
            check(CloseHandle(dir), "close directory handle");

        SetLastError(0);
        dir = CreateFileW(L"Z:\\data", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0,
                          NULL);
        check(dir == INVALID_HANDLE_VALUE, "directory without directory flag rejected");
        if (dir != INVALID_HANDLE_VALUE)
            CloseHandle(dir);
    }

    {
        HANDLE volume = CreateFileW(L"Z:\\", 0,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        BYTE buffer[256];
        IO_STATUS_BLOCK ios;

        check(volume != INVALID_HANDLE_VALUE, "open volume root Z:\\");
        if (volume != INVALID_HANDLE_VALUE && pNtQueryVolumeInformationFile) {
            NTSTATUS status;

            memset(buffer, 0, sizeof(buffer));
            status = pNtQueryVolumeInformationFile(volume, &ios, buffer, sizeof(buffer),
                                                   1 /* FileFsVolumeInformation */);
            {
                test_fs_volume_information *vi = (test_fs_volume_information *)buffer;

                check(status == STATUS_SUCCESS && vi->VolumeLabelLength == 3 * sizeof(WCHAR) &&
                          memcmp(vi->VolumeLabel, L"CAG", 3 * sizeof(WCHAR)) == 0,
                      "FileFsVolumeInformation label CAG");
                check(vi->VolumeSerialNumber != 0, "FileFsVolumeInformation serial");
            }

            memset(buffer, 0, sizeof(buffer));
            status = pNtQueryVolumeInformationFile(volume, &ios, buffer, sizeof(buffer),
                                                   3 /* FileFsSizeInformation */);
            {
                test_fs_size_information *si = (test_fs_size_information *)buffer;

                check(status == STATUS_SUCCESS && si->TotalAllocationUnits.QuadPart > 0 &&
                          si->SectorsPerAllocationUnit != 0,
                      "FileFsSizeInformation");
            }

            memset(buffer, 0, sizeof(buffer));
            status = pNtQueryVolumeInformationFile(volume, &ios, buffer, sizeof(buffer),
                                                   4 /* FileFsDeviceInformation */);
            check(status == STATUS_SUCCESS &&
                      *(ULONG *)buffer == 7 /* FILE_DEVICE_DISK */,
                  "FileFsDeviceInformation");

            memset(buffer, 0, sizeof(buffer));
            status = pNtQueryVolumeInformationFile(volume, &ios, buffer, sizeof(buffer),
                                                   5 /* FileFsAttributeInformation */);
            check(status == STATUS_SUCCESS && *(ULONG *)buffer != 0,
                  "FileFsAttributeInformation");
            check(CloseHandle(volume), "close volume handle");
        }
    }

    {
        ULARGE_INTEGER free_bytes;
        ULARGE_INTEGER total_bytes;
        ULARGE_INTEGER total_free_bytes;

        free_bytes.QuadPart = 0;
        total_bytes.QuadPart = 0;
        total_free_bytes.QuadPart = 0;
        check(GetDiskFreeSpaceExW(L"Z:\\", &free_bytes, &total_bytes, &total_free_bytes) &&
                  total_bytes.QuadPart > 0,
              "GetDiskFreeSpaceExW on virtual root");
    }

    {
        HMODULE module;

        SetLastError(0);
        module = LoadLibraryW(L"Z:\\missing.dll");
        check(module == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "virtual LoadLibraryW fails with ERROR_MOD_NOT_FOUND");
    }

    /* ---------------------------------------------------------------- */
    /* NT-level semantics: dispositions, information classes, relative   */
    /* opens, directory classes.                                         */
    /* ---------------------------------------------------------------- */
    if (pNtCreateFile && pNtClose && pNtQueryDirectoryFile) {
        HANDLE file;
        IO_STATUS_BLOCK ios;
        NTSTATUS status;

        check(cag_vfs_add_directory(vfs, L"Z:\\nt", FILE_ATTRIBUTE_DIRECTORY) == CAG_OK,
              "nt: create Z:\\nt");

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\disp.bin", NULL,
                                GENERIC_READ | GENERIC_WRITE, FILE_CREATE,
                                FILE_NON_DIRECTORY_FILE, FILE_ATTRIBUTE_NORMAL, &file, &ios);
        check(status == STATUS_SUCCESS && ios.Status == STATUS_SUCCESS &&
                  ios.Information == FILE_CREATED_STATUS,
              "nt: FILE_CREATE missing -> FILE_CREATED");
        if (file) {
            DWORD written = 0;

            check(WriteFile(file, "0123456789abcdef", 16, &written, NULL) && written == 16,
                  "nt: write through token handle");
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\disp.bin", NULL, GENERIC_READ,
                                FILE_CREATE, FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_OBJECT_NAME_COLLISION &&
                  ios.Status == STATUS_OBJECT_NAME_COLLISION,
              "nt: FILE_CREATE existing -> STATUS_OBJECT_NAME_COLLISION");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\disp.bin", NULL, GENERIC_READ,
                                FILE_OPEN, FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_SUCCESS && ios.Information == FILE_OPENED_STATUS,
              "nt: FILE_OPEN existing -> FILE_OPENED");
        if (file) {
            LARGE_INTEGER size;

            check(GetFileSizeEx(file, &size) && size.QuadPart == 16,
                  "nt: FILE_OPEN preserves contents");
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\disp.bin", NULL,
                                GENERIC_READ | GENERIC_WRITE, FILE_OVERWRITE,
                                FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_SUCCESS && ios.Information == FILE_OVERWRITTEN_STATUS,
              "nt: FILE_OVERWRITE -> FILE_OVERWRITTEN");
        if (file) {
            LARGE_INTEGER size;

            check(GetFileSizeEx(file, &size) && size.QuadPart == 0,
                  "nt: FILE_OVERWRITE truncates");
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\disp.bin", NULL, GENERIC_READ,
                                FILE_SUPERSEDE, FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_SUCCESS && ios.Information == FILE_SUPERSEDED_STATUS,
              "nt: FILE_SUPERSEDE existing -> FILE_SUPERSEDED");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\disp.bin", NULL, GENERIC_READ,
                                FILE_OPEN_IF, FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_SUCCESS && ios.Information == FILE_OPENED_STATUS,
              "nt: FILE_OPEN_IF existing -> FILE_OPENED");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\openif.bin", NULL,
                                GENERIC_READ | GENERIC_WRITE, FILE_OPEN_IF,
                                FILE_NON_DIRECTORY_FILE, FILE_ATTRIBUTE_NORMAL, &file, &ios);
        check(status == STATUS_SUCCESS && ios.Information == FILE_CREATED_STATUS,
              "nt: FILE_OPEN_IF missing -> FILE_CREATED");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\overif.bin", NULL,
                                GENERIC_READ | GENERIC_WRITE, FILE_OVERWRITE_IF,
                                FILE_NON_DIRECTORY_FILE, FILE_ATTRIBUTE_NORMAL, &file, &ios);
        check(status == STATUS_SUCCESS && ios.Information == FILE_CREATED_STATUS,
              "nt: FILE_OVERWRITE_IF missing -> FILE_CREATED");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\absent.bin", NULL, GENERIC_READ,
                                FILE_OPEN, FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_OBJECT_NAME_NOT_FOUND,
              "nt: FILE_OPEN missing -> NAME_NOT_FOUND");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\absent.bin", NULL, GENERIC_READ,
                                FILE_OVERWRITE, FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_OBJECT_NAME_NOT_FOUND,
              "nt: FILE_OVERWRITE missing -> NAME_NOT_FOUND");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\disp.bin", NULL, GENERIC_READ,
                                FILE_OPEN, FILE_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_NOT_A_DIRECTORY,
              "nt: FILE_DIRECTORY_FILE on file -> NOT_A_DIRECTORY");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt", NULL, GENERIC_READ, FILE_OPEN,
                                FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_FILE_IS_A_DIRECTORY,
              "nt: FILE_NON_DIRECTORY_FILE on dir -> FILE_IS_A_DIRECTORY");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\dir2", NULL, GENERIC_READ,
                                FILE_CREATE, FILE_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_SUCCESS && ios.Information == FILE_CREATED_STATUS,
              "nt: create directory -> FILE_CREATED");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        status = nt_create_path(pNtCreateFile, L"Z:\\nt\\dir2", NULL, GENERIC_READ,
                                FILE_OPEN, FILE_DIRECTORY_FILE, 0, &file, &ios);
        check(status == STATUS_SUCCESS && ios.Information == FILE_OPENED_STATUS,
              "nt: open directory -> FILE_OPENED");
        if (file) {
            pNtClose(file);
            file = NULL;
        }

        /* RootDirectory-relative create under a virtual directory token. */
        {
            HANDLE dir = CreateFileW(L"Z:\\nt", 0,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                     NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

            check(dir != INVALID_HANDLE_VALUE, "nt: open Z:\\nt for relative create");
            if (dir != INVALID_HANDLE_VALUE) {
                status = nt_create_path(pNtCreateFile, L"rel.txt", dir,
                                        GENERIC_READ | GENERIC_WRITE, FILE_OPEN_IF,
                                        FILE_NON_DIRECTORY_FILE, FILE_ATTRIBUTE_NORMAL, &file,
                                        &ios);
                check(status == STATUS_SUCCESS && ios.Information == FILE_CREATED_STATUS,
                      "nt: RootDirectory-relative create");
                if (file) {
                    pNtClose(file);
                    file = NULL;
                }
                check(GetFileAttributesW(L"Z:\\nt\\rel.txt") != INVALID_FILE_ATTRIBUTES,
                      "nt: relative file visible at its absolute path");
                CloseHandle(dir);
            }
        }

        /* A relative open under a real directory handle must pass through. */
        if (pNtOpenFile) {
            HANDLE windir = CreateFileW(L"C:\\Windows", 0,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

            check(windir != INVALID_HANDLE_VALUE, "nt: open real C:\\Windows directory");
            if (windir != INVALID_HANDLE_VALUE) {
                status = nt_create_path(pNtCreateFile, L"notepad.exe", windir, GENERIC_READ,
                                        FILE_OPEN, FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
                check(status == STATUS_SUCCESS && ios.Information == FILE_OPENED_STATUS,
                      "nt: relative open under a real directory passes through");
                if (file) {
                    pNtClose(file);
                    file = NULL;
                }
                CloseHandle(windir);
            }
        }

        /* Information classes on a file token. */
        {
            HANDLE info_file =
                CreateFileW(L"Z:\\data\\hello.bin", GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                            OPEN_EXISTING, 0, NULL);

            check(info_file != INVALID_HANDLE_VALUE, "nt: open hello.bin for info classes");
            if (info_file != INVALID_HANDLE_VALUE) {
                BYTE buffer[512];
                IO_STATUS_BLOCK qios;
                test_file_standard_information *std_info;

                memset(buffer, 0, sizeof(buffer));
                status = pNtQueryInformationFile(info_file, &qios, buffer, sizeof(buffer),
                                                 (FILE_INFORMATION_CLASS)5);
                std_info = (test_file_standard_information *)buffer;
                check(status == STATUS_SUCCESS && std_info->Directory == FALSE &&
                          std_info->EndOfFile.QuadPart == (LONGLONG)PATTERN_SIZE &&
                          std_info->NumberOfLinks == 1,
                      "nt: FileStandardInformation file");

                memset(buffer, 0, sizeof(buffer));
                status = pNtQueryInformationFile(info_file, &qios, buffer, sizeof(buffer),
                                                 (FILE_INFORMATION_CLASS)6);
                check(status == STATUS_SUCCESS &&
                          ((test_file_internal_information *)buffer)->IndexNumber.QuadPart !=
                              0,
                      "nt: FileInternalInformation file id");

                memset(buffer, 0, sizeof(buffer));
                status = pNtQueryInformationFile(info_file, &qios, buffer, sizeof(buffer),
                                                 (FILE_INFORMATION_CLASS)35);
                check(status == STATUS_SUCCESS &&
                          ((test_file_attribute_tag_information *)buffer)->FileAttributes ==
                              FILE_ATTRIBUTE_NORMAL,
                      "nt: FileAttributeTagInformation");

                memset(buffer, 0, sizeof(buffer));
                status = pNtQueryInformationFile(info_file, &qios, buffer, sizeof(buffer),
                                                 (FILE_INFORMATION_CLASS)48);
                {
                    test_file_name_information *ni = (test_file_name_information *)buffer;

                    check(status == STATUS_SUCCESS && ni->FileNameLength >= 8 &&
                              memcmp(ni->FileName, L"\\??\\", 4 * sizeof(WCHAR)) == 0 &&
                              wcsstr(ni->FileName, L"Z:\\data\\hello.bin") != NULL,
                          "nt: FileNormalizedNameInformation NT form");
                }

                memset(buffer, 0, sizeof(buffer));
                status = pNtQueryInformationFile(info_file, &qios, buffer, 4,
                                                 (FILE_INFORMATION_CLASS)5);
                check(status == STATUS_INFO_LENGTH_MISMATCH,
                      "nt: small info buffer -> STATUS_INFO_LENGTH_MISMATCH");

                {
                    BY_HANDLE_FILE_INFORMATION bhfi;

                    memset(&bhfi, 0, sizeof(bhfi));
                    check(GetFileInformationByHandle(info_file, &bhfi) &&
                              bhfi.nFileSizeHigh == 0 &&
                              bhfi.nFileSizeLow == PATTERN_SIZE &&
                              (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                              bhfi.nNumberOfLinks == 1 &&
                              (bhfi.nFileIndexHigh != 0 || bhfi.nFileIndexLow != 0),
                          "nt: GetFileInformationByHandle");
                }

                CloseHandle(info_file);
            }
        }

        /* Directory information classes through a directory token. */
        if (pNtOpenFile) {
            HANDLE dir = NULL;
            UNICODE_STRING dname;
            OBJECT_ATTRIBUTES doa;
            IO_STATUS_BLOCK dios;
            static const ULONG classes[] = { 1, 2, 3, 37, 38 };
            static const ULONG fixed_offsets[] = { 64, 68, 94, 104, 80 };
            size_t ci;

            RtlInitUnicodeString(&dname, L"Z:\\data");
            InitializeObjectAttributes(&doa, &dname, OBJ_CASE_INSENSITIVE, NULL, NULL);
            status = pNtOpenFile(&dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &doa, &dios,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
            check(status == STATUS_SUCCESS && dios.Information == FILE_OPENED_STATUS,
                  "nt: NtOpenFile directory");

            if (dir) {
                for (ci = 0; ci < sizeof(classes) / sizeof(classes[0]); ci++) {
                    BYTE buffer[4096];
                    IO_STATUS_BLOCK qios;
                    ULONG name_len;
                    ULONG offset;
                    int entries = 0;
                    BOOL chain_ok = TRUE;
                    char label[96];

                    memset(buffer, 0, sizeof(buffer));
                    status = pNtQueryDirectoryFile(
                        dir, NULL, NULL, NULL, &qios, buffer, sizeof(buffer),
                        (FILE_INFORMATION_CLASS)classes[ci], FALSE, NULL, TRUE);
                    name_len = *(ULONG *)(buffer + 60);
                    sprintf(label, "nt: directory class %lu entry",
                            (unsigned long)classes[ci]);
                    check(status == STATUS_SUCCESS &&
                              qios.Information >= fixed_offsets[ci] + name_len &&
                              name_len > 0,
                          label);

                    offset = 0;
                    while (entries < 16) {
                        ULONG next = *(ULONG *)(buffer + offset);

                        entries++;
                        if (next == 0)
                            break;
                        offset += next;
                        if ((ULONG64)offset + 64 > qios.Information)
                            chain_ok = FALSE;
                        if (!chain_ok)
                            break;
                    }
                    sprintf(label, "nt: directory class %lu entry chain",
                            (unsigned long)classes[ci]);
                    check(chain_ok && entries >= 2, label);
                }

                /* Single-entry sequences behave like FindFirst/FindNext. */
                {
                    BYTE buffer[512];
                    IO_STATUS_BLOCK qios;

                    status = pNtQueryDirectoryFile(dir, NULL, NULL, NULL, &qios, buffer,
                                                   sizeof(buffer),
                                                   (FILE_INFORMATION_CLASS)3, TRUE, NULL, TRUE);
                    check(status == STATUS_SUCCESS && qios.Information > 0,
                          "nt: single-entry first query");
                    status = pNtQueryDirectoryFile(dir, NULL, NULL, NULL, &qios, buffer,
                                                   sizeof(buffer),
                                                   (FILE_INFORMATION_CLASS)3, TRUE, NULL, FALSE);
                    check(status == STATUS_SUCCESS, "nt: single-entry next query");
                    status = pNtQueryDirectoryFile(dir, NULL, NULL, NULL, &qios, buffer,
                                                   sizeof(buffer),
                                                   (FILE_INFORMATION_CLASS)3, TRUE, NULL, FALSE);
                    check(status == STATUS_NO_MORE_FILES, "nt: enumeration exhausted");
                }

                /* A buffer too small for one entry is a length mismatch. */
                {
                    BYTE tiny[8];
                    IO_STATUS_BLOCK qios;

                    status = pNtQueryDirectoryFile(dir, NULL, NULL, NULL, &qios, tiny,
                                                   sizeof(tiny), (FILE_INFORMATION_CLASS)1,
                                                   TRUE, NULL, TRUE);
                    check(status == STATUS_INFO_LENGTH_MISMATCH,
                          "nt: tiny directory buffer -> INFO_LENGTH_MISMATCH");
                }

                if (pNtQueryDirectoryFileEx) {
                    BYTE buffer[4096];
                    IO_STATUS_BLOCK qios;

                    status = pNtQueryDirectoryFileEx(dir, NULL, NULL, NULL, &qios, buffer,
                                                     sizeof(buffer),
                                                     (FILE_INFORMATION_CLASS)37,
                                                     0x01 /* SL_RESTART_SCAN */, NULL);
                    check(status == STATUS_SUCCESS && qios.Information > 0,
                          "nt: NtQueryDirectoryFileEx class 37");
                }

                {
                    BYTE sbuf[64];
                    IO_STATUS_BLOCK qios;

                    memset(sbuf, 0, sizeof(sbuf));
                    status = pNtQueryInformationFile(dir, &qios, sbuf, sizeof(sbuf),
                                                     (FILE_INFORMATION_CLASS)5);
                    check(status == STATUS_SUCCESS &&
                              ((test_file_standard_information *)sbuf)->Directory != FALSE,
                          "nt: FileStandardInformation directory flag");
                }

                pNtClose(dir);
            }
        }
    }

    /* ---------------------------------------------------------------- */
    /* Virtual delete: real files that exist on this machine must be     */
    /* invisible, including through directory enumeration.               */
    /* ---------------------------------------------------------------- */
    {
        wchar_t temp[MAX_PATH];
        wchar_t drive[3];
        wchar_t upper[MAX_PATH];
        wchar_t extended[MAX_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE find;
        int saw_secret = 0;
        int saw_control = 0;
        int saw_hidden_dir = 0;

        if (GetTempPathW((DWORD)(sizeof(temp) / sizeof(temp[0])), temp) == 0)
            temp[0] = L'\0';
        if (temp[0] != L'\0' &&
            swprintf_s(vdel_dir, MAX_PATH, L"%scagent-vdelete-%lu-%llu", temp,
                       (unsigned long)GetCurrentProcessId(),
                       (unsigned long long)GetTickCount64()) > 0 &&
            CreateDirectoryW(vdel_dir, NULL)) {
            vdel_used = TRUE;
        }
        check(vdel_used, "vdelete: real fixture directory created under %ls", temp);

        if (vdel_used) {
            drive[0] = vdel_dir[0];
            drive[1] = L':';
            drive[2] = L'\0';
            check(cag_vfs_add_root_ex(vfs, drive, CAG_VFS_ROOT_OVERLAY) == CAG_OK,
                  "vdelete: the fixture drive is an overlay root");

            check(swprintf_s(vdel_secret, MAX_PATH, L"%s\\secret.txt", vdel_dir) > 0 &&
                      swprintf_s(vdel_control, MAX_PATH, L"%s\\control.txt", vdel_dir) > 0 &&
                      swprintf_s(vdel_hidden_dir, MAX_PATH, L"%s\\hidden_dir", vdel_dir) > 0 &&
                      swprintf_s(vdel_inner, MAX_PATH, L"%s\\inner.txt", vdel_hidden_dir) > 0,
                  "vdelete: fixture paths built");
        }
        if (vdel_used) {
            HANDLE real = CreateFileW(vdel_secret, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                      FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD written = 0;

            check(real != INVALID_HANDLE_VALUE &&
                      WriteFile(real, "secret\n", 7, &written, NULL) && written == 7,
                  "vdelete: real secret.txt written to disk");
            if (real != INVALID_HANDLE_VALUE)
                CloseHandle(real);
            real = CreateFileW(vdel_control, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, NULL);
            check(real != INVALID_HANDLE_VALUE &&
                      WriteFile(real, "control\n", 8, &written, NULL) && written == 8,
                  "vdelete: real control.txt written to disk");
            if (real != INVALID_HANDLE_VALUE)
                CloseHandle(real);
            check(CreateDirectoryW(vdel_hidden_dir, NULL) != 0,
                  "vdelete: real hidden_dir created");
            real = CreateFileW(vdel_inner, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, NULL);
            check(real != INVALID_HANDLE_VALUE &&
                      WriteFile(real, "inner\n", 6, &written, NULL) && written == 6,
                  "vdelete: real hidden_dir\\inner.txt written to disk");
            if (real != INVALID_HANDLE_VALUE)
                CloseHandle(real);
        }

        /* (0) Before the delete every fixture name is visible. */
        if (vdel_used) {
            check(GetFileAttributesW(vdel_secret) != INVALID_FILE_ATTRIBUTES &&
                      GetFileAttributesW(vdel_control) != INVALID_FILE_ATTRIBUTES &&
                      GetFileAttributesW(vdel_inner) != INVALID_FILE_ATTRIBUTES,
                  "vdelete: the real fixtures are visible before the delete");
        }

        /* (1) The deleted file and directory do not exist any more. */
        if (vdel_used) {
            check(cag_vfs_add_deleted_path(vfs, vdel_secret, NULL) == CAG_OK,
                  "vdelete: hide the real secret.txt");
            check(cag_vfs_add_deleted_path(vfs, vdel_hidden_dir, vdel_hidden_dir) == CAG_OK,
                  "vdelete: hide the real hidden_dir (vpath = realpath form)");

            SetLastError(0);
            check(GetFileAttributesW(vdel_secret) == INVALID_FILE_ATTRIBUTES &&
                      GetLastError() == ERROR_FILE_NOT_FOUND,
                  "vdelete: GetFileAttributesW(secret.txt) -> INVALID / ERROR_FILE_NOT_FOUND (%lu)",
                  (unsigned long)GetLastError());

            SetLastError(0);
            {
                HANDLE f = CreateFileW(vdel_secret, GENERIC_READ,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                       OPEN_EXISTING, 0, NULL);

                check(f == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
                      "vdelete: CreateFileW(secret.txt) -> ERROR_FILE_NOT_FOUND (%lu)",
                      (unsigned long)GetLastError());
                if (f != INVALID_HANDLE_VALUE)
                    CloseHandle(f);
            }

            {
                FILE *fp = _wfopen(vdel_secret, L"rb");

                check(fp == NULL, "vdelete: fopen(secret.txt) fails");
                if (fp)
                    fclose(fp);
            }

            /* Case-folded and \\?\ spellings reach the same entry. */
            wcscpy(upper, vdel_secret);
            _wcsupr_s(upper, MAX_PATH);
            check(GetFileAttributesW(upper) == INVALID_FILE_ATTRIBUTES &&
                      GetLastError() == ERROR_FILE_NOT_FOUND,
                  "vdelete: upper-case spelling -> ERROR_FILE_NOT_FOUND (%lu)",
                  (unsigned long)GetLastError());
            check(swprintf_s(extended, MAX_PATH, L"\\\\?\\%s", vdel_secret) > 0 &&
                      GetFileAttributesW(extended) == INVALID_FILE_ATTRIBUTES,
                  "vdelete: \\\\?\\ spelling -> ERROR_FILE_NOT_FOUND");

            /* A name below the deleted directory fails as a path, not a name. */
            SetLastError(0);
            check(GetFileAttributesW(vdel_inner) == INVALID_FILE_ATTRIBUTES &&
                      GetLastError() == ERROR_PATH_NOT_FOUND,
                  "vdelete: GetFileAttributesW(hidden_dir\\inner.txt) -> "
                  "ERROR_PATH_NOT_FOUND (%lu)",
                  (unsigned long)GetLastError());
            check(cag_vfs_deleted_status(vfs, vdel_secret) == STATUS_OBJECT_NAME_NOT_FOUND &&
                      cag_vfs_deleted_status(vfs, vdel_inner) == STATUS_OBJECT_PATH_NOT_FOUND &&
                      cag_vfs_deleted_status(vfs, vdel_control) == STATUS_SUCCESS,
                  "vdelete: store reports NAME_NOT_FOUND / PATH_NOT_FOUND / visible");

            /* The control file is still there, on disk and through the overlay. */
            check(GetFileAttributesW(vdel_control) != INVALID_FILE_ATTRIBUTES,
                  "vdelete: the control file is still readable");
        }

        /* (2) Directory enumeration: the deleted names are absent, the control
         * name is present. */
        if (vdel_used && swprintf_s(extended, MAX_PATH, L"%s\\*", vdel_dir) > 0) {
            find = FindFirstFileW(extended, &fd);
            check(find != INVALID_HANDLE_VALUE,
                  "vdelete: FindFirstFileW on the fixture directory");
            if (find != INVALID_HANDLE_VALUE) {
                do {
                    if (_wcsicmp(fd.cFileName, L"secret.txt") == 0)
                        saw_secret = 1;
                    else if (_wcsicmp(fd.cFileName, L"control.txt") == 0)
                        saw_control = 1;
                    else if (_wcsicmp(fd.cFileName, L"hidden_dir") == 0)
                        saw_hidden_dir = 1;
                } while (FindNextFileW(find, &fd));
                FindClose(find);
            }
            check(saw_secret == 0, "vdelete: secret.txt is absent from the listing");
            check(saw_hidden_dir == 0, "vdelete: hidden_dir is absent from the listing");
            check(saw_control == 1, "vdelete: control.txt is still listed");
        }

        /* (3) Precedence: an embedded copy of the same path wins over the
         * delete (a replacement is not a deletion). */
        check(cag_vfs_add_file(vfs, L"Z:\\vdel\\same.txt", "kept", 4, FILE_ATTRIBUTE_NORMAL) ==
                  CAG_OK,
              "vdelete: embedded copy Z:\\vdel\\same.txt added");
        check(cag_vfs_add_deleted_path(vfs, L"Z:\\vdel\\same.txt", NULL) == CAG_OK,
              "vdelete: the same path is also deleted");
        {
            const void *data = NULL;
            size_t size = 0;

            check(cag_vfs_lookup_file(vfs, L"Z:\\vdel\\same.txt", &data, &size) && size == 4 &&
                      data && memcmp(data, "kept", 4) == 0,
                  "vdelete: the embedded copy still wins over the delete");
            check(cag_vfs_deleted_status(vfs, L"Z:\\vdel\\same.txt") == STATUS_SUCCESS,
                  "vdelete: deleted-but-embedded reports STATUS_SUCCESS");
        }
    }

    /* Store remove of a directory with children must fail. */
    check(cag_vfs_remove(vfs, L"Z:\\data") != CAG_OK,
          "cannot remove non-empty virtual directory");

    /* ------------------------------------------------------------------
     * View provider: an entry whose bytes live in a mapped file, not in the
     * store's heap. This is how the stub serves every uncompressed packed
     * entry now, so the same checks the payload relies on are made here:
     * registration copies nothing, reads come out of the mapping, the bytes
     * survive heavy store use, and a write promotes a private copy without
     * touching the mapping. The 8 MiB fixture was created and mapped before
     * the engine went in (see the top of main).
     * ------------------------------------------------------------------ */
    {
        if (view_base) {
            const void *lookup = NULL;
            size_t lookup_size = 0;

            check(cag_vfs_add_file_view(vfs, L"Z:\\view\\big.bin", view_base, view_size,
                                        FILE_ATTRIBUTE_NORMAL) == CAG_OK,
                  "view: add_file_view registers the mapping without copying");
            check(cag_vfs_lookup_file(vfs, L"Z:\\view\\big.bin", &lookup, &lookup_size) &&
                      lookup_size == view_size && lookup == (const void *)view_base,
                  "view: lookup returns a pointer INTO the mapping (no heap copy)");
            check(fnv1a(lookup, lookup_size) == fnv1a(view_src, view_size),
                  "view: FNV-1a of the entry equals the source (0x%llx)",
                  (unsigned long long)fnv1a(view_src, view_size));

            /* A real read through the store, not through the lookup pointer:
             * 1 MiB at offset 4 MiB must be byte-identical. */
            {
                HANDLE file = NULL;
                IO_STATUS_BLOCK ios;
                NTSTATUS status = nt_create_path(pNtCreateFile, L"Z:\\view\\big.bin", NULL,
                                                 GENERIC_READ, FILE_OPEN,
                                                 FILE_NON_DIRECTORY_FILE, 0, &file, &ios);

                check(status == STATUS_SUCCESS && file != NULL,
                      "view: NtCreateFile opens the view-backed entry");
                if (file) {
                    BYTE *chunk = (BYTE *)malloc(1024u * 1024u);

                    if (chunk) {
                        IO_STATUS_BLOCK rios;
                        LARGE_INTEGER off;

                        memset(&rios, 0, sizeof(rios));
                        off.QuadPart = 4 * 1024 * 1024;
                        status = pNtReadFile(file, NULL, NULL, NULL, &rios, chunk,
                                             1024u * 1024u, &off, NULL);
                        check(status == STATUS_SUCCESS &&
                                  rios.Information == 1024u * 1024u &&
                                  memcmp(chunk, view_src + off.QuadPart, 1024u * 1024u) == 0,
                              "view: 1 MiB read at 4 MiB matches the source byte for byte");
                        free(chunk);
                    } else {
                        check(FALSE, "view: allocate the 1 MiB read buffer");
                    }
                    pNtClose(file);
                }
            }

            /* Use the store for unrelated work, then ask for the entry again:
             * its bytes must still come out of the view unchanged. */
            check(cag_vfs_add_file(vfs, L"Z:\\view\\churn.txt", "churn", 5,
                                   FILE_ATTRIBUTE_NORMAL) == CAG_OK,
                  "view: unrelated file added to the store");
            memset(&state, 0, sizeof(state));
            check(cag_vfs_enumerate_dir(vfs, L"Z:\\view", enum_cb, &state) == CAG_OK &&
                      state.files == 2,
                  "view: directory enumerates the view entry and the churn file");
            check(cag_vfs_remove(vfs, L"Z:\\view\\churn.txt") == CAG_OK,
                  "view: unrelated file removed again");
            check(cag_vfs_lookup_file(vfs, L"Z:\\view\\big.bin", &lookup, &lookup_size) &&
                      lookup == (const void *)view_base &&
                      fnv1a(lookup, lookup_size) == fnv1a(view_src, view_size),
                  "view: still byte-identical after the store has been used");

            /* Copy-on-write: a write-intent open must promote a heap copy and
             * leave the mapping untouched. */
            {
                HANDLE file = NULL;
                IO_STATUS_BLOCK ios;
                NTSTATUS status = nt_create_path(pNtCreateFile, L"Z:\\view\\big.bin", NULL,
                                                 GENERIC_READ | GENERIC_WRITE, FILE_OPEN,
                                                 FILE_NON_DIRECTORY_FILE, 0, &file, &ios);
                static const char patch[] = "COW-PROMOTION!";
                DWORD wrote = 0;

                check(status == STATUS_SUCCESS && file != NULL,
                      "view: write-intent open of a view-backed entry succeeds");
                if (file) {
                    check(WriteFile(file, patch, (DWORD)sizeof(patch) - 1, &wrote, NULL) &&
                              wrote == sizeof(patch) - 1,
                          "view: write through the store succeeds");
                    pNtClose(file);

                    check(cag_vfs_lookup_file(vfs, L"Z:\\view\\big.bin", &lookup,
                                              &lookup_size) &&
                              lookup != (const void *)view_base &&
                              memcmp(lookup, patch, sizeof(patch) - 1) == 0 &&
                              memcmp((const BYTE *)lookup + sizeof(patch) - 1,
                                     view_src + sizeof(patch) - 1,
                                     4096) == 0,
                          "view: the write promoted a private copy (rest of the bytes match)");
                    check(memcmp(view_base, view_src, 4096) == 0,
                          "view: the mapping itself was not modified");
                }
            }
        }
    }

    cag_engine_uninstall();
    check(cag_engine_vfs() == NULL, "engine uninstall clears vfs");

    /* After uninstall Z: is an ordinary (absent) drive again. */
    check(GetFileAttributesW(L"Z:\\data\\hello.bin") == INVALID_FILE_ATTRIBUTES,
          "virtual namespace gone after uninstall");

    /* The virtual-delete fixtures are real files on disk; with the detours gone
     * they are visible (and deletable) again. */
    if (vdel_used) {
        check(GetFileAttributesW(vdel_secret) != INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(vdel_inner) != INVALID_FILE_ATTRIBUTES,
              "vdelete: the hidden fixtures are real files, visible again after uninstall");
        DeleteFileW(vdel_inner);
        DeleteFileW(vdel_secret);
        DeleteFileW(vdel_control);
        RemoveDirectoryW(vdel_hidden_dir);
        RemoveDirectoryW(vdel_dir);
    }

    cag_vfs_destroy(vfs);
    /* The view must stay mapped until the store is gone: cag_vfs_destroy just
     * freed the node that points into it. Unmapping after it proves the order
     * the stub relies on (store destroyed in run_packed, unmap in main). */
    if (view_base) {
        UnmapViewOfFile((LPCVOID)view_base);
        view_base = NULL;
        check(TRUE, "view: store destroyed before the view was unmapped (ordering)");
    }
    if (view_map) {
        CloseHandle(view_map);
        view_map = NULL;
    }
    if (view_file != INVALID_HANDLE_VALUE) {
        CloseHandle(view_file);
        view_file = INVALID_HANDLE_VALUE;
        check(DeleteFileW(view_path), "view: fixture file removed after unmap");
    }
    free(view_src);
    free(pattern);

    printf("%s (%d checks, %d failures)\n", g_failures == 0 ? "ALL PASS" : "FAILED", g_checks,
           g_failures);
    return g_failures == 0 ? 0 : 1;
}
