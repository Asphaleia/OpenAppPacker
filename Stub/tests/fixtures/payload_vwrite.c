/*
 * payload_vwrite.c -- proves, from inside a packed CAgent stub, that a pack
 * built with --virtualize-writes keeps every write in the in-process store.
 *
 * tests/test_vwrite.c creates the real fixtures on disk and hands their paths
 * over in the environment, so this program never guesses:
 *
 *   CAG_VWRITE_DIR            the real fixture directory
 *   CAG_VWRITE_TARGET         a real 64-byte file: opened read+write, patched
 *   CAG_VWRITE_PATCH          16 characters written at offset 0 of the target
 *   CAG_VWRITE_NEW            a path that does not exist: created here
 *   CAG_VWRITE_NEW_RENAMED    where the new file is moved to
 *   CAG_VWRITE_DEL            a real file: deleted here
 *   CAG_VWRITE_CONTROL        a real file: opened read-only, never written
 *   CAG_VWRITE_MKDIR          a path that does not exist: created + removed
 *   CAG_VWRITE_RMDIR          a real empty directory: removed here
 *   CAG_VWRITE_TARGET_RENAMED where the (patched) target is moved to
 *   CAG_VWRITE_RENAME         1 to run the rename cases (virtual run only)
 *
 * Every case prints what it observed. The process exits 0 only when every
 * check matched -- in both modes, because every check is about what the
 * payload itself sees. Whether the real disk changed is decided by the parent
 * test, which owns the file system outside the sandbox.
 */

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define TARGET_SIZE 64

static int g_fail;

static void condition(const char *id, const char *what, int ok)
{
    printf("VWRITE %s %-52s %s\n", id, what, ok ? "OK" : "MISMATCH");
    if (!ok)
        g_fail++;
    fflush(stdout);
}

static void observed(const char *id, const char *what, long long got, long long want)
{
    printf("VWRITE %s %-52s got=%lld want=%lld %s\n", id, what, got, want,
           got == want ? "OK" : "MISMATCH");
    if (got != want)
        g_fail++;
    fflush(stdout);
}

static BOOL env_path(const wchar_t *name, wchar_t *out, DWORD cch, BOOL required)
{
    DWORD n = GetEnvironmentVariableW(name, out, cch);

    if (n == 0 || n >= cch) {
        if (required) {
            printf("VWRITE setup missing environment variable %ls\n", name);
            g_fail++;
        }
        out[0] = L'\0';
        return FALSE;
    }
    return TRUE;
}

static void sha256_hex(const void *data, size_t size, char *hex)
{
    BCRYPT_ALG_HANDLE alg = NULL;
    UCHAR digest[32];
    NTSTATUS status;
    size_t i;

    hex[0] = '\0';
    status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (status < 0)
        return;
    status = BCryptHash(alg, NULL, 0, (PUCHAR)data, (ULONG)size, digest, sizeof(digest));
    BCryptCloseAlgorithmProvider(alg, 0);
    if (status < 0)
        return;
    for (i = 0; i < sizeof(digest); i++)
        sprintf_s(hex + i * 2, 3, "%02x", digest[i]);
    hex[64] = '\0';
}

static BOOL read_all(const wchar_t *path, void *buf, DWORD want, DWORD *got)
{
    HANDLE file;
    BOOL ok;

    *got = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = ReadFile(file, buf, want, got, NULL);
    CloseHandle(file);
    return ok;
}

int main(void)
{
    wchar_t dir[1024], target[1024], new_path[1024], new_renamed[1024];
    wchar_t del[1024], control[1024], mkdir_path[1024], rmdir_path[1024];
    wchar_t target_renamed[1024], patch[64], pattern[1200];
    char patch_bytes[64];
    int patch_len = 0;
    char hex[80];
    unsigned char before[TARGET_SIZE];
    unsigned char after[TARGET_SIZE];
    unsigned char expected[TARGET_SIZE];
    DWORD got = 0;
    DWORD written = 0;
    LARGE_INTEGER size;
    HANDLE file;
    BOOL rename_cases;
    int listed_new = 0, listed_control = 0, listed_deleted = 0, listed_rmdir = 0;
    int listed_mkdir = 0, listed_new_renamed = 0;
    WIN32_FIND_DATAW fd;
    HANDLE find;
    BY_HANDLE_FILE_INFORMATION bhfi;
    unsigned long long control_index = 0;
    int have_control_index = 0;

    if (!env_path(L"CAG_VWRITE_DIR", dir, 1024, TRUE) ||
        !env_path(L"CAG_VWRITE_TARGET", target, 1024, TRUE) ||
        !env_path(L"CAG_VWRITE_PATCH", patch, 64, TRUE) ||
        !env_path(L"CAG_VWRITE_NEW", new_path, 1024, TRUE) ||
        !env_path(L"CAG_VWRITE_NEW_RENAMED", new_renamed, 1024, TRUE) ||
        !env_path(L"CAG_VWRITE_DEL", del, 1024, TRUE) ||
        !env_path(L"CAG_VWRITE_CONTROL", control, 1024, TRUE) ||
        !env_path(L"CAG_VWRITE_MKDIR", mkdir_path, 1024, TRUE) ||
        !env_path(L"CAG_VWRITE_RMDIR", rmdir_path, 1024, TRUE) ||
        !env_path(L"CAG_VWRITE_TARGET_RENAMED", target_renamed, 1024, TRUE))
        return 2;
    rename_cases = env_path(L"CAG_VWRITE_RENAME", pattern, 8, FALSE) &&
                   pattern[0] == L'1';

    /* The patch travels as UTF-16 in the environment; write its bytes. */
    patch_len = WideCharToMultiByte(CP_ACP, 0, patch, -1, patch_bytes, sizeof(patch_bytes),
                                    NULL, NULL);
    if (patch_len <= 0) {
        printf("VWRITE setup cannot convert the patch text\n");
        return 2;
    }
    patch_len--; /* drop the terminator */
    if (patch_len != 16) {
        printf("VWRITE setup patch text is %d bytes, expected 16\n", patch_len);
        return 2;
    }

    printf("VWRITE: running as %ls\n", GetCommandLineW());
    fflush(stdout);

    /* (a) Existing real file, read+write: the payload's writes must stick for
     * the payload, and the bytes it reads back must be exactly the write
     * applied to the original content. */
    SetLastError(0);
    file = CreateFileW(target, GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    condition("a1", "CreateFileW(target, GENERIC_READ|GENERIC_WRITE)",
              file != INVALID_HANDLE_VALUE);
    if (file == INVALID_HANDLE_VALUE) {
        printf("VWRITE a1 error=%lu\n", (unsigned long)GetLastError());
        return 3;
    }
    memset(&size, 0, sizeof(size));
    condition("a2", "GetFileSizeEx(target) == 64",
              GetFileSizeEx(file, &size) && size.QuadPart == TARGET_SIZE);
    observed("a3", "GetFileSizeEx(target)", (long long)size.QuadPart, TARGET_SIZE);

    condition("a4", "ReadFile(target) original 64 bytes",
              ReadFile(file, before, TARGET_SIZE, &got, NULL) && got == TARGET_SIZE);

    /* expected = patch (16 bytes) followed by the original tail */
    memset(expected, 0, sizeof(expected));
    memcpy(expected, patch_bytes, 16);
    memcpy(expected + 16, before + 16, TARGET_SIZE - 16);

    condition("a5", "SetFilePointer(0)",
              SetFilePointer(file, 0, NULL, FILE_BEGIN) == 0);
    condition("a6", "WriteFile(16 bytes)",
              WriteFile(file, patch_bytes, 16, &written, NULL) && written == 16);
    FlushFileBuffers(file);
    CloseHandle(file);

    memset(after, 0, sizeof(after));
    condition("a7", "reopen target read-only, read 64",
              read_all(target, after, TARGET_SIZE, &got) && got == TARGET_SIZE);
    condition("a8", "reopened content == patch + original tail",
              memcmp(after, expected, TARGET_SIZE) == 0);
    sha256_hex(after, TARGET_SIZE, hex);
    printf("VWRITE a9 view_sha256=%s\n", hex);
    fflush(stdout);

    file = CreateFileW(target, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file != INVALID_HANDLE_VALUE) {
        memset(&bhfi, 0, sizeof(bhfi));
        condition("a10", "GetFileSizeEx after reopen == 64",
                  GetFileSizeEx(file, &size) && size.QuadPart == TARGET_SIZE);
        condition("a11", "GetFileInformationByHandle(target)",
                  GetFileInformationByHandle(file, &bhfi));
        observed("a12", "GetFileInformationByHandle size",
                 (long long)bhfi.nFileSizeLow, TARGET_SIZE);
        CloseHandle(file);
    } else {
        condition("a10", "reopen target for attributes", 0);
    }

    /* (c) Brand-new file: created, written, read back, and listed in its
     * directory's enumeration. */
    file = CreateFileW(new_path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                       NULL);
    condition("c1", "CreateFileW(new, CREATE_NEW)", file != INVALID_HANDLE_VALUE);
    if (file != INVALID_HANDLE_VALUE) {
        static const char text[] = "brand-new-virtual-file-32-bytes";
        condition("c2", "WriteFile(new, 32 bytes)",
                  WriteFile(file, text, 31, &written, NULL) && written == 31);
        CloseHandle(file);
        memset(after, 0, sizeof(after));
        condition("c3", "reopen new read-only, read 31",
                  read_all(new_path, after, 31, &got) && got == 31 &&
                      memcmp(after, text, 31) == 0);
        sha256_hex(after, 31, hex);
        printf("VWRITE c4 new_sha256=%s\n", hex);
        fflush(stdout);
        {
            DWORD attrs = GetFileAttributesW(new_path);

            condition("c5", "GetFileAttributesW(new) is a normal file",
                      attrs != INVALID_FILE_ATTRIBUTES &&
                          !(attrs & FILE_ATTRIBUTE_DIRECTORY));
        }
    }

    /* (d) Delete a real file: gone from the payload's view. */
    condition("d1", "DeleteFileW(del)", DeleteFileW(del) != 0);
    SetLastError(0);
    {
        DWORD attrs = GetFileAttributesW(del);

        condition("d2", "GetFileAttributesW(del) INVALID",
                  attrs == INVALID_FILE_ATTRIBUTES);
        observed("d3", "GetFileAttributesW(del) error", (long)GetLastError(),
                 ERROR_FILE_NOT_FOUND);
    }
    SetLastError(0);
    file = CreateFileW(del, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    observed("d4", "CreateFileW(del) error", (long)GetLastError(), ERROR_FILE_NOT_FOUND);
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);

    /* (e) Directory create/remove, including a real directory. */
    SetLastError(0);
    condition("e1", "CreateDirectoryW(mkdir)", CreateDirectoryW(mkdir_path, NULL) != 0);
    {
        DWORD attrs = GetFileAttributesW(mkdir_path);

        condition("e2", "GetFileAttributesW(mkdir) is a directory",
                  attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY));
    }
    condition("e3", "RemoveDirectoryW(mkdir)", RemoveDirectoryW(mkdir_path) != 0);
    condition("e4", "GetFileAttributesW(mkdir) INVALID",
              GetFileAttributesW(mkdir_path) == INVALID_FILE_ATTRIBUTES);
    condition("e5", "RemoveDirectoryW(real rmdir)", RemoveDirectoryW(rmdir_path) != 0);
    condition("e6", "GetFileAttributesW(real rmdir) INVALID",
              GetFileAttributesW(rmdir_path) == INVALID_FILE_ATTRIBUTES);

    /* (f) A read-only open is the real file: the legacy file index reported
     * for this handle is the one the real file has on disk (a store token
     * would report the store's synthetic id). */
    file = CreateFileW(control, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    condition("f1", "CreateFileW(control, GENERIC_READ)", file != INVALID_HANDLE_VALUE);
    if (file != INVALID_HANDLE_VALUE) {
        memset(after, 0, sizeof(after));
        condition("f2", "ReadFile(control) 40 bytes",
                  ReadFile(file, after, 40, &got, NULL) && got == 40);
        sha256_hex(after, got, hex);
        printf("VWRITE f2 view_sha256=%s\n", hex);
        fflush(stdout);
        memset(&bhfi, 0, sizeof(bhfi));
        if (GetFileInformationByHandle(file, &bhfi)) {
            control_index = ((unsigned long long)bhfi.nFileIndexHigh << 32) |
                            (unsigned long long)bhfi.nFileIndexLow;
            have_control_index = 1;
        }
        condition("f3", "GetFileReportedSize(control) == 40",
                  GetFileSizeEx(file, &size) && size.QuadPart == 40);
        CloseHandle(file);
    }
    if (have_control_index)
        printf("VWRITE f4 control_file_index=%llu\n", control_index);
    fflush(stdout);

    /* (h/i) Append intent and FILE_WRITE_ATTRIBUTES: both are writes, so both
     * must land in the store. Only run for the redirected pack; the default
     * pack would change the real file and spoil the disk checks. */
    if (rename_cases) {
        file = CreateFileW(target, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        condition("h1", "CreateFileW(target, FILE_APPEND_DATA)", file != INVALID_HANDLE_VALUE);
        if (file != INVALID_HANDLE_VALUE) {
            condition("h2", "WriteFile(8 bytes, append)",
                      WriteFile(file, "APPENDED", 8, &written, NULL) && written == 8);
            condition("h3", "GetFileSizeEx(target) == 72 after append",
                      GetFileSizeEx(file, &size) && size.QuadPart == 72);
            CloseHandle(file);
            file = CreateFileW(target, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (file != INVALID_HANDLE_VALUE) {
                memset(after, 0, sizeof(after));
                condition("h4", "appended bytes read back at offset 64",
                          SetFilePointer(file, TARGET_SIZE, NULL, FILE_BEGIN) == TARGET_SIZE &&
                              ReadFile(file, after, 8, &got, NULL) && got == 8 &&
                              memcmp(after, "APPENDED", 8) == 0);
                CloseHandle(file);
            } else {
                condition("h4", "reopen target after append", 0);
            }
        }

        file = CreateFileW(target, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        condition("i1", "CreateFileW(target, FILE_WRITE_ATTRIBUTES)",
                  file != INVALID_HANDLE_VALUE);
        if (file != INVALID_HANDLE_VALUE) {
            FILETIME stamp;
            ULARGE_INTEGER ticks;

            ticks.QuadPart = 132223104000000000ull; /* 2020-01-01 00:00:00 UTC */
            stamp.dwLowDateTime = ticks.LowPart;
            stamp.dwHighDateTime = ticks.HighPart;
            condition("i2", "SetFileTime(write time)", SetFileTime(file, NULL, NULL, &stamp));
            memset(&bhfi, 0, sizeof(bhfi));
            condition("i3", "GetFileInformationByHandle reports the new write time",
                      GetFileInformationByHandle(file, &bhfi) &&
                          bhfi.ftLastWriteTime.dwLowDateTime == stamp.dwLowDateTime &&
                          bhfi.ftLastWriteTime.dwHighDateTime == stamp.dwHighDateTime);
            CloseHandle(file);
        }
    }

    /* (j) A redirected file still maps: the section is built from the store
     * bytes, so a read-only view equals what ReadFile returns. */
    if (rename_cases) {
        file = CreateFileW(target, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        condition("j1", "CreateFileW(target) for mapping", file != INVALID_HANDLE_VALUE);
        if (file != INVALID_HANDLE_VALUE) {
            HANDLE mapping = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);

            condition("j2", "CreateFileMapping(target, PAGE_READONLY)",
                      mapping != NULL);
            if (mapping) {
                const unsigned char *view =
                    (const unsigned char *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);

                condition("j3", "MapViewOfFile(target)", view != NULL);
                if (view) {
                    condition("j4", "mapped 64 bytes == the patched content",
                              memcmp(view, expected, TARGET_SIZE) == 0);
                    condition("j5", "mapped byte 64 starts the appended text",
                              memcmp(view + TARGET_SIZE, "APPENDED", 8) == 0);
                    UnmapViewOfFile(view);
                }
                CloseHandle(mapping);
            }
            CloseHandle(file);
        }
    }

    /* (g) Rename inside the virtual layer. The new file moves between two
     * names that never exist on disk; the real target moves onto a name that
     * does not exist on disk while its real file stays where it was. */
    if (rename_cases) {
        condition("g1", "MoveFileExW(new -> new_renamed)",
                  MoveFileExW(new_path, new_renamed, 0) != 0);
        condition("g2", "GetFileAttributesW(old new name) INVALID",
                  GetFileAttributesW(new_path) == INVALID_FILE_ATTRIBUTES);
        memset(after, 0, sizeof(after));
        condition("g3", "renamed new file reads back",
                  read_all(new_renamed, after, 31, &got) && got == 31 &&
                      memcmp(after, "brand-new-virtual-file-32-bytes", 31) == 0);

        condition("g4", "MoveFileExW(target -> target_renamed)",
                  MoveFileExW(target, target_renamed, 0) != 0);
        condition("g5", "GetFileAttributesW(target) INVALID after rename",
                  GetFileAttributesW(target) == INVALID_FILE_ATTRIBUTES);
        memset(after, 0, sizeof(after));
        condition("g6", "renamed target reads back the patched content",
                  read_all(target_renamed, after, TARGET_SIZE, &got) &&
                      got == TARGET_SIZE && memcmp(after, expected, TARGET_SIZE) == 0);
        sha256_hex(after, TARGET_SIZE, hex);
        printf("VWRITE g7 renamed_target_sha256=%s\n", hex);
        fflush(stdout);
    }

    /* (b/m) One directory listing at the end: the new names are there, the
     * deleted ones are not. */
    if (swprintf_s(pattern, 1200, L"%s\\*", dir) > 0) {
        find = FindFirstFileW(pattern, &fd);
        if (find == INVALID_HANDLE_VALUE) {
            printf("VWRITE m1 FindFirstFileW failed, error=%lu\n",
                   (unsigned long)GetLastError());
            g_fail++;
        } else {
            do {
                if (_wcsicmp(fd.cFileName, L"control.txt") == 0)
                    listed_control = 1;
                else if (_wcsicmp(fd.cFileName, L"del.txt") == 0)
                    listed_deleted = 1;
                else if (_wcsicmp(fd.cFileName, L"rmdir_target") == 0)
                    listed_rmdir = 1;
                else if (_wcsicmp(fd.cFileName, L"new_dir") == 0)
                    listed_mkdir = 1;
                else if (_wcsicmp(fd.cFileName, L"brand_new.txt") == 0)
                    listed_new = 1;
                else if (_wcsicmp(fd.cFileName, L"renamed_new.txt") == 0)
                    listed_new_renamed = 1;
            } while (FindNextFileW(find, &fd));
            FindClose(find);
        }
    }
    condition("m1", rename_cases ? "listing: the renamed file is present"
                                  : "listing: the created file is present",
              rename_cases ? listed_new_renamed : listed_new);
    condition("m2", "listing: the created file's old name is gone",
              rename_cases ? !listed_new : TRUE);
    condition("m3", "listing: the control file is still present", listed_control);
    condition("m4", "listing: the deleted file is absent", !listed_deleted);
    condition("m5", "listing: the removed real directory is absent", !listed_rmdir);
    condition("m6", "listing: the removed new directory is absent", !listed_mkdir);

    printf("VWRITE %s (%d mismatch(es))\n", g_fail ? "FAILED" : "OK", g_fail);
    fflush(stdout);
    return g_fail ? 1 : 0;
}
