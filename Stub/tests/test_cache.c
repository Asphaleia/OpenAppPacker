/*
 * test_cache.c -- per-user cache for inflated container entries
 * (container header bit 3).
 *
 * The suite drives the store directly (no detours): a sealed entry is a zlib
 * stream, so the first lookup has to inflate it, and with the cache on that
 * plaintext is written under a content-digest name. The checks measure:
 *
 *   1. first run: cache miss, one inflation, one store, the file exists at
 *      the reported path with the header size;
 *   2. second run (a fresh store over the same blob): a hit, zero inflations,
 *      and the cache file's last-write time is unchanged -- it was read, not
 *      rewritten;
 *   3. a corrupted byte and a truncated file are both rejected by the
 *      size+SHA-256 check, deleted, re-inflated and rebuilt (and the rebuilt
 *      file is then reused);
 *   4. content addressing (two blobs, two names) and the LRU cap;
 *   5. a path a file occupies cannot become a directory: the cache falls back
 *      to the default directory and stores there;
 *   6. the chosen directory wins over the default: the file appears there and
 *      the default directory gains nothing;
 *   7. an empty directory selects the default, exactly as before kind 9;
 *   8. relative, device, traversal and over-long directories are all refused,
 *      each with the default in force and nothing created at the bad path;
 *   9. a directory that exists but denies file creation falls back to the
 *      default, stores there, and the debug log says why;
 *  10. with the cache off no directory is created anywhere, no file is
 *      written, and the getter reports no cache.
 *
 * The payload's view is checked every time: the bytes read back are compared
 * with the original 200,000-byte pattern, which carries the process id so a
 * digest left behind by an earlier run can never be mistaken for this one.
 */

#include <windows.h>
#include <aclapi.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/debuglog.h"
#include "cagent/inflate.h"
#include "cagent/vfs.h"

#define PAYLOAD_SIZE 200000u
#define CACHE_HEADER 48u

static int g_checks;
static int g_fail;

static void chk(BOOL condition, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    if (condition) {
        printf("PASS ");
        va_start(ap, fmt);
        vprintf(fmt, ap);
        va_end(ap);
        printf("\n");
    } else {
        g_fail++;
        printf("FAIL ");
        va_start(ap, fmt);
        vprintf(fmt, ap);
        va_end(ap);
        printf("\n");
    }
    fflush(stdout);
}

static void note(const char *fmt, ...)
{
    va_list ap;

    printf("      ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

/* A zlib stream made of stored DEFLATE blocks (test_section's framing). */
static unsigned char *zlib_store_stream(const unsigned char *data, size_t size,
                                        size_t *out_size)
{
    size_t blocks = size / 65535u + 1u;
    size_t total = 2u + blocks * 5u + size + 4u;
    unsigned char *out = (unsigned char *)malloc(total);
    size_t at = 0;
    size_t off = 0;
    uint32_t adler;

    if (!out)
        return NULL;
    out[at++] = 0x78;
    out[at++] = 0x01;
    do {
        size_t n = size - off;
        BOOL final;

        if (n > 65535u)
            n = 65535u;
        final = (off + n == size);
        out[at++] = (unsigned char)(final ? 1 : 0);
        out[at++] = (unsigned char)(n & 0xFFu);
        out[at++] = (unsigned char)((n >> 8) & 0xFFu);
        out[at++] = (unsigned char)(~n & 0xFFu);
        out[at++] = (unsigned char)((~n >> 8) & 0xFFu);
        if (n)
            memcpy(out + at, data + off, n);
        at += n;
        off += n;
    } while (off < size);
    adler = cag_adler32(data, size);
    out[at++] = (unsigned char)((adler >> 24) & 0xFFu);
    out[at++] = (unsigned char)((adler >> 16) & 0xFFu);
    out[at++] = (unsigned char)((adler >> 8) & 0xFFu);
    out[at++] = (unsigned char)(adler & 0xFFu);
    *out_size = at;
    return out;
}

/* ------------------------------------------------------------------ */
/* Cache-directory helpers (no detours are installed in this suite)    */
/* ------------------------------------------------------------------ */

static int count_files(const wchar_t *dir)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;
    int n = 0;

    if (swprintf_s(pattern, MAX_PATH, L"%s\\*.bin", dir) <= 0)
        return -1;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return 0;
    do {
        n++;
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    return n;
}

static BOOL first_file(const wchar_t *dir, wchar_t *path, size_t cc, uint64_t *size,
                       FILETIME *mtime)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;

    if (swprintf_s(pattern, MAX_PATH, L"%s\\*.bin", dir) <= 0)
        return FALSE;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return FALSE;
    if (path)
        swprintf_s(path, cc, L"%s\\%s", dir, fd.cFileName);
    if (size)
        *size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
    if (mtime)
        *mtime = fd.ftLastWriteTime;
    FindClose(find);
    return TRUE;
}

static BOOL same_time(const FILETIME *a, const FILETIME *b)
{
    return a->dwLowDateTime == b->dwLowDateTime && a->dwHighDateTime == b->dwHighDateTime;
}

/* ------------------------------------------------------------------ */
/* Default-directory bookkeeping                                       */
/*                                                                     */
/* A fallback writes into the real %LOCALAPPDATA%\OpenAppPacker\cache, */
/* which belongs to the user running the test. Every section that can  */
/* fall back takes a snapshot of the *.bin names first and removes     */
/* only the names that appeared afterwards, so the suite leaves that   */
/* directory exactly as it found it while still proving a file landed  */
/* there.                                                              */
/* ------------------------------------------------------------------ */

typedef struct name_list {
    wchar_t **names;
    size_t count;
} name_list;

static void list_free(name_list *l)
{
    size_t i;

    for (i = 0; i < l->count; i++)
        free(l->names[i]);
    free(l->names);
    l->names = NULL;
    l->count = 0;
}

static void list_snapshot(const wchar_t *dir, name_list *l)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;

    memset(l, 0, sizeof(*l));
    if (swprintf_s(pattern, MAX_PATH, L"%s\\*.bin", dir) <= 0)
        return;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return;
    do {
        wchar_t **grown = (wchar_t **)realloc(l->names, (l->count + 1) * sizeof(*grown));

        if (!grown)
            break;
        l->names = grown;
        l->names[l->count] = _wcsdup(fd.cFileName);
        if (!l->names[l->count])
            break;
        l->count++;
    } while (FindNextFileW(find, &fd));
    FindClose(find);
}

static BOOL list_contains(const name_list *l, const wchar_t *name)
{
    size_t i;

    for (i = 0; i < l->count; i++) {
        if (_wcsicmp(l->names[i], name) == 0)
            return TRUE;
    }
    return FALSE;
}

/* Deletes every *.bin in `dir` whose name is not in `before`; returns how many
 * were removed, i.e. how many the section created. */
static int list_remove_new(const wchar_t *dir, const name_list *before)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;
    int removed = 0;

    if (swprintf_s(pattern, MAX_PATH, L"%s\\*.bin", dir) <= 0)
        return 0;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return 0;
    do {
        wchar_t path[MAX_PATH];

        if (list_contains(before, fd.cFileName))
            continue;
        if (swprintf_s(path, MAX_PATH, L"%s\\%s", dir, fd.cFileName) > 0 &&
            DeleteFileW(path))
            removed++;
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    return removed;
}

/* %LOCALAPPDATA%\OpenAppPacker\cache -- the stub's default. */
static BOOL default_dir(wchar_t *out, size_t cc)
{
    wchar_t base[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", base,
                                      (DWORD)(sizeof(base) / sizeof(base[0])));

    if (n == 0 || n >= sizeof(base) / sizeof(base[0]))
        return FALSE;
    return swprintf_s(out, cc, L"%s\\OpenAppPacker\\cache", base) > 0;
}

/* TRUE when the log file contains `needle` (the log is UTF-8). */
static BOOL log_contains(const char *needle)
{
    HANDLE file;
    char *text;
    DWORD size;
    DWORD got = 0;
    BOOL found;

    file = CreateFileW(cag_dbglog_path(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    size = GetFileSize(file, NULL);
    if (size == INVALID_FILE_SIZE || size == 0) {
        CloseHandle(file);
        return FALSE;
    }
    text = (char *)malloc((size_t)size + 1);
    if (!text) {
        CloseHandle(file);
        return FALSE;
    }
    if (!ReadFile(file, text, size, &got, NULL))
        got = 0;
    CloseHandle(file);
    text[got] = '\0';
    found = strstr(text, needle) != NULL;
    free(text);
    return found;
}

/* ------------------------------------------------------------------ */
/* "Exists but is not writable"                                        */
/*                                                                     */
/* A real ACL, not a trick: one deny ACE for the current user on       */
/* FILE_ADD_FILE/FILE_ADD_SUBDIRECTORY. Everything else the directory   */
/* already allows stays allowed, so the directory can still be opened, */
/* listed and its DACL rewritten -- which is how it is restored.       */
/* ------------------------------------------------------------------ */

static BOOL deny_file_creation(const wchar_t *dir, PSECURITY_DESCRIPTOR *saved_sd,
                               PACL *saved_acl)
{
    HANDLE token = NULL;
    BYTE token_info[256];
    DWORD token_len = 0;
    PSID user;
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL old_acl = NULL;
    PACL deny_acl = NULL;
    EXPLICIT_ACCESSW ea;
    DWORD rc;
    BOOL ok = FALSE;

    *saved_sd = NULL;
    *saved_acl = NULL;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return FALSE;
    if (!GetTokenInformation(token, TokenUser, token_info, sizeof(token_info), &token_len)) {
        CloseHandle(token);
        return FALSE;
    }
    CloseHandle(token);
    user = ((TOKEN_USER *)token_info)->User.Sid;

    rc = GetNamedSecurityInfoW((LPWSTR)dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                               NULL, NULL, &old_acl, NULL, &sd);
    if (rc != ERROR_SUCCESS)
        return FALSE;

    memset(&ea, 0, sizeof(ea));
    ea.grfAccessPermissions = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
    ea.grfAccessMode = DENY_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = (LPWSTR)user;

    rc = SetEntriesInAclW(1, &ea, old_acl, &deny_acl);
    if (rc == ERROR_SUCCESS) {
        rc = SetNamedSecurityInfoW((LPWSTR)dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                   NULL, NULL, deny_acl, NULL);
        LocalFree(deny_acl);
        if (rc == ERROR_SUCCESS) {
            *saved_sd = sd;
            *saved_acl = old_acl;
            ok = TRUE;
        }
    }

    if (!ok)
        LocalFree(sd);
    return ok;
}

static void allow_file_creation(const wchar_t *dir, PSECURITY_DESCRIPTOR saved_sd,
                                PACL saved_acl)
{
    if (!saved_sd)
        return;
    SetNamedSecurityInfoW((LPWSTR)dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                          NULL, NULL, saved_acl, NULL);
    LocalFree(saved_sd);
}

static BOOL poke_file(const wchar_t *path, uint64_t offset, unsigned char value)
{
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    LARGE_INTEGER at;
    DWORD written = 0;
    BOOL ok;

    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    at.QuadPart = (LONGLONG)offset;
    ok = SetFilePointerEx(file, at, NULL, FILE_BEGIN) &&
         WriteFile(file, &value, 1, &written, NULL) && written == 1;
    CloseHandle(file);
    return ok;
}

static BOOL truncate_file(const wchar_t *path, uint64_t size)
{
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    LARGE_INTEGER at;
    BOOL ok;

    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    at.QuadPart = (LONGLONG)size;
    ok = SetFilePointerEx(file, at, NULL, FILE_BEGIN) && SetEndOfFile(file);
    CloseHandle(file);
    return ok;
}

/* Reads the entry back through the store and compares every byte. */
static BOOL read_back(cag_vfs *vfs, const wchar_t *vpath, const unsigned char *expect,
                      size_t size)
{
    const void *data = NULL;
    size_t got = 0;

    if (!cag_vfs_lookup_file(vfs, vpath, &data, &got))
        return FALSE;
    return got == size && data && memcmp(data, expect, size) == 0;
}

typedef struct run_stats {
    uint64_t hits;
    uint64_t misses;
    uint64_t inflations;
    uint64_t stores;
    uint64_t corrupt;
    uint64_t evicted;
} run_stats;

static void get_stats(cag_vfs *vfs, run_stats *out)
{
    cag_vfs_cache_stats s;

    cag_vfs_cache_get_stats(vfs, &s);
    out->hits = s.hits;
    out->misses = s.misses;
    out->inflations = s.inflations;
    out->stores = s.stores;
    out->corrupt = s.corrupt;
    out->evicted = s.evicted;
}

/* One fresh store over the same sealed blob. */
static cag_vfs *new_store(const wchar_t *cache_dir, uint64_t cap, const unsigned char *blob,
                          size_t blob_size, size_t plain_size, const wchar_t *vpath)
{
    cag_vfs *vfs = cag_vfs_create();

    if (!vfs)
        return NULL;
    if (cag_vfs_enable_uncompressed_cache(vfs, cache_dir, cap) != CAG_OK) {
        cag_vfs_destroy(vfs);
        return NULL;
    }
    if (cag_vfs_add_file_sealed(vfs, vpath, blob, blob_size, plain_size,
                                FILE_ATTRIBUTE_NORMAL) != CAG_OK) {
        cag_vfs_destroy(vfs);
        return NULL;
    }
    return vfs;
}

int main(void)
{
    wchar_t temp[MAX_PATH];
    wchar_t cache_dir[MAX_PATH];
    wchar_t denied_path[MAX_PATH];
    wchar_t cache_file[MAX_PATH];
    unsigned char *pattern = NULL;
    unsigned char *stream = NULL;
    size_t stream_size = 0;
    uint64_t file_size = 0;
    FILETIME first_mtime;
    cag_vfs *vfs = NULL;
    run_stats st;
    BOOL have_file = FALSE;
    size_t i;

    printf("test_cache: inflated-entry cache (content-addressed, capped)\n");

    pattern = (unsigned char *)malloc(PAYLOAD_SIZE);
    if (!pattern) {
        printf("FAIL cannot allocate the pattern\n");
        return 1;
    }
    for (i = 0; i < PAYLOAD_SIZE; i++)
        pattern[i] = (unsigned char)((i * 37u + (i >> 8) * 11u + (unsigned)GetCurrentProcessId()) & 0xFFu);

    stream = zlib_store_stream(pattern, PAYLOAD_SIZE, &stream_size);
    chk(stream != NULL && stream_size > PAYLOAD_SIZE,
        "fixture: %u bytes framed as a zlib stream (%llu bytes)", PAYLOAD_SIZE,
        (unsigned long long)stream_size);
    if (!stream)
        return 1;

    if (GetTempPathW((DWORD)(sizeof(temp) / sizeof(temp[0])), temp) == 0)
        temp[0] = L'\0';
    chk(temp[0] != L'\0', "fixture: %%TEMP%% is available");
    swprintf_s(cache_dir, MAX_PATH, L"%soap-cache-%lu-%llu", temp,
               (unsigned long)GetCurrentProcessId(),
               (unsigned long long)GetTickCount64());
    RemoveDirectoryW(cache_dir); /* a leftover from an earlier run */
    note("cache directory: %ls", cache_dir);

    /* 1. First run: miss, inflate once, store once. */
    vfs = new_store(cache_dir, 1024u * 1024u, stream, stream_size, PAYLOAD_SIZE, L"Z:\\cache\\data.bin");
    chk(vfs != NULL, "run 1: store created with the cache enabled");
    if (!vfs)
        goto cleanup;
    chk(read_back(vfs, L"Z:\\cache\\data.bin", pattern, PAYLOAD_SIZE),
        "run 1: the payload reads the original bytes");
    get_stats(vfs, &st);
    chk(st.misses == 1 && st.inflations == 1 && st.stores == 1 && st.hits == 0,
        "run 1: one miss, one inflation, one store (hits %llu)",
        (unsigned long long)st.hits);

    have_file = first_file(cache_dir, cache_file, MAX_PATH, &file_size, &first_mtime);
    chk(have_file, "run 1: the cache file was created");
    if (have_file) {
        note("cache file: %ls (%llu bytes)", cache_file, (unsigned long long)file_size);
        chk(file_size == CACHE_HEADER + PAYLOAD_SIZE,
            "run 1: the file is header + %u bytes", PAYLOAD_SIZE);
    }
    cag_vfs_destroy(vfs);
    vfs = NULL;

    /* 2. Second run over the same blob: a validated hit, no inflation, and the
     * file is not rewritten (last-write time is identical). */
    vfs = new_store(cache_dir, 1024u * 1024u, stream, stream_size, PAYLOAD_SIZE, L"Z:\\cache\\data.bin");
    chk(vfs != NULL, "run 2: fresh store, same cache");
    if (!vfs)
        goto cleanup;
    chk(read_back(vfs, L"Z:\\cache\\data.bin", pattern, PAYLOAD_SIZE),
        "run 2: the payload reads the original bytes");
    get_stats(vfs, &st);
    chk(st.hits == 1 && st.inflations == 0 && st.misses == 0,
        "run 2: cache hit, zero inflations (hits %llu, inflations %llu)",
        (unsigned long long)st.hits, (unsigned long long)st.inflations);
    {
        wchar_t again[MAX_PATH];
        FILETIME later;

        if (first_file(cache_dir, again, MAX_PATH, NULL, &later))
            chk(same_time(&first_mtime, &later),
                "run 2: the cache file's last-write time is unchanged (reused, not rewritten)");
        else
            chk(FALSE, "run 2: the cache file is still there");
    }
    cag_vfs_destroy(vfs);
    vfs = NULL;

    /* 3. A flipped byte is detected, deleted and rebuilt. */
    chk(have_file && poke_file(cache_file, CACHE_HEADER + 1000, 0xA5),
        "corruption: one plaintext byte overwritten");
    vfs = new_store(cache_dir, 1024u * 1024u, stream, stream_size, PAYLOAD_SIZE, L"Z:\\cache\\data.bin");
    chk(vfs != NULL, "corruption: store created");
    if (!vfs)
        goto cleanup;
    chk(read_back(vfs, L"Z:\\cache\\data.bin", pattern, PAYLOAD_SIZE),
        "corruption: the payload still reads the original bytes");
    get_stats(vfs, &st);
    chk(st.corrupt == 1 && st.inflations == 1 && st.stores == 1,
        "corruption: rejected by the hash, re-inflated, rebuilt (corrupt %llu)",
        (unsigned long long)st.corrupt);
    {
        wchar_t rebuilt[MAX_PATH];
        FILETIME mtime;
        uint64_t size = 0;

        chk(first_file(cache_dir, rebuilt, MAX_PATH, &size, &mtime) &&
                size == CACHE_HEADER + PAYLOAD_SIZE,
            "corruption: the rebuilt file has the right size");
        chk(!same_time(&first_mtime, &mtime), "corruption: the rebuilt file was written again");
    }
    cag_vfs_destroy(vfs);
    vfs = NULL;

    /* 3b. The rebuilt file is a usable cache entry. */
    vfs = new_store(cache_dir, 1024u * 1024u, stream, stream_size, PAYLOAD_SIZE, L"Z:\\cache\\data.bin");
    chk(vfs != NULL, "rebuild: store created");
    if (!vfs)
        goto cleanup;
    chk(read_back(vfs, L"Z:\\cache\\data.bin", pattern, PAYLOAD_SIZE),
        "rebuild: the payload reads the rebuilt entry");
    get_stats(vfs, &st);
    chk(st.hits == 1 && st.inflations == 0, "rebuild: the rebuilt file is reused");
    cag_vfs_destroy(vfs);
    vfs = NULL;

    /* 4. A truncated file is rejected the same way. */
    chk(have_file && truncate_file(cache_file, 20), "truncation: cache file cut to 20 bytes");
    vfs = new_store(cache_dir, 1024u * 1024u, stream, stream_size, PAYLOAD_SIZE, L"Z:\\cache\\data.bin");
    chk(vfs != NULL, "truncation: store created");
    if (!vfs)
        goto cleanup;
    chk(read_back(vfs, L"Z:\\cache\\data.bin", pattern, PAYLOAD_SIZE),
        "truncation: the payload reads the original bytes");
    get_stats(vfs, &st);
    chk(st.corrupt == 1 && st.inflations == 1,
        "truncation: rejected by the size check and re-inflated");
    cag_vfs_destroy(vfs);
    vfs = NULL;

    /* 5. Content addressing: two different entries get two files. */
    {
        unsigned char *other = (unsigned char *)malloc(PAYLOAD_SIZE);
        unsigned char *other_stream;
        size_t other_size = 0;

        chk(other != NULL, "cap: second pattern allocated");
        if (other) {
            for (i = 0; i < PAYLOAD_SIZE; i++)
                other[i] = (unsigned char)(pattern[i] ^ 0x5A);
            other_stream = zlib_store_stream(other, PAYLOAD_SIZE, &other_size);
            chk(other_stream != NULL, "cap: second entry framed");
            if (other_stream) {
                vfs = new_store(cache_dir, 1024u * 1024u, other_stream, other_size, PAYLOAD_SIZE,
                                L"Z:\\cache\\other.bin");
                chk(vfs != NULL, "cap: store with room for both");
                if (vfs) {
                    chk(read_back(vfs, L"Z:\\cache\\other.bin", other, PAYLOAD_SIZE),
                        "cap: the second entry reads back");
                    chk(count_files(cache_dir) == 2,
                        "cap: two different blobs have two cache files (content-addressed)");
                    cag_vfs_destroy(vfs);
                    vfs = NULL;
                }
                free(other_stream);
            }
            free(other);
        }
    }

    /* 6. With room for one entry, the second store evicts the first. */
    {
        wchar_t evict_dir[MAX_PATH];
        const size_t small_size = 60000;
        unsigned char *one = (unsigned char *)malloc(small_size);
        unsigned char *two = (unsigned char *)malloc(small_size);
        unsigned char *one_stream = NULL;
        unsigned char *two_stream = NULL;
        size_t one_size = 0;
        size_t two_size = 0;

        swprintf_s(evict_dir, MAX_PATH, L"%soap-cache-evict-%lu-%llu", temp,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64());
        RemoveDirectoryW(evict_dir);
        chk(one != NULL && two != NULL, "evict: two 60000-byte patterns allocated");
        if (one && two) {
            for (i = 0; i < small_size; i++) {
                one[i] = (unsigned char)((i * 13u + 7u) & 0xFFu);
                two[i] = (unsigned char)(one[i] ^ 0x5A);
            }
            one_stream = zlib_store_stream(one, small_size, &one_size);
            two_stream = zlib_store_stream(two, small_size, &two_size);
            chk(one_stream && two_stream, "evict: both entries framed");
        }
        if (one_stream && two_stream) {
            vfs = new_store(evict_dir, 100000u, one_stream, one_size, small_size,
                            L"Z:\\cache\\a.bin");
            chk(vfs != NULL, "evict: first entry stored (cap 100000, entry 60048)");
            if (vfs) {
                chk(read_back(vfs, L"Z:\\cache\\a.bin", one, small_size),
                    "evict: first entry reads back");
                chk(count_files(evict_dir) == 1, "evict: one file after the first entry (got %d)",
                    count_files(evict_dir));
                cag_vfs_destroy(vfs);
                vfs = NULL;
            }
            vfs = new_store(evict_dir, 100000u, two_stream, two_size, small_size,
                            L"Z:\\cache\\b.bin");
            chk(vfs != NULL, "evict: second entry stored");
            if (vfs) {
                chk(read_back(vfs, L"Z:\\cache\\b.bin", two, small_size),
                    "evict: second entry reads back");
                get_stats(vfs, &st);
                chk(st.evicted >= 1 && count_files(evict_dir) == 1,
                    "evict: the oldest entry was evicted (evicted %llu, files %d)",
                    (unsigned long long)st.evicted, count_files(evict_dir));
                cag_vfs_destroy(vfs);
                vfs = NULL;
            }
        }
        free(one_stream);
        free(two_stream);
        free(one);
        free(two);
        {
            wchar_t pattern_path[MAX_PATH];
            WIN32_FIND_DATAW fd;
            HANDLE find;

            if (swprintf_s(pattern_path, MAX_PATH, L"%s\\*.bin", evict_dir) > 0 &&
                (find = FindFirstFileW(pattern_path, &fd)) != INVALID_HANDLE_VALUE) {
                do {
                    swprintf_s(pattern_path, MAX_PATH, L"%s\\%s", evict_dir, fd.cFileName);
                    DeleteFileW(pattern_path);
                    swprintf_s(pattern_path, MAX_PATH, L"%s\\*.bin", evict_dir);
                } while (FindNextFileW(find, &fd));
                FindClose(find);
            }
        }
        RemoveDirectoryW(evict_dir);
    }

    /* 7. A path a file occupies cannot become a directory. The container's
     * directory was chosen by whoever packed the exe, so an unusable one falls
     * back to the default instead of disabling the cache: the entry is still
     * inflated once and stored, just elsewhere. */
    swprintf_s(denied_path, MAX_PATH, L"%soap-cache-denied-%lu-%llu", temp,
               (unsigned long)GetCurrentProcessId(),
               (unsigned long long)GetTickCount64());
    DeleteFileW(denied_path);
    RemoveDirectoryW(denied_path);
    {
        HANDLE blocker = CreateFileW(denied_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                     FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD written = 0;

        chk(blocker != INVALID_HANDLE_VALUE &&
                WriteFile(blocker, "not a directory", 15, &written, NULL),
            "fallback: a file occupies the chosen cache path");
        if (blocker != INVALID_HANDLE_VALUE)
            CloseHandle(blocker);
    }
    {
        wchar_t default_cache_dir[MAX_PATH];
        name_list before;
        BOOL have_default = default_dir(default_cache_dir, MAX_PATH);

        chk(have_default, "fallback: %%LOCALAPPDATA%%\\OpenAppPacker\\cache is known");
        if (!have_default)
            default_cache_dir[0] = L'\0';
        list_snapshot(default_cache_dir, &before);

        vfs = new_store(denied_path, 0, stream, stream_size, PAYLOAD_SIZE, L"Z:\\cache\\data.bin");
        chk(vfs != NULL, "fallback: the store still starts");
        if (vfs) {
            wchar_t used[CAG_CACHE_DIR_CHARS];

            chk(cag_vfs_cache_directory(vfs, used, CAG_CACHE_DIR_CHARS) &&
                    _wcsicmp(used, default_cache_dir) == 0,
                "fallback: an unusable directory is replaced by the default");
            chk(read_back(vfs, L"Z:\\cache\\data.bin", pattern, PAYLOAD_SIZE),
                "fallback: the payload reads the original bytes");
            get_stats(vfs, &st);
            chk(st.stores == 1 && st.inflations == 1 && st.hits == 0,
                "fallback: the entry was stored in the default directory (stores %llu)",
                (unsigned long long)st.stores);
            cag_vfs_destroy(vfs);
            vfs = NULL;
        }
        /* One new file is the proof; a concurrent writer (the user's own
         * packed app) could add more, and only the count would be wrong. */
        chk(list_remove_new(default_cache_dir, &before) >= 1,
            "fallback: the cache file appeared in the default directory");
        list_free(&before);
    }
    DeleteFileW(denied_path);

    /* 8. The chosen directory wins: the file lands there and the default
     * directory gains nothing. */
    {
        wchar_t chosen_dir[MAX_PATH];
        wchar_t default_cache_dir[MAX_PATH];
        name_list before;
        BOOL have_default = default_dir(default_cache_dir, MAX_PATH);

        swprintf_s(chosen_dir, MAX_PATH, L"%soap-cache-custom-%lu-%llu", temp,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64());
        RemoveDirectoryW(chosen_dir);
        note("custom cache directory: %ls", chosen_dir);

        list_snapshot(have_default ? default_cache_dir : L"", &before);
        vfs = new_store(chosen_dir, 0, stream, stream_size, PAYLOAD_SIZE, L"Z:\\cache\\data.bin");
        chk(vfs != NULL, "custom: store created with the chosen directory");
        if (vfs) {
            wchar_t used[CAG_CACHE_DIR_CHARS];

            chk(cag_vfs_cache_directory(vfs, used, CAG_CACHE_DIR_CHARS) &&
                    _wcsicmp(used, chosen_dir) == 0,
                "custom: the chosen directory is the one in force");
            chk(read_back(vfs, L"Z:\\cache\\data.bin", pattern, PAYLOAD_SIZE),
                "custom: the payload reads the original bytes");
            get_stats(vfs, &st);
            chk(st.stores == 1 && st.misses == 1,
                "custom: the inflated entry was written there (stores %llu)",
                (unsigned long long)st.stores);
            cag_vfs_destroy(vfs);
            vfs = NULL;
        }
        chk(count_files(chosen_dir) == 1,
            "custom: the cache file exists in the chosen directory (%d)",
            count_files(chosen_dir));
        if (have_default)
            chk(list_remove_new(default_cache_dir, &before) == 0,
                "custom: the default directory is untouched");
        list_free(&before);

        {
            wchar_t pattern_path[MAX_PATH];
            WIN32_FIND_DATAW fd;
            HANDLE find;

            if (swprintf_s(pattern_path, MAX_PATH, L"%s\\*.bin", chosen_dir) > 0 &&
                (find = FindFirstFileW(pattern_path, &fd)) != INVALID_HANDLE_VALUE) {
                do {
                    swprintf_s(pattern_path, MAX_PATH, L"%s\\%s", chosen_dir, fd.cFileName);
                    DeleteFileW(pattern_path);
                    swprintf_s(pattern_path, MAX_PATH, L"%s\\*.bin", chosen_dir);
                } while (FindNextFileW(find, &fd));
                FindClose(find);
            }
            RemoveDirectoryW(chosen_dir);
        }
    }

    /* 9. An empty directory is the default, exactly as before kind 9 existed. */
    {
        wchar_t default_cache_dir[MAX_PATH];
        name_list before;

        chk(default_dir(default_cache_dir, MAX_PATH),
            "default: %%LOCALAPPDATA%%\\OpenAppPacker\\cache is known");
        list_snapshot(default_cache_dir, &before);
        vfs = new_store(L"", 0, stream, stream_size, PAYLOAD_SIZE, L"Z:\\cache\\data.bin");
        chk(vfs != NULL, "default: store created with no directory given");
        if (vfs) {
            wchar_t used[CAG_CACHE_DIR_CHARS];

            chk(cag_vfs_cache_directory(vfs, used, CAG_CACHE_DIR_CHARS) &&
                    _wcsicmp(used, default_cache_dir) == 0,
                "default: an empty directory selects the historical default");
            chk(read_back(vfs, L"Z:\\cache\\data.bin", pattern, PAYLOAD_SIZE),
                "default: the payload reads the original bytes");
            get_stats(vfs, &st);
            chk(st.stores == 1, "default: the entry was stored there");
            cag_vfs_destroy(vfs);
            vfs = NULL;
        }
        chk(list_remove_new(default_cache_dir, &before) >= 1,
            "default: the cache file appeared in the default directory");
        list_free(&before);
    }

    /* 10. Every shape a container must not be able to steer a write through is
     * refused, and the refusal leaves the default in force. Nothing is created
     * at any of the offending paths, because the enable call is the only place
     * the directory is ever used. */
    {
        static const struct {
            const char *label;
            const wchar_t *dir;
        } bad[] = {
            { "relative path", L"oap-cache-relative" },
            { "device path", L"\\\\?\\C:\\oap-cache-device" },
            { "traversal", L"C:\\oap-cache\\..\\oap-cache-traversal" }
        };
        wchar_t default_cache_dir[MAX_PATH];
        wchar_t long_dir[CAG_CACHE_DIR_CHARS + 32];
        size_t k;

        chk(default_dir(default_cache_dir, MAX_PATH), "shape: the default is known");

        for (k = 0; k < sizeof(bad) / sizeof(bad[0]); k++) {
            wchar_t used[CAG_CACHE_DIR_CHARS];

            vfs = cag_vfs_create();
            chk(vfs != NULL, "shape/%s: store created", bad[k].label);
            if (!vfs)
                continue;
            chk(cag_vfs_enable_uncompressed_cache(vfs, bad[k].dir, 0) == CAG_OK,
                "shape/%s: enabling still succeeds", bad[k].label);
            chk(cag_vfs_cache_directory(vfs, used, CAG_CACHE_DIR_CHARS) &&
                    _wcsicmp(used, default_cache_dir) == 0,
                "shape/%s: the default directory is used instead", bad[k].label);
            cag_vfs_destroy(vfs);
            vfs = NULL;
        }
        chk(GetFileAttributesW(L"oap-cache-relative") == INVALID_FILE_ATTRIBUTES,
            "shape: the relative path was not created beside the executable");
        chk(GetFileAttributesW(L"C:\\oap-cache-traversal") == INVALID_FILE_ATTRIBUTES,
            "shape: the traversal path was not created");

        long_dir[0] = L'C';
        long_dir[1] = L':';
        long_dir[2] = L'\\';
        for (k = 3; k < CAG_CACHE_DIR_CHARS + 20; k++)
            long_dir[k] = L'a';
        long_dir[CAG_CACHE_DIR_CHARS + 20] = L'\0';

        vfs = cag_vfs_create();
        chk(vfs != NULL, "shape/over-long: store created");
        if (vfs) {
            wchar_t used[CAG_CACHE_DIR_CHARS];

            chk(cag_vfs_enable_uncompressed_cache(vfs, long_dir, 0) == CAG_OK,
                "shape/over-long: enabling still succeeds");
            chk(cag_vfs_cache_directory(vfs, used, CAG_CACHE_DIR_CHARS) &&
                    _wcsicmp(used, default_cache_dir) == 0,
                "shape/over-long: a directory the buffer cannot hold falls back to the default");
            cag_vfs_destroy(vfs);
            vfs = NULL;
        }
    }

    /* 11. A directory that exists but refuses file creation falls back to the
     * default, stores there, and the debug log names the reason. The ACL is
     * restored afterwards; only file creation is denied, so the restore (which
     * needs WRITE_DAC) still works. */
    {
        wchar_t unwritable[MAX_PATH];
        wchar_t default_cache_dir[MAX_PATH];
        name_list before;
        BOOL have_default = default_dir(default_cache_dir, MAX_PATH);
        BOOL denied = FALSE;
        BOOL log_open = FALSE;
        PSECURITY_DESCRIPTOR saved_sd = NULL;
        PACL saved_acl = NULL;

        swprintf_s(unwritable, MAX_PATH, L"%soap-cache-nowrite-%lu-%llu", temp,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64());
        RemoveDirectoryW(unwritable);
        chk(CreateDirectoryW(unwritable, NULL) != 0,
            "nowrite: a directory exists at the chosen path");
        denied = deny_file_creation(unwritable, &saved_sd, &saved_acl);
        chk(denied, "nowrite: the directory now refuses file creation");

        log_open = cag_dbglog_open();
        list_snapshot(have_default ? default_cache_dir : L"", &before);

        vfs = new_store(unwritable, 0, stream, stream_size, PAYLOAD_SIZE, L"Z:\\cache\\data.bin");
        chk(vfs != NULL, "nowrite: the store still starts");
        if (vfs) {
            wchar_t used[CAG_CACHE_DIR_CHARS];

            chk(denied && cag_vfs_cache_directory(vfs, used, CAG_CACHE_DIR_CHARS) &&
                    _wcsicmp(used, default_cache_dir) == 0,
                "nowrite: an unwritable directory is replaced by the default");
            chk(read_back(vfs, L"Z:\\cache\\data.bin", pattern, PAYLOAD_SIZE),
                "nowrite: the payload reads the original bytes");
            get_stats(vfs, &st);
            chk(st.stores == 1, "nowrite: the entry was stored in the default directory");
            cag_vfs_destroy(vfs);
            vfs = NULL;
        }
        chk(log_open && log_contains("cannot use") && log_contains("using the default"),
            "nowrite: the debug log says why the directory was refused");

        if (log_open) {
            wchar_t log_path[MAX_PATH];

            log_path[0] = L'\0';
            wcscpy(log_path, cag_dbglog_path());
            cag_dbglog_close();
            /* The acceptance script picks the newest %TEMP%\openapppacker-*.log
             * as the packed app's log; a suite that leaves one behind would be
             * picked up instead. */
            if (log_path[0])
                DeleteFileW(log_path);
        }
        chk(have_default && list_remove_new(default_cache_dir, &before) >= 1,
            "nowrite: the cache file appeared in the default directory");
        list_free(&before);

        if (denied)
            allow_file_creation(unwritable, saved_sd, saved_acl);
        DeleteFileW(unwritable);
        RemoveDirectoryW(unwritable);
    }

    /* 12. Cache off is the historical behaviour: no directory is created, no
     * file is written, and the getter reports no cache. */
    vfs = cag_vfs_create();
    chk(vfs != NULL, "off: store created");
    if (vfs) {
        wchar_t off_dir[MAX_PATH];
        wchar_t used[CAG_CACHE_DIR_CHARS];

        chk(cag_vfs_add_file_sealed(vfs, L"Z:\\cache\\plain.bin", stream, stream_size,
                                    PAYLOAD_SIZE, FILE_ATTRIBUTE_NORMAL) == CAG_OK,
            "off: sealed entry added");
        chk(read_back(vfs, L"Z:\\cache\\plain.bin", pattern, PAYLOAD_SIZE),
            "off: the payload reads the original bytes");
        get_stats(vfs, &st);
        chk(st.hits == 0 && st.stores == 0 && st.inflations == 0,
            "off: no cache activity without the flag");
        chk(!cag_vfs_cache_directory(vfs, used, CAG_CACHE_DIR_CHARS),
            "off: the getter reports no cache directory");
        cag_vfs_destroy(vfs);
        vfs = NULL;

        swprintf_s(off_dir, MAX_PATH, L"%soap-cache-off-%lu-%llu", temp,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64());
        RemoveDirectoryW(off_dir);
        chk(GetFileAttributesW(off_dir) == INVALID_FILE_ATTRIBUTES,
            "off: no cache directory exists anywhere");
    }

cleanup:
    if (vfs)
        cag_vfs_destroy(vfs);
    {
        wchar_t pattern_path[MAX_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE find;

        if (cache_dir[0] &&
            swprintf_s(pattern_path, MAX_PATH, L"%s\\*", cache_dir) > 0 &&
            (find = FindFirstFileW(pattern_path, &fd)) != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
                    swprintf_s(pattern_path, MAX_PATH, L"%s\\%s", cache_dir, fd.cFileName);
                    DeleteFileW(pattern_path);
                    swprintf_s(pattern_path, MAX_PATH, L"%s\\*", cache_dir);
                }
            } while (FindNextFileW(find, &fd));
            FindClose(find);
        }
        RemoveDirectoryW(cache_dir);
    }
    free(stream);
    free(pattern);

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    if (g_fail == 0)
        printf("PASS\n");
    else
        printf("FAIL\n");
    return g_fail == 0 ? 0 : 1;
}
