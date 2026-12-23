/*
 * payload_compress.c -- payload for the compressed-pack test.
 *
 * It exists to prove, from inside the packed executable, that container
 * compression is transparent:
 *
 *   Z:\data\blob.bin            a ~1 MiB mixed text/binary file (compressed)
 *   Z:\data\notes.txt           a ~200 KiB text file (compressed)
 *   Z:\data\tiny.txt            a 22-byte file (below the threshold: raw)
 *   Z:\payload_dll_native.dll   the native DLL (compressed) -- loaded below
 *
 * Every file is hashed while it is read (FNV-1a 64 over the bytes, read in
 * chunks the way a real consumer would), printed, *and* compared against the
 * digest the test passes in through the environment. A wrong byte anywhere
 * fails the run; the printed value lets the test cross-check with its own
 * digest of the source file.
 *
 * Nothing here knows that the bytes were ever compressed.
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define EXIT_BLOB_OPEN    1
#define EXIT_BLOB_HASH    2
#define EXIT_NOTES_OPEN   3
#define EXIT_NOTES_HASH   4
#define EXIT_TINY_OPEN    5
#define EXIT_TINY_TEXT    6
#define EXIT_DLL_HASH     7
#define EXIT_DLL_LOAD     8
#define EXIT_DLL_PROC     9
#define EXIT_DLL_CALL    10

#define BLOB_PATH  L"Z:\\data\\blob.bin"
#define NOTES_PATH L"Z:\\data\\notes.txt"
#define TINY_PATH  L"Z:\\data\\tiny.txt"
#define DLL_PATH   L"Z:\\payload_dll_native.dll"

static const char k_tiny_text[] = "tiny payload kept raw\n";

static unsigned long long fnv1a(unsigned long long hash, const void *data, size_t size)
{
    const unsigned char *p = (const unsigned char *)data;
    size_t i;

    for (i = 0; i < size; i++) {
        hash ^= (unsigned long long)p[i];
        hash *= 0x100000001b3ull;
    }
    return hash;
}

static int fail(int code, const char *what)
{
    printf("COMPRESS_FAIL(%d): %s\n", code, what);
    fflush(stdout);
    return code;
}

/* "<size>:<16 hex digits>" as the test writes it into the environment. */
static BOOL expected(const wchar_t *var, unsigned long long *size, unsigned long long *hash)
{
    wchar_t text[64];
    DWORD n = GetEnvironmentVariableW(var, text, (DWORD)(sizeof(text) / sizeof(text[0])));

    if (n == 0 || n >= sizeof(text) / sizeof(text[0]))
        return FALSE;
    return swscanf_s(text, L"%llu:%llx", size, hash) == 2;
}

/*
 * Reads the whole file in 64 KiB chunks, hashing as it goes. Returns FALSE on
 * any I/O failure; *size_out/*hash_out are only meaningful then.
 */
static BOOL hash_file(const wchar_t *path, unsigned long long *size_out,
                      unsigned long long *hash_out)
{
    HANDLE file;
    unsigned char chunk[65536];
    unsigned long long hash = 0xcbf29ce484222325ull;
    unsigned long long total = 0;

    *size_out = 0;
    *hash_out = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;

    for (;;) {
        DWORD got = 0;

        if (!ReadFile(file, chunk, (DWORD)sizeof(chunk), &got, NULL)) {
            CloseHandle(file);
            return FALSE;
        }
        if (got == 0)
            break;
        hash = fnv1a(hash, chunk, got);
        total += got;
    }
    CloseHandle(file);
    *size_out = total;
    *hash_out = hash;
    return TRUE;
}

/* Reads a small file into a NUL-terminated buffer. */
static BOOL read_small(const wchar_t *path, char *buf, size_t cap, size_t *size_out)
{
    HANDLE file;
    DWORD got = 0;
    BOOL ok;

    *size_out = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = ReadFile(file, buf, (DWORD)(cap - 1), &got, NULL) != 0;
    CloseHandle(file);
    if (!ok)
        return FALSE;
    buf[got] = '\0';
    *size_out = (size_t)got;
    return TRUE;
}

/* One hashed file plus its digest check. Returns 0 or the exit code to use. */
static int check_hashed_file(const wchar_t *path, const char *label, const wchar_t *var,
                             int open_code, int hash_code)
{
    unsigned long long size = 0;
    unsigned long long hash = 0;
    unsigned long long want_size = 0;
    unsigned long long want_hash = 0;

    if (!hash_file(path, &size, &hash))
        return fail(open_code, label);
    printf("COMPRESS_%s size=%llu fnv=%016llx\n", label, size, hash);
    if (!expected(var, &want_size, &want_hash))
        return fail(hash_code, "missing expectation in the environment");
    printf("COMPRESS_%s_EXPECT size=%llu fnv=%016llx\n", label, want_size, want_hash);
    if (size != want_size || hash != want_hash) {
        fflush(stdout);
        return fail(hash_code, "read-back bytes differ from the source digest");
    }
    printf("COMPRESS_%s_OK\n", label);
    fflush(stdout);
    return 0;
}

typedef int (*add_fn)(int, int);
typedef int (*get_fn)(void);

int main(void)
{
    unsigned long long size = 0;
    unsigned long long hash = 0;
    unsigned long long want_size = 0;
    unsigned long long want_hash = 0;
    char tiny[64];
    size_t tiny_size = 0;
    HMODULE dll;
    add_fn add;
    get_fn dllmain_ran;
    int rc;

    printf("COMPRESS_START\n");
    fflush(stdout);

    /* --- the ~1 MiB blob ------------------------------------------------ */
    rc = check_hashed_file(BLOB_PATH, "BLOB", L"CAG_EXPECT_BLOB", EXIT_BLOB_OPEN, EXIT_BLOB_HASH);
    if (rc)
        return rc;

    /* --- the ~200 KiB text file ---------------------------------------- */
    rc = check_hashed_file(NOTES_PATH, "NOTES", L"CAG_EXPECT_NOTES", EXIT_NOTES_OPEN,
                           EXIT_NOTES_HASH);
    if (rc)
        return rc;

    /* --- the file below the compression threshold ---------------------- */
    if (!read_small(TINY_PATH, tiny, sizeof(tiny), &tiny_size))
        return fail(EXIT_TINY_OPEN, "CreateFileW/ReadFile(Z:\\data\\tiny.txt)");
    printf("COMPRESS_TINY size=%llu\n", (unsigned long long)tiny_size);
    if (tiny_size != sizeof(k_tiny_text) - 1 || memcmp(tiny, k_tiny_text, tiny_size) != 0)
        return fail(EXIT_TINY_TEXT, "tiny.txt content changed");
    printf("COMPRESS_TINY_OK\n");
    fflush(stdout);

    /* --- the compressed DLL: bytes first, then the load ----------------- */
    if (!hash_file(DLL_PATH, &size, &hash))
        return fail(EXIT_DLL_HASH, "hash of Z:\\payload_dll_native.dll");
    printf("COMPRESS_DLL_FILE size=%llu fnv=%016llx\n", size, hash);
    if (!expected(L"CAG_EXPECT_DLL", &want_size, &want_hash))
        return fail(EXIT_DLL_HASH, "missing CAG_EXPECT_DLL");
    if (size != want_size || hash != want_hash)
        return fail(EXIT_DLL_HASH, "DLL bytes read back differ from the source");
    printf("COMPRESS_DLL_FILE_OK\n");
    fflush(stdout);

    dll = LoadLibraryW(DLL_PATH);
    if (!dll)
        return fail(EXIT_DLL_LOAD, "LoadLibraryW(Z:\\payload_dll_native.dll)");
    add = (add_fn)(void *)GetProcAddress(dll, "cag_native_add");
    dllmain_ran = (get_fn)(void *)GetProcAddress(dll, "cag_native_dllmain_ran");
    if (!add || !dllmain_ran)
        return fail(EXIT_DLL_PROC, "GetProcAddress(cag_native_add/cag_native_dllmain_ran)");
    if (add(2, 3) != 5)
        return fail(EXIT_DLL_CALL, "cag_native_add(2,3) != 5");
    printf("COMPRESS_DLL add=%d dllmain=%d\n", add(2, 3), dllmain_ran());
    printf("COMPRESS_DLL_OK\n");
    fflush(stdout);

    printf("COMPRESS_OK\n");
    fflush(stdout);
    return 0;
}
