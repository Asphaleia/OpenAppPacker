/*
 * vfs_cache.c -- per-user disk cache for inflated container entries
 * (container header bit 3).
 *
 * Why this exists
 * ---------------
 * A compressed entry is inflated on first use and kept in memory. Without a
 * cache every process of the same packed exe pays that inflation again. The
 * cache stores the inflated bytes under a directory the packer chose, named by
 * the SHA-256 of the stored zlib stream, so the next process reads plain bytes
 * instead of running inflate. The directory travels in the container as a
 * kind 9 entry; when the container carries none -- or carries one this build
 * cannot use -- it is %LOCALAPPDATA%\OpenAppPacker\cache. The payload's view
 * does not change: the bytes still land in the node, and reads, handles and
 * SEC_IMAGE work exactly as before -- the cache only replaces the
 * decompression step.
 *
 * Guarantees
 * ----------
 *   - content-addressed: the file name is the digest of the compressed stream,
 *     so a changed container can never be served a stale entry;
 *   - validated: header magic/version/logical size plus the SHA-256 of the
 *     plaintext; a mismatch is deleted and rebuilt, never used;
 *   - capped: 256 MiB by default, evicted least-recently-used first (last
 *     access time, falling back to last write time);
 *   - fail-safe: every failure (no %LOCALAPPDATA%, a directory that cannot be
 *     created or written, short read, write error) returns to the ordinary
 *     in-memory inflation, and a container-supplied directory that is not
 *     usable is replaced by the default before the first write.
 *
 * Native I/O
 * ----------
 * The cache lives on the overlay drive. An ordinary CreateFileW(GENERIC_WRITE)
 * would be redirected into the store when write virtualisation is on, so the
 * cache would never reach the disk; and FindFirstFile on the cache directory
 * would be merged with store children. Every operation here therefore goes
 * through the untampered ntdll entry points: the hook layer publishes its
 * trampolines with cag_cache_set_ntapi(), and before the hooks exist the plain
 * ntdll exports are used.
 */

#include <windows.h>
#include <winternl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/debuglog.h"
#include "cagent/cag_alloc.h"
#include "vfs_internal.h"

/* ------------------------------------------------------------------ */
/* SHA-256                                                             */
/* ------------------------------------------------------------------ */

typedef struct cag_sha256 {
    uint32_t state[8];
    uint64_t bits;
    BYTE block[64];
    size_t used;
} cag_sha256;

static const uint32_t g_sha_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotr32(uint32_t v, unsigned n)
{
    return (v >> n) | (v << (32 - n));
}

static void sha256_block(cag_sha256 *ctx, const BYTE *p)
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    unsigned i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + ch + g_sha_k[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(cag_sha256 *ctx)
{
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bits = 0;
    ctx->used = 0;
}

static void sha256_update(cag_sha256 *ctx, const void *data, size_t size)
{
    const BYTE *p = (const BYTE *)data;

    ctx->bits += (uint64_t)size * 8u;
    while (size) {
        size_t room = sizeof(ctx->block) - ctx->used;
        size_t take = size < room ? size : room;

        memcpy(ctx->block + ctx->used, p, take);
        ctx->used += take;
        p += take;
        size -= take;
        if (ctx->used == sizeof(ctx->block)) {
            sha256_block(ctx, ctx->block);
            ctx->used = 0;
        }
    }
}

static void sha256_final(cag_sha256 *ctx, BYTE out[32])
{
    uint64_t bits = ctx->bits;
    unsigned i;

    ctx->block[ctx->used++] = 0x80;
    if (ctx->used > 56) {
        memset(ctx->block + ctx->used, 0, sizeof(ctx->block) - ctx->used);
        sha256_block(ctx, ctx->block);
        ctx->used = 0;
    }
    memset(ctx->block + ctx->used, 0, 56 - ctx->used);
    for (i = 0; i < 8; i++)
        ctx->block[56 + i] = (BYTE)(bits >> (56 - 8 * i));
    sha256_block(ctx, ctx->block);

    for (i = 0; i < 8; i++) {
        out[i * 4] = (BYTE)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (BYTE)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (BYTE)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (BYTE)ctx->state[i];
    }
}

static void sha256_buf(const void *data, size_t size, BYTE out[32])
{
    cag_sha256 ctx;

    sha256_init(&ctx);
    sha256_update(&ctx, data, size);
    sha256_final(&ctx, out);
}

/* ------------------------------------------------------------------ */
/* Native file API                                                     */
/* ------------------------------------------------------------------ */

typedef NTSTATUS(NTAPI *PFN_CreateFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                        PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG,
                                        ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI *PFN_ReadFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
                                      PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS(NTAPI *PFN_WriteFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
                                       PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS(NTAPI *PFN_SetInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                                FILE_INFORMATION_CLASS);
typedef NTSTATUS(NTAPI *PFN_QueryDirectoryFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                                PIO_STATUS_BLOCK, PVOID, ULONG,
                                                FILE_INFORMATION_CLASS, BOOLEAN,
                                                PUNICODE_STRING, BOOLEAN);

static PFN_CreateFile g_create_file;
static PFN_ReadFile g_read_file;
static PFN_WriteFile g_write_file;
static PFN_SetInformationFile g_set_information_file;
static PFN_QueryDirectoryFile g_query_directory_file;
static BOOL g_api_ready;

static void resolve_api(void)
{
    HMODULE ntdll;

    if (g_api_ready)
        return;
    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
        return;
    g_create_file = (PFN_CreateFile)(void *)GetProcAddress(ntdll, "NtCreateFile");
    g_read_file = (PFN_ReadFile)(void *)GetProcAddress(ntdll, "NtReadFile");
    g_write_file = (PFN_WriteFile)(void *)GetProcAddress(ntdll, "NtWriteFile");
    g_set_information_file =
        (PFN_SetInformationFile)(void *)GetProcAddress(ntdll, "NtSetInformationFile");
    g_query_directory_file =
        (PFN_QueryDirectoryFile)(void *)GetProcAddress(ntdll, "NtQueryDirectoryFile");
    g_api_ready = g_create_file && g_read_file && g_write_file && g_set_information_file &&
                  g_query_directory_file;
}

void cag_cache_set_ntapi(const cag_cache_ntapi *api)
{
    if (api) {
        g_create_file = api->create_file;
        g_read_file = api->read_file;
        g_write_file = api->write_file;
        g_set_information_file = api->set_information_file;
        g_query_directory_file = api->query_directory_file;
        g_api_ready = g_create_file && g_read_file && g_write_file &&
                      g_set_information_file && g_query_directory_file;
    } else {
        g_create_file = NULL;
        g_read_file = NULL;
        g_write_file = NULL;
        g_set_information_file = NULL;
        g_query_directory_file = NULL;
        g_api_ready = FALSE;
        resolve_api();
    }
}

/* "\??\" + DOS path, the object-manager form of an absolute NT path. */
static wchar_t *nt_path(const wchar_t *dos)
{
    size_t len;
    wchar_t *out;

    if (!dos)
        return NULL;
    len = wcslen(dos);
    if (len + 5 > 0x7FF0)
        return NULL;
    out = (wchar_t *)cag_malloc((len + 5) * sizeof(wchar_t));
    if (!out)
        return NULL;
    out[0] = L'\\';
    out[1] = L'?';
    out[2] = L'?';
    out[3] = L'\\';
    memcpy(out + 4, dos, (len + 1) * sizeof(wchar_t));
    return out;
}

static HANDLE cache_open(const wchar_t *dos_path, ACCESS_MASK access, ULONG disposition,
                         ULONG options, NTSTATUS *status)
{
    wchar_t *nt;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE handle = NULL;
    NTSTATUS st;

    resolve_api();
    if (!g_api_ready || !dos_path) {
        if (status)
            *status = STATUS_NOT_IMPLEMENTED;
        return NULL;
    }
    nt = nt_path(dos_path);
    if (!nt) {
        if (status)
            *status = STATUS_INSUFFICIENT_RESOURCES;
        return NULL;
    }
    name.Buffer = nt;
    name.Length = (USHORT)(wcslen(nt) * sizeof(wchar_t));
    name.MaximumLength = (USHORT)(name.Length + sizeof(wchar_t));
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);

    memset(&iosb, 0, sizeof(iosb));
    st = g_create_file(&handle,
                       access | SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &iosb, NULL,
                       FILE_ATTRIBUTE_NORMAL,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, disposition, options | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    free(nt);
    if (!CAG_NT_SUCCESS(st)) {
        if (status)
            *status = st;
        return NULL;
    }
    if (status)
        *status = STATUS_SUCCESS;
    return handle;
}

/* Reads up to `want` bytes at the current position. */
static BOOL read_exact(HANDLE file, void *buf, size_t want)
{
    BYTE *p = (BYTE *)buf;
    size_t done = 0;

    while (done < want) {
        IO_STATUS_BLOCK iosb;
        ULONG chunk = (ULONG)((want - done) > 0x100000 ? 0x100000 : (want - done));
        NTSTATUS st;

        memset(&iosb, 0, sizeof(iosb));
        st = g_read_file(file, NULL, NULL, NULL, &iosb, p + done, chunk, NULL, NULL);
        if (!CAG_NT_SUCCESS(st) || iosb.Information == 0)
            return FALSE;
        done += (size_t)iosb.Information;
        if (iosb.Information < chunk)
            return done == want;
    }
    return TRUE;
}

static BOOL write_exact(HANDLE file, const void *buf, size_t size)
{
    const BYTE *p = (const BYTE *)buf;
    size_t done = 0;

    while (done < size) {
        IO_STATUS_BLOCK iosb;
        ULONG chunk = (ULONG)((size - done) > 0x100000 ? 0x100000 : (size - done));
        NTSTATUS st;

        memset(&iosb, 0, sizeof(iosb));
        st = g_write_file(file, NULL, NULL, NULL, &iosb, (PVOID)(p + done), chunk, NULL, NULL);
        if (!CAG_NT_SUCCESS(st) || iosb.Information == 0)
            return FALSE;
        done += (size_t)iosb.Information;
    }
    return TRUE;
}

/* Best effort: mark the cache file as used now (LRU clock). */
static void touch_cache_file(const wchar_t *path)
{
    HANDLE file;
    NTSTATUS st;
    IO_STATUS_BLOCK iosb;
    /* FILE_BASIC_INFORMATION */
    struct {
        LARGE_INTEGER creation;
        LARGE_INTEGER access;
        LARGE_INTEGER write;
        LARGE_INTEGER change;
        ULONG attrs;
        ULONG reserved;
    } info;

    file = cache_open(path, FILE_WRITE_ATTRIBUTES, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &st);
    if (!file)
        return;
    memset(&info, 0, sizeof(info));
    GetSystemTimeAsFileTime((FILETIME *)&info.access);
    memset(&iosb, 0, sizeof(iosb));
    (void)g_set_information_file(file, &iosb, &info, sizeof(info),
                                 (FILE_INFORMATION_CLASS)4 /* FileBasicInformation */);
    CloseHandle(file);
}

static void delete_cache_file(const wchar_t *path)
{
    HANDLE file;
    NTSTATUS st;
    IO_STATUS_BLOCK iosb;
    BOOLEAN del = TRUE;

    file = cache_open(path, DELETE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &st);
    if (!file)
        return;
    memset(&iosb, 0, sizeof(iosb));
    (void)g_set_information_file(file, &iosb, &del, sizeof(del),
                                 (FILE_INFORMATION_CLASS)13 /* FileDispositionInformation */);
    CloseHandle(file);
}

/* Creates `path` and any missing parent below the drive root. */
static BOOL ensure_directory(const wchar_t *path)
{
    wchar_t parent[CAG_CACHE_PATH_CHARS + 80];
    wchar_t *slash;
    HANDLE dir;
    NTSTATUS st;

    if (!path || !path[0])
        return FALSE;

    dir = cache_open(path, FILE_LIST_DIRECTORY, FILE_OPEN_IF, FILE_DIRECTORY_FILE, &st);
    if (dir) {
        CloseHandle(dir);
        return TRUE;
    }
    if (st != STATUS_OBJECT_PATH_NOT_FOUND)
        return FALSE;

    if (wcslen(path) >= sizeof(parent) / sizeof(parent[0]))
        return FALSE;
    wcscpy(parent, path);
    slash = wcsrchr(parent, L'\\');
    if (!slash || slash <= parent + 2)
        return FALSE;
    *slash = L'\0';
    if (!ensure_directory(parent))
        return FALSE;

    dir = cache_open(path, FILE_LIST_DIRECTORY, FILE_OPEN_IF, FILE_DIRECTORY_FILE, &st);
    if (!dir)
        return FALSE;
    CloseHandle(dir);
    return TRUE;
}

/* ------------------------------------------------------------------ */
/* Cache file names and header                                         */
/* ------------------------------------------------------------------ */

#define CAG_CACHE_MAGIC   0x43474143u /* 'CAGC' */
#define CAG_CACHE_VERSION 1u
#define CAG_CACHE_HEADER  48u

static void cache_key_name(const void *blob, size_t blob_size, wchar_t out[80])
{
    static const wchar_t hex[] = L"0123456789abcdef";
    BYTE digest[32];
    int i;

    sha256_buf(blob, blob_size, digest);
    for (i = 0; i < 32; i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    memcpy(out + 64, L".bin", 5 * sizeof(wchar_t));
}

static BOOL build_cache_path(cag_vfs *vfs, const wchar_t *key, wchar_t *out, size_t cc)
{
    size_t dl = wcslen(vfs->cache.dir);
    size_t need = dl + 1 + wcslen(key) + 1;

    if (need > cc)
        return FALSE;
    memcpy(out, vfs->cache.dir, dl * sizeof(wchar_t));
    out[dl] = L'\\';
    wcscpy(out + dl + 1, key);
    return TRUE;
}

/* ------------------------------------------------------------------ */
/* Directory scan (LRU cap)                                            */
/* ------------------------------------------------------------------ */

typedef struct cag_cache_entry {
    wchar_t name[80];
    uint64_t size;
    uint64_t stamp; /* last access, or last write when access is unknown */
} cag_cache_entry;


/*
 * Lists the *.bin files of the cache directory.
 *
 * This is the one place the cache uses the ordinary Win32 file API instead of
 * the ntdll trampolines. A directory listing has no side effect on the disk,
 * and the cache directory is a private real directory that the container never
 * claims: when write redirection mirrored it into the store (only possible if
 * the payload itself listed it), the store's merged view still contains every
 * real cache file, which is all eviction needs. Names that are not regular
 * files or do not end in .bin are ignored.
 */
static size_t scan_cache(cag_vfs *vfs, cag_cache_entry **out, uint64_t *total)
{
    wchar_t pattern[CAG_CACHE_PATH_CHARS + 8];
    WIN32_FIND_DATAW fd;
    HANDLE find;
    cag_cache_entry *list = NULL;
    size_t count = 0;
    size_t cap = 0;

    *out = NULL;
    *total = 0;

    if (swprintf_s(pattern, sizeof(pattern) / sizeof(pattern[0]), L"%s\\*", vfs->cache.dir) <= 0)
        return 0;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return 0;

    do {
        size_t chars;

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        chars = wcslen(fd.cFileName);
        if (chars <= 4 || chars >= 80 || _wcsicmp(fd.cFileName + chars - 4, L".bin") != 0)
            continue;
        if (count == cap) {
            size_t new_cap = cap ? cap * 2 : 32;
            cag_cache_entry *grown = (cag_cache_entry *)cag_realloc(list, new_cap * sizeof(*grown));

            if (!grown)
                break;
            list = grown;
            cap = new_cap;
        }
        wcscpy(list[count].name, fd.cFileName);
        list[count].size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        list[count].stamp = ((uint64_t)fd.ftLastAccessTime.dwHighDateTime << 32) |
                            fd.ftLastAccessTime.dwLowDateTime;
        if (list[count].stamp == 0)
            list[count].stamp = ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) |
                                fd.ftLastWriteTime.dwLowDateTime;
        *total += list[count].size;
        count++;
    } while (FindNextFileW(find, &fd));
    FindClose(find);

    *out = list;
    return count;
}

static int compare_lru(const void *a, const void *b)
{
    const cag_cache_entry *ea = (const cag_cache_entry *)a;
    const cag_cache_entry *eb = (const cag_cache_entry *)b;

    if (ea->stamp < eb->stamp)
        return -1;
    if (ea->stamp > eb->stamp)
        return 1;
    return 0;
}

/* Drops the oldest files until the directory fits the cap. */
static void evict_to_cap(cag_vfs *vfs)
{
    cag_cache_entry *list = NULL;
    uint64_t total = 0;
    size_t count;
    size_t i;
    wchar_t path[CAG_CACHE_PATH_CHARS + 80];

    count = scan_cache(vfs, &list, &total);
    if (total <= vfs->cache.cap || count == 0) {
        vfs->cache.total = total;
        free(list);
        return;
    }
    qsort(list, count, sizeof(*list), compare_lru);

    for (i = 0; i < count && total > vfs->cache.cap; i++) {
        if (!build_cache_path(vfs, list[i].name, path,
                              sizeof(path) / sizeof(path[0])))
            continue;
        delete_cache_file(path);
        if (total >= list[i].size)
            total -= list[i].size;
        else
            total = 0;
        vfs->cache.evicted++;
    }
    vfs->cache.total = total;
    free(list);
}

/* ------------------------------------------------------------------ */
/* Public operations                                                   */
/* ------------------------------------------------------------------ */

static void measure_once(cag_vfs *vfs)
{
    cag_cache_entry *list = NULL;
    uint64_t total = 0;

    if (vfs->cache.scanned)
        return;
    vfs->cache.scanned = TRUE;
    (void)scan_cache(vfs, &list, &total);
    vfs->cache.total = total;
    free(list);
}

BOOL cag_cache_try_load(cag_vfs *vfs, const void *blob, size_t blob_size,
                        size_t logical_size, BYTE **out)
{
    wchar_t key[80];
    wchar_t path[CAG_CACHE_PATH_CHARS + 80];
    HANDLE file;
    NTSTATUS st;
    BYTE header[CAG_CACHE_HEADER];
    uint32_t magic;
    uint32_t version;
    uint64_t size;
    BYTE digest[32];
    BYTE *plain;
    BOOL ok = FALSE;

    *out = NULL;
    if (!vfs || !vfs->cache.enabled || !blob || blob_size == 0 || logical_size == 0)
        return FALSE;
    measure_once(vfs);

    cache_key_name(blob, blob_size, key);
    if (!build_cache_path(vfs, key, path, sizeof(path) / sizeof(path[0]))) {
        vfs->cache.misses++;
        return FALSE;
    }

    file = cache_open(path, FILE_READ_DATA, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &st);
    if (!file) {
        vfs->cache.misses++;
        return FALSE;
    }

    if (!read_exact(file, header, sizeof(header))) {
        CloseHandle(file);
        delete_cache_file(path);
        vfs->cache.corrupt++;
        vfs->cache.misses++;
        return FALSE;
    }
    memcpy(&magic, header, 4);
    memcpy(&version, header + 4, 4);
    memcpy(&size, header + 8, 8);
    if (magic != CAG_CACHE_MAGIC || version != CAG_CACHE_VERSION || size != logical_size ||
        logical_size > (uint64_t)SIZE_MAX) {
        CloseHandle(file);
        delete_cache_file(path);
        vfs->cache.corrupt++;
        vfs->cache.misses++;
        return FALSE;
    }

    plain = (BYTE *)cag_malloc(logical_size);
    if (!plain) {
        CloseHandle(file);
        vfs->cache.misses++;
        return FALSE;
    }
    if (!read_exact(file, plain, logical_size)) {
        CloseHandle(file);
        free(plain);
        delete_cache_file(path);
        vfs->cache.corrupt++;
        vfs->cache.misses++;
        return FALSE;
    }
    CloseHandle(file);

    sha256_buf(plain, logical_size, digest);
    if (memcmp(digest, header + 16, sizeof(digest)) != 0) {
        free(plain);
        delete_cache_file(path);
        vfs->cache.corrupt++;
        vfs->cache.misses++;
        return FALSE;
    }

    touch_cache_file(path);
    vfs->cache.hits++;
    cag_dbglog_write(L"cache   : hit %ls (%llu bytes)", path, (unsigned long long)logical_size);
    *out = plain;
    ok = TRUE;
    return ok;
}

void cag_cache_store(cag_vfs *vfs, const void *blob, size_t blob_size, const BYTE *plain,
                     size_t logical_size)
{
    wchar_t key[80];
    wchar_t path[CAG_CACHE_PATH_CHARS + 80];
    HANDLE file;
    NTSTATUS st;
    BYTE header[CAG_CACHE_HEADER];
    uint32_t magic = CAG_CACHE_MAGIC;
    uint32_t version = CAG_CACHE_VERSION;
    uint64_t size = (uint64_t)logical_size;
    BYTE digest[32];

    if (!vfs || !vfs->cache.enabled || vfs->cache.write_failed || !blob || !plain ||
        logical_size == 0)
        return;

    if (!ensure_directory(vfs->cache.dir)) {
        vfs->cache.write_failed = TRUE;
        return;
    }
    cache_key_name(blob, blob_size, key);
    if (!build_cache_path(vfs, key, path, sizeof(path) / sizeof(path[0])))
        return;

    sha256_buf(plain, logical_size, digest);
    memcpy(header, &magic, 4);
    memcpy(header + 4, &version, 4);
    memcpy(header + 8, &size, 8);
    memcpy(header + 16, digest, 32);

    file = cache_open(path, FILE_WRITE_DATA, FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE, &st);
    if (!file) {
        vfs->cache.write_failed = TRUE;
        return;
    }
    if (!write_exact(file, header, sizeof(header)) || !write_exact(file, plain, logical_size)) {
        CloseHandle(file);
        delete_cache_file(path);
        vfs->cache.write_failed = TRUE;
        return;
    }
    CloseHandle(file);

    vfs->cache.stores++;
    vfs->cache.total += (uint64_t)sizeof(header) + logical_size;
    cag_dbglog_write(L"cache   : stored %ls (%llu bytes)", path,
                     (unsigned long long)logical_size);
    if (vfs->cache.total > vfs->cache.cap)
        evict_to_cap(vfs);
}

/* ------------------------------------------------------------------ */
/* Configuration                                                       */
/* ------------------------------------------------------------------ */

static BOOL default_cache_dir(wchar_t *out, size_t cc)
{
    wchar_t base[CAG_CACHE_PATH_CHARS];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", base,
                                      (DWORD)(sizeof(base) / sizeof(base[0])));

    if (n == 0 || n >= sizeof(base) / sizeof(base[0]))
        return FALSE;
    if (wcslen(base) + wcslen(L"\\OpenAppPacker\\cache") + 1 > cc)
        return FALSE;
    wcscpy(out, base);
    wcscat(out, L"\\OpenAppPacker\\cache");
    return TRUE;
}

/*
 * Why `dir` cannot be the cache directory, or NULL when its shape is fine.
 * Shape only; the directory is probed separately because that touches disk.
 *
 * These rules are what keep a directory that arrived inside a container from
 * steering a write anywhere the user did not pick: it must be an absolute
 * drive path ("C:\..." or "C:/..."), never a device path ("\\?\", "\\.\"),
 * never a UNC share ("\\server\..."), never climb with "..", and never be a
 * bare drive root ("C:\"), which would scatter cache files over a volume.
 * A directory that fails here is not an error: the default is used.
 */
static const wchar_t *cache_dir_shape_problem(const wchar_t *dir)
{
    size_t len;
    size_t i;

    len = wcslen(dir);
    if (len == 3 && dir[1] == L':' && (dir[2] == L'\\' || dir[2] == L'/'))
        return L"the path names a drive root";
    if (len < 4)
        return L"the path is too short to be an absolute drive path";
    if (dir[0] == L'\\')
        return L"a device or UNC path is not accepted (expected C:\\...)";
    if (!((dir[0] >= L'A' && dir[0] <= L'Z') || (dir[0] >= L'a' && dir[0] <= L'z')) ||
        dir[1] != L':' || (dir[2] != L'\\' && dir[2] != L'/'))
        return L"the path is not absolute (expected C:\\...)";

    for (i = 3; i < len;) {
        size_t start = i;

        while (i < len && dir[i] != L'\\' && dir[i] != L'/')
            i++;
        if (i - start == 2 && dir[start] == L'.' && dir[start + 1] == L'.')
            return L"the path contains a '..' component";
        while (i < len && (dir[i] == L'\\' || dir[i] == L'/'))
            i++;
    }
    return NULL;
}

/*
 * Creates the directory (and any missing parent) and proves it is writable by
 * creating and deleting one zero-byte file. A directory that exists but
 * refuses creation -- a policy folder, a read-only volume, a path a file
 * occupies -- fails here, before the first real cache write, so the fallback
 * is chosen once instead of after the payload has already inflated an entry.
 *
 * Nothing here changes an ACL: the probe inherits the directory's own default,
 * which is the per-user default the user chose.
 */
static BOOL cache_dir_usable(const wchar_t *dir)
{
    wchar_t path[CAG_CACHE_PATH_CHARS + 80];
    HANDLE file;
    NTSTATUS st;
    IO_STATUS_BLOCK iosb;
    BOOLEAN del = TRUE;

    if (!ensure_directory(dir))
        return FALSE;
    if (swprintf_s(path, sizeof(path) / sizeof(path[0]), L"%s\\oap-probe-%lu-%llu.tmp",
                   dir, (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64()) <= 0)
        return FALSE;
    file = cache_open(path, FILE_WRITE_DATA | DELETE, FILE_OVERWRITE_IF,
                      FILE_NON_DIRECTORY_FILE, &st);
    if (!file)
        return FALSE;
    memset(&iosb, 0, sizeof(iosb));
    (void)g_set_information_file(file, &iosb, &del, sizeof(del),
                                 (FILE_INFORMATION_CLASS)13 /* FileDispositionInformation */);
    CloseHandle(file);
    return TRUE;
}

cag_result cag_vfs_enable_uncompressed_cache(cag_vfs *vfs, const wchar_t *directory,
                                             uint64_t cap_bytes)
{
    wchar_t chosen[CAG_CACHE_PATH_CHARS];
    wchar_t requested[CAG_CACHE_PATH_CHARS];
    const wchar_t *why = NULL;
    BOOL wanted = directory != NULL && directory[0] != L'\0';

    if (!vfs)
        return CAG_ERR_INVALID_ARG;

    chosen[0] = L'\0';
    requested[0] = L'\0';

    if (wanted) {
        if (wcslen(directory) >= CAG_CACHE_PATH_CHARS) {
            why = L"the path is longer than the cache directory buffer";
        } else {
            wcscpy(requested, directory);
            while (requested[0] && requested[wcslen(requested) - 1] == L'\\')
                requested[wcslen(requested) - 1] = L'\0';
            why = cache_dir_shape_problem(requested);
            if (!why && !cache_dir_usable(requested))
                why = L"the directory cannot be created or written";
            if (!why)
                wcscpy(chosen, requested);
        }
    }

    if (!chosen[0]) {
        if (!default_cache_dir(chosen, CAG_CACHE_PATH_CHARS)) {
            if (wanted)
                cag_dbglog_write(L"cache   : cannot use '%ls' (%ls) and no default directory "
                                 L"is available; entries are inflated in memory",
                                 directory, why ? why : L"unknown");
            return CAG_ERR_NOT_FOUND;
        }
        if (wanted)
            cag_dbglog_write(L"cache   : cannot use '%ls' (%ls); using the default %ls",
                             directory, why ? why : L"unknown", chosen);
    }

    cag_vfs_lock(vfs);
    memset(&vfs->cache, 0, sizeof(vfs->cache));
    wcscpy(vfs->cache.dir, chosen);
    vfs->cache.cap = cap_bytes ? cap_bytes : CAG_CACHE_DEFAULT_CAP;
    vfs->cache.enabled = TRUE;
    cag_vfs_unlock(vfs);

    cag_dbglog_write(L"cache   : directory %ls", chosen);
    return CAG_OK;
}

BOOL cag_vfs_cache_directory(cag_vfs *vfs, wchar_t *out, size_t chars)
{
    size_t len;

    if (out && chars)
        out[0] = L'\0';
    if (!vfs || !out || !chars)
        return FALSE;

    cag_vfs_lock(vfs);
    len = vfs->cache.enabled ? wcslen(vfs->cache.dir) : 0;
    if (!vfs->cache.enabled || len + 1 > chars) {
        cag_vfs_unlock(vfs);
        return FALSE;
    }
    memcpy(out, vfs->cache.dir, (len + 1) * sizeof(wchar_t));
    cag_vfs_unlock(vfs);
    return TRUE;
}

void cag_vfs_cache_get_stats(cag_vfs *vfs, cag_vfs_cache_stats *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!vfs)
        return;
    cag_vfs_lock(vfs);
    out->hits = vfs->cache.hits;
    out->misses = vfs->cache.misses;
    out->inflations = vfs->cache.inflations;
    out->stores = vfs->cache.stores;
    out->corrupt = vfs->cache.corrupt;
    out->evicted = vfs->cache.evicted;
    cag_vfs_unlock(vfs);
}
