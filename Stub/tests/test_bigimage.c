/*
 * test_bigimage.c -- a packed image larger than 256 MiB, built sparsely, run
 * for real.
 *
 * The stub used to read its whole packed file into memory and refuse anything
 * over 256 MiB (read_whole_file in src/main.c). It now maps the file and serves
 * every uncompressed entry from that view. This suite proves the new path end
 * to end without writing a 300 MiB fixture:
 *
 *   1. It copies the built cagent.exe and appends a version-1 container with
 *      four entries: the payload EXE, a small data file, a 300 MiB data entry
 *      and a 1x1 splash PNG. The 300 MiB block is never written; the file is
 *      extended with SetFilePointerEx + the final end marker, so NTFS leaves
 *      a hole that reads as zeroes. The fixture's logical size is ~300 MiB.
 *   2. It maps the fixture and parses it with cag_container_scan() over the
 *      mapping: >256 MiB, four entries, the big entry's last byte readable
 *      through the mapping, the splash image a pointer inside the mapping and
 *      decodable with the stub's own PNG decoder.
 *   3. It asserts this build's documented mapping ceiling: the largest
 *      supported size is accepted, one byte more is refused, and
 *      cag_container_open() refuses an oversized size without touching the
 *      buffer (the Win32 answer to base + offset wrap).
 *   4. It runs the packed executable. The payload reads a small embedded file,
 *      then reads four 64 KiB windows of the 300 MiB entry (including one at
 *      256 MiB and one in the last 64 KiB) and prints its commit charge.
 *      A stub that had read the image into memory would show >= 300 MiB of
 *      commit; the test requires < 128 MiB, which is the mapping proof.
 *
 * The example is deliberately version 1 (no per-entry flags): that is the
 * smallest container the writer can emit and still exercises the reader's
 * legacy decode path.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/container_read.h"
#include "cagent/png.h"

#define BIG_ENTRY_SIZE (300ull * 1024ull * 1024ull)
#define MIB            (1024ull * 1024ull)

static int g_checks;
static int g_fail;

static void chk(BOOL cond, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    if (!cond) {
        g_fail++;
        fputs("FAIL ", stdout);
    } else {
        fputs("PASS ", stdout);
    }
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    if (!cond)
        printf(" (GetLastError=%lu)", (unsigned long)GetLastError());
    fputc('\n', stdout);
    fflush(stdout);
}

/* ------------------------------------------------------------- helpers */

static uint64_t align8(uint64_t v)
{
    return (v + 7u) & ~(uint64_t)7u;
}

static void wr_u32(unsigned char *p, uint32_t v)
{
    memcpy(p, &v, sizeof(v));
}

static void wr_u64(unsigned char *p, uint64_t v)
{
    memcpy(p, &v, sizeof(v));
}

static BOOL read_file_alloc(const wchar_t *path, unsigned char **out, size_t *out_size)
{
    HANDLE file;
    LARGE_INTEGER size;
    unsigned char *data;
    DWORD got = 0;

    *out = NULL;
    *out_size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        (uint64_t)size.QuadPart > 16u * MIB) {
        CloseHandle(file);
        return FALSE;
    }
    data = (unsigned char *)malloc((size_t)size.QuadPart);
    if (!data || !ReadFile(file, data, (DWORD)size.QuadPart, &got, NULL) ||
        got != (DWORD)size.QuadPart) {
        free(data);
        CloseHandle(file);
        return FALSE;
    }
    CloseHandle(file);
    *out = data;
    *out_size = (size_t)size.QuadPart;
    return TRUE;
}

/* A 1x1 opaque red PNG (70 bytes), the smallest valid splash image. */
static const unsigned char g_splash_png[] = {
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
    0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
    0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78,
    0xda, 0x63, 0xf8, 0xcf, 0xc0, 0xf0, 0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x56, 0xc7,
    0x2f, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
};

/* --------------------------------------------------------- fixture build */

typedef struct fixture {
    wchar_t path[MAX_PATH];
    size_t stub_size;
    size_t container_size; /* prefix-exclusive */
    uint64_t off_big;
    uint64_t total;
} fixture;

static BOOL build_fixture(const wchar_t *dir, const unsigned char *stub, size_t stub_size,
                          const unsigned char *payload, size_t payload_size, fixture *fx)
{
    static const wchar_t *paths[4] = { L"C:\\payload_bigfile.exe", L"C:\\early.txt",
                                       L"C:\\big.bin", L"splash.png" };
    static const char early_text[] = "early-data";
    size_t splash_len = 16 + sizeof(g_splash_png);
    size_t path_bytes[4];
    size_t meta_len = CAG_CONTAINER_HEADER_SIZE;
    unsigned char *meta = NULL;
    unsigned char splash[16 + sizeof(g_splash_png)];
    unsigned char end[12];
    uint64_t cursor;
    uint64_t off_payload;
    uint64_t off_early;
    uint64_t off_splash;
    uint64_t total;
    uint64_t container_total;
    HANDLE file = INVALID_HANDLE_VALUE;
    LARGE_INTEGER at;
    DWORD wrote = 0;
    size_t i;
    size_t p;

    memset(fx, 0, sizeof(*fx));
    if (swprintf_s(fx->path, MAX_PATH, L"%scag_bigimage_%lu.exe", dir,
                   (unsigned long)GetCurrentProcessId()) <= 0)
        return FALSE;

    for (i = 0; i < 4; i++) {
        path_bytes[i] = (wcslen(paths[i]) + 1) * sizeof(wchar_t);
        meta_len += 8 + path_bytes[i] + 16; /* version 1: no flags/stored_size */
    }

    cursor = align8((uint64_t)stub_size + meta_len);
    off_payload = cursor;
    cursor = align8(cursor + payload_size);
    off_early = cursor;
    cursor = align8(cursor + sizeof(early_text) - 1);
    fx->off_big = cursor;
    cursor += BIG_ENTRY_SIZE;
    off_splash = align8(cursor);
    cursor += splash_len;
    total = cursor + CAG_CONTAINER_END_SIZE;
    container_total = total - stub_size;

    meta = (unsigned char *)calloc(1, meta_len);
    if (!meta)
        return FALSE;
    p = 0;
    wr_u32(meta + p, CAG_CONTAINER_MAGIC);
    wr_u32(meta + p + 4, CAG_CONTAINER_VERSION_LEGACY);
    wr_u32(meta + p + 8, 4);
    wr_u32(meta + p + 12, 0);
    wr_u32(meta + p + 16, 0); /* payload_index */
    wr_u32(meta + p + 20, 0); /* flags */
    p += CAG_CONTAINER_HEADER_SIZE;

    for (i = 0; i < 4; i++) {
        uint64_t logical;
        uint64_t offset;

        switch (i) {
        case 0: logical = payload_size; offset = off_payload; break;
        case 1: logical = sizeof(early_text) - 1; offset = off_early; break;
        case 2: logical = BIG_ENTRY_SIZE; offset = fx->off_big; break;
        default: logical = splash_len; offset = off_splash; break;
        }
        wr_u32(meta + p, i == 0 ? CAG_CONTAINER_KIND_EXE
                                : (i == 3 ? CAG_CONTAINER_KIND_SPLASH
                                          : CAG_CONTAINER_KIND_DATA));
        wr_u32(meta + p + 4, (uint32_t)path_bytes[i]);
        memcpy(meta + p + 8, paths[i], path_bytes[i]);
        p += 8 + path_bytes[i];
        wr_u64(meta + p, logical);
        wr_u64(meta + p + 8, offset);
        p += 16;
    }

    memset(splash, 0, sizeof(splash));
    wr_u32(splash, CAG_CONTAINER_SPLASH_MAGIC);
    wr_u32(splash + 4, CAG_CONTAINER_SPLASH_VERSION);
    wr_u32(splash + 8, 1); /* timeout_ms: one millisecond */
    wr_u32(splash + 12, CAG_CONTAINER_SPLASH_HIDE_ON_WINDOW);
    memcpy(splash + 16, g_splash_png, sizeof(g_splash_png));

    wr_u32(end, CAG_CONTAINER_END_MAGIC);
    wr_u64(end + 4, container_total);

    file = CreateFileW(fx->path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        goto fail;

    if (!WriteFile(file, stub, (DWORD)stub_size, &wrote, NULL) || wrote != stub_size)
        goto fail;
    if (!WriteFile(file, meta, (DWORD)meta_len, &wrote, NULL) || wrote != meta_len)
        goto fail;

    at.QuadPart = (LONGLONG)off_payload;
    if (!SetFilePointerEx(file, at, NULL, FILE_BEGIN) ||
        !WriteFile(file, payload, (DWORD)payload_size, &wrote, NULL) || wrote != payload_size)
        goto fail;

    at.QuadPart = (LONGLONG)off_early;
    if (!SetFilePointerEx(file, at, NULL, FILE_BEGIN) ||
        !WriteFile(file, early_text, (DWORD)(sizeof(early_text) - 1), &wrote, NULL) ||
        wrote != sizeof(early_text) - 1)
        goto fail;

    /* Seek past the 300 MiB block and write the splash. The un-written range
     * becomes a hole; NTFS reads it back as zeroes, which is what the payload
     * asserts. Nothing here allocates or writes 300 MiB. */
    at.QuadPart = (LONGLONG)off_splash;
    if (!SetFilePointerEx(file, at, NULL, FILE_BEGIN) ||
        !WriteFile(file, splash, (DWORD)splash_len, &wrote, NULL) || wrote != splash_len)
        goto fail;

    at.QuadPart = (LONGLONG)(total - CAG_CONTAINER_END_SIZE);
    if (!SetFilePointerEx(file, at, NULL, FILE_BEGIN) ||
        !WriteFile(file, end, (DWORD)sizeof(end), &wrote, NULL) || wrote != sizeof(end))
        goto fail;

    at.QuadPart = (LONGLONG)total;
    if (!SetFilePointerEx(file, at, NULL, FILE_BEGIN) || !SetEndOfFile(file))
        goto fail;

    CloseHandle(file);
    free(meta);
    fx->stub_size = stub_size;
    fx->container_size = (size_t)container_total;
    fx->total = total;
    return TRUE;

fail:
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);
    free(meta);
    DeleteFileW(fx->path);
    return FALSE;
}

/* ------------------------------------------------------------- child run */

static BOOL append_text(char **buffer, size_t *len, size_t *cap, const char *chunk, size_t n)
{
    char *grown;

    if (*len + n + 1 > *cap) {
        size_t want = *cap ? *cap : 4096;

        while (want < *len + n + 1)
            want *= 2;
        grown = (char *)realloc(*buffer, want);
        if (!grown)
            return FALSE;
        *buffer = grown;
        *cap = want;
    }
    memcpy(*buffer + *len, chunk, n);
    *len += n;
    (*buffer)[*len] = '\0';
    return TRUE;
}

static BOOL run_capture(const wchar_t *cmdline, char **out_text, DWORD *exit_code)
{
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE read_end = NULL;
    HANDLE write_end = NULL;
    wchar_t *mutable_cmd;
    char *buffer = NULL;
    size_t len = 0;
    size_t cap = 0;
    BOOL started;

    *out_text = NULL;
    *exit_code = 0xFFFFFFFFu;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&read_end, &write_end, &sa, 0))
        return FALSE;
    SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0);

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = write_end;
    si.hStdError = write_end;
    si.hStdInput = NULL;

    mutable_cmd = _wcsdup(cmdline);
    if (!mutable_cmd) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        return FALSE;
    }
    started = CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL,
                             &si, &pi);
    free(mutable_cmd);
    CloseHandle(write_end);
    if (!started) {
        CloseHandle(read_end);
        return FALSE;
    }
    CloseHandle(pi.hThread);

    for (;;) {
        char chunk[4096];
        DWORD got = 0;

        if (!ReadFile(read_end, chunk, sizeof(chunk), &got, NULL) || got == 0)
            break;
        if (!append_text(&buffer, &len, &cap, chunk, got))
            break;
    }
    WaitForSingleObject(pi.hProcess, 60000);
    GetExitCodeProcess(pi.hProcess, exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(read_end);

    if (!buffer) {
        buffer = (char *)calloc(1, 1);
        if (!buffer)
            return FALSE;
    }
    *out_text = buffer;
    return TRUE;
}

/* ---------------------------------------------------------------- main */

int main(void)
{
    wchar_t self[MAX_PATH];
    wchar_t dir[MAX_PATH];
    wchar_t stub_path[MAX_PATH];
    wchar_t payload_path[MAX_PATH];
    wchar_t *slash;
    unsigned char *stub = NULL;
    unsigned char *payload = NULL;
    size_t stub_size = 0;
    size_t payload_size = 0;
    fixture fx;
    HANDLE map_file = INVALID_HANDLE_VALUE;
    HANDLE mapping = NULL;
    const unsigned char *base = NULL;
    cag_container *container = NULL;
    char *child_out = NULL;
    DWORD child_exit = 0xFFFFFFFFu;

    memset(&fx, 0, sizeof(fx));

    printf("test_bigimage: a packed image over 256 MiB, mapped and run\n");

    if (GetModuleFileNameW(NULL, self, MAX_PATH) == 0) {
        chk(FALSE, "locate the test executable", "GetModuleFileNameW");
        return 1;
    }
    wcscpy(dir, self);
    slash = wcsrchr(dir, L'\\');
    if (!slash) {
        chk(FALSE, "strip the test file name", "no backslash in %ls", dir);
        return 1;
    }
    slash[1] = L'\0';

    swprintf_s(stub_path, MAX_PATH, L"%scagent.exe", dir);
    swprintf_s(payload_path, MAX_PATH, L"%spayload_bigfile.exe", dir);

    chk(read_file_alloc(stub_path, &stub, &stub_size), "stub cagent.exe read (%llu bytes)",
        (unsigned long long)stub_size);
    chk(read_file_alloc(payload_path, &payload, &payload_size),
        "payload payload_bigfile.exe read (%llu bytes)", (unsigned long long)payload_size);
    if (!stub || !payload)
        goto cleanup;

    chk(build_fixture(dir, stub, stub_size, payload, payload_size, &fx),
        "sparse packed fixture built (%llu bytes, no 300 MiB write)",
        (unsigned long long)fx.total);
    chk(fx.total > 256u * MIB, "the fixture is larger than the old 256 MiB wall");

    map_file = CreateFileW(fx.path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, 0, NULL);
    chk(map_file != INVALID_HANDLE_VALUE, "fixture opened for mapping");
    if (map_file != INVALID_HANDLE_VALUE) {
        mapping = CreateFileMappingW(map_file, NULL, PAGE_READONLY, 0, 0, NULL);
        if (mapping)
            base = (const unsigned char *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        chk(base != NULL, "fixture mapped as one %llu-byte view",
            (unsigned long long)fx.total);
    }

    if (base) {
        /* The mapping is the only accessor input, exactly as main.c passes it. */
        chk(cag_container_scan(base, (size_t)fx.total, &container) == CAG_OK,
            "cag_container_scan() parses the mapped image with no heap read");
        if (container) {
            const cag_container_entry *big = cag_container_entry_at(container, 2);
            cag_container_splash splash;
            cag_png *png = NULL;

            chk(cag_container_entry_count(container) == 4,
                "four entries decoded (exe, early data, big data, splash)");
            chk(big != NULL && big->size == BIG_ENTRY_SIZE && !big->flags &&
                    cag_container_entry_data(container, big) == base + fx.off_big,
                "the 300 MiB entry's bytes are a pointer into the mapping");

            if (big) {
                const unsigned char *bytes =
                    (const unsigned char *)cag_container_entry_data(container, big);

                chk(bytes && bytes[BIG_ENTRY_SIZE - 1] == 0,
                    "the last byte of the 300 MiB entry is readable through the view");
            }
            if (cag_container_splash_at(container, &splash)) {
                const unsigned char *image = (const unsigned char *)splash.image;

                chk(image >= base && image + splash.image_size <= base + fx.total,
                    "the splash image is a pointer inside the mapping");
                chk(cag_png_decode(splash.image, splash.image_size, &png) == CAG_OK &&
                        png && cag_png_width(png) == 1 && cag_png_height(png) == 1 &&
                        cag_png_pixels(png)[0] == 255 && cag_png_pixels(png)[1] == 0,
                    "the splash PNG decodes from the mapped bytes");
                cag_png_free(png);
            } else {
                chk(FALSE, "splash block present in the mapped image",
                    "splash_at returned FALSE");
            }
        }
    }

    /* The documented per-architecture ceiling, proved on fake sizes: the check
     * runs before any byte is read, so a 1-byte buffer is safe here. */
    {
        unsigned char one = 0;
        cag_container *fake = NULL;
        uint64_t over = (uint64_t)CAG_CONTAINER_MAX_IMAGE_SIZE + 1u;

        chk(cag_container_image_size_supported((uint64_t)CAG_CONTAINER_MAX_IMAGE_SIZE),
            "the documented ceiling itself is supported");
        chk(!cag_container_image_size_supported(over),
            "one byte over the ceiling is not supported");
        chk(cag_container_open(&one, (size_t)over, &fake) == CAG_ERR_IO && fake == NULL,
            "cag_container_open() refuses an oversized image without reading it");
    }

    /* Run the real packed executable and inspect what the payload saw. */
    {
        wchar_t cmdline[MAX_PATH + 8];

        swprintf_s(cmdline, MAX_PATH + 8, L"\"%s\"", fx.path);
        chk(run_capture(cmdline, &child_out, &child_exit), "packed executable started");
        if (child_out) {
            char *line = strstr(child_out, "BIGFILE size=");
            long long size_read = 0;
            unsigned long long nonzero = 1;
            unsigned long long commit_kb = 0;

            if (line)
                sscanf(line, "BIGFILE size=%lld nonzero=%llu commit_kb=%llu", &size_read,
                       &nonzero, &commit_kb);

            chk(child_exit == 0, "packed executable exited 0 (payload exit code)");
            chk(strstr(child_out, "BIGFILE early=ok text=early-data") != NULL,
                "the payload read the small embedded file first");
            chk(line != NULL && size_read == (long long)BIG_ENTRY_SIZE,
                "the payload sized the 300 MiB entry (%lld)", size_read);
            chk(line != NULL && nonzero == 0,
                "all four 64 KiB windows read zeroes (%llu non-zero)", nonzero);
            chk(line != NULL && commit_kb > 0 && commit_kb < 128ull * 1024ull,
                "the child's commit charge is far below the image size (%llu KiB < 131072 KiB)",
                commit_kb);
            chk(strstr(child_out, "BIGFILE_OK") != NULL, "payload printed BIGFILE_OK");
        }
    }

cleanup:
    cag_container_close(container);
    if (base)
        UnmapViewOfFile((LPCVOID)base);
    if (mapping)
        CloseHandle(mapping);
    if (map_file != INVALID_HANDLE_VALUE)
        CloseHandle(map_file);
    if (fx.path[0])
        DeleteFileW(fx.path);
    free(child_out);
    free(stub);
    free(payload);

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    printf("%s\n", g_fail == 0 ? "ALL PASS" : "FAILED");
    return g_fail == 0 ? 0 : 1;
}
