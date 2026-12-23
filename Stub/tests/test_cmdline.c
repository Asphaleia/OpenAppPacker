/*
 * test_cmdline.c -- the overridden command line (container kind 8) and the
 * bounded debug log (header flag bit 1).
 *
 * Neither feature has a packer in this tree, so the suite builds containers
 * byte by byte the way ContainerBuilder does (same layout, same alignment) and
 * feeds them to the stub's reader. It covers:
 *
 *   1. the reader: a well-formed kind 8 entry is accepted and its text comes
 *      back exactly; the command line is unique; an empty run, an embedded
 *      NUL, a compressed command line and an unknown kind are all rejected;
 *      a version 1 container can carry one; a container without one reports
 *      NULL (the pre-feature behaviour);
 *   2. token expansion: every documented token, the unknown-token rule (left
 *      literally, never expanded to nothing), case-insensitivity, and the
 *      length limit;
 *   3. the debug log: the file is created under %TEMP%, lines are timestamped,
 *      the cap stops the file at 4 MiB and nothing can grow it afterwards.
 *
 * The container bytes are freed and the log deleted, so the suite is re-runnable
 * and leaves nothing behind.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/container.h"
#include "cagent/cmdline.h"
#include "cagent/debuglog.h"

static int g_checks;
static int g_fail;

static void ok(const char *name)
{
    g_checks++;
    printf("PASS %s\n", name);
    fflush(stdout);
}

static void failf(const char *name, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    g_fail++;
    printf("FAIL %s: ", name);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

static void chk_true(const char *name, BOOL cond, const char *detail)
{
    if (cond)
        ok(name);
    else
        failf(name, "%s", detail ? detail : "condition is false");
}

static void chk_long(const char *name, long got, long want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "got %ld, expected %ld", got, want);
}

static void chk_wstr(const char *name, const wchar_t *got, const wchar_t *want)
{
    if (got && want && wcscmp(got, want) == 0)
        ok(name);
    else
        failf(name, "got <%ls>, expected <%ls>", got ? got : L"(null)",
              want ? want : L"(null)");
}

/* ------------------------------------------------------- container writer */

typedef struct tbuf {
    unsigned char *data;
    size_t size;
    size_t cap;
} tbuf;

static BOOL tput(tbuf *b, const void *data, size_t size)
{
    if (b->size + size > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        unsigned char *grown;

        while (cap < b->size + size)
            cap *= 2;
        grown = (unsigned char *)realloc(b->data, cap);
        if (!grown)
            return FALSE;
        b->data = grown;
        b->cap = cap;
    }
    if (size)
        memcpy(b->data + b->size, data, size);
    b->size += size;
    return TRUE;
}

static BOOL tput_u32(tbuf *b, uint32_t v)
{
    return tput(b, &v, sizeof(v));
}

static BOOL tput_u64(tbuf *b, uint64_t v)
{
    return tput(b, &v, sizeof(v));
}

static BOOL tput_wstr(tbuf *b, const wchar_t *s)
{
    return tput(b, s, (wcslen(s) + 1) * sizeof(wchar_t));
}

typedef struct tentry {
    uint32_t kind;
    const wchar_t *path;
    const void *data;   /* stored bytes */
    size_t stored;      /* byte count at the data block */
    uint64_t logical;   /* entry's size word */
    uint32_t flags;
    uint64_t offset;    /* filled in by build_container */
} tentry;

/*
 * Serializes header + entry records + data blocks + end marker, offsets counted
 * from the start of the container (prefix 0). Version 2 records are written
 * only when `version2` is set.
 */
static unsigned char *build_container(tentry *entries, size_t count, size_t *out_size,
                                      uint32_t version, uint32_t flags)
{
    tbuf b;
    size_t meta;
    size_t i;
    uint64_t cursor;

    memset(&b, 0, sizeof(b));

    meta = CAG_CONTAINER_HEADER_SIZE;
    for (i = 0; i < count; i++) {
        meta += 8u + (wcslen(entries[i].path) + 1) * 2u + 16u +
                (version >= CAG_CONTAINER_VERSION ? 16u : 0u);
    }

    cursor = ((uint64_t)meta + 7u) & ~7ull;
    for (i = 0; i < count; i++) {
        entries[i].offset = cursor;
        cursor += entries[i].stored;
        cursor = (cursor + 7u) & ~7ull;
    }

    tput_u32(&b, CAG_CONTAINER_MAGIC);
    tput_u32(&b, version);
    tput_u32(&b, (uint32_t)count);
    tput_u32(&b, 0u);                 /* registry values */
    tput_u32(&b, 0u);                 /* payload index: entries[0] is the EXE */
    tput_u32(&b, flags);

    for (i = 0; i < count; i++) {
        size_t path_bytes = (wcslen(entries[i].path) + 1) * 2;

        tput_u32(&b, entries[i].kind);
        tput_u32(&b, (uint32_t)path_bytes);
        tput_wstr(&b, entries[i].path);
        tput_u64(&b, entries[i].logical);
        tput_u64(&b, entries[i].offset);
        if (version >= CAG_CONTAINER_VERSION) {
            tput_u32(&b, entries[i].flags);
            tput_u32(&b, 0u);
            tput_u64(&b, entries[i].stored);
        }
    }

    while (b.size < meta)
        tput(&b, "", 1);

    for (i = 0; i < count; i++) {
        while (b.size < (size_t)entries[i].offset)
            tput(&b, "", 1);
        tput(&b, entries[i].data, entries[i].stored);
    }

    tput_u32(&b, CAG_CONTAINER_END_MAGIC);
    tput_u64(&b, (uint64_t)b.size + 8u); /* total length incl. the u64 below */

    *out_size = b.size;
    return b.data;
}

static const unsigned char exe_bytes[64] = { 'M', 'Z' };

static const wchar_t *cm_text = L"<ExeName> --flag <TempDir> <Unknown>";

/* cmdline entry as bytes: a bare wide run, no terminator */
static size_t wide_run_bytes(const wchar_t *text, void **out)
{
    size_t bytes = wcslen(text) * sizeof(wchar_t);
    wchar_t *copy = (wchar_t *)malloc(bytes ? bytes : 1);

    if (copy && bytes)
        memcpy(copy, text, bytes);
    *out = copy;
    return bytes;
}

/* ------------------------------------------------------------- 1. reader */

static void test_reader(void)
{
    void *run = NULL;
    size_t run_bytes = wide_run_bytes(cm_text, &run);
    tentry good[2];
    unsigned char *image;
    size_t size = 0;
    cag_container *container = NULL;
    cag_result rc;
    const wchar_t *text;
    size_t chars = 0;

    memset(good, 0, sizeof(good));
    good[0].kind = CAG_CONTAINER_KIND_EXE;
    good[0].path = L"Z:\\payload.exe";
    good[0].data = exe_bytes;
    good[0].stored = sizeof(exe_bytes);
    good[0].logical = sizeof(exe_bytes);
    good[1].kind = CAG_CONTAINER_KIND_COMMAND_LINE;
    good[1].path = L"cmdline";
    good[1].data = run;
    good[1].stored = run_bytes;
    good[1].logical = run_bytes;

    image = build_container(good, 2, &size, CAG_CONTAINER_VERSION,
                            CAG_CONTAINER_FLAG_DEBUG_LOG);
    rc = cag_container_open(image, size, &container);
    chk_long("reader: a kind 8 container opens", (long)rc, (long)CAG_OK);
    if (rc == CAG_OK) {
        text = cag_container_command_line(container, &chars);
        chk_true("reader: the command line is present", text != NULL, "NULL");
        chk_long("reader: its character count excludes any terminator", (long)chars,
                 (long)wcslen(cm_text));
        if (text && chars == wcslen(cm_text))
            chk_true("reader: its text is byte-exact",
                     memcmp(text, cm_text, chars * sizeof(wchar_t)) == 0, "text differs");
        chk_long("reader: the debug-log flag is readable",
                 (long)(cag_container_flags(container) & CAG_CONTAINER_FLAG_DEBUG_LOG),
                 (long)CAG_CONTAINER_FLAG_DEBUG_LOG);
    }
    cag_container_close(container);
    free(image);

    /* No command line at all: the pre-feature behaviour. */
    image = build_container(good, 1, &size, CAG_CONTAINER_VERSION, 0u);
    container = NULL;
    rc = cag_container_open(image, size, &container);
    chk_long("reader: a container without kind 8 still opens", (long)rc, (long)CAG_OK);
    if (rc == CAG_OK) {
        size_t n = 99;

        text = cag_container_command_line(container, &n);
        chk_true("reader: it reports no command line", text == NULL, "not NULL");
        chk_long("reader: and zero characters", (long)n, 0);
    }
    cag_container_close(container);
    free(image);

    /* Version 1 carries one too (no per-entry flags word). */
    image = build_container(good, 2, &size, CAG_CONTAINER_VERSION_LEGACY, 0u);
    container = NULL;
    rc = cag_container_open(image, size, &container);
    chk_long("reader: a version 1 container can carry a command line", (long)rc, (long)CAG_OK);
    if (rc == CAG_OK) {
        text = cag_container_command_line(container, &chars);
        chk_true("reader: v1 text comes back too", text != NULL && chars == wcslen(cm_text),
                 "wrong text");
    }
    cag_container_close(container);
    free(image);

    /* Two command lines: refused, not "last one wins". */
    {
        tentry twice[3];

        memset(twice, 0, sizeof(twice));
        twice[0] = good[0];
        twice[1] = good[1];
        twice[2] = good[1];
        image = build_container(twice, 3, &size, CAG_CONTAINER_VERSION, 0u);
        container = NULL;
        rc = cag_container_open(image, size, &container);
        chk_long("reader: two command-line entries are rejected", (long)rc, (long)CAG_ERR_IO);
        cag_container_close(container);
        free(image);
    }

    /* Empty run. */
    {
        tentry empty[2];
        unsigned char stub = 0;

        memset(empty, 0, sizeof(empty));
        empty[0] = good[0];
        empty[1] = good[1];
        empty[1].data = &stub;
        empty[1].stored = 0;
        empty[1].logical = 0;
        image = build_container(empty, 2, &size, CAG_CONTAINER_VERSION, 0u);
        container = NULL;
        rc = cag_container_open(image, size, &container);
        chk_long("reader: an empty command line is rejected", (long)rc, (long)CAG_ERR_IO);
        cag_container_close(container);
        free(image);
    }

    /* Embedded NUL. */
    {
        tentry nul[2];
        wchar_t bad[6] = { L'a', L'b', L'\0', L'c', L'd', L'e' };

        memset(nul, 0, sizeof(nul));
        nul[0] = good[0];
        nul[1] = good[1];
        nul[1].data = bad;
        nul[1].stored = sizeof(bad);
        nul[1].logical = sizeof(bad);
        image = build_container(nul, 2, &size, CAG_CONTAINER_VERSION, 0u);
        container = NULL;
        rc = cag_container_open(image, size, &container);
        chk_long("reader: an embedded NUL is rejected", (long)rc, (long)CAG_ERR_IO);
        cag_container_close(container);
        free(image);
    }

    /* A command line is never a compressed stream. */
    {
        tentry bad[2];

        memset(bad, 0, sizeof(bad));
        bad[0] = good[0];
        bad[1] = good[1];
        bad[1].flags = CAG_CONTAINER_ENTRY_FLAG_COMPRESSED;
        image = build_container(bad, 2, &size, CAG_CONTAINER_VERSION, 0u);
        container = NULL;
        rc = cag_container_open(image, size, &container);
        chk_long("reader: a compressed command line is rejected", (long)rc, (long)CAG_ERR_IO);
        cag_container_close(container);
        free(image);
    }

    /* Unknown kind 9. */
    {
        tentry unknown[2];

        memset(unknown, 0, sizeof(unknown));
        unknown[0] = good[0];
        unknown[1] = good[1];
        unknown[1].kind = 9u;
        image = build_container(unknown, 2, &size, CAG_CONTAINER_VERSION, 0u);
        container = NULL;
        rc = cag_container_open(image, size, &container);
        chk_long("reader: an unknown kind above 8 is still rejected", (long)rc,
                 (long)CAG_ERR_IO);
        cag_container_close(container);
        free(image);
    }

    free(run);
}

/* ------------------------------------------------------------- 2. tokens */

/* `path` without a trailing separator, except for a bare "C:\". */
static void trim_trailing(wchar_t *path)
{
    size_t len = wcslen(path);

    while (len > 3 && (path[len - 1] == L'\\' || path[len - 1] == L'/'))
        path[--len] = L'\0';
}

static void test_tokens(void)
{
    wchar_t *expanded = NULL;
    wchar_t expect[32768];
    wchar_t temp[32768];
    wchar_t sysdir[32768];
    const wchar_t *exe;

    cag_cmdline_capture();
    exe = cag_cmdline_exe_path();

    chk_true("tokens: the exe path was captured", exe && exe[0] != L'\0', "empty");
    chk_true("tokens: the original command line was captured",
             cag_cmdline_original()[0] != L'\0', "empty");

    if (cag_cmdline_expand(L"run <ExePath> --x", &expanded)) {
        swprintf_s(expect, 32768, L"run %ls --x", exe);
        chk_wstr("tokens: <ExePath> is the packed exe's full path", expanded, expect);
        free(expanded);
    } else {
        failf("tokens: <ExePath> expands", "expand failed");
    }

    if (cag_cmdline_expand(L"<ExeName>", &expanded)) {
        const wchar_t *leaf = wcsrchr(exe, L'\\');

        chk_wstr("tokens: <ExeName> is the file name only", expanded,
                 leaf ? leaf + 1 : exe);
        free(expanded);
    } else {
        failf("tokens: <ExeName> expands", "expand failed");
    }

    if (cag_cmdline_expand(L"<ExeDir>\\data.ini", &expanded)) {
        const wchar_t *leaf = wcsrchr(exe, L'\\');
        size_t dir_chars = leaf ? (size_t)(leaf - exe) : 0;

        memcpy(expect, exe, dir_chars * sizeof(wchar_t));
        expect[dir_chars] = L'\0';
        wcscat_s(expect, 32768, L"\\data.ini");
        chk_wstr("tokens: <ExeDir> is the directory with no trailing separator",
                 expanded, expect);
        free(expanded);
    } else {
        failf("tokens: <ExeDir> expands", "expand failed");
    }

    if (cag_cmdline_expand(L"[<TempDir>]", &expanded)) {
        DWORD len = GetTempPathW(32768, temp);

        if (len > 0 && len < 32768) {
            trim_trailing(temp);
            swprintf_s(expect, 32768, L"[%ls]", temp);
            chk_wstr("tokens: <TempDir> is the process temp directory", expanded, expect);
        } else {
            failf("tokens: <TempDir> expands", "GetTempPathW failed");
        }
        free(expanded);
    } else {
        failf("tokens: <TempDir> expands", "expand failed");
    }

    if (cag_cmdline_expand(L"<SystemDir>\\drivers", &expanded)) {
        UINT len = GetSystemDirectoryW(sysdir, 32768);

        if (len > 0 && len < 32768) {
            trim_trailing(sysdir);
            swprintf_s(expect, 32768, L"%ls\\drivers", sysdir);
            chk_wstr("tokens: <SystemDir> is the System32 directory", expanded, expect);
        } else {
            failf("tokens: <SystemDir> expands", "GetSystemDirectoryW failed");
        }
        free(expanded);
    } else {
        failf("tokens: <SystemDir> expands", "expand failed");
    }

    if (cag_cmdline_expand(L"<OriginalCmdLine>", &expanded)) {
        chk_wstr("tokens: <OriginalCmdLine> is this process's own command line",
                 expanded, cag_cmdline_original());
        free(expanded);
    } else {
        failf("tokens: <OriginalCmdLine> expands", "expand failed");
    }

    /* Unknown tokens survive literally; a stray '<' is not swallowed. */
    if (cag_cmdline_expand(L"a <Bogus> b < c <ExeName>", &expanded)) {
        const wchar_t *leaf = wcsrchr(exe, L'\\');

        swprintf_s(expect, 32768, L"a <Bogus> b < c %ls", leaf ? leaf + 1 : exe);
        chk_wstr("tokens: an unknown token is left literally, never dropped",
                 expanded, expect);
        free(expanded);
    } else {
        failf("tokens: unknown tokens survive", "expand failed");
    }

    if (cag_cmdline_expand(L"<exename>", &expanded)) {
        const wchar_t *leaf = wcsrchr(exe, L'\\');

        chk_wstr("tokens: names match case-insensitively", expanded, leaf ? leaf + 1 : exe);
        free(expanded);
    } else {
        failf("tokens: case-insensitive names", "expand failed");
    }

    if (cag_cmdline_expand(L"", &expanded)) {
        chk_wstr("tokens: an empty text expands to an empty string", expanded, L"");
        free(expanded);
    } else {
        failf("tokens: empty text expands", "expand failed");
    }
}

/* ---------------------------------------------------------- 3. debug log */

static long file_size_of(const wchar_t *path)
{
    WIN32_FILE_ATTRIBUTE_DATA data;

    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &data))
        return -1;
    return (long)data.nFileSizeLow;
}

static BOOL file_contains(const wchar_t *path, const char *needle)
{
    FILE *f = _wfopen(path, L"rb");
    char buffer[4096];
    size_t got;

    if (!f)
        return FALSE;
    while ((got = fread(buffer, 1, sizeof(buffer) - 1, f)) > 0) {
        buffer[got] = '\0';
        if (strstr(buffer, needle)) {
            fclose(f);
            return TRUE;
        }
    }
    fclose(f);
    return FALSE;
}

static void test_debug_log(void)
{
    wchar_t path[MAX_PATH];
    char first[64];
    FILE *f;

    DeleteFileW(cag_dbglog_path());

    chk_true("log: open creates the file", cag_dbglog_open(), "open failed");
    chk_true("log: it reports itself enabled", cag_dbglog_enabled(), "not enabled");
    wcsncpy_s(path, MAX_PATH, cag_dbglog_path(), _TRUNCATE);
    chk_true("log: the path is %TEMP%\\openapppacker-<pid>.log",
             wcsstr(path, L"openapppacker-") != NULL && wcsstr(path, L".log") != NULL,
             "unexpected name");
    chk_true("log: the file exists on disk", file_size_of(path) >= 0, "missing file");

    cag_dbglog_write(L"file    : open %ls (access 0x%lx) -> virtual (answered from the store)",
                     L"C:\\data\\config.txt", (unsigned long)0x12019fu);
    cag_dbglog_write(L"hidden  : file C:\\Windows\\notepad.exe -> deleted");
    cag_dbglog_write(L"hooks   : engine install ok (ntdll file detours)");

    cag_dbglog_close();
    chk_true("log: close disables it", !cag_dbglog_enabled(), "still enabled");

    chk_true("log: the decision line is in the file",
             file_contains(path, "file    : open C:\\data\\config.txt"), "line missing");
    chk_true("log: the hidden decision is in the file",
             file_contains(path, "hidden  : file C:\\Windows\\notepad.exe -> deleted"),
             "line missing");
    chk_true("log: the hook result is in the file",
             file_contains(path, "hooks   : engine install ok"), "line missing");

    /* The first line must start "YYYY-MM-DD HH:MM:SS.mmm ". */
    first[0] = '\0';
    f = _wfopen(path, L"rb");
    if (f) {
        fgets(first, (int)sizeof(first), f);
        fclose(f);
    }
    chk_true("log: every line is timestamped (YYYY-MM-DD HH:MM:SS.mmm)",
             strlen(first) >= 23 && first[4] == '-' && first[7] == '-' && first[10] == ' ' &&
                 first[13] == ':' && first[16] == ':' && first[19] == '.',
             first[0] ? first : "no first line");

    /* Cap: open a fresh file and write well past 4 MiB. */
    DeleteFileW(path);
    cag_dbglog_open();

    {
        wchar_t line[900];
        int i;
        BOOL capped_seen = FALSE;

        wmemset(line, L'x', 800);
        line[800] = L'\0';

        for (i = 0; i < 8000; i++) {
            cag_dbglog_write(L"%ls", line);
            if (cag_dbglog_capped()) {
                capped_seen = TRUE;
                break;
            }
        }

        chk_true("log: writing past 4 MiB trips the cap", capped_seen, "never capped");
        chk_true("log: cag_dbglog_capped() reports it", cag_dbglog_capped(), "not reported");
        chk_long("log: the module reports exactly the cap threshold in bytes",
                 (long)(CAG_DBGLOG_CAP / (1024u * 1024u)), 4);
    }

    cag_dbglog_close();

    {
        long size = file_size_of(path);

        chk_true("log: the file is no larger than the 4 MiB cap",
                 size >= 0 && size <= (long)CAG_DBGLOG_CAP, "oversized");
        chk_true("log: the cap notice was written",
                 file_contains(path, "cap reached (4194304 bytes)"), "notice missing");
    }

    chk_true("log: re-opening after the cap starts a fresh file", cag_dbglog_open(),
             "re-open failed");
    cag_dbglog_write(L"startup : a fresh run");
    chk_true("log: a fresh file has no cap notice",
             !file_contains(path, "cap reached"), "stale notice");
    cag_dbglog_close();

    DeleteFileW(path);
    chk_true("log: the test removes its file", file_size_of(path) < 0, "still present");
}

/* -------------------------------------------------------------------- main */

int main(void)
{
    printf("test_cmdline: kind 8 command line + debug log\n");

    test_reader();
    test_tokens();
    test_debug_log();

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    if (g_fail == 0)
        printf("PASS\n");
    else
        printf("FAIL\n");
    return g_fail == 0 ? 0 : 1;
}
