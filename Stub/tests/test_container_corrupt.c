/*
 * test_container_corrupt.c -- the container reader's fail-closed behaviour,
 * tested adversarially through the stub's own suite.
 *
 * test_inflate.c covers damaged zlib streams and test_cmdline.c covers
 * malformed kind 8 records; the rest of the robustness contract in
 * include/cagent/container_read.h ("A truncated or foreign file therefore
 * cannot produce a half-valid container") was only exercised by the old
 * combined tree's pack-time test_pack.c, which is not part of this build.
 * This suite feeds the reader damaged containers directly and asserts the
 * exact cag_result of every call -- never just "not CAG_OK".
 *
 * What is covered:
 *
 *   1. truncation at every structurally significant boundary (empty, mid
 *      magic, mid header, mid entry table, mid payload, one byte short), both
 *      as a plain cut (no end marker: CAG_ERR_IO once the four magic bytes
 *      survive, CAG_ERR_NOT_FOUND before that) and as a cut with a freshly
 *      sealed end marker (CAG_ERR_IO), plus the PE-overlay scan path;
 *   2. wrong versions: 0, current+1, 0x7FFFFFFF, 0xFFFFFFFF, a version-2
 *      header over version-1 records and the reverse, and total_length values
 *      that place the header where no 'CAGP' lives;
 *   3. damaged entry records: unknown kinds, zero/odd/oversized name lengths,
 *      a name without its terminator, an embedded NUL, offsets and stored
 *      sizes outside the blob, an offset+size that would wrap, sizes that
 *      overflow 64 bits, and entry counts larger than the table can hold;
 *   4. compressed-entry lies: a stored range that runs off the blob, a stored
 *      size below the 6-byte zlib minimum, a zero logical size, a compressed
 *      delete or splash entry (test_cmdline.c owns the kind 8 case), a
 *      non-zlib stream behind the flag, a zlib header asking for a preset
 *      dictionary or a window above 32 KiB, a logical size above the 256 MiB
 *      ceiling, and an inflated size that disagrees with the stored logical
 *      size;
 *   5. the payload entry: missing (out of range), not an EXE, empty, pointing
 *      outside the blob, two payload candidates, and an embedded container
 *      whose total_length disagrees with its real prefix;
 *   6. a valid container as the control of every group, so a reader (or a
 *      test) that rejects everything cannot pass;
 *   7. a bounded single-byte mutation sweep over the header+entry table and a
 *      sample of the data region: every mutation must either be rejected or
 *      produce a structurally consistent container. The image under test is
 *      placed flush against a PAGE_NOACCESS guard page, so a read past the end
 *      faults and is reported instead of silently passing.
 *
 * Contract this suite pins (each rule is asserted through the public API):
 *
 *   - a compressed entry is an ordinary file entry whose stored bytes begin
 *     with a zlib header the stub's inflater accepts: CM == 8, CINFO <= 7,
 *     FDICT clear and (CMF << 8 | FLG) % 31 == 0. A flag over anything else
 *     makes the container CAG_ERR_IO; the reader never demotes it to an
 *     uncompressed entry. The rest of the stream (Adler-32, exact expanded
 *     size) is still proven by cag_inflate_zlib() at first use, so a
 *     header-valid but body-damaged stream is accepted here and refused there.
 *   - a compressed entry's declared logical size is bounded by
 *     CAG_CONTAINER_MAX_ENTRY_SIZE (256 MiB, the same single-object ceiling as
 *     PNG_MAX_RAW_BYTES / CAG_SECTION_MAX_FILE / CAG_CACHE_DEFAULT_CAP). An
 *     uncompressed entry is bounded by the blob, so a 2^64-1 size was already
 *     caught there; a compressed entry could declare it, and no longer can.
 *   - CAG_ERR_NOT_FOUND means "no container at all": no end marker and no
 *     'CAGP' at the start of the image. A truncated buffer that still starts
 *     with 'CAGP' is CAG_ERR_IO, the same answer cag_container_scan() gives
 *     when a PE image precedes the orphaned header.
 *
 * The suite builds its containers byte by byte (there is no packer in this
 * tree), frees every buffer it allocates and closes every container it opens.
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
#include "cagent/inflate.h"

static int g_checks;
static int g_fail;

/* ------------------------------------------------------------- reporting */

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

static void info(const char *fmt, ...)
{
    va_list ap;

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

static void chk_u64(const char *name, uint64_t got, uint64_t want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "got %llu, expected %llu", (unsigned long long)got,
              (unsigned long long)want);
}

static const char *result_name(cag_result rc)
{
    switch (rc) {
    case CAG_OK: return "CAG_OK";
    case CAG_ERR_INVALID_ARG: return "CAG_ERR_INVALID_ARG";
    case CAG_ERR_NOT_FOUND: return "CAG_ERR_NOT_FOUND";
    case CAG_ERR_OUT_OF_MEMORY: return "CAG_ERR_OUT_OF_MEMORY";
    case CAG_ERR_ALREADY_EXISTS: return "CAG_ERR_ALREADY_EXISTS";
    case CAG_ERR_NOT_IMPLEMENTED: return "CAG_ERR_NOT_IMPLEMENTED";
    case CAG_ERR_HOOK: return "CAG_ERR_HOOK";
    case CAG_ERR_LOAD: return "CAG_ERR_LOAD";
    case CAG_ERR_IO: return "CAG_ERR_IO";
    case CAG_ERR_TOO_SMALL: return "CAG_ERR_TOO_SMALL";
    default: return "CAG_ERR_<unknown>";
    }
}

static void chk_result(const char *name, cag_result got, cag_result want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "got %s (%d), expected %s (%d)", result_name(got), (int)got,
              result_name(want), (int)want);
}

/* --------------------------------------------------- guarded image buffer */

/*
 * Every image handed to the reader ends exactly at a committed page whose
 * successor is PAGE_NOACCESS, so a single byte read past `size` raises an
 * access violation. The violation is caught with SEH and reported as a failed
 * check instead of taking the suite down.
 */
typedef struct guarded {
    unsigned char *alloc;
    unsigned char *image;
    size_t size;
} guarded;

static BOOL guard_make(guarded *g, size_t size)
{
    SYSTEM_INFO si;
    size_t page;
    size_t pages;
    size_t total;
    unsigned char *p;
    DWORD old = 0;

    memset(g, 0, sizeof(*g));
    GetSystemInfo(&si);
    page = si.dwPageSize ? (size_t)si.dwPageSize : 4096u;
    pages = size ? (size + page - 1u) / page : 1u;
    total = (pages + 1u) * page;
    p = (unsigned char *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p)
        return FALSE;
    if (!VirtualProtect(p + pages * page, page, PAGE_NOACCESS, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return FALSE;
    }
    g->alloc = p;
    g->size = size;
    g->image = size ? p + pages * page - size : p;
    return TRUE;
}

static void guard_free(guarded *g)
{
    if (g->alloc)
        VirtualFree(g->alloc, 0, MEM_RELEASE);
    memset(g, 0, sizeof(*g));
}

static cag_result open_guarded(const unsigned char *image, size_t size,
                               cag_container **out, int *fault)
{
    cag_result rc = CAG_ERR_IO;

    *fault = 0;
    __try {
        rc = cag_container_open(image, size, out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *fault = 1;
        rc = CAG_ERR_IO;
    }
    return rc;
}

static cag_result scan_guarded(const unsigned char *image, size_t size,
                               cag_container **out, int *fault)
{
    cag_result rc = CAG_ERR_IO;

    *fault = 0;
    __try {
        rc = cag_container_scan(image, size, out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *fault = 1;
        rc = CAG_ERR_IO;
    }
    return rc;
}

/*
 * Asserts the three properties every rejection must have: no read past the
 * end, exactly the expected cag_result, and no half-built container handed
 * back to the caller.
 */
static void expect_reject(const char *name, const void *image, size_t size, cag_result want)
{
    guarded g;
    cag_container *c = NULL;
    int fault = 0;
    cag_result rc;
    char n[320];

    if (!guard_make(&g, size)) {
        failf(name, "could not allocate the guarded image");
        return;
    }
    if (size)
        memcpy(g.image, image, size);
    rc = open_guarded(g.image, size, &c, &fault);

    snprintf(n, sizeof(n), "%s: no read past the end", name);
    chk_true(n, !fault, "the reader touched the guard page");
    snprintf(n, sizeof(n), "%s: %s", name, result_name(want));
    chk_result(n, rc, want);
    snprintf(n, sizeof(n), "%s: no half-built container", name);
    chk_true(n, c == NULL, "a rejected image produced a container object");

    cag_container_close(c);
    guard_free(&g);
}

/* ---------------------------------------------------------- byte writer */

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
    if (size) {
        if (data)
            memcpy(b->data + b->size, data, size);
        else
            memset(b->data + b->size, 0, size);
    }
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

static void wr_u32(unsigned char *p, uint32_t v)
{
    memcpy(p, &v, sizeof(v));
}

static void wr_u16(unsigned char *p, uint16_t v)
{
    memcpy(p, &v, sizeof(v));
}

static void wr_u64(unsigned char *p, uint64_t v)
{
    memcpy(p, &v, sizeof(v));
}

static uint32_t rd_u32_local(const unsigned char *p)
{
    uint32_t v;

    memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t rd_u64_local(const unsigned char *p)
{
    uint64_t v;

    memcpy(&v, p, sizeof(v));
    return v;
}

/* ------------------------------------------------------ container writer */

typedef struct tentry {
    uint32_t kind;
    const wchar_t *path;
    const void *data;
    size_t stored;      /* bytes written at the data block */
    uint64_t logical;   /* the entry's size word */
    uint32_t flags;
} tentry;

#define TC_MAX_ENTRIES 8

typedef struct tinfo {
    size_t size;
    size_t prefix;
    size_t header;
    size_t meta_end;
    size_t data_start;
    size_t data_off[TC_MAX_ENTRIES];
    size_t rec[TC_MAX_ENTRIES];
    size_t path_bytes[TC_MAX_ENTRIES];
    uint64_t total;         /* the end marker's total_length */
} tinfo;

typedef struct tspec {
    tentry entries[TC_MAX_ENTRIES];
    size_t count;
    uint32_t version;
    uint32_t record_version;    /* 0 means "same as version" */
    uint32_t header_flags;
    uint32_t entry_count;       /* 0xFFFFFFFF means "count" */
    uint32_t value_count;
    uint32_t payload_index;     /* 0xFFFFFFFF means 0 */
    uint64_t total_length;      /* 0 means "computed" */
    size_t prefix;
    const unsigned char *prefix_fill;   /* NULL fills with 0xCC */
} tspec;

static size_t f_size(const tinfo *in, size_t i)
{
    return in->rec[i] + 8u + in->path_bytes[i];
}

static size_t f_offset(const tinfo *in, size_t i)
{
    return in->rec[i] + 16u + in->path_bytes[i];
}

static size_t f_flags(const tinfo *in, size_t i)
{
    return in->rec[i] + 24u + in->path_bytes[i];
}

static size_t f_stored(const tinfo *in, size_t i)
{
    return in->rec[i] + 32u + in->path_bytes[i];
}

static unsigned char *tbuild(tspec *s, tinfo *info, size_t *out_size)
{
    tbuf b;
    size_t i;
    size_t meta;
    size_t cursor;
    uint32_t rec_version = s->record_version ? s->record_version : s->version;
    uint32_t entry_count = s->entry_count == 0xFFFFFFFFu ? (uint32_t)s->count : s->entry_count;
    uint32_t payload = s->payload_index == 0xFFFFFFFFu ? 0u : s->payload_index;

    memset(&b, 0, sizeof(b));
    memset(info, 0, sizeof(*info));

    meta = s->prefix + CAG_CONTAINER_HEADER_SIZE;
    for (i = 0; i < s->count; i++) {
        size_t pb = (wcslen(s->entries[i].path) + 1u) * sizeof(wchar_t);

        info->rec[i] = meta;
        info->path_bytes[i] = pb;
        meta += 8u + pb + 16u + (rec_version >= CAG_CONTAINER_VERSION ? 16u : 0u);
    }
    info->meta_end = meta;

    cursor = (meta + 7u) & ~(size_t)7u;
    for (i = 0; i < s->count; i++) {
        info->data_off[i] = cursor;
        cursor += s->entries[i].stored;
        cursor = (cursor + 7u) & ~(size_t)7u;
    }

    if (s->prefix) {
        if (s->prefix_fill) {
            tput(&b, s->prefix_fill, s->prefix);
        } else {
            size_t pad;

            for (pad = 0; pad < s->prefix; pad++)
                tput(&b, "\xCC", 1);
        }
    }

    tput_u32(&b, CAG_CONTAINER_MAGIC);
    tput_u32(&b, s->version);
    tput_u32(&b, entry_count);
    tput_u32(&b, s->value_count);
    tput_u32(&b, payload);
    tput_u32(&b, s->header_flags);

    for (i = 0; i < s->count; i++) {
        const tentry *e = &s->entries[i];

        tput_u32(&b, e->kind);
        tput_u32(&b, (uint32_t)info->path_bytes[i]);
        tput(&b, e->path, info->path_bytes[i]);
        tput_u64(&b, e->logical);
        tput_u64(&b, (uint64_t)info->data_off[i]);
        if (rec_version >= CAG_CONTAINER_VERSION) {
            tput_u32(&b, e->flags);
            tput_u32(&b, 0u);            /* reserved */
            tput_u64(&b, (uint64_t)e->stored);
        }
    }

    while (b.size < meta)
        tput(&b, NULL, 1);

    for (i = 0; i < s->count; i++) {
        while (b.size < info->data_off[i])
            tput(&b, NULL, 1);
        tput(&b, s->entries[i].data, s->entries[i].stored);
    }

    info->total = s->total_length ? s->total_length
                                  : (uint64_t)(b.size + 12u - s->prefix);
    tput_u32(&b, CAG_CONTAINER_END_MAGIC);
    tput_u64(&b, info->total);

    info->size = b.size;
    info->prefix = s->prefix;
    info->header = s->prefix;
    info->data_start = s->count ? info->data_off[0] : info->meta_end;
    if (out_size)
        *out_size = b.size;
    return b.data;
}

/* ------------------------------------------------------------ the control */

static unsigned char g_exe[64];
static unsigned char g_data[48];
static unsigned char *g_stream;      /* a valid zlib stream of g_exe */
static size_t g_stream_size;

static void init_payloads(void)
{
    size_t i;

    for (i = 0; i < sizeof(g_exe); i++)
        g_exe[i] = (unsigned char)(0x40u + (i % 0x3Fu));
    g_exe[0] = 'M';
    g_exe[1] = 'Z';
    for (i = 0; i < sizeof(g_data); i++)
        g_data[i] = (unsigned char)(0x11u + (i & 7u));
}

static void make_valid_spec(tspec *s)
{
    memset(s, 0, sizeof(*s));
    s->count = 2;
    s->version = CAG_CONTAINER_VERSION;
    s->record_version = CAG_CONTAINER_VERSION;
    s->entry_count = 0xFFFFFFFFu;
    s->payload_index = 0xFFFFFFFFu;

    s->entries[0].kind = CAG_CONTAINER_KIND_EXE;
    s->entries[0].path = L"C:\\payload.exe";
    s->entries[0].data = g_exe;
    s->entries[0].stored = sizeof(g_exe);
    s->entries[0].logical = sizeof(g_exe);

    s->entries[1].kind = CAG_CONTAINER_KIND_DATA;
    s->entries[1].path = L"C:\\data\\blob.bin";
    s->entries[1].data = g_data;
    s->entries[1].stored = sizeof(g_data);
    s->entries[1].logical = sizeof(g_data);
}

/*
 * Builds the baseline container and asserts it really is valid. Every group
 * starts with this: a suite that rejects everything cannot pass it.
 */
static void control_checks(const char *group, const unsigned char *image, size_t size)
{
    guarded g;
    cag_container *c = NULL;
    int fault = 0;
    cag_result rc;
    const cag_container_entry *e;
    char n[320];

    if (!guard_make(&g, size)) {
        failf(group, "could not allocate the guarded image");
        return;
    }
    memcpy(g.image, image, size);
    rc = open_guarded(g.image, size, &c, &fault);

    snprintf(n, sizeof(n), "%s: the valid control opens", group);
    chk_true(n, !fault && rc == CAG_OK, fault ? "access violation" : "not CAG_OK");
    if (rc == CAG_OK && c) {
        snprintf(n, sizeof(n), "%s: control entry count", group);
        chk_u64(n, cag_container_entry_count(c), 2);
        snprintf(n, sizeof(n), "%s: control payload index", group);
        chk_u64(n, cag_container_payload_index(c), 0);
        e = cag_container_entry_at(c, 0);
        snprintf(n, sizeof(n), "%s: control payload is an EXE entry", group);
        chk_true(n, e && e->kind == CAG_CONTAINER_KIND_EXE, "kind is not EXE");
        snprintf(n, sizeof(n), "%s: control payload path round-trips", group);
        chk_true(n, e && e->path && wcscmp(e->path, L"C:\\payload.exe") == 0, "path differs");
        snprintf(n, sizeof(n), "%s: control payload size", group);
        chk_u64(n, e ? e->size : 0, sizeof(g_exe));
        snprintf(n, sizeof(n), "%s: control payload bytes", group);
        chk_true(n, e && memcmp(cag_container_entry_data(c, e), g_exe, sizeof(g_exe)) == 0,
                 "payload bytes differ");
        snprintf(n, sizeof(n), "%s: control payload is uncompressed", group);
        chk_true(n, e && !cag_container_entry_is_compressed(e), "reported compressed");
        snprintf(n, sizeof(n), "%s: control prefix size", group);
        chk_u64(n, cag_container_prefix_size(c), 0);
        snprintf(n, sizeof(n), "%s: control header flags", group);
        chk_u64(n, cag_container_flags(c), 0);
    }
    cag_container_close(c);
    guard_free(&g);
}

/* ------------------------------------------------------- 1. truncation */

struct cutcase {
    size_t cut;
    const char *what;
};

static void test_truncation(void)
{
    tspec s;
    tinfo in;
    unsigned char *base;
    size_t size;
    size_t i;
    struct cutcase raw[20];

    make_valid_spec(&s);
    base = tbuild(&s, &in, &size);
    if (!base) {
        failf("truncation", "could not build the control container");
        return;
    }

    control_checks("truncation", base, size);

    memset(raw, 0, sizeof(raw));
    raw[0].cut = 0;                       raw[0].what = "empty image";
    raw[1].cut = 1;                       raw[1].what = "mid-magic (1 of 4 bytes)";
    raw[2].cut = 2;                       raw[2].what = "mid-magic (2 of 4 bytes)";
    raw[3].cut = 4;                       raw[3].what = "exactly the magic, nothing else";
    raw[4].cut = 8;                       raw[4].what = "mid-header (magic + version)";
    raw[5].cut = 11;                      raw[5].what = "one byte short of an end-marker tail";
    raw[6].cut = 12;                      raw[6].what = "mid-header (12 of 24 bytes)";
    raw[7].cut = 16;                      raw[7].what = "mid-header (16 of 24 bytes)";
    raw[8].cut = 20;                      raw[8].what = "mid-header (20 of 24 bytes)";
    raw[9].cut = 23;                      raw[9].what = "mid-header (23 of 24 bytes)";
    raw[10].cut = 24;                     raw[10].what = "header complete, table missing";
    raw[11].cut = 25;                     raw[11].what = "mid-entry-table (1 byte in)";
    raw[12].cut = 28;                     raw[12].what = "mid-entry-table (kind + path_len)";
    raw[13].cut = in.meta_end - 1;        raw[13].what = "mid-entry-table (last byte of the table)";
    raw[14].cut = in.meta_end;            raw[14].what = "entry table complete, no data";
    raw[15].cut = in.data_off[0] + 1;     raw[15].what = "mid-payload (1 byte in)";
    raw[16].cut = in.data_off[0] + 32;    raw[16].what = "mid-payload (half of entry 0)";
    raw[17].cut = in.data_off[1] + 8;     raw[17].what = "mid-payload (inside entry 1)";
    raw[18].cut = size - 13;              raw[18].what = "one byte into the end marker";
    raw[19].cut = size - 12;              raw[19].what = "end marker missing entirely";

    /* A plain cut loses the end marker. Whether that is "not a container" or
     * "a damaged container" depends on one thing: whether the four magic bytes
     * survive the cut. A buffer that still begins with 'CAGP' is the second
     * case, because only a packer ever writes that word there. */
    for (i = 0; i < sizeof(raw) / sizeof(raw[0]); i++) {
        cag_result want = raw[i].cut >= sizeof(uint32_t) ? CAG_ERR_IO : CAG_ERR_NOT_FOUND;
        char name[240];

        snprintf(name, sizeof(name), "truncation: %s (%llu bytes)", raw[i].what,
                 (unsigned long long)raw[i].cut);
        expect_reject(name, base, raw[i].cut, want);
    }
    expect_reject("truncation: one byte short of the full container", base, size - 1,
                  CAG_ERR_IO);

    /* The same cuts with a freshly sealed end marker: the tail now looks like
     * a container, so every one must be CAG_ERR_IO. */
    {
        static const struct {
            int index;
            const char *what;
        } sealed[] = {
            { 8,  "sealed mid-header (20 of 24 bytes)" },
            { 9,  "sealed mid-header (23 of 24 bytes)" },
            { 10, "sealed header-complete, table missing" },
            { 11, "sealed mid-entry-table (1 byte in)" },
            { 13, "sealed mid-entry-table (last table byte)" },
            { 14, "sealed entry table complete, no data" },
            { 15, "sealed mid-payload (1 byte in)" },
            { 17, "sealed mid-payload (inside entry 1)" },
            { 18, "sealed one byte into the end marker" }
        };

        for (i = 0; i < sizeof(sealed) / sizeof(sealed[0]); i++) {
            size_t cut = raw[sealed[i].index].cut;
            unsigned char *sealed_img = (unsigned char *)malloc(cut + 12u);
            char name[240];

            if (!sealed_img) {
                failf(sealed[i].what, "out of memory");
                continue;
            }
            if (cut)
                memcpy(sealed_img, base, cut);
            wr_u32(sealed_img + cut, CAG_CONTAINER_END_MAGIC);
            wr_u64(sealed_img + cut + 4u, (uint64_t)cut + 12u);
            snprintf(name, sizeof(name), "truncation: %s", sealed[i].what);
            expect_reject(name, sealed_img, cut + 12u, CAG_ERR_IO);
            free(sealed_img);
        }
    }

    /* Nothing at all, and something too short to hold an end marker. */
    expect_reject("truncation: NULL image", NULL, 0, CAG_ERR_NOT_FOUND);
    {
        unsigned char tiny[11];

        memset(tiny, 0, sizeof(tiny));
        expect_reject("truncation: 11 bytes (below the end marker)", tiny, sizeof(tiny),
                      CAG_ERR_NOT_FOUND);
        memset(tiny, 0x41, sizeof(tiny));
        expect_reject("truncation: 11 non-zero bytes", tiny, sizeof(tiny), CAG_ERR_NOT_FOUND);
    }

    /* The magic alone decides, even when the rest of the buffer is not a cut
     * of a real container. */
    {
        unsigned char magic_then_zeroes[12];
        unsigned char twelve_zeroes[12];

        memset(magic_then_zeroes, 0, sizeof(magic_then_zeroes));
        wr_u32(magic_then_zeroes, CAG_CONTAINER_MAGIC);
        expect_reject("truncation: 'CAGP' plus eight zero bytes is a damaged pack",
                      magic_then_zeroes, sizeof(magic_then_zeroes), CAG_ERR_IO);
        memset(twelve_zeroes, 0, sizeof(twelve_zeroes));
        expect_reject("truncation: twelve zero bytes are no container at all", twelve_zeroes,
                      sizeof(twelve_zeroes), CAG_ERR_NOT_FOUND);
    }

    free(base);
}

/* --------------------------------------- 1b. the PE-overlay scan path */

static void build_fake_pe(unsigned char *pe, size_t size)
{
    IMAGE_DOS_HEADER *dos;
    IMAGE_FILE_HEADER *fh;
    IMAGE_OPTIONAL_HEADER32 *opt;
    IMAGE_SECTION_HEADER *sec;
    size_t opt_off;

    memset(pe, 0, size);
    dos = (IMAGE_DOS_HEADER *)(void *)pe;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    memcpy(pe + 0x40, "PE\0\0", 4);
    fh = (IMAGE_FILE_HEADER *)(void *)(pe + 0x44);
    fh->Machine = IMAGE_FILE_MACHINE_I386;
    fh->NumberOfSections = 1;
    fh->SizeOfOptionalHeader = (WORD)sizeof(IMAGE_OPTIONAL_HEADER32);
    fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE;
    opt_off = 0x44 + sizeof(IMAGE_FILE_HEADER);
    opt = (IMAGE_OPTIONAL_HEADER32 *)(void *)(pe + opt_off);
    opt->Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    opt->SizeOfHeaders = 0x400;
    sec = (IMAGE_SECTION_HEADER *)(void *)(pe + opt_off + sizeof(IMAGE_OPTIONAL_HEADER32));
    memcpy(sec->Name, ".test", 5);
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x200;
    sec->PointerToRawData = 0x200;
}

static void test_scan(void)
{
    unsigned char pe[0x400];
    tspec s;
    tinfo in;
    unsigned char *base;
    size_t size;
    size_t total;
    unsigned char *img;
    guarded g;
    cag_container *c = NULL;
    int fault = 0;
    cag_result rc;

    build_fake_pe(pe, sizeof(pe));
    make_valid_spec(&s);
    s.prefix = sizeof(pe);
    s.prefix_fill = pe;
    base = tbuild(&s, &in, &size);
    if (!base) {
        failf("scan", "could not build the embedded container");
        return;
    }

    /* Full image: open succeeds and reports the PE prefix. */
    if (!guard_make(&g, size)) {
        failf("scan", "could not allocate the guarded image");
        free(base);
        return;
    }
    memcpy(g.image, base, size);
    rc = open_guarded(g.image, size, &c, &fault);
    chk_true("scan: an embedded container opens", !fault && rc == CAG_OK,
             fault ? "access violation" : "not CAG_OK");
    if (rc == CAG_OK && c)
        chk_u64("scan: prefix size is the PE image length", cag_container_prefix_size(c),
                sizeof(pe));
    cag_container_close(c);

    c = NULL;
    fault = 0;
    rc = scan_guarded(g.image, size, &c, &fault);
    chk_result("scan: cag_container_scan finds an intact container", rc, CAG_OK);
    cag_container_close(c);
    guard_free(&g);

    /* Tail cut 30 bytes in: open says "not a packed file", scan recognises the
     * orphaned header and reports corruption. */
    total = sizeof(pe) + 30u;
    img = (unsigned char *)malloc(total);
    if (!img) {
        failf("scan", "out of memory");
        free(base);
        return;
    }
    memcpy(img, base, total);
    expect_reject("scan: a truncated pack is not a container for open", img, total,
                  CAG_ERR_NOT_FOUND);

    {
        unsigned char *copy = (unsigned char *)malloc(total);

        if (!copy) {
            failf("scan: truncated pack", "out of memory");
        } else {
            memcpy(copy, img, total);
            if (!guard_make(&g, total)) {
                failf("scan: truncated pack", "could not allocate the guarded image");
            } else {
                memcpy(g.image, copy, total);
                c = NULL;
                fault = 0;
                rc = scan_guarded(g.image, total, &c, &fault);
                chk_true("scan: its scan does not fault", !fault, "access violation");
                chk_result("scan: its scan reports CAG_ERR_IO", rc, CAG_ERR_IO);
                chk_true("scan: its scan returns no container", c == NULL, "container returned");
                cag_container_close(c);
                guard_free(&g);
            }
            free(copy);
        }
    }

    /* Two bytes of the container: fewer than the four magic bytes, so even the
     * scan cannot see a header and must not claim corruption. */
    total = sizeof(pe) + 2u;
    {
        unsigned char *two = (unsigned char *)malloc(total);

        if (!two) {
            failf("scan: two container bytes", "out of memory");
        } else {
            memcpy(two, base, total);
            expect_reject("scan: two container bytes are not a container for open", two, total,
                          CAG_ERR_NOT_FOUND);
            if (!guard_make(&g, total)) {
                failf("scan: two container bytes", "could not allocate the guarded image");
            } else {
                memcpy(g.image, two, total);
                c = NULL;
                fault = 0;
                rc = scan_guarded(g.image, total, &c, &fault);
                chk_true("scan: two container bytes do not fault", !fault, "access violation");
                chk_result("scan: two container bytes stay CAG_ERR_NOT_FOUND", rc,
                           CAG_ERR_NOT_FOUND);
                cag_container_close(c);
                guard_free(&g);
            }
            free(two);
        }
    }

    /* A bare truncated container has no PE image, but it still begins with
     * 'CAGP', so open already recognises the damage and scan agrees: both
     * report CAG_ERR_IO. */
    {
        tspec raw_spec;
        tinfo raw_in;
        unsigned char *raw_base;
        size_t raw_size;
        size_t cut_size;

        make_valid_spec(&raw_spec);
        raw_base = tbuild(&raw_spec, &raw_in, &raw_size);
        if (!raw_base) {
            failf("scan: bare truncated container", "build failed");
        } else {
            unsigned char *cut;

            cut_size = raw_size - 40u;
            cut = (unsigned char *)malloc(cut_size);
            if (!cut) {
                failf("scan: bare truncated container", "out of memory");
            } else {
                memcpy(cut, raw_base, cut_size);
                expect_reject("scan: a bare truncated container is damaged, not foreign", cut,
                              cut_size, CAG_ERR_IO);
                if (!guard_make(&g, cut_size)) {
                    failf("scan: bare truncated container", "could not allocate the image");
                } else {
                    memcpy(g.image, cut, cut_size);
                    c = NULL;
                    fault = 0;
                    rc = scan_guarded(g.image, cut_size, &c, &fault);
                    chk_true("scan: a bare truncated container does not fault", !fault,
                             "access violation");
                    chk_result("scan: a bare truncated container scans as CAG_ERR_IO", rc,
                               CAG_ERR_IO);
                    cag_container_close(c);
                    guard_free(&g);
                }
                free(cut);
            }
            free(raw_base);
        }
    }

    free(img);
    free(base);
}

/* ---------------------------------------------------------- 2. versions */

static void reject_patch(const char *name, size_t off, uint64_t value, int width,
                         cag_result want)
{
    tspec s;
    tinfo in;
    unsigned char *buf;
    size_t size;

    make_valid_spec(&s);
    buf = tbuild(&s, &in, &size);
    if (!buf) {
        failf(name, "could not build the container");
        return;
    }
    if (off + (size_t)width > size) {
        failf(name, "internal: patch offset %llu is outside the %llu-byte image",
              (unsigned long long)off, (unsigned long long)size);
        free(buf);
        return;
    }
    if (width == 4)
        wr_u32(buf + off, (uint32_t)value);
    else if (width == 8)
        wr_u64(buf + off, value);
    else if (width == 2) {
        uint16_t v16 = (uint16_t)value;

        memcpy(buf + off, &v16, sizeof(v16));
    } else
        buf[off] = (unsigned char)value;
    expect_reject(name, buf, size, want);
    free(buf);
}

static void test_versions(void)
{
    tspec s;
    tinfo in;
    unsigned char *base;
    size_t size;
    unsigned char *buf;
    static const uint32_t bad_versions[] = { 0u, 3u, 0x7FFFFFFFu, 0xFFFFFFFFu };
    size_t i;

    make_valid_spec(&s);
    base = tbuild(&s, &in, &size);
    if (!base) {
        failf("versions", "could not build the control container");
        return;
    }
    control_checks("versions", base, size);

    for (i = 0; i < sizeof(bad_versions) / sizeof(bad_versions[0]); i++) {
        char name[160];

        snprintf(name, sizeof(name), "versions: version %lu is rejected",
                 (unsigned long)bad_versions[i]);
        reject_patch(name, in.header + 4u, bad_versions[i], 4, CAG_ERR_IO);
    }

    /* A version-2 header over version-1 records: the parser reads the flags
     * word out of the next record and must not accept the result. */
    make_valid_spec(&s);
    s.record_version = CAG_CONTAINER_VERSION_LEGACY;
    buf = tbuild(&s, &in, &size);
    if (buf) {
        expect_reject("versions: a version-2 header over version-1 records", buf, size,
                      CAG_ERR_IO);
        free(buf);
    } else {
        failf("versions: v2 header over v1 records", "build failed");
    }

    /* And the reverse: a version-1 header over version-2 records. */
    make_valid_spec(&s);
    s.version = CAG_CONTAINER_VERSION_LEGACY;
    s.record_version = CAG_CONTAINER_VERSION;
    s.header_flags = 0;
    buf = tbuild(&s, &in, &size);
    if (buf) {
        expect_reject("versions: a version-1 header over version-2 records", buf, size,
                      CAG_ERR_IO);
        free(buf);
    } else {
        failf("versions: v1 header over v2 records", "build failed");
    }

    /* total_length that does not place the header on a 'CAGP'. */
    {
        tspec s2;
        tinfo in2;
        unsigned char *b2;

        make_valid_spec(&s2);
        s2.total_length = (uint64_t)(size - 4u);
        b2 = tbuild(&s2, &in2, &size);
        if (b2) {
            expect_reject("versions: total_length four bytes short of the header", b2, size,
                          CAG_ERR_IO);
            free(b2);
        }
        make_valid_spec(&s2);
        b2 = tbuild(&s2, &in2, &size);
        if (b2) {
            wr_u64(b2 + in2.size - 8u, 35u);
            expect_reject("versions: total_length below the minimum 36 bytes", b2, size,
                          CAG_ERR_IO);
            free(b2);
        }
        make_valid_spec(&s2);
        b2 = tbuild(&s2, &in2, &size);
        if (b2) {
            wr_u64(b2 + in2.size - 8u, (uint64_t)size + 1u);
            expect_reject("versions: total_length past the end of the image", b2, size,
                          CAG_ERR_IO);
            free(b2);
        }
    }

    /* A header cut at 20 bytes with a fresh end marker: 32 bytes cannot hold
     * the fixed 24-byte header plus the marker. */
    {
        unsigned char *cut = (unsigned char *)malloc(32u);

        if (!cut) {
            failf("versions: header cut at 20 bytes", "out of memory");
        } else {
            memcpy(cut, base, 20u);
            wr_u32(cut + 20u, CAG_CONTAINER_END_MAGIC);
            wr_u64(cut + 24u, 32u);
            expect_reject("versions: a header cut at 20 bytes", cut, 32u, CAG_ERR_IO);
            free(cut);
        }
    }

    /* Documented behaviour: unknown header flag bits are ignored, not
     * rejected (a newer packer still loads), while the known bits survive. */
    make_valid_spec(&s);
    s.header_flags = 0x80000000u | 0x40u;
    buf = tbuild(&s, &in, &size);
    if (buf) {
        guarded g;
        cag_container *c = NULL;
        int fault = 0;
        cag_result rc;

        if (!guard_make(&g, size)) {
            failf("versions: unknown header flags", "could not allocate the guarded image");
        } else {
            memcpy(g.image, buf, size);
            rc = open_guarded(g.image, size, &c, &fault);
            chk_true("versions: unknown header flag bits still open", !fault && rc == CAG_OK,
                     fault ? "access violation" : "not CAG_OK");
            chk_u64("versions: unknown header flags are masked out",
                    cag_container_flags(c), 0);
            cag_container_close(c);
            guard_free(&g);
        }
        free(buf);
    }

    make_valid_spec(&s);
    s.header_flags = CAG_CONTAINER_FLAG_DEBUG_LOG | 0x80000000u;
    buf = tbuild(&s, &in, &size);
    if (buf) {
        guarded g;
        cag_container *c = NULL;
        int fault = 0;
        cag_result rc;

        if (!guard_make(&g, size)) {
            failf("versions: known + unknown header flags", "could not allocate the guarded image");
        } else {
            memcpy(g.image, buf, size);
            rc = open_guarded(g.image, size, &c, &fault);
            chk_true("versions: a known flag survives beside an unknown one",
                     !fault && rc == CAG_OK, fault ? "access violation" : "not CAG_OK");
            chk_u64("versions: the known flag is readable",
                    cag_container_flags(c), CAG_CONTAINER_FLAG_DEBUG_LOG);
            cag_container_close(c);
            guard_free(&g);
        }
        free(buf);
    }

    free(base);
}

/* ----------------------------------------------------- 3. entry records */

static void test_entry_records(void)
{
    tspec s;
    tinfo in;
    unsigned char *base;
    size_t size;
    unsigned char *buf;
    size_t limit;

    make_valid_spec(&s);
    base = tbuild(&s, &in, &size);
    if (!base) {
        failf("entries", "could not build the control container");
        return;
    }
    control_checks("entries", base, size);
    limit = size - CAG_CONTAINER_END_SIZE;

    reject_patch("entries: kind 0 (unknown)", in.rec[0], 0u, 4, CAG_ERR_IO);
    reject_patch("entries: kind 10 (above the last defined kind)", in.rec[0], 10u, 4, CAG_ERR_IO);
    reject_patch("entries: kind 0xFFFFFFFF", in.rec[0], 0xFFFFFFFFu, 4, CAG_ERR_IO);

    reject_patch("entries: a zero-length name", in.rec[0] + 4u, 0u, 4, CAG_ERR_IO);
    reject_patch("entries: an odd name length", in.rec[0] + 4u, 15u, 4, CAG_ERR_IO);
    reject_patch("entries: a name length of 0xFFFFFFFF", in.rec[0] + 4u, 0xFFFFFFFFu, 4,
                 CAG_ERR_IO);
    reject_patch("entries: a name with no terminator inside the record",
                 in.rec[0] + 8u + in.path_bytes[0] - 2u, 0x0058u, 2, CAG_ERR_IO);
    reject_patch("entries: a name with an embedded NUL", in.rec[0] + 8u, 0u, 2, CAG_ERR_IO);

    reject_patch("entries: an offset just past the data region", f_offset(&in, 0),
                 (uint64_t)limit + 1u, 8, CAG_ERR_IO);
    reject_patch("entries: an offset at the end of the image", f_offset(&in, 0),
                 (uint64_t)size, 8, CAG_ERR_IO);
    reject_patch("entries: an offset of 0xFFFFFFFFFFFFFFFF", f_offset(&in, 0),
                 0xFFFFFFFFFFFFFFFFull, 8, CAG_ERR_IO);

    /* Offset + stored_size wraps in 64 bits; the subtraction must not be
     * reached with a wrapped sum. */
    {
        make_valid_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u64(buf + f_offset(&in, 0), 0xFFFFFFFFFFFFFFF8ull);
            wr_u64(buf + f_stored(&in, 0), 16u);
            expect_reject("entries: offset + stored_size wraps around 64 bits", buf, size,
                          CAG_ERR_IO);
            free(buf);
        }
    }
    {
        make_valid_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            limit = size - CAG_CONTAINER_END_SIZE;
            wr_u64(buf + f_offset(&in, 0), (uint64_t)limit - 8u);
            wr_u64(buf + f_stored(&in, 0), 0xFFFFFFFFFFFFFFFFull);
            expect_reject("entries: a stored_size of 0xFFFFFFFFFFFFFFFF", buf, size,
                          CAG_ERR_IO);
            free(buf);
        }
    }
    {
        make_valid_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u64(buf + f_size(&in, 0), 0xFFFFFFFFFFFFFFFFull);
            wr_u64(buf + f_stored(&in, 0), sizeof(g_exe));
            expect_reject("entries: an uncompressed size of 0xFFFFFFFFFFFFFFFF", buf, size,
                          CAG_ERR_IO);
            free(buf);
        }
    }
    {
        make_valid_spec(&s);
        s.version = CAG_CONTAINER_VERSION_LEGACY;
        s.record_version = CAG_CONTAINER_VERSION_LEGACY;
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u64(buf + f_size(&in, 0), 0xFFFFFFFFFFFFFFFFull);
            expect_reject("entries: a version-1 size of 0xFFFFFFFFFFFFFFFF", buf, size,
                          CAG_ERR_IO);
            free(buf);
        }
    }

    reject_patch("entries: entry_count 4096 with a two-record table", in.header + 8u, 4096u, 4,
                 CAG_ERR_IO);
    reject_patch("entries: entry_count 4097 (above the maximum)", in.header + 8u, 4097u, 4,
                 CAG_ERR_IO);
    reject_patch("entries: entry_count 0", in.header + 8u, 0u, 4, CAG_ERR_IO);
    reject_patch("entries: value_count 65537 (above the maximum)", in.header + 12u, 65537u, 4,
                 CAG_ERR_IO);
    reject_patch("entries: an unknown entry flag bit", f_flags(&in, 0), 2u, 4, CAG_ERR_IO);
    reject_patch("entries: an entry flag bit 31", f_flags(&in, 0), 0x80000000u, 4, CAG_ERR_IO);

    /* A table that ends one record early: the second record would be read out
     * of the padding/data region. */
    {
        tspec one;

        make_valid_spec(&one);
        one.count = 1;
        one.entry_count = 2;
        buf = tbuild(&one, &in, &size);
        if (buf) {
            expect_reject("entries: entry_count 2 over a one-record table", buf, size,
                          CAG_ERR_IO);
            free(buf);
        }
    }

    free(base);
}

/* ------------------------------------------- 3b. cache directory (kind 9) */

/*
 * Kind 9 carries the inflated-entry cache directory in its path field. It is
 * the one entry kind added after the container format was frozen, so the
 * reader's contract is pinned here: accepted in exactly one shape, rejected in
 * every other, and never able to affect the payload, the registry or another
 * entry.
 */

#define TC_MAX_PATH_CHARS 32767u

static void make_cache_dir_spec(tspec *s, const wchar_t *dir)
{
    make_valid_spec(s);
    s->count = 3;
    s->entries[2].kind = CAG_CONTAINER_KIND_CACHE_DIR;
    s->entries[2].path = dir;
    s->entries[2].data = NULL;
    s->entries[2].stored = 0;
    s->entries[2].logical = 0;
    s->entries[2].flags = 0;
}

static void test_cache_dir(void)
{
    static const wchar_t valid[] = L"C:\\Users\\probe\\AppData\\Local\\Acme\\cache";
    tspec s;
    tinfo in;
    unsigned char *buf;
    size_t size;
    cag_container *c;
    cag_result rc;
    char name[160];

    make_cache_dir_spec(&s, valid);
    buf = tbuild(&s, &in, &size);
    if (!buf) {
        failf("cache-dir", "could not build the control container");
        return;
    }

    /* The control: accepted, exposed verbatim, and the payload is untouched. */
    c = NULL;
    rc = cag_container_open(buf, size, &c);
    snprintf(name, sizeof(name), "cache-dir: a kind-9 entry is accepted");
    chk_result(name, rc, CAG_OK);
    if (rc == CAG_OK) {
        const wchar_t *dir;
        size_t chars = 0;

        dir = cag_container_cache_directory(c, &chars);
        snprintf(name, sizeof(name), "cache-dir: the directory is exposed verbatim");
        chk_true(name, dir != NULL && wcscmp(dir, valid) == 0,
                 "the accessor returned a different string");
        snprintf(name, sizeof(name), "cache-dir: the count excludes the terminating NUL");
        chk_true(name, chars == wcslen(valid), "wrong character count");
        snprintf(name, sizeof(name), "cache-dir: the entry count includes it");
        chk_u64(name, cag_container_entry_count(c), 3);
        snprintf(name, sizeof(name), "cache-dir: the payload index is unchanged");
        chk_u64(name, cag_container_payload_index(c), 0);
        cag_container_close(c);
        c = NULL;
    }
    free(buf);

    /* A container without the entry reports none: the stub then uses its
     * default, which is the pre-kind-9 behaviour. */
    {
        cag_container *plain = NULL;

        make_valid_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            size_t chars = 99;

            rc = cag_container_open(buf, size, &plain);
            snprintf(name, sizeof(name), "cache-dir: a container without one still opens");
            chk_result(name, rc, CAG_OK);
            if (rc == CAG_OK) {
                snprintf(name, sizeof(name), "cache-dir: no directory is reported");
                chk_true(name, cag_container_cache_directory(plain, &chars) == NULL && chars == 0,
                         "an absent entry produced a directory");
                cag_container_close(plain);
            }
            free(buf);
        }
    }

    /* Its kind is the newest one defined: one more is still unknown. */
    {
        make_cache_dir_spec(&s, valid);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u32(buf + in.rec[2], (uint32_t)CAG_CONTAINER_KIND_CACHE_DIR + 1u);
            expect_reject("cache-dir: kind 10 is still unknown", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }
    {
        make_cache_dir_spec(&s, valid);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u32(buf + in.rec[2], 0xFFFFFFFFu);
            expect_reject("cache-dir: kind 0xFFFFFFFF is rejected", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }

    /* Two directories would make "which cache" a coin toss. */
    {
        make_cache_dir_spec(&s, valid);
        s.count = 4;
        s.entries[3] = s.entries[2];
        s.entries[3].path = L"C:\\other\\cache";
        buf = tbuild(&s, &in, &size);
        if (buf) {
            expect_reject("cache-dir: two kind-9 entries are rejected", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }

    /* An empty directory says nothing; the stub would fall back silently. */
    {
        make_cache_dir_spec(&s, L"");
        buf = tbuild(&s, &in, &size);
        if (buf) {
            expect_reject("cache-dir: an empty directory is rejected", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }

    /* The directory is the path field alone: no logical size, no data block,
     * no compression flag. */
    {
        make_cache_dir_spec(&s, valid);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u64(buf + f_size(&in, 2), 1u);
            expect_reject("cache-dir: a non-zero size word is rejected", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }
    {
        make_cache_dir_spec(&s, valid);
        s.entries[2].data = g_data;
        s.entries[2].stored = sizeof(g_data);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            expect_reject("cache-dir: a data block is rejected", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }
    {
        make_cache_dir_spec(&s, valid);
        s.entries[2].flags = CAG_CONTAINER_ENTRY_FLAG_COMPRESSED;
        buf = tbuild(&s, &in, &size);
        if (buf) {
            expect_reject("cache-dir: a compressed kind-9 entry is rejected", buf, size,
                          CAG_ERR_IO);
            free(buf);
        }
    }

    /* The path itself gets the same string validation as every other path. */
    {
        make_cache_dir_spec(&s, valid);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u16(buf + in.rec[2] + 8u, 0x0000u);
            expect_reject("cache-dir: an embedded NUL is rejected", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }
    {
        wchar_t *long_path = (wchar_t *)malloc((TC_MAX_PATH_CHARS + 2) * sizeof(wchar_t));

        if (long_path) {
            size_t k;

            long_path[0] = L'C';
            long_path[1] = L':';
            long_path[2] = L'\\';
            for (k = 3; k < TC_MAX_PATH_CHARS + 1; k++)
                long_path[k] = L'a';
            long_path[TC_MAX_PATH_CHARS + 1] = L'\0';
            make_cache_dir_spec(&s, long_path);
            buf = tbuild(&s, &in, &size);
            if (buf) {
                expect_reject("cache-dir: a path above the reader's 32767-unit ceiling", buf,
                              size, CAG_ERR_IO);
                free(buf);
            }
            free(long_path);
        }
    }
}

/* ------------------------------------------------------ 4. compressed */

/*
 * A zlib stream made of one stored (uncompressed) DEFLATE block: 0x78 0x01,
 * BFINAL/BTYPE, LEN, NLEN, the raw bytes, then the big-endian Adler-32. It is
 * a valid stream for any conforming inflater and needs no encoder.
 */
static unsigned char *zlib_store_stream(const unsigned char *data, size_t size,
                                        size_t *out_size)
{
    size_t total = 2u + 5u + size + 4u;
    unsigned char *out = (unsigned char *)malloc(total);
    size_t at = 0;
    uint32_t adler;

    if (!out)
        return NULL;
    out[at++] = 0x78;
    out[at++] = 0x01;
    out[at++] = 0x01;                       /* BFINAL = 1, BTYPE = 00 */
    out[at++] = (unsigned char)(size & 0xFFu);
    out[at++] = (unsigned char)((size >> 8) & 0xFFu);
    out[at++] = (unsigned char)(~size & 0xFFu);
    out[at++] = (unsigned char)((~size >> 8) & 0xFFu);
    if (size)
        memcpy(out + at, data, size);
    at += size;
    adler = cag_adler32(data, size);
    out[at++] = (unsigned char)((adler >> 24) & 0xFFu);
    out[at++] = (unsigned char)((adler >> 16) & 0xFFu);
    out[at++] = (unsigned char)((adler >> 8) & 0xFFu);
    out[at++] = (unsigned char)(adler & 0xFFu);
    *out_size = at;
    return out;
}

static void make_compressed_spec(tspec *s)
{
    make_valid_spec(s);
    s->entries[0].data = g_stream;
    s->entries[0].stored = g_stream_size;
    s->entries[0].logical = sizeof(g_exe);
    s->entries[0].flags = CAG_CONTAINER_ENTRY_FLAG_COMPRESSED;
}

static void test_compressed(void)
{
    tspec s;
    tinfo in;
    unsigned char *base;
    size_t size;
    unsigned char *buf;
    unsigned char scratch[256];

    if (!g_stream) {
        failf("compressed", "could not build the zlib control stream");
        return;
    }

    make_compressed_spec(&s);
    base = tbuild(&s, &in, &size);
    if (!base) {
        failf("compressed", "could not build the control container");
        return;
    }

    /* The compressed control, with more than the plain checks of the other
     * groups: the entry really is a zlib stream that inflates to e->size. */
    {
        guarded g;
        cag_container *c = NULL;
        int fault = 0;
        cag_result rc;
        const cag_container_entry *e;

        if (!guard_make(&g, size)) {
            failf("compressed", "could not allocate the guarded image");
        } else {
            memcpy(g.image, base, size);
            rc = open_guarded(g.image, size, &c, &fault);
            chk_true("compressed: the valid control opens", !fault && rc == CAG_OK,
                     fault ? "access violation" : "not CAG_OK");
            if (rc == CAG_OK && c) {
                e = cag_container_entry_at(c, 0);
                chk_true("compressed: control entry is flagged compressed",
                         e && cag_container_entry_is_compressed(e), "not compressed");
                chk_u64("compressed: control logical size", e ? e->size : 0, sizeof(g_exe));
                chk_u64("compressed: control stored size", e ? e->stored_size : 0, g_stream_size);
                chk_true("compressed: a compressed stored size may exceed the logical size",
                         e && e->stored_size > e->size, "stored_size <= size");
                chk_result("compressed: the control stream inflates",
                           cag_inflate_zlib(cag_container_entry_data(c, e),
                                            (size_t)(e ? e->stored_size : 0), scratch,
                                            sizeof(g_exe)),
                           CAG_OK);
                chk_true("compressed: the inflated bytes match the payload",
                         memcmp(scratch, g_exe, sizeof(g_exe)) == 0, "bytes differ");
            }
            cag_container_close(c);
            guard_free(&g);
        }
    }

    reject_patch("compressed: a stored range that runs past the data region", f_offset(&in, 0),
                 (uint64_t)(size - CAG_CONTAINER_END_SIZE) - 8u, 8, CAG_ERR_IO);
    reject_patch("compressed: an uncompressed stored_size one byte off", f_stored(&in, 1),
                 sizeof(g_data) + 1u, 8, CAG_ERR_IO);
    reject_patch("compressed: a stored_size below the 6-byte zlib minimum",
                 f_stored(&in, 0), 5u, 8, CAG_ERR_IO);
    reject_patch("compressed: a zero logical size", f_size(&in, 0), 0u, 8, CAG_ERR_IO);
    {
        /* The kind patch alone is not enough to make the delete entry
         * "compressed"; set both and prove the kind rule fires. */
        make_valid_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u32(buf + in.rec[1], CAG_CONTAINER_KIND_DELETE_FILE);
            wr_u32(buf + f_flags(&in, 1), CAG_CONTAINER_ENTRY_FLAG_COMPRESSED);
            expect_reject("compressed: a compressed delete entry with a valid stream", buf, size,
                          CAG_ERR_IO);
            free(buf);
        }
    }
    {
        /* A splash entry is never compressed either, even with a plausible
         * splash header behind the flag. */
        unsigned char splash[32];
        tspec sp;

        memset(splash, 0, sizeof(splash));
        wr_u32(splash, CAG_CONTAINER_SPLASH_MAGIC);
        wr_u32(splash + 4, CAG_CONTAINER_SPLASH_VERSION);
        make_valid_spec(&sp);
        sp.count = 2;
        sp.entries[1].kind = CAG_CONTAINER_KIND_SPLASH;
        sp.entries[1].path = L"splash.png";
        sp.entries[1].data = splash;
        sp.entries[1].stored = sizeof(splash);
        sp.entries[1].logical = sizeof(splash);
        sp.entries[1].flags = CAG_CONTAINER_ENTRY_FLAG_COMPRESSED;
        buf = tbuild(&sp, &in, &size);
        if (buf) {
            expect_reject("compressed: a compressed splash entry", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }

    /* The predicate must tell the truth: a flag over bytes that do not begin
     * with a zlib header is corruption, and the reader rejects the container
     * instead of demoting the entry to plain data. */
    {
        make_valid_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u32(buf + f_flags(&in, 0), CAG_CONTAINER_ENTRY_FLAG_COMPRESSED);
            expect_reject("compressed: a compressed flag over plain payload bytes is rejected",
                          buf, size, CAG_ERR_IO);
            free(buf);
        }
    }

    /* A single flipped bit in the zlib header of a genuinely compressed entry:
     * the FCHECK byte no longer makes the header a multiple of 31. */
    {
        make_compressed_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            buf[in.data_off[0] + 1u] ^= 0x01u;
            expect_reject("compressed: a corrupted zlib FCHECK is rejected at open", buf, size,
                          CAG_ERR_IO);
            free(buf);
        }
    }

    /* Headers the inflater would refuse at its first byte: a preset dictionary
     * (CAG_ERR_NOT_IMPLEMENTED) and a window above the 32 KiB deflate limit.
     * Both are internally consistent zlib headers, so only an explicit check
     * catches them. */
    {
        static const struct {
            unsigned char header[2];
            const char *what;
        } bad_headers[] = {
            { { 0x78, 0x3F }, "FDICT set" },
            { { 0x88, 0x1C }, "CINFO 8 (a 64 KiB window)" }
        };
        size_t i;

        for (i = 0; i < sizeof(bad_headers) / sizeof(bad_headers[0]); i++) {
            char name[220];

            make_compressed_spec(&s);
            buf = tbuild(&s, &in, &size);
            if (!buf)
                continue;
            memcpy(buf + in.data_off[0], bad_headers[i].header, 2);
            snprintf(name, sizeof(name),
                     "compressed: a zlib header with %s is rejected at open",
                     bad_headers[i].what);
            expect_reject(name, buf, size, CAG_ERR_IO);
            free(buf);
        }
    }

    /* Inflated size disagrees with the stored logical size, both larger and
     * smaller. The reader cannot know; the inflater must refuse. */
    {
        static const uint64_t lies[] = { sizeof(g_exe) + 1u, sizeof(g_exe) / 2u,
                                         sizeof(g_exe) - 1u };
        size_t i;

        for (i = 0; i < sizeof(lies) / sizeof(lies[0]); i++) {
            make_compressed_spec(&s);
            buf = tbuild(&s, &in, &size);
            if (!buf)
                continue;
            wr_u64(buf + f_size(&in, 0), lies[i]);
            {
                guarded g;
                cag_container *c = NULL;
                int fault = 0;
                cag_result rc;
                const cag_container_entry *e;
                char name[200];

                if (!guard_make(&g, size)) {
                    failf("compressed: inflated-size lie", "could not allocate the image");
                    free(buf);
                    continue;
                }
                memcpy(g.image, buf, size);
                rc = open_guarded(g.image, size, &c, &fault);
                snprintf(name, sizeof(name),
                         "compressed: a logical size of %llu over a %llu-byte stream opens",
                         (unsigned long long)lies[i], (unsigned long long)sizeof(g_exe));
                chk_true(name, !fault && rc == CAG_OK,
                         fault ? "access violation" : "not CAG_OK");
                if (rc == CAG_OK && c) {
                    e = cag_container_entry_at(c, 0);
                    snprintf(name, sizeof(name),
                             "compressed: the %llu-byte lie is refused by the inflater",
                             (unsigned long long)lies[i]);
                    chk_result(name,
                               cag_inflate_zlib(cag_container_entry_data(c, e),
                                                (size_t)(e ? e->stored_size : 0), scratch,
                                                (size_t)lies[i]),
                               CAG_ERR_INVALID_ARG);
                }
                cag_container_close(c);
                guard_free(&g);
            }
            free(buf);
        }
    }

    /* A stream cut by one byte: still structurally a compressed entry, still
     * refused by the inflater. */
    {
        make_compressed_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            guarded g;
            cag_container *c = NULL;
            int fault = 0;
            cag_result rc;
            const cag_container_entry *e;

            wr_u64(buf + f_stored(&in, 0), (uint64_t)g_stream_size - 1u);
            if (!guard_make(&g, size)) {
                failf("compressed: a stream cut by one byte", "could not allocate the image");
            } else {
                memcpy(g.image, buf, size);
                rc = open_guarded(g.image, size, &c, &fault);
                chk_true("compressed: a stream cut by one byte still opens",
                         !fault && rc == CAG_OK, fault ? "access violation" : "not CAG_OK");
                if (rc == CAG_OK && c) {
                    e = cag_container_entry_at(c, 0);
                    chk_result("compressed: the cut stream is refused by the inflater",
                               cag_inflate_zlib(cag_container_entry_data(c, e),
                                                (size_t)(e ? e->stored_size : 0), scratch,
                                                (size_t)(e ? e->size : 0)),
                               CAG_ERR_INVALID_ARG);
                }
                cag_container_close(c);
                guard_free(&g);
            }
            free(buf);
        }
    }

    /* A compressed entry's logical size is the one length the blob cannot
     * bound: the stream expands past the bytes on disk. The reader therefore
     * applies CAG_CONTAINER_MAX_ENTRY_SIZE (256 MiB), the same single-object
     * ceiling as PNG_MAX_RAW_BYTES / CAG_SECTION_MAX_FILE /
     * CAG_CACHE_DEFAULT_CAP. The exact ceiling is accepted; one byte past it
     * is not. */
    {
        make_compressed_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u64(buf + f_size(&in, 0), 0xFFFFFFFFFFFFFFFFull);
            expect_reject("compressed: a 2^64-1 logical size is rejected", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }
    {
        make_compressed_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            guarded g;
            cag_container *c = NULL;
            int fault = 0;
            cag_result rc;
            const cag_container_entry *e;

            wr_u64(buf + f_size(&in, 0), CAG_CONTAINER_MAX_ENTRY_SIZE);
            if (!guard_make(&g, size)) {
                failf("compressed: the 256 MiB ceiling", "could not allocate the image");
            } else {
                memcpy(g.image, buf, size);
                rc = open_guarded(g.image, size, &c, &fault);
                chk_true("compressed: a logical size at the 256 MiB ceiling still opens",
                         !fault && rc == CAG_OK, fault ? "access violation" : "not CAG_OK");
                if (rc == CAG_OK && c) {
                    e = cag_container_entry_at(c, 0);
                    chk_u64("compressed: the ceiling is reported verbatim", e ? e->size : 0,
                            CAG_CONTAINER_MAX_ENTRY_SIZE);
                }
                cag_container_close(c);
                guard_free(&g);
            }
            free(buf);
        }
    }
    {
        make_compressed_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u64(buf + f_size(&in, 0), CAG_CONTAINER_MAX_ENTRY_SIZE + 1u);
            expect_reject("compressed: one byte past the 256 MiB ceiling is rejected", buf, size,
                          CAG_ERR_IO);
            free(buf);
        }
    }

    /* The two mutations the single-byte sweep used to accept (byte 78 bit 0
     * and byte 152 bit 0 of the plain control: the low bit of each entry's
     * flags word). They turn an uncompressed entry into a "compressed" one
     * over plain bytes, so both must now be CAG_ERR_IO. The fixture geometry
     * is asserted first, because those byte numbers are what the sweep notes
     * name. */
    {
        size_t f0;
        size_t f1;
        char name[240];

        make_valid_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            f0 = f_flags(&in, 0);
            f1 = f_flags(&in, 1);
            chk_u64("compressed: entry 0 flags sit at sweep byte 78", f0, 78u);
            chk_u64("compressed: entry 1 flags sit at sweep byte 152", f1, 152u);
            snprintf(name, sizeof(name),
                     "compressed: bit 0 of entry 0 flags (byte %llu) is rejected",
                     (unsigned long long)f0);
            reject_patch(name, f0, 1u, 4, CAG_ERR_IO);
            snprintf(name, sizeof(name),
                     "compressed: bit 0 of entry 1 flags (byte %llu) is rejected",
                     (unsigned long long)f1);
            reject_patch(name, f1, 1u, 4, CAG_ERR_IO);
            free(buf);
        }
    }

    free(base);
}

/* -------------------------------------------------------- 5. the payload */

static void test_payload(void)
{
    tspec s;
    tinfo in;
    unsigned char *base;
    size_t size;
    unsigned char *buf;

    make_valid_spec(&s);
    base = tbuild(&s, &in, &size);
    if (!base) {
        failf("payload", "could not build the control container");
        return;
    }
    control_checks("payload", base, size);

    reject_patch("payload: payload_index == entry_count", in.header + 16u, 2u, 4, CAG_ERR_IO);
    reject_patch("payload: payload_index 0xFFFFFFFF", in.header + 16u, 0xFFFFFFFFu, 4,
                 CAG_ERR_IO);
    reject_patch("payload: the payload entry is not an EXE", in.rec[0],
                 CAG_CONTAINER_KIND_DATA, 4, CAG_ERR_IO);
    {
        make_valid_spec(&s);
        buf = tbuild(&s, &in, &size);
        if (buf) {
            wr_u64(buf + f_size(&in, 0), 0u);
            wr_u64(buf + f_stored(&in, 0), 0u);
            expect_reject("payload: the payload entry is empty", buf, size, CAG_ERR_IO);
            free(buf);
        }
    }
    reject_patch("payload: the payload entry points outside the blob", f_offset(&in, 0),
                 (uint64_t)size, 8, CAG_ERR_IO);

    /* Two payload candidates: the reader does not deduplicate, but the
     * explicit payload_index keeps the choice deterministic. */
    {
        tspec dup;

        make_valid_spec(&dup);
        dup.count = 3;
        dup.entries[1].kind = CAG_CONTAINER_KIND_EXE;
        dup.entries[1].path = L"C:\\payload2.exe";
        dup.entries[1].data = g_data;
        dup.entries[1].stored = sizeof(g_data);
        dup.entries[1].logical = sizeof(g_data);
        dup.entries[2].kind = CAG_CONTAINER_KIND_DATA;
        dup.entries[2].path = L"C:\\data\\other.bin";
        dup.entries[2].data = g_data;
        dup.entries[2].stored = sizeof(g_data);
        dup.entries[2].logical = sizeof(g_data);
        dup.payload_index = 1;
        buf = tbuild(&dup, &in, &size);
        if (buf) {
            guarded g;
            cag_container *c = NULL;
            int fault = 0;
            cag_result rc;

            if (!guard_make(&g, size)) {
                failf("payload: duplicate payload candidates", "could not allocate the image");
            } else {
                memcpy(g.image, buf, size);
                rc = open_guarded(g.image, size, &c, &fault);
                chk_true("payload: two EXE entries are structurally legal",
                         !fault && rc == CAG_OK, fault ? "access violation" : "not CAG_OK");
                if (rc == CAG_OK && c) {
                    chk_u64("payload: the declared payload_index is kept",
                            cag_container_payload_index(c), 1);
                    chk_true("payload: the declared index resolves to the second EXE",
                             cag_container_entry_at(c, 1) &&
                                 cag_container_entry_at(c, 1)->kind == CAG_CONTAINER_KIND_EXE,
                             "wrong entry");
                    chk_u64("payload: both EXE entries are present",
                            cag_container_entry_count(c), 3);
                }
                cag_container_close(c);
                guard_free(&g);
            }
            free(buf);
        }
    }

    /* An embedded container: total_length is the only description of where the
     * PE prefix ends and the container begins. If it disagrees, no 'CAGP' is
     * at the computed header offset and the image must be refused. */
    {
        tspec emb;
        tinfo ein;
        unsigned char *eb;
        size_t esize;
        unsigned char fill[64];

        memset(fill, 0xCC, sizeof(fill));
        make_valid_spec(&emb);
        emb.prefix = sizeof(fill);
        emb.prefix_fill = fill;
        eb = tbuild(&emb, &ein, &esize);
        if (!eb) {
            failf("payload: embedded container", "build failed");
            free(base);
            return;
        }
        {
            guarded g;
            cag_container *c = NULL;
            int fault = 0;
            cag_result rc;

            if (!guard_make(&g, esize)) {
                failf("payload: embedded container", "could not allocate the image");
            } else {
                memcpy(g.image, eb, esize);
                rc = open_guarded(g.image, esize, &c, &fault);
                chk_true("payload: a container behind a 64-byte prefix opens",
                         !fault && rc == CAG_OK, fault ? "access violation" : "not CAG_OK");
                if (rc == CAG_OK && c)
                    chk_u64("payload: its prefix size is the PE prefix length",
                            cag_container_prefix_size(c), sizeof(fill));
                cag_container_close(c);
                guard_free(&g);
            }
        }
        {
            uint64_t container_len = (uint64_t)esize - sizeof(fill);
            unsigned char *copy = (unsigned char *)malloc(esize);

            if (!copy) {
                failf("payload: prefix disagreement", "out of memory");
            } else {
                memcpy(copy, eb, esize);
                wr_u64(copy + esize - 8u, container_len + 8u);
                expect_reject("payload: total_length claims the prefix is 8 bytes shorter",
                              copy, esize, CAG_ERR_IO);
                memcpy(copy, eb, esize);
                wr_u64(copy + esize - 8u, container_len - 8u);
                expect_reject("payload: total_length claims the prefix is 8 bytes longer",
                              copy, esize, CAG_ERR_IO);
                free(copy);
            }
        }
        free(eb);
    }

    free(base);
}

/* ------------------------------------------------------------ 6. sweep */

static int note_fail(char *why, size_t why_size, const char *what, size_t at)
{
    snprintf(why, why_size, "%s at %llu", what, (unsigned long long)at);
    return 0;
}

/*
 * The reader's open-time zlib header rule, repeated here independently so the
 * sweep tests the public result rather than trusting the implementation: an
 * accepted compressed entry must start with a header cag_inflate_zlib() would
 * accept (CM 8, CINFO <= 7, FDICT clear, FCHECK valid).
 */
static BOOL header_is_zlib(const unsigned char *p)
{
    unsigned cmf = p[0];
    unsigned flg = p[1];

    return (cmf & 0x0fu) == 8u && (cmf >> 4) <= 7u && (flg & 0x20u) == 0u &&
           (((cmf << 8) | flg) % 31u) == 0u;
}

/*
 * Every invariant the reader promises for a container it accepts, checked
 * through the public API only. A container that passes this is structurally
 * sound even if its bytes mean something other than the writer intended.
 */
static BOOL structurally_consistent(const cag_container *c, const unsigned char *image,
                                    size_t size, char *why, size_t why_size)
{
    size_t count;
    size_t i;
    size_t prefix;
    uint64_t total;
    const cag_container_entry *payload;
    size_t values;

    if (!c)
        return note_fail(why, why_size, "no container object", 0);
    if (size < (size_t)CAG_CONTAINER_HEADER_SIZE + CAG_CONTAINER_END_SIZE)
        return note_fail(why, why_size, "image below the minimum size", size);
    if (rd_u32_local(image + size - CAG_CONTAINER_END_SIZE) != CAG_CONTAINER_END_MAGIC)
        return note_fail(why, why_size, "no end marker at the end", size);
    total = rd_u64_local(image + size - 8u);
    if (total < (uint64_t)CAG_CONTAINER_HEADER_SIZE + CAG_CONTAINER_END_SIZE || total > size)
        return note_fail(why, why_size, "total_length outside the image", (size_t)total);
    prefix = size - (size_t)total;
    if (rd_u32_local(image + prefix) != CAG_CONTAINER_MAGIC)
        return note_fail(why, why_size, "no magic at the computed prefix", prefix);
    if (cag_container_prefix_size(c) != prefix)
        return note_fail(why, why_size, "reported prefix disagrees", prefix);

    count = cag_container_entry_count(c);
    if (count == 0 || count > CAG_CONTAINER_MAX_ENTRIES)
        return note_fail(why, why_size, "entry count outside the range", count);
    if (cag_container_payload_index(c) >= count)
        return note_fail(why, why_size, "payload index outside the table",
                         cag_container_payload_index(c));
    if (cag_container_flags(c) & ~(uint32_t)CAG_CONTAINER_FLAGS_KNOWN)
        return note_fail(why, why_size, "unknown header flags survived", 0);
    values = cag_container_value_count(c);
    if (values > CAG_CONTAINER_MAX_VALUES)
        return note_fail(why, why_size, "value count outside the range", values);
    if (cag_container_entry_at(c, count) != NULL)
        return note_fail(why, why_size, "entry_at past the end returned an entry", count);
    if (cag_container_value_at(c, values) != NULL)
        return note_fail(why, why_size, "value_at past the end returned a value", values);

    for (i = 0; i < count; i++) {
        const cag_container_entry *e = cag_container_entry_at(c, i);
        const void *data;
        size_t j;

        if (!e)
            return note_fail(why, why_size, "entry_at returned NULL", i);
        if (e->kind < CAG_CONTAINER_KIND_EXE || e->kind > CAG_CONTAINER_KIND_COMMAND_LINE)
            return note_fail(why, why_size, "entry kind outside 1..8", i);
        if (!e->path || e->path_len == 0)
            return note_fail(why, why_size, "entry has no path", i);
        for (j = 0; j < e->path_len; j++) {
            if (e->path[j] == 0 && j + 1u != e->path_len)
                return note_fail(why, why_size, "path has an embedded NUL", i);
        }
        if (e->path[e->path_len - 1u] != 0)
            return note_fail(why, why_size, "path has no terminator", i);
        if (e->flags & ~(uint32_t)CAG_CONTAINER_ENTRY_FLAG_COMPRESSED)
            return note_fail(why, why_size, "unknown entry flags survived", i);
        if (e->offset < (uint64_t)prefix + CAG_CONTAINER_HEADER_SIZE)
            return note_fail(why, why_size, "entry offset inside the metadata", i);
        if (e->offset > (uint64_t)(size - CAG_CONTAINER_END_SIZE))
            return note_fail(why, why_size, "entry offset past the data region", i);
        if (e->stored_size > (uint64_t)(size - CAG_CONTAINER_END_SIZE) - e->offset)
            return note_fail(why, why_size, "entry stored size past the data region", i);
        if (e->flags & CAG_CONTAINER_ENTRY_FLAG_COMPRESSED) {
            const unsigned char *bytes =
                (const unsigned char *)cag_container_entry_data(c, e);

            if (e->size == 0 || e->stored_size < 6u)
                return note_fail(why, why_size, "compressed entry below the minimum", i);
            if (e->size > CAG_CONTAINER_MAX_ENTRY_SIZE)
                return note_fail(why, why_size, "compressed logical size above the ceiling", i);
            if (!bytes || !header_is_zlib(bytes))
                return note_fail(why, why_size, "compressed entry without a zlib header", i);
            if (e->kind == CAG_CONTAINER_KIND_SPLASH ||
                e->kind == CAG_CONTAINER_KIND_DELETE_FILE ||
                e->kind == CAG_CONTAINER_KIND_DELETE_KEY ||
                e->kind == CAG_CONTAINER_KIND_DELETE_VALUE ||
                e->kind == CAG_CONTAINER_KIND_COMMAND_LINE)
                return note_fail(why, why_size, "compressed entry of a non-file kind", i);
        } else if (e->stored_size != e->size) {
            return note_fail(why, why_size, "uncompressed stored_size != size", i);
        }
        data = cag_container_entry_data(c, e);
        if (data < (const void *)image || data > (const void *)(image + size))
            return note_fail(why, why_size, "entry data outside the image", i);
        if (e->kind == CAG_CONTAINER_KIND_DELETE_FILE ||
            e->kind == CAG_CONTAINER_KIND_DELETE_VALUE) {
            size_t chars = 0;

            if (cag_container_entry_extra(c, e, &chars) != NULL) {
                if (chars > 32767u ||
                    (uint64_t)chars * sizeof(wchar_t) != e->stored_size)
                    return note_fail(why, why_size, "delete extra text size disagrees", i);
            }
        }
    }

    payload = cag_container_entry_at(c, cag_container_payload_index(c));
    if (!payload || payload->kind != CAG_CONTAINER_KIND_EXE || payload->size == 0)
        return note_fail(why, why_size, "payload entry is not a non-empty EXE", 0);

    for (i = 0; i < values; i++) {
        const cag_container_value *v = cag_container_value_at(c, i);

        if (!v || !v->key)
            return note_fail(why, why_size, "registry value has no key", i);
        if (v->size && (v->data < (const void *)image ||
                        (const unsigned char *)v->data + v->size > image + size))
            return note_fail(why, why_size, "registry data outside the image", i);
    }

    {
        cag_container_splash sp;

        if (cag_container_splash_at(c, &sp)) {
            if (!sp.label || !sp.image || sp.image_size == 0 ||
                (const unsigned char *)sp.image + sp.image_size > image + size)
                return note_fail(why, why_size, "splash block outside the image", 0);
        }
    }
    {
        size_t chars = 0;
        const wchar_t *text = cag_container_command_line(c, &chars);

        if (text) {
            if (chars == 0 || chars > 32767u ||
                (const unsigned char *)text + chars * sizeof(wchar_t) > image + size)
                return note_fail(why, why_size, "command line outside the image", 0);
            for (i = 0; i < chars; i++) {
                if (text[i] == 0)
                    return note_fail(why, why_size, "command line has an embedded NUL", i);
            }
        }
    }
    return TRUE;
}

/*
 * TRUE when an accepted container carries a compressed entry whose bytes do
 * not inflate to its logical size -- the reader accepted a lying stream. Only
 * entries small enough for the probe's fixed scratch buffer are examined.
 */
static BOOL carries_a_compressed_lie(const cag_container *c, size_t size,
                                     unsigned char *scratch, size_t scratch_size)
{
    size_t n = cag_container_entry_count(c);
    size_t i;

    for (i = 0; i < n; i++) {
        const cag_container_entry *e = cag_container_entry_at(c, i);

        if (!e || !cag_container_entry_is_compressed(e))
            continue;
        if (e->size == 0 || e->size > scratch_size || e->stored_size == 0 ||
            e->stored_size > size)
            continue;
        if (cag_inflate_zlib(cag_container_entry_data(c, e), (size_t)e->stored_size, scratch,
                             (size_t)e->size) != CAG_OK)
            return TRUE;
    }
    return FALSE;
}

#define SWEEP_REGION 512u

static void test_sweep(void)
{
    tspec s;
    tinfo in;
    unsigned char *base;
    size_t size;
    unsigned char *mut;
    unsigned char *scratch;
    guarded g;
    size_t b;
    int bit;
    unsigned long mutations = 0;
    unsigned long accepted = 0;
    unsigned long rejected = 0;
    unsigned long inconsistent = 0;
    unsigned long faults = 0;
    unsigned long other = 0;
    unsigned long nonnull = 0;
    unsigned long meta_accepted = 0;
    unsigned long lying = 0;
    unsigned long flag_flips_rejected = 0;
    struct mutnote {
        size_t off;
        int bit;
        cag_result rc;
    } notes[12];
    size_t note_count = 0;
    ULONGLONG t0;
    char why[200];

    make_valid_spec(&s);
    base = tbuild(&s, &in, &size);
    if (!base) {
        failf("sweep", "could not build the control container");
        return;
    }
    mut = (unsigned char *)malloc(size);
    scratch = (unsigned char *)malloc(65536);
    if (!mut || !scratch || !guard_make(&g, size)) {
        failf("sweep", "could not allocate the sweep buffers");
        free(base);
        free(mut);
        free(scratch);
        return;
    }

    t0 = GetTickCount64();
    for (b = 0; b < size && b < SWEEP_REGION; b++) {
        for (bit = 0; bit < 8; bit++) {
            cag_container *c = NULL;
            cag_result rc;
            int fault = 0;

            memcpy(mut, base, size);
            mut[b] ^= (unsigned char)(1u << bit);
            memcpy(g.image, mut, size);
            rc = open_guarded(g.image, size, &c, &fault);
            mutations++;
            if (fault) {
                faults++;
                if (faults <= 5)
                    info("sweep: access violation at byte %llu bit %d",
                         (unsigned long long)b, bit);
            } else if (rc == CAG_OK) {
                accepted++;
                if (b < in.meta_end)
                    meta_accepted++;
                if (!structurally_consistent(c, g.image, size, why, sizeof(why))) {
                    inconsistent++;
                    if (inconsistent <= 5)
                        info("sweep: accepted mutation at byte %llu bit %d is inconsistent: %s",
                             (unsigned long long)b, bit, why);
                    if (note_count < sizeof(notes) / sizeof(notes[0])) {
                        notes[note_count].off = b;
                        notes[note_count].bit = bit;
                        notes[note_count].rc = rc;
                        note_count++;
                    }
                } else if (b < in.meta_end &&
                           carries_a_compressed_lie(c, size, scratch, 65536)) {
                    lying++;
                    if (note_count < sizeof(notes) / sizeof(notes[0])) {
                        notes[note_count].off = b;
                        notes[note_count].bit = bit;
                        notes[note_count].rc = rc;
                        note_count++;
                    }
                }
            } else if (rc == CAG_ERR_IO || rc == CAG_ERR_NOT_FOUND) {
                rejected++;
            } else {
                other++;
                if (other <= 5)
                    info("sweep: unexpected result %s at byte %llu bit %d",
                         result_name(rc), (unsigned long long)b, bit);
            }
            if (!fault && bit == 0 &&
                (b == f_flags(&in, 0) || b == f_flags(&in, 1)) && rc == CAG_ERR_IO)
                flag_flips_rejected++;
            if (rc != CAG_OK && c != NULL)
                nonnull++;
            cag_container_close(c);
        }
    }

    /* A deterministic sample of the data region, including every end-marker
     * byte: a payload flip must stay a valid container, an end-marker flip
     * must be refused. */
    for (b = in.data_start; b < size; b += 3u) {
        for (bit = 0; bit < 8; bit++) {
            cag_container *c = NULL;
            cag_result rc;
            int fault = 0;

            memcpy(mut, base, size);
            mut[b] ^= (unsigned char)(1u << bit);
            memcpy(g.image, mut, size);
            rc = open_guarded(g.image, size, &c, &fault);
            mutations++;
            if (fault) {
                faults++;
            } else if (rc == CAG_OK) {
                accepted++;
                if (!structurally_consistent(c, g.image, size, why, sizeof(why)))
                    inconsistent++;
            } else if (rc == CAG_ERR_IO || rc == CAG_ERR_NOT_FOUND) {
                rejected++;
            } else {
                other++;
            }
            if (rc != CAG_OK && c != NULL)
                nonnull++;
            cag_container_close(c);
        }
    }

    info("sweep: %lu mutations in %llu ms; %lu accepted (%lu inside header+table, "
         "%lu carry a non-inflating compressed entry), %lu rejected, %lu inconsistent, "
         "%lu faulted",
         mutations, (unsigned long long)(GetTickCount64() - t0), accepted, meta_accepted,
         lying, rejected, inconsistent, faults);
    for (b = 0; b < note_count; b++) {
        info("sweep: accepted metadata mutation at byte %llu bit %d -> %s",
             (unsigned long long)notes[b].off, notes[b].bit, result_name(notes[b].rc));
    }

    chk_true("sweep: the sweep actually ran (more than 1000 mutations)", mutations > 1000,
             "too few mutations");
    chk_true("sweep: some mutations still parse as containers", accepted > 0,
             "every mutation was rejected");
    chk_true("sweep: some mutations are rejected", rejected > 0, "none was rejected");
    chk_true("sweep: no mutation caused an access violation", faults == 0,
             "a read past the end raised an access violation");
    chk_true("sweep: every rejection returned *out == NULL", nonnull == 0,
             "a rejected image produced a container");
    chk_true("sweep: every accepted mutation was structurally consistent", inconsistent == 0,
             "an accepted container broke a documented invariant");
    chk_true("sweep: every result was CAG_OK or a rejection", other == 0,
             "an unexpected cag_result appeared");
    chk_true("sweep: every mutation was classified",
             faults + accepted + rejected + other == mutations,
             "the classification does not add up");
    /* The open-time zlib header check closes the old gap: no accepted mutation
     * may carry a compressed entry whose bytes are not a zlib stream. (A
     * header-valid stream with a damaged body still opens; the inflater is the
     * gate for that half, and test_compressed pins it.) The two flag-bit flips
     * the sweep used to accept are now rejected with CAG_ERR_IO, not demoted
     * or ignored. */
    chk_true("sweep: no accepted mutation carries a non-zlib compressed entry", lying == 0,
             "an accepted container claimed compressed over non-zlib bytes");
    chk_true("sweep: both compressed-flag bit flips (bytes 78 and 152) are rejected",
             flag_flips_rejected == 2, "a compressed flag flip was not rejected with CAG_ERR_IO");

    cag_container_close(NULL);
    guard_free(&g);
    free(scratch);
    free(mut);
    free(base);
}

/* ---------------------------------------------------------------- main */

int main(void)
{
    printf("test_container_corrupt: the container reader against damaged images\n");

    init_payloads();
    g_stream = zlib_store_stream(g_exe, sizeof(g_exe), &g_stream_size);

    test_truncation();
    test_scan();
    test_versions();
    test_entry_records();
    test_cache_dir();
    test_compressed();
    test_payload();
    test_sweep();

    free(g_stream);

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    if (g_fail == 0)
        printf("PASS\n");
    else
        printf("FAIL\n");
    return g_fail == 0 ? 0 : 1;
}
