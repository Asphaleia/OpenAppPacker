/*
 * test_inflate.c -- decoder-only safety net for compressed container entries.
 *
 * The stub has no encoder: src/deflate.c is pack-time code.
 * What the stub must never lose is the *rejection* half of the old
 * tests/test_deflate.c -- "a damaged stream must produce an error, never wrong
 * bytes". This suite builds valid zlib streams out of
 * stored DEFLATE blocks (no compressor required), round-trips them through
 * cag_inflate_zlib(), then feeds it every kind of damaged stream and asserts
 * that each one is refused.
 *
 * It needs no fixtures and no packer, so it runs in both architectures and in
 * a bare bin directory.
 */

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#include "cagent/cag.h"
#include "cagent/inflate.h"

static int g_failures;
static int g_checks;
static int g_info;

static void check(BOOL ok, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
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
}

static void info(const char *fmt, ...)
{
    va_list ap;

    g_info++;
    printf("\n[%d] ", g_info);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
}

static unsigned char *xmalloc(size_t size)
{
    unsigned char *p = (unsigned char *)malloc(size ? size : 1);

    if (!p) {
        fprintf(stderr, "out of memory (%llu bytes)\n", (unsigned long long)size);
        exit(2);
    }
    return p;
}

/* Deterministic, compressible-looking text so the stored frames differ per
 * seed and a byte flip is always observable. */
static void fill_text(unsigned char *buf, size_t size, unsigned seed)
{
    static const char *const words[] = {
        "container ", "stub ", "inflate ", "adler32 ", "compressed ", "entry ",
        "payload ", "memory ", "section ", "virtual ", "sealed ", "stream "
    };
    size_t at = 0;
    unsigned state = seed * 2654435761u + 1u;

    while (at < size) {
        const char *w;

        state = state * 1103515245u + 12345u;
        w = words[(state >> 16) % (sizeof(words) / sizeof(words[0]))];
        while (*w && at < size)
            buf[at++] = (unsigned char)*w++;
        if (at < size)
            buf[at++] = (unsigned char)('0' + (state >> 8) % 10u);
        if (at < size)
            buf[at++] = ' ';
    }
}

/*
 * A zlib stream made of stored (uncompressed) DEFLATE blocks: 0x78 0x01, then
 * per block BFINAL/BTYPE, LEN, NLEN (little-endian) and the raw bytes, then the
 * big-endian Adler-32. Valid input for any conforming inflater.
 */
static unsigned char *zlib_store_stream(const unsigned char *data, size_t size, size_t *out_size)
{
    size_t blocks = size / 65535u + 1u;
    size_t total = 2u + blocks * 5u + size + 4u;
    unsigned char *out = xmalloc(total);
    size_t at = 0;
    size_t off = 0;
    uint32_t adler;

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

static BOOL roundtrip(const char *label, size_t size, unsigned seed)
{
    unsigned char *src = xmalloc(size);
    unsigned char *back = xmalloc(size + 1);
    void *stream = NULL;
    size_t stream_size = 0;
    cag_result rc;
    BOOL ok;

    fill_text(src, size, seed);
    stream = zlib_store_stream(src, size, &stream_size);
    memset(back, 0xCC, size + 1);
    rc = cag_inflate_zlib(stream, stream_size, back, size);
    ok = (rc == CAG_OK) && (size == 0 || memcmp(src, back, size) == 0);
    check(ok, "%s: %llu bytes round-trip through a stored zlib stream (rc=%d)",
          label, (unsigned long long)size, (int)rc);
    free(stream);
    free(back);
    free(src);
    return ok;
}

int main(void)
{
    static const size_t sizes[] = { 0, 1, 2, 3, 4, 255, 256, 257, 258, 4095, 4096,
                                    65534, 65535, 65536, 131070, 200000 };
    size_t i;

    printf("test_inflate -- zlib decoder safety net (no encoder in this tree)\n");

    /* 1. the decoder accepts well-formed streams of every shape a container
     * entry can take, including the block boundary at 65535 bytes. */
    info("--- well-formed stored-block streams ---");
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        char label[32];

        sprintf_s(label, sizeof(label), "size %llu", (unsigned long long)sizes[i]);
        roundtrip(label, sizes[i], (unsigned)i + 7u);
    }

    /* 2. the shared Adler-32 matches the published vectors; the container and
     * the PNG decoder both depend on this exact function. */
    info("--- Adler-32 vectors ---");
    check(cag_adler32("", 0) == 0x00000001u, "Adler-32(\"\") == 0x00000001 (got 0x%08lx)",
          (unsigned long)cag_adler32("", 0));
    check(cag_adler32("abc", 3) == 0x024D0127u, "Adler-32(\"abc\") == 0x024D0127 (got 0x%08lx)",
          (unsigned long)cag_adler32("abc", 3));
    check(cag_adler32("Wikipedia", 9) == 0x11E60398u,
          "Adler-32(\"Wikipedia\") == 0x11E60398 (got 0x%08lx)",
          (unsigned long)cag_adler32("Wikipedia", 9));

    /* 3. mis-sized outputs, truncated input and malformed headers. */
    info("--- malformed streams and wrong sizes ---");
    {
        size_t size = 4096;
        unsigned char *src = xmalloc(size);
        unsigned char *back = xmalloc(size + 64);
        unsigned char *stream;
        size_t stream_size = 0;
        unsigned char saved;

        fill_text(src, size, 99);
        stream = zlib_store_stream(src, size, &stream_size);

        check(cag_inflate_zlib(stream, stream_size, back, size - 1) != CAG_OK,
              "a too-small output buffer is rejected");
        check(cag_inflate_zlib(stream, stream_size, back, size + 1) != CAG_OK,
              "a too-large output buffer is rejected");
        check(cag_inflate_zlib(stream, stream_size - 3, back, size) != CAG_OK,
              "a truncated stream is rejected");
        check(cag_inflate_zlib(stream, 6, back, size) != CAG_OK,
              "a stream cut to its header is rejected");
        check(cag_inflate_zlib(NULL, stream_size, back, size) != CAG_OK,
              "a NULL source is rejected");
        check(cag_inflate_zlib(stream, stream_size, NULL, size) != CAG_OK,
              "a NULL destination is rejected");
        check(cag_inflate_zlib(stream, 5, back, size) != CAG_OK,
              "fewer than 6 bytes is rejected (rc=%d)",
              (int)cag_inflate_zlib(stream, 5, back, size));

        saved = stream[0];
        stream[0] = 0x77; /* CM != 8 */
        check(cag_inflate_zlib(stream, stream_size, back, size) != CAG_OK,
              "a non-deflate compression method is rejected");
        stream[0] = saved;

        saved = stream[1];
        stream[1] = (unsigned char)(saved ^ 0x01u); /* breaks the /31 checksum */
        check(cag_inflate_zlib(stream, stream_size, back, size) != CAG_OK,
              "a bad zlib header checksum is rejected");
        stream[1] = saved;

        stream[0] = 0x78;
        stream[1] = 0x20; /* FDICT set, and 0x7820 % 31 == 0 */
        check(cag_inflate_zlib(stream, stream_size, back, size) == CAG_ERR_NOT_IMPLEMENTED,
              "a preset-dictionary stream is refused with CAG_ERR_NOT_IMPLEMENTED");
        stream[0] = 0x78;
        stream[1] = saved;

        /* LEN and NLEN must be complements; a stream that lies about its block
         * length is not allowed to return partial bytes. */
        {
            unsigned char flg = stream[1];

            stream[1] = 0x01;
            stream[4] = (unsigned char)(stream[4] ^ 0xFFu);
            check(cag_inflate_zlib(stream, stream_size, back, size) != CAG_OK,
                  "a stored block with LEN/NLEN not complementary is rejected");
            stream[4] = (unsigned char)(stream[4] ^ 0xFFu);
            stream[1] = flg;
        }

        free(stream);
        free(back);
        free(src);
    }

    /* 4. every single-byte change in the encoded body and in the Adler-32
     * trailer must be caught. Block headers are excluded: their padding bits
     * carry no data, so flipping one is not a corruption an inflater can see.
     * Adler-32 makes the rest a guarantee, not a probability. */
    info("--- single-byte corruption corpus ---");
    {
        size_t size = 4096;
        unsigned char *src = xmalloc(size);
        unsigned char *back = xmalloc(size);
        unsigned char *stream;
        size_t stream_size = 0;
        size_t body_at = 2u + 5u; /* past the zlib header and the one block header */
        size_t body_size;
        size_t k;
        size_t tried = 0;
        size_t missed = 0;

        fill_text(src, size, 1234);
        stream = zlib_store_stream(src, size, &stream_size);
        body_size = stream_size - body_at; /* data bytes + 4-byte trailer */

        for (k = 0; k < body_size; k++) {
            unsigned char saved = stream[body_at + k];

            stream[body_at + k] = (unsigned char)(saved ^ 0x40u);
            if (cag_inflate_zlib(stream, stream_size, back, size) == CAG_OK)
                missed++;
            stream[body_at + k] = saved;
            tried++;
        }
        check(tried == body_size && tried >= size + 4u,
              "corpus covers every data and trailer byte (%llu of %llu)",
              (unsigned long long)tried, (unsigned long long)body_size);
        check(missed == 0, "all %llu single-byte body/trailer corruptions rejected (%llu missed)",
              (unsigned long long)tried, (unsigned long long)missed);

        /* A pure trailer flip is the classic "right length, wrong bytes" case. */
        stream[stream_size - 1] ^= 0x01u;
        check(cag_inflate_zlib(stream, stream_size, back, size) != CAG_OK,
              "a flipped Adler-32 trailer byte is rejected");
        stream[stream_size - 1] ^= 0x01u;
        check(cag_inflate_zlib(stream, stream_size, back, size) == CAG_OK,
              "restoring the trailer makes the same stream valid again");

        free(stream);
        free(back);
        free(src);
    }

    printf("\n%d checks, %d failure(s)\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("ALL PASS\n");
        return 0;
    }
    printf("FAILED\n");
    return 1;
}
