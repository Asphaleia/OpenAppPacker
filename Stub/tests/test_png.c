/*
 * test_png.c -- pixel-exact checks for the splash image decoder.
 *
 * Every case builds a PNG in memory, decodes it with cag_png_decode() and
 * compares the RGBA bytes against the pixels that went in. The hand-built
 * cases cover the matrix a splash image can land in (filter types, palette,
 * sub-byte and 16-bit samples) and are stored uncompressed so the expected
 * bytes are visible right here; the last case is encoded by GDI+ -- the same
 * encoder family behind System.Drawing, which is what writes a splash image
 * from the packer's side -- so dynamic Huffman blocks are exercised by a real
 * encoder rather than by this test.
 *
 * Rejection cases come last: a corrupt, truncated, foreign or interlaced file
 * must return an error and never a half-decoded image.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>

#include "cagent/png.h"

/*
 * The GDI+ flat API, declared here because <gdiplus.h> is C++-only. These are
 * the four entry points this test uses; the PNG encoder CLSID is the fixed one
 * from the "Image Encoder CLSIDs" table (557CF406-1A04-11D3-9A73-0000F81EF32E),
 * so the codec list never has to be enumerated.
 */
typedef int GpStatus;
typedef struct GpBitmap GpBitmap;
typedef struct GpImage GpImage;

typedef struct GdiplusStartupInput {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput;

__declspec(dllimport) GpStatus __stdcall GdiplusStartup(ULONG_PTR *token,
                                                        const GdiplusStartupInput *input,
                                                        void *output);
__declspec(dllimport) void __stdcall GdiplusShutdown(ULONG_PTR token);
__declspec(dllimport) GpStatus __stdcall GdipCreateBitmapFromScan0(INT width, INT height,
                                                                  INT stride, INT format,
                                                                  BYTE *scan0, GpBitmap **bitmap);
__declspec(dllimport) GpStatus __stdcall GdipSaveImageToStream(GpImage *image, IStream *stream,
                                                               const CLSID *encoder,
                                                               const void *params);
__declspec(dllimport) GpStatus __stdcall GdipDisposeImage(GpImage *image);

#define GDIP_OK             0
#define GDIP_32BPP_RGB      0x00022009 /* PixelFormat32bppRGB */

typedef struct blob {
    unsigned char *data;
    size_t size;
    size_t cap;
} blob;

static int g_failures;

static void check(BOOL ok, const char *fmt, ...)
{
    va_list ap;

    fputs(ok ? "PASS: " : "FAIL: ", stdout);
    if (!ok)
        g_failures++;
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

/* ---------------------------------------------------------------- buffers */

static BOOL blob_put(blob *b, const void *data, size_t size)
{
    if (b->size + size > b->cap) {
        size_t cap = b->cap ? b->cap : 1024;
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

static BOOL blob_byte(blob *b, unsigned char value)
{
    return blob_put(b, &value, 1);
}

static void blob_free(blob *b)
{
    free(b->data);
    b->data = NULL;
    b->size = 0;
    b->cap = 0;
}

/* ------------------------------------------------------------------- PNG */

static uint32_t crc32_update(uint32_t crc, const unsigned char *data, size_t size)
{
    size_t i;
    unsigned bit;

    crc = ~crc;
    for (i = 0; i < size; i++) {
        crc ^= data[i];
        for (bit = 0; bit < 8; bit++)
            crc = (crc & 1u) ? 0xedb88320u ^ (crc >> 1) : crc >> 1;
    }
    return ~crc;
}

static uint32_t adler32_of(const unsigned char *data, size_t size)
{
    uint32_t a = 1;
    uint32_t b = 0;
    size_t i;

    for (i = 0; i < size; i++) {
        a = (a + data[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

static BOOL png_chunk(blob *out, const char *type, const void *data, size_t size)
{
    unsigned char head[8];
    unsigned char crc_bytes[4];
    uint32_t crc;

    head[0] = (unsigned char)(size >> 24);
    head[1] = (unsigned char)(size >> 16);
    head[2] = (unsigned char)(size >> 8);
    head[3] = (unsigned char)size;
    memcpy(head + 4, type, 4);
    if (!blob_put(out, head, sizeof(head)) || !blob_put(out, data, size))
        return FALSE;

    crc = crc32_update(0, (const unsigned char *)type, 4);
    if (size)
        crc = crc32_update(crc, (const unsigned char *)data, size);
    crc_bytes[0] = (unsigned char)(crc >> 24);
    crc_bytes[1] = (unsigned char)(crc >> 16);
    crc_bytes[2] = (unsigned char)(crc >> 8);
    crc_bytes[3] = (unsigned char)crc;
    return blob_put(out, crc_bytes, sizeof(crc_bytes));
}

/* A zlib stream made of stored (uncompressed) DEFLATE blocks. */
static BOOL zlib_stored(blob *out, const unsigned char *raw, size_t size)
{
    unsigned char header[2] = { 0x78, 0x01 };
    unsigned char trailer[4];
    uint32_t adler = adler32_of(raw, size);
    size_t pos = 0;

    if (!blob_put(out, header, sizeof(header)))
        return FALSE;
    do {
        size_t block = size - pos;
        unsigned char head[5];

        if (block > 65535u)
            block = 65535u;
        head[0] = (unsigned char)(pos + block == size ? 1 : 0); /* BFINAL */
        head[1] = (unsigned char)(block & 0xffu);
        head[2] = (unsigned char)(block >> 8);
        head[3] = (unsigned char)(~block & 0xffu);
        head[4] = (unsigned char)((~block >> 8) & 0xffu);
        if (!blob_put(out, head, sizeof(head)) || !blob_put(out, raw + pos, block))
            return FALSE;
        pos += block;
    } while (pos < size);

    trailer[0] = (unsigned char)(adler >> 24);
    trailer[1] = (unsigned char)(adler >> 16);
    trailer[2] = (unsigned char)(adler >> 8);
    trailer[3] = (unsigned char)adler;
    return blob_put(out, trailer, sizeof(trailer));
}

static BOOL png_build(blob *out, uint32_t width, uint32_t height, unsigned depth,
                      unsigned color_type, const unsigned char *palette, size_t palette_size,
                      const unsigned char *trns, size_t trns_size, const unsigned char *raw,
                      size_t raw_size, unsigned interlace)
{
    static const unsigned char signature[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };
    unsigned char ihdr[13];
    blob stream = { 0, 0, 0 };
    BOOL ok;

    ihdr[0] = (unsigned char)(width >> 24);
    ihdr[1] = (unsigned char)(width >> 16);
    ihdr[2] = (unsigned char)(width >> 8);
    ihdr[3] = (unsigned char)width;
    ihdr[4] = (unsigned char)(height >> 24);
    ihdr[5] = (unsigned char)(height >> 16);
    ihdr[6] = (unsigned char)(height >> 8);
    ihdr[7] = (unsigned char)height;
    ihdr[8] = (unsigned char)depth;
    ihdr[9] = (unsigned char)color_type;
    ihdr[10] = 0; /* compression */
    ihdr[11] = 0; /* filter */
    ihdr[12] = (unsigned char)interlace;

    ok = blob_put(out, signature, sizeof(signature)) && png_chunk(out, "IHDR", ihdr, sizeof(ihdr));
    if (ok && palette)
        ok = png_chunk(out, "PLTE", palette, palette_size);
    if (ok && trns)
        ok = png_chunk(out, "tRNS", trns, trns_size);
    if (ok)
        ok = zlib_stored(&stream, raw, raw_size);
    if (ok)
        ok = png_chunk(out, "IDAT", stream.data, stream.size);
    if (ok)
        ok = png_chunk(out, "IEND", NULL, 0);
    blob_free(&stream);
    return ok;
}

/* Filter encoder: the exact inverse of what the decoder undoes. */
static int paeth(int left, int up, int upleft)
{
    int p = left + up - upleft;
    int pa = p > left ? p - left : left - p;
    int pb = p > up ? p - up : up - p;
    int pc = p > upleft ? p - upleft : upleft - p;

    if (pa <= pb && pa <= pc)
        return left;
    if (pb <= pc)
        return up;
    return upleft;
}

static void filter_row(unsigned filter, const unsigned char *current, const unsigned char *previous,
                       size_t size, unsigned bpp, unsigned char *out)
{
    size_t i;

    for (i = 0; i < size; i++) {
        int left = i >= bpp ? current[i - bpp] : 0;
        int up = previous ? previous[i] : 0;
        int upleft = (previous && i >= bpp) ? previous[i - bpp] : 0;
        int predict = 0;

        switch (filter) {
        case 1: predict = left; break;
        case 2: predict = up; break;
        case 3: predict = (left + up) >> 1; break;
        case 4: predict = paeth(left, up, upleft); break;
        default: break;
        }
        out[i] = (unsigned char)(current[i] - predict);
    }
}

/* --------------------------------------------------------------- checking */

static BOOL pixels_match(const cag_png *png, const unsigned char *expected, size_t size)
{
    size_t actual = (size_t)cag_png_width(png) * cag_png_height(png) * 4u;
    size_t i;

    if (actual != size) {
        info("  decoded %llu bytes, expected %llu", (unsigned long long)actual,
             (unsigned long long)size);
        return FALSE;
    }
    if (memcmp(cag_png_pixels(png), expected, size) == 0)
        return TRUE;
    for (i = 0; i < size; i++) {
        if (cag_png_pixels(png)[i] != expected[i]) {
            info("  first difference at byte %llu: got %u, expected %u", (unsigned long long)i,
                 (unsigned)cag_png_pixels(png)[i], (unsigned)expected[i]);
            break;
        }
    }
    return FALSE;
}

static cag_result decode_blob(const blob *source, cag_png **out)
{
    return cag_png_decode(source->data, source->size, out);
}

/* ------------------------------------------------------------------ GDI+ */

static const CLSID k_png_encoder = {
    0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e }
};

/*
 * Encodes a solid-colour image with GDI+ and hands back the PNG bytes. This is
 * a real encoder: dynamic Huffman blocks, whatever filters it likes and a
 * true-colour image rather than the stored blocks this test writes by hand.
 */
static BOOL gdiplus_png(uint32_t width, uint32_t height, unsigned char r, unsigned char g,
                        unsigned char b, blob *out)
{
    GdiplusStartupInput input;
    ULONG_PTR token = 0;
    GpBitmap *bitmap = NULL;
    IStream *stream = NULL;
    HGLOBAL memory = NULL;
    unsigned char *pixels = NULL;
    size_t stride = (size_t)width * 4u;
    uint32_t x;
    uint32_t y;
    void *locked;
    BOOL ok = FALSE;
    const char *failed = "GdiplusStartup";
    GpStatus status;

    memset(&input, 0, sizeof(input));
    input.GdiplusVersion = 1;
    status = GdiplusStartup(&token, &input, NULL);
    if (status != GDIP_OK) {
        info("  GdiplusStartup failed (%d)", (int)status);
        return FALSE;
    }

    pixels = (unsigned char *)malloc(stride * height);
    if (!pixels) {
        failed = "malloc";
        goto done;
    }
    for (y = 0; y < height; y++) {
        for (x = 0; x < width; x++) {
            unsigned char *p = pixels + (size_t)y * stride + (size_t)x * 4u;

            p[0] = b; /* PixelFormat32bppRGB memory order is BGRX */
            p[1] = g;
            p[2] = r;
            p[3] = 0;
        }
    }
    failed = "GdipCreateBitmapFromScan0";
    status = GdipCreateBitmapFromScan0((INT)width, (INT)height, (INT)stride, GDIP_32BPP_RGB, pixels,
                                       &bitmap);
    if (status != GDIP_OK) {
        info("  GdipCreateBitmapFromScan0 failed (%d)", (int)status);
        goto done;
    }
    failed = "CreateStreamOnHGlobal";
    if (CreateStreamOnHGlobal(NULL, TRUE, &stream) != S_OK) {
        info("  CreateStreamOnHGlobal failed");
        goto done;
    }
    failed = "GdipSaveImageToStream";
    status = GdipSaveImageToStream((GpImage *)bitmap, stream, &k_png_encoder, NULL);
    if (status != GDIP_OK) {
        info("  GdipSaveImageToStream failed (%d)", (int)status);
        goto done;
    }
    failed = "GetHGlobalFromStream";
    if (GetHGlobalFromStream(stream, &memory) != S_OK || !memory) {
        info("  GetHGlobalFromStream failed");
        goto done;
    }

    locked = GlobalLock(memory);
    if (!locked) {
        failed = "GlobalLock";
        goto done;
    }
    ok = blob_put(out, locked, GlobalSize(memory));
    GlobalUnlock(memory);
    if (!ok)
        failed = "blob_put";

done:
    if (!ok && failed)
        info("  GDI+ encode stopped at %s", failed);
    if (stream)
        stream->lpVtbl->Release(stream);
    if (bitmap)
        GdipDisposeImage((GpImage *)bitmap);
    free(pixels);
    if (token)
        GdiplusShutdown(token);
    return ok;
}

/* ------------------------------------------------------------------- main */

int main(void)
{
    blob png = { 0, 0, 0 };
    cag_png *image = NULL;
    cag_result rc;
    unsigned char expected[320 * 200 * 4];
    size_t i;

    printf("CAgent PNG decoder test\n");
    fflush(stdout);

    /* 1. a single RGBA pixel: the smallest possible stream. */
    {
        static const unsigned char raw[] = { 0, 10, 20, 30, 255 };
        static const unsigned char want[] = { 10, 20, 30, 255 };

        memset(&png, 0, sizeof(png));
        check(png_build(&png, 1, 1, 8, 6, NULL, 0, NULL, 0, raw, sizeof(raw), 0),
              "1x1 RGBA PNG built");
        rc = decode_blob(&png, &image);
        check(rc == CAG_OK && image && cag_png_width(image) == 1 && cag_png_height(image) == 1,
              "1x1 RGBA decodes (rc=%d)", (int)rc);
        check(image && pixels_match(image, want, sizeof(want)),
              "1x1 RGBA pixel is (10,20,30,255)");
        cag_png_free(image);
        image = NULL;
        blob_free(&png);
    }

    /* 2. every scanline filter: 8x5 RGB, row y encoded with filter y. */
    {
        unsigned char original[5 * 8 * 3];
        unsigned char raw[5 * (1 + 8 * 3)];
        unsigned char want[5 * 8 * 4];
        uint32_t x;
        uint32_t y;

        for (y = 0; y < 5; y++) {
            for (x = 0; x < 8; x++) {
                unsigned char *p = original + (y * 8 + x) * 3;

                p[0] = (unsigned char)(10 + x * 3);
                p[1] = (unsigned char)(200 - x * 10);
                p[2] = (unsigned char)(50 + y * 20);
            }
        }
        for (y = 0; y < 5; y++) {
            const unsigned char *current = original + y * 8 * 3;
            const unsigned char *previous = y ? current - 8 * 3 : NULL;

            raw[y * (1 + 8 * 3)] = (unsigned char)y;
            filter_row(y, current, previous, 8 * 3, 3, raw + y * (1 + 8 * 3) + 1);
        }
        for (i = 0; i < 5 * 8; i++) {
            want[i * 4 + 0] = original[i * 3 + 0];
            want[i * 4 + 1] = original[i * 3 + 1];
            want[i * 4 + 2] = original[i * 3 + 2];
            want[i * 4 + 3] = 255;
        }

        memset(&png, 0, sizeof(png));
        check(png_build(&png, 8, 5, 8, 2, NULL, 0, NULL, 0, raw, sizeof(raw), 0),
              "8x5 RGB PNG with filters 0-4 built");
        rc = decode_blob(&png, &image);
        check(rc == CAG_OK && image && pixels_match(image, want, sizeof(want)),
              "filters None/Sub/Up/Average/Paeth all reconstruct the pixels (rc=%d)", (int)rc);
        cag_png_free(image);
        image = NULL;
        blob_free(&png);
    }

    /* 3. palette image with tRNS: index 0 is fully transparent. */
    {
        static const unsigned char palette[] = { 255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0 };
        static const unsigned char trns[] = { 0, 128, 255, 255 };
        static const unsigned char raw[] = { 0, 0, 1, 2, 3, 0, 3, 2, 1, 0 };
        static const unsigned char want[] = {
            255, 0, 0, 0,     0, 255, 0, 128,   0, 0, 255, 255,   255, 255, 0, 255,
            255, 255, 0, 255, 0, 0, 255, 255,   0, 255, 0, 128,   255, 0, 0, 0
        };

        memset(&png, 0, sizeof(png));
        check(png_build(&png, 4, 2, 8, 3, palette, sizeof(palette), trns, sizeof(trns), raw,
                        sizeof(raw), 0),
              "4x2 palette PNG with tRNS built");
        rc = decode_blob(&png, &image);
        check(rc == CAG_OK && image && pixels_match(image, want, sizeof(want)),
              "palette indices map to RGB and tRNS alphas (rc=%d)", (int)rc);
        cag_png_free(image);
        image = NULL;
        blob_free(&png);
    }

    /* 4. 1-bit grey: eight pixels out of one byte. */
    {
        static const unsigned char raw[] = { 0, 0xaa };
        static const unsigned char want[] = {
            255, 255, 255, 255, 0, 0, 0, 255, 255, 255, 255, 255,
            0, 0, 0, 255, 255, 255, 255, 255, 0, 0, 0, 255,
            255, 255, 255, 255, 0, 0, 0, 255
        };

        memset(&png, 0, sizeof(png));
        check(png_build(&png, 8, 1, 1, 0, NULL, 0, NULL, 0, raw, sizeof(raw), 0),
              "8x1 1-bit grey PNG built");
        rc = decode_blob(&png, &image);
        check(rc == CAG_OK && image && pixels_match(image, want, sizeof(want)),
              "1-bit grey unpacks most-significant-bit first (rc=%d)", (int)rc);
        cag_png_free(image);
        image = NULL;
        blob_free(&png);
    }

    /* 5. 16-bit grey: the splash keeps the high byte. */
    {
        static const unsigned char raw[] = { 0, 0x12, 0x34, 0xab, 0xcd };
        static const unsigned char want[] = { 0x12, 0x12, 0x12, 255, 0xab, 0xab, 0xab, 255 };

        memset(&png, 0, sizeof(png));
        check(png_build(&png, 2, 1, 16, 0, NULL, 0, NULL, 0, raw, sizeof(raw), 0),
              "2x1 16-bit grey PNG built");
        rc = decode_blob(&png, &image);
        check(rc == CAG_OK && image && pixels_match(image, want, sizeof(want)),
              "16-bit grey reduces to its high byte (rc=%d)", (int)rc);
        cag_png_free(image);
        image = NULL;
        blob_free(&png);
    }

    /* 6. a real encoder: GDI+ writes 320x200 of one colour, exactly the shape
     * a splash image has. */
    {
        memset(&png, 0, sizeof(png));
        if (!gdiplus_png(320, 200, 128, 0, 192, &png)) {
            check(FALSE, "GDI+ encoded a 320x200 PNG");
        } else {
            check(png.size > 64 && memcmp(png.data, "\x89PNG", 4) == 0,
                  "GDI+ encoded a 320x200 PNG (%llu bytes)", (unsigned long long)png.size);
            for (i = 0; i < 320u * 200u; i++) {
                expected[i * 4 + 0] = 128;
                expected[i * 4 + 1] = 0;
                expected[i * 4 + 2] = 192;
                expected[i * 4 + 3] = 255;
            }
            rc = decode_blob(&png, &image);
            check(rc == CAG_OK && image && cag_png_width(image) == 320 &&
                      cag_png_height(image) == 200,
                  "GDI+ image decodes at 320x200 (rc=%d)", (int)rc);
            check(image && pixels_match(image, expected, sizeof(expected)),
                  "every GDI+ pixel is (128,0,192,255)");
            cag_png_free(image);
            image = NULL;
        }
        blob_free(&png);
    }

    /* 7. rejection: the stub must never paint a half-decoded image. */
    {
        static const unsigned char raw[] = { 0, 10, 20, 30, 255 };
        unsigned char *copy;
        size_t size;

        memset(&png, 0, sizeof(png));
        png_build(&png, 1, 1, 8, 6, NULL, 0, NULL, 0, raw, sizeof(raw), 0);

        rc = cag_png_decode("not a png at all", 16, &image);
        check(rc != CAG_OK && image == NULL, "foreign data is rejected (rc=%d)", (int)rc);

        rc = cag_png_decode(png.data, png.size - 16, &image);
        check(rc != CAG_OK && image == NULL, "a truncated stream is rejected (rc=%d)", (int)rc);

        copy = (unsigned char *)malloc(png.size);
        if (copy) {
            memcpy(copy, png.data, png.size);
            copy[png.size - 20] ^= 0xffu; /* inside IDAT: the chunk CRC no longer matches */
            rc = cag_png_decode(copy, png.size, &image);
            check(rc != CAG_OK && image == NULL, "a corrupted IDAT is rejected (rc=%d)", (int)rc);
            free(copy);
        } else {
            check(FALSE, "buffer for the corruption case");
        }
        blob_free(&png);

        memset(&png, 0, sizeof(png));
        png_build(&png, 1, 1, 8, 6, NULL, 0, NULL, 0, raw, sizeof(raw), 1);
        rc = cag_png_decode(png.data, png.size, &image);
        check(rc == CAG_ERR_NOT_IMPLEMENTED && image == NULL,
              "interlaced PNG is refused, not guessed at (rc=%d)", (int)rc);
        size = png.size;
        check(size > 0, "interlaced case produced a stream");
        blob_free(&png);
    }

    if (g_failures == 0) {
        printf("\nALL PASS\n");
        return 0;
    }
    printf("\nFAILED: %d check(s)\n", g_failures);
    return 1;
}
