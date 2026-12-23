/*
 * png.c -- the splash image decoder.
 *
 * PNG is a zlib stream of filtered scanlines wrapped in length/CRC chunks, so
 * this file is two layers stacked on top of the shared DEFLATE decoder:
 *
 *   1. the five scanline filters,
 *   2. the colour-type and bit-depth conversion to the 32-bit RGBA the splash
 *      window hands to UpdateLayeredWindow().
 *
 * The zlib/DEFLATE decoder itself lives in src/inflate.c (cagent/inflate.h),
 * shared with the container's compressed payload entries. It is byte-oriented
 * and bounds-checked: the image comes out of a packed executable, so a corrupt
 * or hostile file must produce an error, never a read past a buffer.
 */

#include <stdlib.h>
#include <string.h>

#include "cagent/inflate.h"
#include "cagent/png.h"
#include "cagent/cag_alloc.h"

#define PNG_MAX_DIMENSION  16384u
#define PNG_MAX_PIXELS     (64ull * 1024ull * 1024ull)
#define PNG_MAX_RAW_BYTES  (256ull * 1024ull * 1024ull)

struct cag_png {
    uint32_t width;
    uint32_t height;
    unsigned char *pixels; /* width * height * 4, RGBA */
};

/* ---------------------------------------------------------------- filters */

static int paeth_predictor(int left, int up, int upleft)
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

/*
 * Reverses one scanline filter in place. cur holds the filtered bytes on
 * entry, prev the already-reconstructed row above (all zeroes for row 0).
 */
static BOOL unfilter_row(unsigned filter, unsigned char *cur, const unsigned char *prev,
                         size_t bytes, unsigned bpp)
{
    size_t i;

    switch (filter) {
    case 0:
        return TRUE;
    case 1:
        for (i = bpp; i < bytes; i++)
            cur[i] = (unsigned char)(cur[i] + cur[i - bpp]);
        return TRUE;
    case 2:
        for (i = 0; i < bytes; i++)
            cur[i] = (unsigned char)(cur[i] + prev[i]);
        return TRUE;
    case 3:
        for (i = 0; i < bytes; i++) {
            unsigned left = i >= bpp ? cur[i - bpp] : 0u;
            unsigned up = prev[i];

            cur[i] = (unsigned char)(cur[i] + ((left + up) >> 1));
        }
        return TRUE;
    case 4:
        for (i = 0; i < bytes; i++) {
            int left = i >= bpp ? cur[i - bpp] : 0;
            int up = prev[i];
            int upleft = i >= bpp ? prev[i - bpp] : 0;

            cur[i] = (unsigned char)(cur[i] + paeth_predictor(left, up, upleft));
        }
        return TRUE;
    default:
        return FALSE;
    }
}

/* -------------------------------------------------------------- colour */

/*
 * One 8-bit sample from a scanline. 16-bit samples keep their high byte: the
 * splash window has 8 bits per channel either way. Depths below 8 are packed
 * most significant bit first, as the PNG specification stores them.
 */
static unsigned sample8(const unsigned char *row, size_t index, unsigned depth)
{
    if (depth == 8u)
        return row[index];
    if (depth == 16u)
        return row[index * 2];
    {
        size_t bit = index * depth;
        unsigned shift = 8u - depth - (unsigned)(bit & 7u);

        return ((unsigned)row[bit >> 3] >> shift) & ((1u << depth) - 1u);
    }
}

static unsigned scale_grey(unsigned value, unsigned depth)
{
    unsigned max = (1u << depth) - 1u;

    if (depth >= 8u)
        return value;
    return value * 255u / max;
}

static void row_to_rgba(const unsigned char *row, uint32_t width, unsigned depth,
                        unsigned color_type, const unsigned char *palette,
                        const unsigned char *alpha, BOOL have_alpha, unsigned char *dst)
{
    uint32_t x;

    for (x = 0; x < width; x++) {
        unsigned r = 0;
        unsigned g = 0;
        unsigned b = 0;
        unsigned a = 255u;

        switch (color_type) {
        case 0:
            r = g = b = scale_grey(sample8(row, x, depth), depth);
            break;
        case 2:
            r = sample8(row, (size_t)x * 3 + 0, depth);
            g = sample8(row, (size_t)x * 3 + 1, depth);
            b = sample8(row, (size_t)x * 3 + 2, depth);
            break;
        case 3: {
            unsigned index = sample8(row, x, depth);

            r = palette[index * 3 + 0];
            g = palette[index * 3 + 1];
            b = palette[index * 3 + 2];
            if (have_alpha)
                a = alpha[index];
            break;
        }
        case 4:
            r = g = b = sample8(row, (size_t)x * 2 + 0, depth);
            a = sample8(row, (size_t)x * 2 + 1, depth);
            break;
        default: /* 6: RGBA */
            r = sample8(row, (size_t)x * 4 + 0, depth);
            g = sample8(row, (size_t)x * 4 + 1, depth);
            b = sample8(row, (size_t)x * 4 + 2, depth);
            a = sample8(row, (size_t)x * 4 + 3, depth);
            break;
        }
        dst[(size_t)x * 4 + 0] = (unsigned char)r;
        dst[(size_t)x * 4 + 1] = (unsigned char)g;
        dst[(size_t)x * 4 + 2] = (unsigned char)b;
        dst[(size_t)x * 4 + 3] = (unsigned char)a;
    }
}

/* ------------------------------------------------------------------- CRC */

static uint32_t be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint32_t crc32_of(const uint32_t *table, uint32_t crc, const unsigned char *p, size_t n)
{
    size_t i;

    crc = ~crc;
    for (i = 0; i < n; i++)
        crc = table[(crc ^ p[i]) & 0xffu] ^ (crc >> 8);
    return ~crc;
}

static void crc32_table(uint32_t *table)
{
    uint32_t n;
    unsigned bit;

    for (n = 0; n < 256; n++) {
        uint32_t c = n;

        for (bit = 0; bit < 8; bit++)
            c = (c & 1u) ? 0xedb88320u ^ (c >> 1) : c >> 1;
        table[n] = c;
    }
}

/* -------------------------------------------------------------- chunk walk */

typedef struct png_image_info {
    uint32_t width;
    uint32_t height;
    unsigned bit_depth;
    unsigned color_type;
    unsigned interlace;
    BOOL have_header;
    BOOL have_end;
} png_image_info;

static BOOL header_valid(const png_image_info *info)
{
    if (info->width == 0 || info->height == 0)
        return FALSE;
    if (info->width > PNG_MAX_DIMENSION || info->height > PNG_MAX_DIMENSION)
        return FALSE;
    if ((uint64_t)info->width * info->height > PNG_MAX_PIXELS)
        return FALSE;
    if (info->interlace > 1)
        return FALSE;

    switch (info->color_type) {
    case 0:
        return info->bit_depth == 1 || info->bit_depth == 2 || info->bit_depth == 4 ||
               info->bit_depth == 8 || info->bit_depth == 16;
    case 3:
        return info->bit_depth == 1 || info->bit_depth == 2 || info->bit_depth == 4 ||
               info->bit_depth == 8;
    case 2:
    case 4:
    case 6:
        return info->bit_depth == 8 || info->bit_depth == 16;
    default:
        return FALSE;
    }
}

static BOOL chunk_is(const unsigned char *type, const char *name)
{
    return memcmp(type, name, 4) == 0;
}

cag_result cag_png_decode(const void *data, size_t size, cag_png **out)
{
    static const unsigned char signature[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };
    const unsigned char *bytes = (const unsigned char *)data;
    png_image_info info;
    unsigned char palette[256 * 3];
    unsigned char alpha[256];
    unsigned palette_entries = 0;
    BOOL have_palette = FALSE;
    BOOL have_alpha = FALSE;
    unsigned char *idat = NULL;
    size_t idat_size = 0;
    size_t idat_cap = 0;
    uint32_t crc_table[256];
    cag_png *png = NULL;
    unsigned char *raw = NULL;
    unsigned char *row_a = NULL;
    unsigned char *row_b = NULL;
    uint64_t row_bytes;
    uint64_t raw_size;
    unsigned channels;
    unsigned bpp;
    size_t pos;
    uint32_t y;
    cag_result status = CAG_ERR_INVALID_ARG;

    if (out)
        *out = NULL;
    if (!data || !out || size < sizeof(signature))
        return CAG_ERR_INVALID_ARG;
    if (memcmp(bytes, signature, sizeof(signature)) != 0)
        return CAG_ERR_INVALID_ARG;

    memset(&info, 0, sizeof(info));
    memset(palette, 0, sizeof(palette));
    memset(alpha, 0, sizeof(alpha));
    crc32_table(crc_table);

    pos = sizeof(signature);
    for (;;) {
        const unsigned char *type;
        uint32_t length;
        uint32_t stored_crc;

        if (pos + 12 > size)
            goto invalid;
        length = be32(bytes + pos);
        type = bytes + pos + 4;
        if (length > 0x7fffffffu || (uint64_t)pos + 12u + length > (uint64_t)size)
            goto invalid;
        stored_crc = be32(bytes + pos + 8 + length);
        if (crc32_of(crc_table, 0, type, (size_t)length + 4u) != stored_crc)
            goto invalid;

        if (chunk_is(type, "IHDR")) {
            if (info.have_header || length != 13)
                goto invalid;
            info.width = be32(type + 4);
            info.height = be32(type + 8);
            info.bit_depth = type[12];
            info.color_type = type[13];
            info.interlace = type[16];
            if (type[14] != 0 || type[15] != 0) /* compression, filter method */
                goto invalid;
            if (!header_valid(&info))
                goto invalid;
            info.have_header = TRUE;
        } else if (chunk_is(type, "PLTE")) {
            if (!info.have_header || length == 0 || length % 3u != 0 || length > 768u)
                goto invalid;
            palette_entries = (unsigned)(length / 3u);
            memcpy(palette, type + 4, length);
            have_palette = TRUE;
        } else if (chunk_is(type, "tRNS")) {
            if (!info.have_header || info.color_type != 3u || length > palette_entries)
                goto invalid;
            /* Entries the chunk does not mention are fully opaque. */
            memset(alpha, 255, sizeof(alpha));
            memcpy(alpha, type + 4, length);
            have_alpha = TRUE;
        } else if (chunk_is(type, "IDAT")) {
            size_t need;
            unsigned char *grown;

            if (!info.have_header)
                goto invalid;
            need = idat_size + length;
            if (need < idat_size)
                goto invalid;
            if (need > idat_cap) {
                size_t cap = idat_cap ? idat_cap : 4096u;

                while (cap < need)
                    cap *= 2u;
                grown = (unsigned char *)cag_realloc(idat, cap);
                if (!grown)
                    goto out_of_memory;
                idat = grown;
                idat_cap = cap;
            }
            if (length)
                memcpy(idat + idat_size, type + 4, length);
            idat_size = need;
        } else if (chunk_is(type, "IEND")) {
            info.have_end = TRUE;
            break;
        } else if ((type[0] & 0x20u) == 0) {
            goto invalid; /* unknown critical chunk: cannot be ignored */
        }
        pos += 12u + length;
    }

    if (!info.have_header || !info.have_end || idat_size == 0)
        goto invalid;
    if (info.color_type == 3u && !have_palette)
        goto invalid;
    if (info.interlace != 0u) {
        status = CAG_ERR_NOT_IMPLEMENTED; /* Adam7: valid, but never a splash */
        goto failed;
    }

    switch (info.color_type) {
    case 0:  channels = 1; break;
    case 2:  channels = 3; break;
    case 3:  channels = 1; break;
    case 4:  channels = 2; break;
    default: channels = 4; break;
    }
    row_bytes = ((uint64_t)info.width * channels * info.bit_depth + 7u) / 8u;
    raw_size = (row_bytes + 1u) * info.height;
    bpp = (channels * info.bit_depth + 7u) / 8u;
    if (bpp == 0)
        bpp = 1;
    if (raw_size > PNG_MAX_RAW_BYTES || raw_size > (uint64_t)SIZE_MAX)
        goto out_of_memory;

    raw = (unsigned char *)cag_malloc((size_t)raw_size);
    if (!raw)
        goto out_of_memory;
    if (cag_inflate_zlib(idat, idat_size, raw, (size_t)raw_size) != CAG_OK)
        goto invalid;

    png = (cag_png *)cag_calloc(1, sizeof(*png));
    if (!png)
        goto out_of_memory;
    png->width = info.width;
    png->height = info.height;
    png->pixels = (unsigned char *)cag_calloc((size_t)info.width * info.height, 4u);
    if (!png->pixels)
        goto out_of_memory;
    row_a = (unsigned char *)cag_calloc(1, (size_t)row_bytes);
    row_b = (unsigned char *)cag_calloc(1, (size_t)row_bytes);
    if (!row_a || !row_b)
        goto out_of_memory;

    for (y = 0; y < info.height; y++) {
        const unsigned char *src = raw + (size_t)y * (size_t)(row_bytes + 1u);
        unsigned filter = src[0];
        unsigned char *previous = (y & 1u) ? row_a : row_b;
        unsigned char *current = (y & 1u) ? row_b : row_a;

        memcpy(current, src + 1, (size_t)row_bytes);
        if (!unfilter_row(filter, current, previous, (size_t)row_bytes, bpp))
            goto invalid;
        row_to_rgba(current, info.width, info.bit_depth, info.color_type, palette, alpha,
                    have_alpha, png->pixels + (size_t)y * info.width * 4u);
    }

    free(idat);
    free(raw);
    free(row_a);
    free(row_b);
    *out = png;
    return CAG_OK;

out_of_memory:
    status = CAG_ERR_OUT_OF_MEMORY;
    goto failed;

invalid:
    status = CAG_ERR_INVALID_ARG;

failed:
    free(idat);
    free(raw);
    free(row_a);
    free(row_b);
    cag_png_free(png);
    return status;
}

void cag_png_free(cag_png *png)
{
    if (!png)
        return;
    free(png->pixels);
    free(png);
}

uint32_t cag_png_width(const cag_png *png)
{
    return png ? png->width : 0;
}

uint32_t cag_png_height(const cag_png *png)
{
    return png ? png->height : 0;
}

const unsigned char *cag_png_pixels(const cag_png *png)
{
    return png ? png->pixels : NULL;
}
