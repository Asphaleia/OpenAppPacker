#ifndef CAG_PNG_H
#define CAG_PNG_H

/*
 * PNG decoder for the splash image.
 *
 * The splash is the one picture a packed executable draws before its payload
 * runs, so the decoder has to be part of the stub: no GDI+, no WIC, no
 * external library. It covers what an image pasted into the packer's settings
 * page actually is:
 *
 *   - all five scanline filters,
 *   - bit depths 1, 2, 4, 8 and 16,
 *   - colour types 0 (grey), 2 (RGB), 3 (palette), 4 (grey+alpha), 6 (RGBA),
 *   - tRNS transparency for palette images,
 *   - chunk CRCs are verified, unknown critical chunks are rejected.
 *
 * Adam7 interlacing is rejected with CAG_ERR_NOT_IMPLEMENTED (a splash image
 * is never interlaced; silent half-decoding would be worse than an error).
 * The result is always 32-bit RGBA with straight (non-premultiplied) alpha in
 * row-major order, ready for the layered splash window.
 */

#include "cag.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cag_png cag_png;

/*
 * Decodes a complete PNG file held in memory.
 *
 *   CAG_OK                   *out owns the image
 *   CAG_ERR_INVALID_ARG      not a PNG, truncated, corrupt or unsupported
 *   CAG_ERR_NOT_IMPLEMENTED  valid PNG that uses interlacing
 *   CAG_ERR_OUT_OF_MEMORY    allocation failed
 *
 * *out must be released with cag_png_free().
 */
cag_result cag_png_decode(const void *data, size_t size, cag_png **out);

void cag_png_free(cag_png *png);

uint32_t cag_png_width(const cag_png *png);
uint32_t cag_png_height(const cag_png *png);

/* width * height * 4 bytes of RGBA, top row first. */
const unsigned char *cag_png_pixels(const cag_png *png);

#ifdef __cplusplus
}
#endif

#endif /* CAG_PNG_H */
