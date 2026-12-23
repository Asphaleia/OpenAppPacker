#ifndef CAG_INFLATE_H
#define CAG_INFLATE_H

/*
 * DEFLATE (RFC 1951) decoder and the zlib (RFC 1950) framing around it.
 *
 * This is the decoder the splash screen has always used, lifted out of the PNG
 * reader so the container can decode compressed payload entries with the same
 * -- and just as importantly the same *tested* -- code. Three layers:
 *
 *   1. a bit reader that yields DEFLATE's least-significant-bit-first fields,
 *   2. canonical Huffman decoding (stored, fixed and dynamic blocks),
 *   3. the zlib wrapper: 2-byte header, the bare stream, Adler-32 trailer.
 *
 * Everything is byte-oriented and bounds-checked. The input comes out of a
 * packed executable, so a corrupt or hostile stream must produce an error,
 * never a read past a buffer and never silently wrong bytes: the Adler-32
 * trailer is verified for every stream that ends inside the output.
 */

#include "cag.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Inflates one zlib stream into exactly dst_size bytes.
 *
 *   CAG_OK                  dst_size bytes were produced and the Adler-32
 *                           trailer matched
 *   CAG_ERR_INVALID_ARG     not a zlib stream, truncated, corrupt, or the
 *                           stream expands to a different size
 *   CAG_ERR_NOT_IMPLEMENTED the stream asks for a preset dictionary
 *
 * Trailing input after the final block is ignored (some encoders pad), which
 * is what the PNG reader has always done.
 */
cag_result cag_inflate_zlib(const void *src, size_t src_size, void *dst, size_t dst_size);

/*
 * Adler-32 of a buffer, the checksum zlib streams carry. Shared with the
 * encoder so both sides of the format use one implementation.
 */
uint32_t cag_adler32(const void *data, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* CAG_INFLATE_H */
