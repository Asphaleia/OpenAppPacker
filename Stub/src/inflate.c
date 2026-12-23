/*
 * inflate.c -- the shared DEFLATE/zlib decoder.
 *
 * The code was written for the PNG splash decoder (src/png.c), where the
 * same guarantees are needed: hostile input from a packed executable, an
 * exact output size, and no tolerance for a half-decoded result. It lives
 * here now so the container can decode compressed payload entries with it.
 *
 * Layout, bottom-up:
 *
 *   1. bit reader: DEFLATE packs bit fields least-significant-bit first,
 *   2. canonical Huffman decode, no lookup tables (max 15 compares/symbol),
 *   3. block walk: stored, fixed Huffman, dynamic Huffman,
 *   4. zlib framing plus the Adler-32 trailer check.
 */

#include <stdlib.h>
#include <string.h>

#include "cagent/inflate.h"

#define INFLATE_MAX_BITS    15u
#define INFLATE_MAX_SYMBOLS 288u

/* ------------------------------------------------------------------ bits */

typedef struct inflate_bits {
    const unsigned char *in;
    size_t size;
    size_t pos;
    uint32_t buffer;
    unsigned count;
    BOOL bad; /* the input ran out while bits were still needed */
} inflate_bits;

static void bits_init(inflate_bits *b, const unsigned char *in, size_t size)
{
    b->in = in;
    b->size = size;
    b->pos = 0;
    b->buffer = 0;
    b->count = 0;
    b->bad = FALSE;
}

/*
 * Returns the next `need` bits, least significant bit first, which is the
 * order DEFLATE packs Huffman codes and extra bits in. Running out of input
 * zero-fills and flags the reader: the symbol decode then fails on its own
 * instead of reading uninitialised memory.
 */
static unsigned bits_get(inflate_bits *b, unsigned need)
{
    unsigned value;

    while (b->count < need) {
        if (b->pos < b->size)
            b->buffer |= (uint32_t)b->in[b->pos++] << b->count;
        else
            b->bad = TRUE;
        b->count += 8;
    }
    value = b->buffer & ((1u << need) - 1u);
    b->buffer >>= need;
    b->count -= need;
    return value;
}

/* Drops the bits up to the next byte boundary (stored blocks are byte-aligned). */
static void bits_align(inflate_bits *b)
{
    unsigned drop = b->count & 7u;

    b->buffer >>= drop;
    b->count -= drop;
}

/* --------------------------------------------------------------- huffman */

/*
 * A canonical Huffman tree, stored the way DEFLATE transmits it: how many
 * codes have each length plus the symbols in canonical order. Decoding walks
 * the code one bit at a time and compares against the range of codes that
 * length owns, so no lookup table and no recursion is needed.
 */
typedef struct inflate_huffman {
    uint16_t count[INFLATE_MAX_BITS + 1];
    uint16_t symbol[INFLATE_MAX_SYMBOLS];
    BOOL empty;
} inflate_huffman;

static BOOL huff_build(inflate_huffman *h, const unsigned char *lengths, size_t n)
{
    int available = 1; /* code space left, in units of 2^-15 */
    unsigned len;
    unsigned index = 0;
    size_t i;

    memset(h, 0, sizeof(*h));
    if (n > INFLATE_MAX_SYMBOLS)
        return FALSE;
    for (i = 0; i < n; i++) {
        if (lengths[i] > INFLATE_MAX_BITS)
            return FALSE;
        h->count[lengths[i]]++;
    }
    if (h->count[0] == n) {
        h->empty = TRUE; /* no codes at all: legal for a distance tree */
        return TRUE;
    }

    /* Over-subscribed codes would make two symbols decode to the same bits. */
    for (len = 1; len <= INFLATE_MAX_BITS; len++) {
        available = available * 2 - (int)h->count[len];
        if (available < 0)
            return FALSE;
    }

    for (len = 1; len <= INFLATE_MAX_BITS; len++) {
        for (i = 0; i < n; i++) {
            if (lengths[i] == len)
                h->symbol[index++] = (uint16_t)i;
        }
    }
    return TRUE;
}

static int huff_decode(inflate_bits *b, const inflate_huffman *h)
{
    unsigned code = 0;
    unsigned first = 0;
    unsigned index = 0;
    unsigned len;

    if (h->empty)
        return -1;
    for (len = 1; len <= INFLATE_MAX_BITS; len++) {
        code = (code << 1) | bits_get(b, 1);
        if (code - first < h->count[len])
            return (int)h->symbol[index + (code - first)];
        index += h->count[len];
        first = (first + h->count[len]) << 1;
        if (b->bad)
            return -1;
    }
    return -1;
}

/* ----------------------------------------------------------------- tables */

typedef struct inflate_out {
    unsigned char *data;
    size_t size;
    size_t pos;
} inflate_out;

static const uint16_t k_len_base[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
    67, 83, 99, 115, 131, 163, 195, 227, 258
};

static const unsigned char k_len_extra[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4,
    5, 5, 5, 5, 0
};

static const uint16_t k_dist_base[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513,
    769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
};

static const unsigned char k_dist_extra[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10,
    11, 11, 12, 12, 13, 13
};

static void fixed_trees(inflate_huffman *lit, inflate_huffman *dist)
{
    unsigned char lengths[INFLATE_MAX_SYMBOLS];
    unsigned i;

    for (i = 0; i < 144; i++)
        lengths[i] = 8;
    for (; i < 256; i++)
        lengths[i] = 9;
    for (; i < 280; i++)
        lengths[i] = 7;
    for (; i < 288; i++)
        lengths[i] = 8;
    huff_build(lit, lengths, 288);

    for (i = 0; i < 30; i++)
        lengths[i] = 5;
    huff_build(dist, lengths, 30);
}

static BOOL dynamic_trees(inflate_bits *b, inflate_huffman *lit, inflate_huffman *dist)
{
    static const unsigned char order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    unsigned char lengths[286 + 30];
    unsigned char code_lengths[19];
    inflate_huffman code_tree;
    unsigned hlit;
    unsigned hdist;
    unsigned hclen;
    unsigned i;

    hlit = bits_get(b, 5) + 257u;
    hdist = bits_get(b, 5) + 1u;
    hclen = bits_get(b, 4) + 4u;
    if (b->bad || hlit > 286u || hdist > 30u)
        return FALSE;

    memset(code_lengths, 0, sizeof(code_lengths));
    for (i = 0; i < hclen; i++)
        code_lengths[order[i]] = (unsigned char)bits_get(b, 3);
    if (b->bad || !huff_build(&code_tree, code_lengths, 19))
        return FALSE;

    memset(lengths, 0, sizeof(lengths));
    i = 0;
    while (i < hlit + hdist) {
        int symbol = huff_decode(b, &code_tree);
        unsigned repeat;
        unsigned char value = 0;

        if (symbol < 0)
            return FALSE;
        if (symbol < 16) {
            lengths[i++] = (unsigned char)symbol;
            continue;
        }
        if (symbol == 16) {
            if (i == 0)
                return FALSE;
            value = lengths[i - 1];
            repeat = 3u + bits_get(b, 2);
        } else if (symbol == 17) {
            repeat = 3u + bits_get(b, 3);
        } else {
            repeat = 11u + bits_get(b, 7);
        }
        if (b->bad || i + repeat > hlit + hdist)
            return FALSE;
        while (repeat--)
            lengths[i++] = value;
    }

    return huff_build(lit, lengths, hlit) && huff_build(dist, lengths + hlit, hdist);
}

/*
 * Decodes one Huffman-coded block. The output position is tracked logically
 * and may run past out->size: the end-of-block symbol has to be consumed for
 * the Adler-32 trailer to sit at the right bit offset, and a stream that
 * expands to more than the caller asked for must be reported, not truncated.
 * Nothing is ever written past out->size.
 */
static BOOL inflate_codes(inflate_bits *b, inflate_out *out, const inflate_huffman *lit,
                          const inflate_huffman *dist)
{
    size_t pos = out->pos;

    for (;;) {
        int symbol = huff_decode(b, lit);
        unsigned index;
        unsigned length;
        int dist_symbol;
        unsigned distance;

        if (symbol < 0)
            return FALSE;
        if (symbol < 256) {
            if (pos < out->size)
                out->data[pos] = (unsigned char)symbol;
            pos++;
            continue;
        }
        if (symbol == 256) {
            out->pos = pos;
            return TRUE;
        }

        index = (unsigned)symbol - 257u;
        if (index >= 29u)
            return FALSE;
        length = k_len_base[index] + bits_get(b, k_len_extra[index]);
        dist_symbol = huff_decode(b, dist);
        if (dist_symbol < 0 || (unsigned)dist_symbol >= 30u)
            return FALSE;
        distance = k_dist_base[dist_symbol] + bits_get(b, k_dist_extra[dist_symbol]);
        if (b->bad || distance > pos)
            return FALSE;
        while (length-- > 0) {
            if (pos < out->size)
                out->data[pos] = out->data[pos - distance];
            pos++;
        }
    }
}

static BOOL inflate_stored(inflate_bits *b, inflate_out *out)
{
    unsigned length;
    unsigned complement;
    unsigned i;

    bits_align(b);
    length = bits_get(b, 16);
    complement = bits_get(b, 16);
    if (b->bad || (length ^ 0xffffu) != complement)
        return FALSE;
    for (i = 0; i < length; i++) {
        unsigned char byte = (unsigned char)bits_get(b, 8);

        if (out->pos < out->size)
            out->data[out->pos] = byte;
        out->pos++;
    }
    return !b->bad;
}

/* ----------------------------------------------------------------- adler */

uint32_t cag_adler32(const void *data, size_t size)
{
    const unsigned char *p = (const unsigned char *)data;
    uint32_t a = 1;
    uint32_t b = 0;
    size_t i;

    for (i = 0; i < size; i++) {
        a = (a + p[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

/* --------------------------------------------------------------- entry */

static cag_result inflate_body(inflate_bits *b, inflate_out *out)
{
    for (;;) {
        unsigned final = bits_get(b, 1);
        unsigned type = bits_get(b, 2);
        BOOL ok;

        if (b->bad)
            return CAG_ERR_INVALID_ARG;
        if (type == 0) {
            ok = inflate_stored(b, out);
        } else if (type == 1 || type == 2) {
            inflate_huffman lit;
            inflate_huffman dist;

            if (type == 1) {
                fixed_trees(&lit, &dist);
                ok = TRUE;
            } else {
                ok = dynamic_trees(b, &lit, &dist);
            }
            if (ok)
                ok = inflate_codes(b, out, &lit, &dist);
        } else {
            return CAG_ERR_INVALID_ARG; /* BTYPE 3 is reserved */
        }
        if (!ok)
            return CAG_ERR_INVALID_ARG;
        if (final)
            return CAG_OK;
        if (out->pos >= out->size)
            return CAG_OK; /* complete; the remaining blocks cannot matter */
    }
}

cag_result cag_inflate_zlib(const void *src, size_t src_size, void *dst, size_t dst_size)
{
    const unsigned char *bytes = (const unsigned char *)src;
    inflate_bits b;
    inflate_out out;
    cag_result rc;
    uint32_t stored;
    uint32_t actual;
    unsigned i;

    if (!src || src_size < 6 || (!dst && dst_size))
        return CAG_ERR_INVALID_ARG;
    if ((bytes[0] & 0x0fu) != 8u) /* compression method: deflate */
        return CAG_ERR_INVALID_ARG;
    if ((((unsigned)bytes[0] << 8) | bytes[1]) % 31u != 0u) /* header checksum */
        return CAG_ERR_INVALID_ARG;
    if (bytes[1] & 0x20u) /* preset dictionary */
        return CAG_ERR_NOT_IMPLEMENTED;

    out.data = (unsigned char *)dst;
    out.size = dst_size;
    out.pos = 0;
    bits_init(&b, bytes + 2, src_size - 2);

    rc = inflate_body(&b, &out);
    if (rc != CAG_OK)
        return rc;
    if (out.pos != out.size)
        return CAG_ERR_INVALID_ARG;

    /* The final block ended inside the output, so the 4-byte Adler-32 trailer
     * follows at the next byte boundary. Verifying it is what makes a flipped
     * bit inside literal data an error instead of wrong bytes. */
    bits_align(&b);
    stored = 0;
    for (i = 0; i < 4; i++)
        stored = (stored << 8) | bits_get(&b, 8);
    if (b.bad)
        return CAG_ERR_INVALID_ARG;

    actual = cag_adler32(dst, dst_size);
    return (stored == actual) ? CAG_OK : CAG_ERR_INVALID_ARG;
}
