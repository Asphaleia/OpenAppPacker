/*
 * container_read.c -- reader for the CAgent packer overlay.
 *
 * This is the STUB half of the former container.c: the
 * reader, its accessors and the fail-closed validation in cag_container_open().
 * The writer (cag_container_builder_*, cag_container_build) is pack-time code
 * and lives in the packer; nothing here may reference it.
 *
 * See include/cagent/container_read.h for the on-disk layout and the validation
 * rules. Everything here is byte-oriented: integers are read with memcpy so
 * unaligned offsets in the file are harmless on every target.
 */

#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/container_read.h"
#include "cagent/cag_alloc.h"

#define CAG_CONT_MAX_PATH_CHARS 32767u

/* ------------------------------------------------------------- primitives */

static uint32_t rd_u32(const unsigned char *p)
{
    uint32_t v;

    memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t rd_u64(const unsigned char *p)
{
    uint64_t v;

    memcpy(&v, p, sizeof(v));
    return v;
}


/*
 * A serialized wide string is byte_len bytes holding wchar_t units. It must
 * be non-empty, contain exactly one NUL and that NUL must be the last unit.
 * byte_len == 0 is accepted only when allow_empty is set.
 */
static BOOL valid_wide_field(const unsigned char *bytes, uint32_t byte_len, BOOL allow_empty)
{
    uint32_t chars;
    uint32_t i;
    wchar_t ch;

    if (byte_len == 0)
        return allow_empty;
    if ((byte_len & 1u) != 0)
        return FALSE;
    chars = byte_len / 2u;
    if (chars == 0)
        return allow_empty;

    memcpy(&ch, bytes + (size_t)(chars - 1) * 2, sizeof(ch));
    if (ch != L'\0')
        return FALSE;
    for (i = 0; i + 1 < chars; i++) {
        memcpy(&ch, bytes + (size_t)i * 2, sizeof(ch));
        if (ch == L'\0')
            return FALSE; /* embedded NUL */
    }
    return TRUE;
}

/*
 * A bare wide run: byte_len bytes of UTF-16LE without a terminating NUL. Used
 * for the second string of a delete entry (a real path, a value name). Empty
 * is allowed; nothing else may contain a NUL or be longer than a path.
 */
static BOOL valid_wide_run(const unsigned char *bytes, uint32_t byte_len)
{
    uint32_t i;
    wchar_t ch;

    if (byte_len == 0)
        return TRUE;
    if ((byte_len & 1u) != 0 || byte_len > CAG_CONT_MAX_PATH_CHARS * 2u)
        return FALSE;
    for (i = 0; i < byte_len / 2u; i++) {
        memcpy(&ch, bytes + (size_t)i * 2, sizeof(ch));
        if (ch == L'\0')
            return FALSE;
    }
    return TRUE;
}

/*
 * The two-byte zlib header (RFC 1950) every compressed entry must start with.
 * These are exactly the framing bytes cag_inflate_zlib() accepts, so a stream
 * that passes here cannot be refused by the decoder's own header check:
 *
 *   CM     == 8  the compression method is deflate
 *   CINFO  <= 7  the window is one deflate can encode (at most 32 KiB)
 *   FDICT  == 0  no preset dictionary: a container carries none, and the
 *                inflater answers CAG_ERR_NOT_IMPLEMENTED for one
 *   FCHECK       (CMF << 8 | FLG) is a multiple of 31
 *
 * The last two matter for more than tidiness: a dictionary stream or a window
 * above 32 KiB could never expand to the declared logical size, so an entry
 * carrying one is as much a lie as a non-zlib stream.
 */
static BOOL valid_zlib_header(const unsigned char *p)
{
    unsigned cmf = p[0];
    unsigned flg = p[1];

    if ((cmf & 0x0fu) != 8u)
        return FALSE;
    if ((cmf >> 4) > 7u)
        return FALSE;
    if ((flg & 0x20u) != 0u)
        return FALSE;
    return (((cmf << 8) | flg) % 31u) == 0u;
}

/* TRUE for the entry kinds that only name something to hide. */
static BOOL is_delete_kind(uint32_t kind)
{
    return kind == CAG_CONTAINER_KIND_DELETE_FILE || kind == CAG_CONTAINER_KIND_DELETE_KEY ||
           kind == CAG_CONTAINER_KIND_DELETE_VALUE;
}

/* ---------------------------------------------------------------- PE bound */

/*
 * Best-effort end-of-image offset (headers + every section's raw data). Used
 * only to recognise a container whose tail was truncated away; 0 means "not a
 * PE image I can parse".
 */
static uint64_t pe_image_end(const unsigned char *image, size_t size)
{
    IMAGE_DOS_HEADER dos;
    IMAGE_FILE_HEADER fh;
    IMAGE_SECTION_HEADER sh;
    uint32_t signature;
    uint16_t opt_magic;
    uint32_t size_of_headers;
    uint64_t end;
    size_t opt_off;
    size_t sec_off;
    size_t i;

    if (!image || size < sizeof(IMAGE_DOS_HEADER))
        return 0;
    memcpy(&dos, image, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0)
        return 0;
    if ((uint64_t)dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) > (uint64_t)size)
        return 0;

    memcpy(&signature, image + dos.e_lfanew, sizeof(signature));
    if (signature != IMAGE_NT_SIGNATURE)
        return 0;
    memcpy(&fh, image + dos.e_lfanew + 4, sizeof(fh));
    opt_off = (size_t)dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER);
    if (fh.SizeOfOptionalHeader < 64 ||
        (uint64_t)opt_off + fh.SizeOfOptionalHeader > (uint64_t)size)
        return 0;

    memcpy(&opt_magic, image + opt_off, sizeof(opt_magic));
    if (opt_magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC && opt_magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return 0;
    memcpy(&size_of_headers, image + opt_off + 60, sizeof(size_of_headers));
    end = size_of_headers;

    sec_off = opt_off + fh.SizeOfOptionalHeader;
    if ((uint64_t)sec_off + (uint64_t)fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) >
        (uint64_t)size)
        return 0;
    for (i = 0; i < fh.NumberOfSections; i++) {
        uint64_t section_end;

        memcpy(&sh, image + sec_off + i * sizeof(sh), sizeof(sh));
        section_end = (uint64_t)sh.PointerToRawData + sh.SizeOfRawData;
        if (section_end > end)
            end = section_end;
    }
    if (end > (uint64_t)size)
        end = (uint64_t)size;
    return end;
}

/* ------------------------------------------------------------------ reader */

struct cag_container {
    const unsigned char *base;
    size_t size;
    size_t prefix_size;
    size_t entry_count;
    size_t value_count;
    size_t payload_index;
    uint32_t flags;   /* CAG_CONTAINER_FLAG_*, masked to the known bits */
    int splash_index;    /* entry index of the splash block, -1 when absent */
    int command_index;   /* entry index of the command line, -1 when absent */
    int cache_dir_index; /* entry index of the cache directory, -1 when absent */
    cag_container_entry *entries;
    cag_container_value *values;
};

BOOL cag_container_image_size_supported(uint64_t size)
{
    /* 0 is "supported" in the sense that it is not a mapping problem: an
     * empty image is simply not a container, and the caller's empty-image
     * handling decides that (CAG_ERR_NOT_FOUND). */
    return size <= CAG_CONTAINER_MAX_IMAGE_SIZE;
}

cag_result cag_container_open(const void *image, size_t size, cag_container **out)
{
    const unsigned char *base = (const unsigned char *)image;
    cag_container *c;
    uint64_t total;
    size_t prefix;
    size_t cursor;
    size_t limit;
    uint32_t version;
    uint32_t entry_count;
    uint32_t value_count;
    uint32_t payload_index;
    uint32_t flags;
    uint32_t i;

    if (out)
        *out = NULL;
    if (!image)
        return CAG_ERR_NOT_FOUND;
    /* The pointer arithmetic below (base + (size_t)offset) is only defined for
     * an image this build could have mapped; see the constant's comment. This
     * check runs before any byte is read, so a caller that passes an oversized
     * size over a short buffer is refused without touching it. */
    if (!cag_container_image_size_supported((uint64_t)size))
        return CAG_ERR_IO;
    if (size < CAG_CONTAINER_END_SIZE) {
        /* Too small to hold an end marker. An image that still begins with
         * the container magic is a damaged pack, not a foreign file; anything
         * else cannot be a container. */
        if (size >= sizeof(uint32_t) && rd_u32(base) == CAG_CONTAINER_MAGIC)
            return CAG_ERR_IO;
        return CAG_ERR_NOT_FOUND;
    }
    if (rd_u32(base + size - CAG_CONTAINER_END_SIZE) != CAG_CONTAINER_END_MAGIC) {
        /* No end marker where one must be. The same distinction applies: a
         * 'CAGP' at the start of the image says this was a container once. */
        if (rd_u32(base) == CAG_CONTAINER_MAGIC)
            return CAG_ERR_IO;
        return CAG_ERR_NOT_FOUND;
    }

    total = rd_u64(base + size - 8);
    if (total < (uint64_t)CAG_CONTAINER_HEADER_SIZE + CAG_CONTAINER_END_SIZE ||
        total > (uint64_t)size)
        return CAG_ERR_IO;
    prefix = size - (size_t)total;

    if (rd_u32(base + prefix) != CAG_CONTAINER_MAGIC)
        return CAG_ERR_IO;
    version = rd_u32(base + prefix + 4);
    if (version != CAG_CONTAINER_VERSION && version != CAG_CONTAINER_VERSION_LEGACY)
        return CAG_ERR_IO;

    entry_count = rd_u32(base + prefix + 8);
    value_count = rd_u32(base + prefix + 12);
    payload_index = rd_u32(base + prefix + 16);
    /* The word at offset 20 was reserved before header flags existed; every
     * pack from that era carries zero, so the features stay off. A newer
     * packer's unknown bits are ignored instead of rejecting the container. */
    flags = rd_u32(base + prefix + 20) & (uint32_t)CAG_CONTAINER_FLAGS_KNOWN;
    if (entry_count == 0 || entry_count > CAG_CONTAINER_MAX_ENTRIES ||
        value_count > CAG_CONTAINER_MAX_VALUES || payload_index >= entry_count)
        return CAG_ERR_IO;

    c = (cag_container *)cag_calloc(1, sizeof(*c));
    if (!c)
        return CAG_ERR_OUT_OF_MEMORY;
    c->base = base;
    c->size = size;
    c->prefix_size = prefix;
    c->entry_count = entry_count;
    c->value_count = value_count;
    c->payload_index = payload_index;
    c->flags = flags;
    c->splash_index = -1;
    c->command_index = -1;
    c->cache_dir_index = -1;
    c->entries = (cag_container_entry *)cag_calloc(entry_count, sizeof(*c->entries));
    if (!c->entries) {
        free(c);
        return CAG_ERR_OUT_OF_MEMORY;
    }
    if (value_count) {
        c->values = (cag_container_value *)cag_calloc(value_count, sizeof(*c->values));
        if (!c->values) {
            free(c->entries);
            free(c);
            return CAG_ERR_OUT_OF_MEMORY;
        }
    }

    cursor = prefix + CAG_CONTAINER_HEADER_SIZE;
    limit = size - CAG_CONTAINER_END_SIZE; /* first byte of the end marker */

    for (i = 0; i < entry_count; i++) {
        cag_container_entry *e = &c->entries[i];
        uint32_t path_len;

        if (cursor > limit || limit - cursor < 8)
            goto invalid;
        e->kind = rd_u32(base + cursor);
        path_len = rd_u32(base + cursor + 4);
        cursor += 8;
        if (e->kind < CAG_CONTAINER_KIND_EXE || e->kind > CAG_CONTAINER_KIND_CACHE_DIR)
            goto invalid;
        if (path_len < 2 || (path_len & 1u) != 0 || path_len > CAG_CONT_MAX_PATH_CHARS * 2u)
            goto invalid;
        if (cursor > limit || limit - cursor < (size_t)path_len + 16)
            goto invalid;
        if (!valid_wide_field(base + cursor, path_len, FALSE))
            goto invalid;
        e->path = (const wchar_t *)(const void *)(base + cursor);
        e->path_len = path_len / 2u;
        cursor += path_len;
        e->size = rd_u64(base + cursor);
        e->offset = rd_u64(base + cursor + 8);
        cursor += 16;

        if (version >= CAG_CONTAINER_VERSION) {
            /* Version 2 adds flags, a reserved word and the stored size. */
            if (cursor > limit || limit - cursor < 16)
                goto invalid;
            e->flags = rd_u32(base + cursor);
            e->stored_size = rd_u64(base + cursor + 8);
            cursor += 16;
            if (e->flags & ~(uint32_t)CAG_CONTAINER_ENTRY_FLAG_COMPRESSED)
                goto invalid;
            if (e->flags & CAG_CONTAINER_ENTRY_FLAG_COMPRESSED) {
                /* A zlib stream never fits in fewer than 6 bytes, and the
                 * splash block header must stay readable at run time. Neither
                 * a delete entry nor the command line carries a stream. The
                 * logical size is not bounded by the blob (the stream expands
                 * past it), so it gets the stub's single-object ceiling. */
                if (e->kind == CAG_CONTAINER_KIND_SPLASH || is_delete_kind(e->kind) ||
                    e->kind == CAG_CONTAINER_KIND_COMMAND_LINE ||
                    e->kind == CAG_CONTAINER_KIND_CACHE_DIR ||
                    e->size == 0 || e->size > CAG_CONTAINER_MAX_ENTRY_SIZE ||
                    e->stored_size < 6)
                    goto invalid;
            } else if (e->stored_size != e->size) {
                goto invalid;
            }
        } else {
            e->flags = 0;
            e->stored_size = e->size;
        }
    }

    for (i = 0; i < value_count; i++) {
        cag_container_value *v = &c->values[i];
        uint32_t key_len;
        uint32_t name_len;
        uint32_t type;
        uint32_t data_size;

        if (cursor > limit || limit - cursor < 4)
            goto invalid;
        key_len = rd_u32(base + cursor);
        cursor += 4;
        if (key_len < 2 || (key_len & 1u) != 0 || key_len > CAG_CONT_MAX_PATH_CHARS * 2u)
            goto invalid;
        if (cursor > limit || limit - cursor < (size_t)key_len + 4)
            goto invalid;
        if (!valid_wide_field(base + cursor, key_len, FALSE))
            goto invalid;
        v->key = (const wchar_t *)(const void *)(base + cursor);
        cursor += key_len;

        name_len = rd_u32(base + cursor);
        cursor += 4;
        if ((name_len & 1u) != 0 || name_len > CAG_CONT_MAX_PATH_CHARS * 2u)
            goto invalid;
        if (cursor > limit || limit - cursor < (size_t)name_len + 8)
            goto invalid;
        if (name_len) {
            if (!valid_wide_field(base + cursor, name_len, FALSE))
                goto invalid;
            v->name = (const wchar_t *)(const void *)(base + cursor);
        } else {
            v->name = NULL;
        }
        cursor += name_len;

        type = rd_u32(base + cursor);
        data_size = rd_u32(base + cursor + 4);
        cursor += 8;
        if (cursor > limit || limit - cursor < data_size)
            goto invalid;
        v->type = type;
        v->size = data_size;
        v->data = base + cursor;
        cursor += data_size;
    }

    /* Every data block must live in the file-data region between the metadata
     * and the end marker. This is what rejects a container whose body was
     * truncated while the end marker survived (or vice versa). */
    for (i = 0; i < entry_count; i++) {
        const cag_container_entry *e = &c->entries[i];

        if (e->offset < (uint64_t)cursor ||
            e->offset > (uint64_t)limit ||
            e->stored_size > (uint64_t)limit - e->offset)
            goto invalid;
        /* The bounds just proven make this two-byte read safe. A compressed
         * entry whose bytes do not begin with a zlib header is corrupt, not
         * plain data: treating it as plain would feed the payload the zlib
         * framing and a size the bytes do not have. */
        if ((e->flags & CAG_CONTAINER_ENTRY_FLAG_COMPRESSED) &&
            !valid_zlib_header(base + (size_t)e->offset))
            goto invalid;
    }
    /* Delete entries carry at most one bare wide run (the real path of a
     * deleted file, the name of a deleted value) and a key deletion carries
     * nothing at all. The command-line entry is a bare wide run too, and there
     * can be only one: two would make "which command line wins" a coin toss. */
    for (i = 0; i < entry_count; i++) {
        const cag_container_entry *e = &c->entries[i];

        if (e->kind == CAG_CONTAINER_KIND_DELETE_KEY) {
            if (e->stored_size != 0)
                goto invalid;
        } else if (e->kind == CAG_CONTAINER_KIND_DELETE_FILE ||
                   e->kind == CAG_CONTAINER_KIND_DELETE_VALUE) {
            if (!valid_wide_run(base + (size_t)e->offset, (uint32_t)e->stored_size))
                goto invalid;
        } else if (e->kind == CAG_CONTAINER_KIND_COMMAND_LINE) {
            if (c->command_index >= 0 || e->size == 0 ||
                e->size > (uint64_t)CAG_CONT_MAX_PATH_CHARS * 2u || e->flags != 0 ||
                !valid_wide_run(base + (size_t)e->offset, (uint32_t)e->stored_size))
                goto invalid;
            c->command_index = (int)i;
        } else if (e->kind == CAG_CONTAINER_KIND_CACHE_DIR) {
            /* One directory per container: two would make "which cache"
             * ambiguous. The text is the path field, already proven to be a
             * single NUL-terminated string by valid_wide_field(); an empty
             * one (path_len == 2, the NUL alone) says nothing and would make
             * the stub fall back without a reason, so it is refused here. The
             * entry carries no data block, no compression, and no size. */
            if (c->cache_dir_index >= 0 || e->path_len <= 2 || e->size != 0 ||
                e->flags != 0 || e->stored_size != 0)
                goto invalid;
            c->cache_dir_index = (int)i;
        }
    }
    /* At most one splash, and its data block must carry the header the writer
     * puts there, so the stub never has to guess at run time. */
    for (i = 0; i < entry_count; i++) {
        const cag_container_entry *e = &c->entries[i];

        if (e->kind != CAG_CONTAINER_KIND_SPLASH)
            continue;
        if (c->splash_index >= 0 || e->size < CAG_CONTAINER_SPLASH_HEADER_SIZE ||
            rd_u32(base + (size_t)e->offset) != CAG_CONTAINER_SPLASH_MAGIC ||
            rd_u32(base + (size_t)e->offset + 4) != CAG_CONTAINER_SPLASH_VERSION ||
            e->size == CAG_CONTAINER_SPLASH_HEADER_SIZE)
            goto invalid;
        c->splash_index = (int)i;
    }
    if (c->entries[payload_index].kind != CAG_CONTAINER_KIND_EXE ||
        c->entries[payload_index].size == 0)
        goto invalid;

    if (out)
        *out = c;
    else
        cag_container_close(c);
    return CAG_OK;

invalid:
    cag_container_close(c);
    return CAG_ERR_IO;
}

cag_result cag_container_scan(const void *image, size_t size, cag_container **out)
{
    cag_result rc = cag_container_open(image, size, out);
    uint64_t image_end;
    uint32_t magic;

    if (rc != CAG_ERR_NOT_FOUND)
        return rc;

    /* No end marker. If a container header starts right after the PE image,
     * this is a packed file whose tail was cut off. */
    image_end = pe_image_end((const unsigned char *)image, size);
    if (image_end != 0 && image_end + sizeof(magic) <= (uint64_t)size) {
        memcpy(&magic, (const unsigned char *)image + image_end, sizeof(magic));
        if (magic == CAG_CONTAINER_MAGIC)
            return CAG_ERR_IO;
    }
    return CAG_ERR_NOT_FOUND;
}

void cag_container_close(cag_container *container)
{
    if (!container)
        return;
    free(container->entries);
    free(container->values);
    free(container);
}

size_t cag_container_prefix_size(const cag_container *container)
{
    return container ? container->prefix_size : 0;
}

size_t cag_container_entry_count(const cag_container *container)
{
    return container ? container->entry_count : 0;
}

const cag_container_entry *cag_container_entry_at(const cag_container *container, size_t index)
{
    if (!container || index >= container->entry_count)
        return NULL;
    return &container->entries[index];
}

const void *cag_container_entry_data(const cag_container *container,
                                     const cag_container_entry *entry)
{
    if (!container || !entry)
        return NULL;
    return container->base + (size_t)entry->offset;
}

BOOL cag_container_entry_is_compressed(const cag_container_entry *entry)
{
    return entry && (entry->flags & CAG_CONTAINER_ENTRY_FLAG_COMPRESSED) != 0;
}

const wchar_t *cag_container_entry_extra(const cag_container *container,
                                        const cag_container_entry *entry, size_t *chars)
{
    if (chars)
        *chars = 0;
    if (!container || !entry || entry->stored_size == 0)
        return NULL;
    if (entry->kind != CAG_CONTAINER_KIND_DELETE_FILE &&
        entry->kind != CAG_CONTAINER_KIND_DELETE_VALUE)
        return NULL;
    if (chars)
        *chars = (size_t)(entry->stored_size / sizeof(wchar_t));
    return (const wchar_t *)(const void *)(container->base + (size_t)entry->offset);
}

const wchar_t *cag_container_command_line(const cag_container *container, size_t *chars)
{
    const cag_container_entry *e;

    if (chars)
        *chars = 0;
    if (!container || container->command_index < 0)
        return NULL;
    e = &container->entries[container->command_index];
    if (chars)
        *chars = (size_t)(e->stored_size / sizeof(wchar_t));
    return (const wchar_t *)(const void *)(container->base + (size_t)e->offset);
}

const wchar_t *cag_container_cache_directory(const cag_container *container, size_t *chars)
{
    const cag_container_entry *e;

    if (chars)
        *chars = 0;
    if (!container || container->cache_dir_index < 0)
        return NULL;
    e = &container->entries[container->cache_dir_index];
    if (chars)
        *chars = (size_t)(e->path_len - 1u); /* the stored field includes its NUL */
    return e->path;
}

size_t cag_container_value_count(const cag_container *container)
{
    return container ? container->value_count : 0;
}

const cag_container_value *cag_container_value_at(const cag_container *container, size_t index)
{
    if (!container || index >= container->value_count)
        return NULL;
    return &container->values[index];
}

size_t cag_container_payload_index(const cag_container *container)
{
    return container ? container->payload_index : 0;
}

uint32_t cag_container_flags(const cag_container *container)
{
    return container ? container->flags : 0u;
}

BOOL cag_container_splash_at(const cag_container *container, cag_container_splash *out)
{
    const cag_container_entry *e;
    const unsigned char *block;

    if (!container || !out || container->splash_index < 0)
        return FALSE;
    e = &container->entries[container->splash_index];
    block = container->base + (size_t)e->offset;
    out->label = e->path;
    out->timeout_ms = rd_u32(block + 8);
    out->flags = rd_u32(block + 12);
    out->image = block + CAG_CONTAINER_SPLASH_HEADER_SIZE;
    out->image_size = (size_t)e->size - CAG_CONTAINER_SPLASH_HEADER_SIZE;
    return TRUE;
}
