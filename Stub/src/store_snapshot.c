/*
 * store_snapshot.c -- the copy-at-spawn store snapshot (container bit 5,
 * stage 1b).
 *
 * The store is a pointer graph in this process's heap: cag_node holds parent /
 * first_child / next_sibling pointers and a data buffer, cag_key holds its own
 * graph and value list. There is no serialise API and no way to share those
 * pointers across processes, so a child gets a *logical* copy: a versioned
 * stream of every visible path, its metadata and its bytes, plus every registry
 * key and value and every virtual-delete tombstone. The child replays it into
 * the store it has just built from the container.
 *
 * The stream is little-endian, fixed-width, and has no pointers:
 *
 *   header (32 bytes)
 *     u32 magic 'CSNP'
 *     u32 version 1
 *     u32 file_count
 *     u32 key_count
 *     u32 value_count
 *     u32 delete_count
 *     u64 total_size          (the whole stream, header included)
 *
 *   file record, pre-order (a directory precedes its children)
 *     u32 path_chars          wchar_t count incl. the NUL
 *     u32 flags               1 dir, 2 sealed, 4 real-backed
 *     u32 attrs
 *     u32 reserved
 *     u64 file_id
 *     u64 size                logical size
 *     u64 stored_size         bytes that follow (the zlib stream when sealed)
 *     u64 creation, access, write, change   FILETIMEs
 *     wchar_t path[path_chars]
 *     u8 data[stored_size]
 *
 *   key record
 *     u32 key_chars           wchar_t count incl. the NUL
 *     u32 flags               CAG_KEY_DELETED -> tombstone
 *     u32 value_count
 *     u32 view                0 = 64-bit tree, 1 = 32-bit tree
 *     u64 last_write
 *     wchar_t key[key_chars]  NT form, "\Registry\Machine\..."
 *       per value:
 *         u32 name_chars      wchar_t count incl. the NUL (1 for the default)
 *         u32 flags           CAG_VAL_DELETED -> tombstone
 *         u32 type            REG_SZ / REG_DWORD / ...
 *         u32 size
 *         wchar_t name[name_chars]
 *         u8 data[size]
 *
 *   delete record
 *     u32 path_chars
 *     u32 reserved
 *     wchar_t path[path_chars]
 *
 * Everything here is best effort by contract: a capture that does not fit
 * reports CAG_ERR_NOT_IMPLEMENTED and the spawn proceeds with the container view;
 * a restore that fails leaves the container view in place. Neither can fail a
 * spawn or a launch.
 */

#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/reg.h"
#include "cagent/vfs.h"
#include "cagent/cag_alloc.h"
#include "reg_internal.h"
#include "store_snapshot.h"
#include "vfs_internal.h"

#define CAG_SNAP_MAGIC   0x504E5343u /* 'CSNP' */
#define CAG_SNAP_VERSION 1u
#define CAG_SNAP_HEADER  32u

/* File record flags. */
#define CAG_SNAP_FILE_DIR    0x00000001u
#define CAG_SNAP_FILE_SEALED 0x00000002u
#define CAG_SNAP_FILE_REAL   0x00000004u

#define CAG_SNAP_MAX_KEY_CHARS 4096

/* ---------------------------------------------------------------- writer */

typedef struct snap_writer {
    unsigned char *p;
    size_t len;
    size_t cap;
    uint32_t files;
    uint32_t keys;
    uint32_t values;
    uint32_t deletes;
    BOOL failed;   /* out of memory or over the cap: stop writing */
    BOOL oversize; /* the cap was the reason, so the caller can say so */
} snap_writer;

static void w_reserve(snap_writer *w, size_t extra)
{
    size_t need;
    size_t cap;
    unsigned char *grown;

    if (w->failed)
        return;
    if (extra > CAG_SNAPSHOT_MAX_BYTES || w->len > CAG_SNAPSHOT_MAX_BYTES - extra) {
        w->failed = TRUE;
        w->oversize = TRUE;
        return;
    }
    need = w->len + extra;
    if (need <= w->cap)
        return;
    cap = w->cap ? w->cap : 4096;
    while (cap < need)
        cap *= 2;
    if (cap > CAG_SNAPSHOT_MAX_BYTES)
        cap = CAG_SNAPSHOT_MAX_BYTES;
    grown = (unsigned char *)cag_realloc(w->p, cap);
    if (!grown) {
        w->failed = TRUE;
        return;
    }
    w->p = grown;
    w->cap = cap;
}

static void w_bytes(snap_writer *w, const void *data, size_t size)
{
    if (!size)
        return;
    w_reserve(w, size);
    if (w->failed)
        return;
    memcpy(w->p + w->len, data, size);
    w->len += size;
}

static void w_u32(snap_writer *w, uint32_t v)
{
    w_bytes(w, &v, sizeof(v));
}

static void w_u64(snap_writer *w, uint64_t v)
{
    w_bytes(w, &v, sizeof(v));
}

static void w_wstr(snap_writer *w, const wchar_t *s, size_t chars)
{
    w_bytes(w, s, chars * sizeof(wchar_t));
}

/* --------------------------------------------------------------- capture */

static void emit_node(snap_writer *w, cag_node *node)
{
    wchar_t *path;
    uint64_t stored;
    uint32_t flags = 0;

    if (w->failed || !node || !node->name)
        return;

    path = cag_node_path(node);
    if (!path) {
        w->failed = TRUE;
        return;
    }
    stored = node->sealed_size ? (uint64_t)node->sealed_size : (uint64_t)node->size;
    if (node->is_dir)
        flags |= CAG_SNAP_FILE_DIR;
    if (node->sealed_size)
        flags |= CAG_SNAP_FILE_SEALED;
    if (node->real_backed)
        flags |= CAG_SNAP_FILE_REAL;

    w_u32(w, (uint32_t)(wcslen(path) + 1));
    w_u32(w, flags);
    w_u32(w, node->attrs);
    w_u32(w, 0);
    w_u64(w, node->file_id);
    w_u64(w, (uint64_t)node->size);
    w_u64(w, stored);
    w_u64(w, ((uint64_t)node->creation_time.dwHighDateTime << 32) |
                 node->creation_time.dwLowDateTime);
    w_u64(w, ((uint64_t)node->access_time.dwHighDateTime << 32) |
                 node->access_time.dwLowDateTime);
    w_u64(w, ((uint64_t)node->write_time.dwHighDateTime << 32) |
                 node->write_time.dwLowDateTime);
    w_u64(w, ((uint64_t)node->change_time.dwHighDateTime << 32) |
                 node->change_time.dwLowDateTime);
    w_wstr(w, path, wcslen(path) + 1);
    if (!node->is_dir && stored) {
        if (node->view) {
            /* A view-backed node has no node->data: read it through the
             * provider in chunks. The snapshot has its own 16 MiB ceiling, so
             * a large entry fails the capture as a whole (w->failed) instead
             * of producing a record whose byte count disagrees with its body. */
            BYTE chunk[65536];
            uint64_t at = 0;

            while (at < stored && !w->failed) {
                size_t n = (size_t)((stored - at) > sizeof(chunk) ? sizeof(chunk)
                                                                  : (stored - at));

                if (!cag_node_read_bytes(node, at, chunk, n)) {
                    w->failed = TRUE;
                    break;
                }
                w_bytes(w, chunk, n);
                at += n;
            }
        } else if (node->data) {
            w_bytes(w, node->data, (size_t)stored);
        } else {
            /* A node that claims bytes with no storage behind them cannot be
             * serialized; fail the snapshot rather than emit a truncated file. */
            w->failed = TRUE;
        }
    }
    w->files++;
    free(path);

    for (node = node->first_child; node; node = node->next_sibling)
        emit_node(w, node);
}

static void emit_key(snap_writer *w, cag_key *key)
{
    wchar_t path[CAG_SNAP_MAX_KEY_CHARS];
    cag_value *value;
    uint32_t value_count = 0;

    if (w->failed || !key)
        return;

    if (key->parent) {
        path[0] = L'\0';
        cag_key_build_full_path(key, path, CAG_SNAP_MAX_KEY_CHARS);
        if (path[0]) {
            for (value = key->values; value; value = value->next)
                value_count++;

            w_u32(w, (uint32_t)(wcslen(path) + 1));
            w_u32(w, key->flags & (CAG_KEY_DELETED | CAG_KEY_MIRRORED));
            w_u32(w, value_count);
            w_u32(w, key->view);
            w_u64(w, ((uint64_t)(uint32_t)key->last_write.HighPart << 32) |
                         key->last_write.LowPart);
            w_wstr(w, path, wcslen(path) + 1);
            w->keys++;
            w->values += value_count;

            for (value = key->values; value; value = value->next) {
                const wchar_t *name = value->name ? value->name : L"";
                size_t name_chars = wcslen(name) + 1;

                w_u32(w, (uint32_t)name_chars);
                w_u32(w, value->flags & CAG_VAL_DELETED);
                w_u32(w, value->type);
                w_u32(w, value->size);
                w_wstr(w, name, name_chars);
                if (value->size && value->data)
                    w_bytes(w, value->data, value->size);
            }
        }
        /* A key whose path does not fit is skipped: it cannot be restored by
         * path, and a truncated path would address a different key. Its
         * children are still emitted, and they carry their full path. */
    }

    for (key = key->first_child; key; key = key->next_sibling)
        emit_key(w, key);
}

cag_result cag_store_snapshot_capture(cag_vfs *vfs, cag_reg *reg, void **blob,
                                      size_t *size)
{
    snap_writer w;
    int i;

    if (!blob || !size)
        return CAG_ERR_INVALID_ARG;
    *blob = NULL;
    *size = 0;
    if (!vfs)
        return CAG_ERR_INVALID_ARG;

    memset(&w, 0, sizeof(w));
    w_u32(&w, CAG_SNAP_MAGIC);
    w_u32(&w, CAG_SNAP_VERSION);
    w_u32(&w, 0); /* file_count, patched below */
    w_u32(&w, 0); /* key_count */
    w_u32(&w, 0); /* value_count */
    w_u32(&w, 0); /* delete_count */
    w_u64(&w, 0); /* total_size, patched below */
    if (w.failed) {
        free(w.p);
        return CAG_ERR_OUT_OF_MEMORY;
    }

    cag_vfs_lock(vfs);
    /*
     * With a live layer attached, files and directories are *not* copied into
     * the snapshot: the child joins the same shared arena instead of receiving
     * a picture of it, which is the difference between "the parent's later
     * writes are visible" and "a stale copy shadows them". The registry and the
     * virtual-delete tombstones still travel here -- the registry is a snapshot
     * by design, and a tombstone is a rule, not data.
     */
    if (!vfs->live) {
        for (i = 0; i < 26; i++) {
            if (vfs->roots[i])
                emit_node(&w, vfs->roots[i]);
        }
    }
    {
        size_t deletes = cag_vfs_deleted_count(vfs);
        size_t d;
        wchar_t path[CAG_SNAP_MAX_KEY_CHARS];

        for (d = 0; d < deletes; d++) {
            if (!cag_vfs_deleted_at(vfs, d, path, CAG_SNAP_MAX_KEY_CHARS))
                continue;
            w_u32(&w, (uint32_t)(wcslen(path) + 1));
            w_u32(&w, 0);
            w_wstr(&w, path, wcslen(path) + 1);
            w.deletes++;
        }
    }
    cag_vfs_unlock(vfs);

    if (w.failed)
        goto fail;

    if (reg) {
        EnterCriticalSection(&reg->cs);
        for (i = 0; i < 2; i++)
            emit_key(&w, reg->root[i]);
        LeaveCriticalSection(&reg->cs);
    }

    if (w.failed)
        goto fail;

    if (w.len == CAG_SNAP_HEADER) {
        /* Nothing to copy (an empty store): a zero-byte snapshot is no
         * snapshot, and appending one would only cost a section page. */
        free(w.p);
        return CAG_OK;
    }
    memcpy(w.p + 8, &w.files, 4);
    memcpy(w.p + 12, &w.keys, 4);
    memcpy(w.p + 16, &w.values, 4);
    memcpy(w.p + 20, &w.deletes, 4);
    {
        uint64_t total = (uint64_t)w.len;

        memcpy(w.p + 24, &total, 8);
    }
    *blob = w.p;
    *size = w.len;
    return CAG_OK;

fail:
    free(w.p);
    return w.oversize ? CAG_ERR_NOT_IMPLEMENTED : CAG_ERR_OUT_OF_MEMORY;
}

/* --------------------------------------------------------------- restore */

typedef struct snap_reader {
    const unsigned char *p;
    size_t left;
    BOOL failed;
} snap_reader;

static BOOL r_bytes(snap_reader *r, void *out, size_t size)
{
    if (r->failed || size > r->left) {
        r->failed = TRUE;
        return FALSE;
    }
    if (out)
        memcpy(out, r->p, size);
    r->p += size;
    r->left -= size;
    return TRUE;
}

static uint32_t r_u32(snap_reader *r)
{
    uint32_t v = 0;

    r_bytes(r, &v, sizeof(v));
    return v;
}

static uint64_t r_u64(snap_reader *r)
{
    uint64_t v = 0;

    r_bytes(r, &v, sizeof(v));
    return v;
}

/* Reads `chars` wide characters into a fresh NUL-terminated string. */
static wchar_t *r_wstr(snap_reader *r, uint32_t chars)
{
    wchar_t *out;

    if (chars == 0 || chars > r->left / sizeof(wchar_t)) {
        r->failed = TRUE;
        return NULL;
    }
    out = (wchar_t *)cag_malloc((size_t)chars * sizeof(wchar_t));
    if (!out) {
        r->failed = TRUE;
        return NULL;
    }
    if (!r_bytes(r, out, (size_t)chars * sizeof(wchar_t))) {
        free(out);
        return NULL;
    }
    if (out[chars - 1] != L'\0') {
        free(out);
        r->failed = TRUE;
        return NULL;
    }
    return out;
}

static FILETIME ft_from_u64(uint64_t v)
{
    FILETIME ft;

    ft.dwLowDateTime = (DWORD)(v & 0xffffffffu);
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

static void restore_file_metadata(cag_vfs *vfs, const wchar_t *path, uint32_t flags,
                                  uint64_t file_id, FILETIME created, FILETIME accessed,
                                  FILETIME written, FILETIME changed)
{
    cag_node *node;

    cag_vfs_lock(vfs);
    node = cag_store_lookup_locked(vfs, path);
    if (node) {
        node->file_id = file_id;
        node->creation_time = created;
        node->access_time = accessed;
        node->write_time = written;
        node->change_time = changed;
        if (flags & CAG_SNAP_FILE_REAL)
            node->real_backed = TRUE;
        if (file_id >= vfs->next_file_id)
            vfs->next_file_id = file_id + 1;
    }
    cag_vfs_unlock(vfs);
}

BOOL cag_store_snapshot_has_registry(const void *blob, size_t size)
{
    uint32_t magic;
    uint32_t key_count;
    uint32_t value_count;

    if (!blob || size < CAG_SNAP_HEADER)
        return FALSE;
    memcpy(&magic, blob, 4);
    if (magic != CAG_SNAP_MAGIC)
        return FALSE;
    memcpy(&key_count, (const unsigned char *)blob + 12, 4);
    memcpy(&value_count, (const unsigned char *)blob + 16, 4);
    return key_count != 0 || value_count != 0;
}

cag_result cag_store_snapshot_restore(cag_vfs *vfs, cag_reg *reg, const void *blob,
                                      size_t size)
{
    snap_reader r;
    uint32_t magic;
    uint32_t version;
    uint32_t file_count;
    uint32_t key_count;
    uint32_t value_count;
    uint32_t delete_count;
    uint64_t total_size;
    uint32_t i;

    if (!vfs || !blob || size < CAG_SNAP_HEADER)
        return CAG_ERR_IO;

    r.p = (const unsigned char *)blob;
    r.left = size;
    r.failed = FALSE;

    magic = r_u32(&r);
    version = r_u32(&r);
    file_count = r_u32(&r);
    key_count = r_u32(&r);
    value_count = r_u32(&r);
    delete_count = r_u32(&r);
    total_size = r_u64(&r);
    if (r.failed || magic != CAG_SNAP_MAGIC || version != CAG_SNAP_VERSION ||
        total_size != (uint64_t)size)
        return CAG_ERR_IO;
    (void)value_count;

    for (i = 0; i < file_count && !r.failed; i++) {
        uint32_t path_chars = r_u32(&r);
        uint32_t flags = r_u32(&r);
        uint32_t attrs = r_u32(&r);
        uint64_t file_id;
        uint64_t logical;
        uint64_t stored;
        FILETIME created;
        FILETIME accessed;
        FILETIME written;
        FILETIME changed;
        wchar_t *path;
        const unsigned char *data;

        (void)r_u32(&r); /* reserved */
        file_id = r_u64(&r);
        logical = r_u64(&r);
        stored = r_u64(&r);
        created = ft_from_u64(r_u64(&r));
        accessed = ft_from_u64(r_u64(&r));
        written = ft_from_u64(r_u64(&r));
        changed = ft_from_u64(r_u64(&r));
        path = r_wstr(&r, path_chars);
        if (r.failed) {
            free(path);
            break;
        }
        if (stored > r.left) {
            free(path);
            r.failed = TRUE;
            break;
        }
        data = r.p;
        r.p += (size_t)stored;
        r.left -= (size_t)stored;

        if (flags & CAG_SNAP_FILE_DIR) {
            if (cag_vfs_add_directory(vfs, path, attrs) == CAG_OK)
                restore_file_metadata(vfs, path, flags, file_id, created, accessed,
                                      written, changed);
        } else if (flags & CAG_SNAP_FILE_SEALED) {
            if (cag_vfs_add_file_sealed(vfs, path, data, (size_t)stored,
                                        (size_t)logical, attrs) == CAG_OK)
                restore_file_metadata(vfs, path, flags, file_id, created, accessed,
                                      written, changed);
        } else {
            if (cag_vfs_add_file(vfs, path, data, (size_t)logical, attrs) == CAG_OK)
                restore_file_metadata(vfs, path, flags, file_id, created, accessed,
                                      written, changed);
        }
        free(path);
    }

    if (r.failed)
        return CAG_ERR_IO;

    for (i = 0; i < key_count && !r.failed; i++) {
        uint32_t key_chars = r_u32(&r);
        uint32_t flags = r_u32(&r);
        uint32_t values = r_u32(&r);
        uint32_t view = r_u32(&r);
        wchar_t *key_path;
        uint32_t v;

        (void)r_u64(&r); /* last write */
        key_path = r_wstr(&r, key_chars);
        if (r.failed) {
            free(key_path);
            break;
        }

        if (reg) {
            if (flags & CAG_KEY_DELETED)
                (void)cag_reg_add_deleted_key(reg, key_path);
            else
                (void)cag_reg_add_key(reg, key_path, view);
        }

        for (v = 0; v < values && !r.failed; v++) {
            uint32_t name_chars = r_u32(&r);
            uint32_t value_flags = r_u32(&r);
            uint32_t type = r_u32(&r);
            uint32_t bytes = r_u32(&r);
            wchar_t *name;

            name = r_wstr(&r, name_chars);
            if (r.failed) {
                free(name);
                break;
            }
            if (bytes > r.left) {
                free(name);
                r.failed = TRUE;
                break;
            }
            if (reg) {
                if (value_flags & CAG_VAL_DELETED)
                    (void)cag_reg_add_deleted_value(reg, key_path, name);
                else
                    (void)cag_reg_add_value(reg, key_path, name, type, r.p, bytes,
                                            view);
            }
            r.p += bytes;
            r.left -= bytes;
            free(name);
        }
        free(key_path);
    }

    if (r.failed)
        return CAG_ERR_IO;

    for (i = 0; i < delete_count && !r.failed; i++) {
        uint32_t path_chars = r_u32(&r);
        wchar_t *path;

        (void)r_u32(&r);
        path = r_wstr(&r, path_chars);
        if (r.failed) {
            free(path);
            break;
        }
        (void)cag_vfs_add_deleted_path(vfs, path, NULL);
        free(path);
    }

    return r.failed ? CAG_ERR_IO : CAG_OK;
}
