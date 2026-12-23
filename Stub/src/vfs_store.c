/*
 * The virtual store: a tree of nodes keyed by canonical path components.
 *
 * Every file is backed by a memory buffer owned by the node (the "memory
 * provider"). Nodes are reference counted: the tree holds one reference,
 * every open handle holds another. Deleting a name unlinks the node but the
 * bytes survive until the last handle closes, which is what Windows delete
 * semantics require.
 */

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/inflate.h"
#include "cagent/cag_alloc.h"
#include "vfs_internal.h"

#define CAG_CLUSTER_SIZE 4096u

/* ------------------------------------------------------------------ */
/* Time helpers                                                        */
/* ------------------------------------------------------------------ */

void cag_vfs_now(FILETIME *ft)
{
    if (ft)
        GetSystemTimeAsFileTime(ft);
}

static void touch_all_times(cag_node *node)
{
    FILETIME now;

    cag_vfs_now(&now);
    node->creation_time = now;
    node->access_time = now;
    node->write_time = now;
    node->change_time = now;
}

void cag_store_touch_write(cag_node *node)
{
    FILETIME now;

    if (!node)
        return;
    cag_vfs_now(&now);
    node->write_time = now;
    node->change_time = now;
}

void cag_store_touch_access(cag_node *node)
{
    if (!node)
        return;
    cag_vfs_now(&node->access_time);
}

uint64_t cag_node_size(cag_node *node)
{
    return node ? (uint64_t)node->size : 0;
}

uint64_t cag_node_allocation_size(cag_node *node)
{
    uint64_t size;

    if (!node || node->is_dir)
        return 0;
    size = (uint64_t)node->size;
    /* Round up to a cluster, saturating: (SIZE_MAX + 4095) wraps to 4094 and
     * would report a tiny allocation for a node whose EndOfFile is SIZE_MAX.
     * Saturate to the largest positive LONGLONG the field can carry. */
    if (size > (uint64_t)INT64_MAX - (CAG_CLUSTER_SIZE - 1))
        return (uint64_t)INT64_MAX & ~(uint64_t)(CAG_CLUSTER_SIZE - 1);
    return (size + CAG_CLUSTER_SIZE - 1) & ~(uint64_t)(CAG_CLUSTER_SIZE - 1);
}

/* ------------------------------------------------------------------ */
/* Memory provider                                                     */
/* ------------------------------------------------------------------ */

static BOOL mem_reserve(cag_node *node, size_t need)
{
    size_t cap;
    BYTE *grown;

    if (need <= node->capacity)
        return TRUE;
    /* A shared node's bytes belong to the arena, not to this heap: growing one
     * is the live layer's job (cag_live_write/resize). Reaching here would mean
     * a path forgot that, and reallocating arena memory would corrupt it. */
    if (node->data_shared)
        return FALSE;

    cap = node->capacity ? node->capacity : 256;
    while (cap < need) {
        if (cap > (SIZE_MAX / 2)) {
            cap = need;
            break;
        }
        cap *= 2;
    }

    grown = (BYTE *)cag_realloc(node->data, cap);
    if (!grown)
        return FALSE;
    node->data = grown;
    node->capacity = cap;
    return TRUE;
}

static uint64_t mem_get_size(cag_provider *provider)
{
    cag_node *node = (cag_node *)provider->ctx;

    if (!node)
        return 0;
    if (node->data_shared && node->owner)
        cag_store_live_sync_locked(node->owner, node);
    return (uint64_t)node->size;
}

/*
 * Turns a compressed node into an ordinary one, once.
 *
 * A file added with cag_vfs_add_file_sealed() holds a zlib stream until
 * something needs the bytes; the first read, lookup, mapping or DLL load
 * inflates it into a fresh buffer and drops the stream. That is the only
 * inflation the file ever pays for: every later access reads plain memory,
 * which is what makes the section-substitution (SEC_IMAGE) path and file
 * mapping work on a compressed entry without knowing about compression.
 *
 * Returns FALSE when the stream cannot be inflated. The node is left sealed,
 * so a retry fails exactly the same way -- never with wrong bytes.
 */
static BOOL node_materialize(cag_node *node)
{
    BYTE *plain;
    cag_vfs *vfs;

    if (!node || node->is_dir || node->sealed_size == 0)
        return TRUE;
    if (node->size == 0) {
        free(node->data);
        node->data = NULL;
        node->capacity = 0;
        node->sealed_size = 0;
        return TRUE;
    }
    if (!node->data)
        return FALSE;

    vfs = node->owner;
    if (vfs && vfs->cache.enabled) {
        /* A validated plaintext copy costs a read instead of an inflate. The
         * bytes still land in the node, so every later access -- reads,
         * handles, the SEC_IMAGE section path -- is unchanged. */
        BYTE *cached = NULL;

        if (cag_cache_try_load(vfs, node->data, node->sealed_size, node->size, &cached)) {
            free(node->data);
            node->data = cached;
            node->capacity = node->size;
            node->sealed_size = 0;
            return TRUE;
        }
    }

    plain = (BYTE *)cag_malloc(node->size);
    if (!plain)
        return FALSE;
    if (cag_inflate_zlib(node->data, node->sealed_size, plain, node->size) != CAG_OK) {
        free(plain);
        return FALSE;
    }
    if (vfs && vfs->cache.enabled) {
        vfs->cache.inflations++;
        cag_cache_store(vfs, node->data, node->sealed_size, plain, node->size);
    }

    free(node->data);
    node->data = plain;
    node->capacity = node->size;
    node->sealed_size = 0;
    return TRUE;
}

static BOOL mem_read(cag_provider *provider, uint64_t offset, void *buf, ULONG len,
                     ULONG *done)
{
    cag_node *node = (cag_node *)provider->ctx;

    *done = 0;
    if (!node || node->is_dir)
        return FALSE;
    if (node->data_shared && node->owner) {
        /* The bytes live in the shared arena: read them there, under the arena
         * lock, so a block another process grew (and moved) is followed instead
         * of dereferenced through a stale pointer. */
        size_t got = 0;

        if (!cag_live_read(node->owner, node->live_index, node->live_gen, offset, buf,
                           (size_t)len, &got, NULL))
            return FALSE;
        *done = (ULONG)got;
        return TRUE;
    }
    if (!node_materialize(node))
        return FALSE;
    if (offset > (uint64_t)node->size)
        return TRUE; /* nothing to read; caller decides EOF */
    if ((uint64_t)len > (uint64_t)node->size - offset)
        len = (ULONG)((uint64_t)node->size - offset);
    if (len) {
        size_t at = (size_t)offset;

        /* A node can carry a logical size with no storage behind it (an
         * ownership add with a bogus size). Handing back untouched bytes with
         * STATUS_SUCCESS would be worse than any error: refuse instead. */
        if (at >= node->capacity || (size_t)len > node->capacity - at || !node->data)
            return FALSE;
        memcpy(buf, node->data + at, len);
    }
    *done = len;
    return TRUE;
}

static BOOL mem_write(cag_provider *provider, uint64_t offset, const void *buf, ULONG len,
                      ULONG *done)
{
    cag_node *node = (cag_node *)provider->ctx;
    size_t end;

    *done = 0;
    if (!node || node->is_dir)
        return FALSE;
    if (len == 0)
        return TRUE;
    if (offset > (uint64_t)SIZE_MAX || (uint64_t)len > (uint64_t)SIZE_MAX - offset)
        return FALSE;
    if (node->data_shared && node->owner) {
        size_t wrote = 0;
        cag_live_ref ref;

        /* Fail closed: an arena that cannot take the bytes refuses the write.
         * A successful-looking write that only reached this process's heap
         * would be exactly the bug this layer exists to remove. */
        if (!cag_live_write(node->owner, node->live_index, node->live_gen, offset, buf,
                            (size_t)len, &wrote, &ref))
            return FALSE;
        node->size = ref.size;
        node->capacity = ref.capacity;
        node->data = (BYTE *)ref.data;
        node->live_gen = ref.gen;
        *done = (ULONG)wrote;
        return TRUE;
    }
    if (!node_materialize(node))
        return FALSE;

    end = (size_t)offset + (size_t)len;
    if (!mem_reserve(node, end))
        return FALSE;

    if ((size_t)offset > node->size)
        memset(node->data + node->size, 0, (size_t)offset - node->size);

    memcpy(node->data + (size_t)offset, buf, len);
    if (end > node->size)
        node->size = end;
    *done = len;
    return TRUE;
}

static BOOL mem_set_size(cag_provider *provider, uint64_t size)
{
    cag_node *node = (cag_node *)provider->ctx;

    if (!node || node->is_dir)
        return FALSE;
    if (size > (uint64_t)SIZE_MAX)
        return FALSE;
    if (node->data_shared && node->owner) {
        cag_live_ref ref;

        if (!cag_live_resize(node->owner, node->live_index, node->live_gen, size, &ref))
            return FALSE;
        node->size = ref.size;
        node->capacity = ref.capacity;
        node->data = (BYTE *)ref.data;
        node->live_gen = ref.gen;
        return TRUE;
    }
    if (!node_materialize(node))
        return FALSE;
    if (size == (uint64_t)node->size)
        return TRUE;
    if (size < (uint64_t)node->size) {
        node->size = (size_t)size;
        return TRUE;
    }
    if (!mem_reserve(node, (size_t)size))
        return FALSE;
    memset(node->data + node->size, 0, (size_t)size - node->size);
    node->size = (size_t)size;
    return TRUE;
}

static const cag_provider_ops g_memory_provider_ops = {
    mem_get_size,
    mem_read,
    mem_write,
    mem_set_size
};

/* ------------------------------------------------------------------ */
/* View provider: bytes live in a caller-owned mapped file view        */
/* ------------------------------------------------------------------ */

/*
 * A node added with cag_vfs_add_file_view() never owns its bytes. `view`
 * points at byte 0 of a contiguous read-only mapping (on x64 the stub maps its
 * whole packed image that way), so a read copies straight out of the view --
 * the file's pages are faulted in by the kernel on demand and the store holds
 * no copy of the entry at all.
 *
 * A write or a size change promotes a private heap copy first (copy on write):
 * the mapping is read-only, and the payload must be allowed to modify a file
 * it opened for writing without the store scribbling into the packed image.
 * After promotion the node is an ordinary memory node for the rest of its life.
 */

static BOOL node_promote_to_memory(cag_node *node);

static uint64_t view_get_size(cag_provider *provider)
{
    cag_node *node = (cag_node *)provider->ctx;

    return node ? (uint64_t)node->size : 0;
}

static BOOL view_read(cag_provider *provider, uint64_t offset, void *buf, ULONG len,
                      ULONG *done)
{
    cag_node *node = (cag_node *)provider->ctx;

    *done = 0;
    if (!node || node->is_dir)
        return FALSE;
    if (!node->view && node->size != 0)
        return FALSE;
    /* Defensive: every view node is bounded by the image size, which the
     * reader has already limited to CAG_CONTAINER_MAX_IMAGE_SIZE, but a caller
     * of the public add call may hand in anything. */
    if (offset > (uint64_t)SIZE_MAX)
        return FALSE;
    if (offset > (uint64_t)node->size)
        return TRUE; /* nothing to read; caller decides EOF */
    if ((uint64_t)len > (uint64_t)node->size - offset)
        len = (ULONG)((uint64_t)node->size - offset);
    if (len)
        memcpy(buf, node->view + (size_t)offset, len);
    *done = len;
    return TRUE;
}

static BOOL view_write(cag_provider *provider, uint64_t offset, const void *buf, ULONG len,
                       ULONG *done)
{
    cag_node *node = (cag_node *)provider->ctx;

    *done = 0;
    if (!node || node->is_dir)
        return FALSE;
    if (!node_promote_to_memory(node))
        return FALSE;
    return mem_write(&node->provider, offset, buf, len, done);
}

static BOOL view_set_size(cag_provider *provider, uint64_t size)
{
    cag_node *node = (cag_node *)provider->ctx;

    if (!node || node->is_dir)
        return FALSE;
    if (size == 0) {
        /* Truncation drops the view without allocating a copy of bytes that
         * are about to disappear. */
        node->view = NULL;
        node->data = NULL;
        node->size = 0;
        node->capacity = 0;
        node->sealed_size = 0;
        node->provider.ops = &g_memory_provider_ops;
        node->provider.ctx = node;
        return TRUE;
    }
    if (!node_promote_to_memory(node))
        return FALSE;
    return mem_set_size(&node->provider, size);
}

static const cag_provider_ops g_view_provider_ops = {
    view_get_size,
    view_read,
    view_write,
    view_set_size
};

/*
 * Replaces a view-backed node with a heap copy of its current bytes. The view
 * itself is only borrowed, so there is nothing to free when it is dropped.
 * Returns FALSE (node unchanged) when the copy cannot be allocated.
 */
static BOOL node_promote_to_memory(cag_node *node)
{
    BYTE *copy;

    if (!node || node->provider.ops != &g_view_provider_ops)
        return TRUE;
    if (!node->view && node->size != 0)
        return FALSE;
    copy = NULL;
    if (node->size) {
        copy = (BYTE *)cag_malloc(node->size);
        if (!copy)
            return FALSE;
        memcpy(copy, node->view, node->size);
    }
    node->data = copy;
    node->capacity = node->size;
    node->view = NULL;
    node->sealed_size = 0;
    node->provider.ops = &g_memory_provider_ops;
    node->provider.ctx = node;
    return TRUE;
}

/*
 * Drops whatever bytes the node holds and leaves it an empty memory node. A
 * view is borrowed, never freed; a memory buffer (plain or sealed) is freed.
 */
static void node_release_bytes(cag_node *node)
{
    if (node->provider.ops == &g_memory_provider_ops)
        free(node->data);
    node->data = NULL;
    node->view = NULL;
    node->size = 0;
    node->capacity = 0;
    node->sealed_size = 0;
    node->provider.ops = &g_memory_provider_ops;
    node->provider.ctx = node;
}


/* ------------------------------------------------------------------ */
/* Node tree                                                           */
/* ------------------------------------------------------------------ */

void cag_vfs_lock(cag_vfs *vfs)
{
    EnterCriticalSection(&vfs->lock);
}

void cag_vfs_unlock(cag_vfs *vfs)
{
    LeaveCriticalSection(&vfs->lock);
}

static cag_node *find_child_n(cag_node *dir, const wchar_t *name, size_t namelen)
{
    cag_node *child;

    for (child = dir->first_child; child; child = child->next_sibling) {
        if (!child->deleted && cag_wcs_ieq_n(child->name, name, namelen))
            return child;
    }
    return NULL;
}

static cag_node *node_alloc(cag_vfs *vfs, const wchar_t *name, size_t namelen, BOOL is_dir,
                            DWORD attrs)
{
    cag_node *node;
    wchar_t *copy;

    node = (cag_node *)cag_calloc(1, sizeof(*node));
    if (!node)
        return NULL;

    copy = (wchar_t *)cag_malloc((namelen + 1) * sizeof(wchar_t));
    if (!copy) {
        free(node);
        return NULL;
    }
    memcpy(copy, name, namelen * sizeof(wchar_t));
    copy[namelen] = L'\0';

    node->name = copy;
    node->owner = vfs;
    node->is_dir = is_dir;
    node->attrs = attrs;
    if (is_dir)
        node->attrs |= FILE_ATTRIBUTE_DIRECTORY;
    else if (node->attrs == 0)
        node->attrs = FILE_ATTRIBUTE_NORMAL;
    node->refs = 1;
    node->file_id = vfs->next_file_id++;
    node->provider.ops = &g_memory_provider_ops;
    node->provider.ctx = node;
    touch_all_times(node);
    return node;
}

static void node_link(cag_node *parent, cag_node *child)
{
    child->parent = parent;
    child->next_sibling = parent->first_child;
    parent->first_child = child;
}

static void node_detach(cag_node *node)
{
    cag_node *parent = node->parent;
    cag_node **slot;

    if (!parent)
        return;
    slot = &parent->first_child;
    while (*slot) {
        if (*slot == node) {
            *slot = node->next_sibling;
            break;
        }
        slot = &(*slot)->next_sibling;
    }
    node->parent = NULL;
    node->next_sibling = NULL;
}

static void node_free(cag_node *node)
{
    if (!node)
        return;
    free(node->name);
    /* A shared node's bytes belong to the environment's section: the process
     * that created the entry frees the block, never the heap. A view-backed
     * node borrows the packed image's mapping, so node_release_bytes frees
     * heap bytes only and leaves both of those alone. */
    if (!node->data_shared)
        node_release_bytes(node);
    free(node);
}

void cag_store_node_ref(cag_node *node)
{
    if (node)
        node->refs++;
}

void cag_store_node_unref_locked(cag_vfs *vfs, cag_node *node)
{
    (void)vfs;
    if (!node)
        return;
    if (--node->refs <= 0)
        node_free(node);
}

/*
 * Walk every component but the leaf. When create_missing is FALSE a missing
 * component yields STATUS_OBJECT_PATH_NOT_FOUND; when TRUE the missing
 * directories are materialized (mkdir -p behaviour used by the public add
 * helpers).
 */
static cag_node *walk_to_parent_locked(cag_vfs *vfs, const wchar_t *canonical,
                                       const wchar_t **leaf_out, size_t *leaf_len_out,
                                       BOOL create_missing, NTSTATUS *status)
{
    wchar_t drive;
    cag_node *cur;
    const wchar_t *base;
    const wchar_t *leaf;
    const wchar_t *p;

    if (status)
        *status = STATUS_SUCCESS;
    *leaf_out = NULL;
    *leaf_len_out = 0;

    if (!canonical || canonical[1] != L':') {
        if (status)
            *status = STATUS_OBJECT_NAME_INVALID;
        return NULL;
    }

    drive = cag_wcs_upper(canonical[0]);
    if (drive < L'A' || drive > L'Z') {
        if (status)
            *status = STATUS_OBJECT_NAME_INVALID;
        return NULL;
    }
    cur = vfs->roots[drive - L'A'];
    if (!cur) {
        if (status)
            *status = STATUS_OBJECT_PATH_NOT_FOUND;
        return NULL;
    }

    base = canonical + 2;
    while (*base == L'\\')
        base++;
    if (*base == L'\0')
        return cur;

    leaf = base;
    for (p = base; *p; p++) {
        if (*p == L'\\')
            leaf = p + 1;
    }
    *leaf_out = leaf;
    *leaf_len_out = wcslen(leaf);

    p = base;
    while (p < leaf) {
        const wchar_t *start = p;
        size_t clen;
        cag_node *child;

        while (*p && *p != L'\\')
            p++;
        clen = (size_t)(p - start);
        if (clen == 0)
            break;

        child = find_child_n(cur, start, clen);
        if (!child) {
            if (!create_missing) {
                if (status)
                    *status = STATUS_OBJECT_PATH_NOT_FOUND;
                return NULL;
            }
            child = node_alloc(vfs, start, clen, TRUE, FILE_ATTRIBUTE_DIRECTORY);
            if (!child) {
                if (status)
                    *status = STATUS_INSUFFICIENT_RESOURCES;
                return NULL;
            }
            node_link(cur, child);
        } else if (!child->is_dir) {
            if (status)
                *status = STATUS_OBJECT_PATH_NOT_FOUND;
            return NULL;
        }
        cur = child;
        while (*p == L'\\')
            p++;
    }
    return cur;
}

cag_node *cag_store_lookup_locked(cag_vfs *vfs, const wchar_t *canonical)
{
    const wchar_t *leaf;
    size_t leaf_len;
    NTSTATUS status;
    cag_node *dir;

    dir = walk_to_parent_locked(vfs, canonical, &leaf, &leaf_len, FALSE, &status);
    if (!dir)
        return NULL;
    if (!leaf)
        return dir;
    return find_child_n(dir, leaf, leaf_len);
}

cag_node *cag_store_create_locked(cag_vfs *vfs, const wchar_t *canonical, BOOL is_dir,
                                  DWORD attrs, NTSTATUS *status)
{
    const wchar_t *leaf;
    size_t leaf_len;
    cag_node *dir;
    cag_node *node;

    dir = walk_to_parent_locked(vfs, canonical, &leaf, &leaf_len, FALSE, status);
    if (!dir)
        return NULL;
    if (!leaf) {
        if (status)
            *status = STATUS_OBJECT_NAME_COLLISION;
        return NULL;
    }
    if (find_child_n(dir, leaf, leaf_len)) {
        if (status)
            *status = STATUS_OBJECT_NAME_COLLISION;
        return NULL;
    }

    if (is_dir)
        attrs = FILE_ATTRIBUTE_DIRECTORY;
    else if (attrs == 0)
        attrs = FILE_ATTRIBUTE_NORMAL;

    node = node_alloc(vfs, leaf, leaf_len, is_dir, attrs);
    if (!node) {
        if (status)
            *status = STATUS_INSUFFICIENT_RESOURCES;
        return NULL;
    }
    node_link(dir, node);
    if (status)
        *status = STATUS_SUCCESS;
    return node;
}

/*
 * For a name that is not in the store, report whether the parent directory
 * exists. NT distinguishes STATUS_OBJECT_NAME_NOT_FOUND (leaf missing) from
 * STATUS_OBJECT_PATH_NOT_FOUND (an intermediate directory missing), and Win32
 * surfaces that as ERROR_FILE_NOT_FOUND vs ERROR_PATH_NOT_FOUND.
 */
NTSTATUS cag_store_missing_status_locked(cag_vfs *vfs, const wchar_t *canonical)
{
    wchar_t *parent;
    wchar_t *slash;
    cag_node *dir;
    NTSTATUS status;

    if (!vfs || !canonical)
        return STATUS_OBJECT_NAME_NOT_FOUND;

    parent = (wchar_t *)cag_malloc((wcslen(canonical) + 1) * sizeof(wchar_t));
    if (!parent)
        return STATUS_INSUFFICIENT_RESOURCES; /* never report "missing" for OOM */
    wcscpy(parent, canonical);

    slash = wcsrchr(parent, L'\\');
    if (!slash) {
        free(parent);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (slash == parent + 2)
        parent[3] = L'\0'; /* "Z:" + "\" -> volume root */
    else
        *slash = L'\0';

    dir = cag_store_lookup_locked(vfs, parent);
    free(parent);
    status = (dir && dir->is_dir) ? STATUS_OBJECT_NAME_NOT_FOUND
                                  : STATUS_OBJECT_PATH_NOT_FOUND;
    return status;
}

BOOL cag_store_unlink_locked(cag_vfs *vfs, cag_node *node)
{
    cag_node *child;

    if (!node)
        return FALSE;
    if (node->deleted)
        return TRUE;
    if (!node->parent)
        return FALSE; /* volume root is permanent */

    if (node->is_dir) {
        for (child = node->first_child; child; child = child->next_sibling) {
            if (!child->deleted)
                return FALSE;
        }
    }

    node_detach(node);
    node->deleted = TRUE;
    cag_store_node_unref_locked(vfs, node);
    return TRUE;
}

/* ------------------------------------------------------------------ */
/* Write redirection: copy on write from the real file                 */
/* ------------------------------------------------------------------ */

/*
 * The two callbacks below (vfs->real_query / vfs->real_load) are installed by
 * the hook layer and go through the untampered ntdll trampolines, so they read
 * the real disk without re-entering the store. They run with the store lock
 * held, exactly like the overlay enumerator.
 *
 * Nothing here ever writes the disk. A redirected open either produces a store
 * node or fails; falling back to the real filesystem after a failed copy would
 * hand a write handle to the payload and break the guarantee.
 */

static void node_apply_real_times(cag_node *node, const cag_real_stat *st)
{
    node->creation_time = st->creation_time;
    node->access_time = st->access_time;
    node->write_time = st->write_time;
    node->change_time = st->change_time;
}

cag_result cag_vfs_enable_write_virtualization(cag_vfs *vfs, BOOL enable)
{
    if (!vfs)
        return CAG_ERR_INVALID_ARG;
    cag_vfs_lock(vfs);
    vfs->write_virtual = enable ? TRUE : FALSE;
    cag_vfs_unlock(vfs);
    return CAG_OK;
}

BOOL cag_vfs_write_virtualization_enabled(cag_vfs *vfs)
{
    return vfs ? vfs->write_virtual : FALSE;
}

/*
 * Walks the parent components of `canonical`, creating a store directory node
 * for every component that exists as a real directory but is not in the store
 * yet. A component that is neither virtual nor real is STATUS_OBJECT_PATH_NOT_FOUND,
 * which is what Windows reports for a create below a directory that is not
 * there. Creating those nodes is what turns a real parent into a merged overlay
 * directory, so a name created inside it later shows up in its enumeration.
 */
BOOL cag_store_prepare_parent_locked(cag_vfs *vfs, const wchar_t *canonical,
                                     NTSTATUS *status)
{
    wchar_t drive;
    cag_node *cur;
    const wchar_t *base;
    const wchar_t *leaf;
    const wchar_t *p;
    wchar_t *prefix;
    size_t prefix_len;

    if (status)
        *status = STATUS_SUCCESS;
    if (!vfs || !canonical || canonical[1] != L':') {
        if (status)
            *status = STATUS_OBJECT_NAME_INVALID;
        return FALSE;
    }

    drive = cag_wcs_upper(canonical[0]);
    if (drive < L'A' || drive > L'Z') {
        if (status)
            *status = STATUS_OBJECT_NAME_INVALID;
        return FALSE;
    }
    cur = vfs->roots[drive - L'A'];
    if (!cur) {
        if (status)
            *status = STATUS_OBJECT_PATH_NOT_FOUND;
        return FALSE;
    }

    base = canonical + 2;
    while (*base == L'\\')
        base++;
    if (!*base)
        return TRUE; /* the volume root is its own parent */

    leaf = base;
    for (p = base; *p; p++) {
        if (*p == L'\\' && p[1])
            leaf = p + 1;
    }
    if (!leaf || !*leaf)
        return TRUE;

    prefix = (wchar_t *)cag_malloc((wcslen(canonical) + 1) * sizeof(wchar_t));
    if (!prefix) {
        if (status)
            *status = STATUS_INSUFFICIENT_RESOURCES;
        return FALSE;
    }
    prefix_len = (size_t)(base - canonical);
    memcpy(prefix, canonical, prefix_len * sizeof(wchar_t));
    prefix[prefix_len] = L'\0';

    p = base;
    while (p < leaf) {
        const wchar_t *start = p;
        size_t clen;
        cag_node *child;

        while (*p && *p != L'\\')
            p++;
        clen = (size_t)(p - start);
        if (clen == 0)
            break;

        if (prefix_len > 3)
            prefix[prefix_len++] = L'\\';
        memcpy(prefix + prefix_len, start, clen * sizeof(wchar_t));
        prefix_len += clen;
        prefix[prefix_len] = L'\0';

        child = find_child_n(cur, start, clen);
        if (!child) {
            cag_real_stat st;

            /* A live-only directory (one another process created through this
             * layer) is a directory of the merged tree, so a name below it can
             * be prepared exactly like a real one. */
            if (vfs->live && cag_store_live_has(vfs, prefix)) {
                child = cag_store_mirror_live_locked(vfs, prefix, NULL);
                if (child && child->is_dir) {
                    cur = child;
                    while (*p == L'\\')
                        p++;
                    continue;
                }
                child = NULL;
            }

            memset(&st, 0, sizeof(st));
            if (!vfs->real_query ||
                !vfs->real_query(vfs->real_user, prefix, &st) || !st.exists || !st.is_dir) {
                free(prefix);
                if (status)
                    *status = STATUS_OBJECT_PATH_NOT_FOUND;
                return FALSE;
            }
            child = node_alloc(vfs, start, clen, TRUE, st.attrs);
            if (!child) {
                free(prefix);
                if (status)
                    *status = STATUS_INSUFFICIENT_RESOURCES;
                return FALSE;
            }
            node_apply_real_times(child, &st);
            child->real_backed = TRUE;
            node_link(cur, child);
        } else if (!child->is_dir) {
            free(prefix);
            if (status)
                *status = STATUS_OBJECT_PATH_NOT_FOUND;
            return FALSE;
        }
        cur = child;

        while (*p == L'\\')
            p++;
    }

    free(prefix);
    return TRUE;
}

cag_node *cag_store_mirror_real_locked(cag_vfs *vfs, const wchar_t *canonical,
                                       BOOL *existed, NTSTATUS *status)
{
    cag_node *node;
    cag_node *dir;
    cag_real_stat st;
    const wchar_t *leaf = NULL;
    size_t leaf_len = 0;
    NTSTATUS local = STATUS_SUCCESS;

    if (existed)
        *existed = FALSE;
    if (status)
        *status = STATUS_SUCCESS;
    if (!vfs || !canonical)
        return NULL;

    node = cag_store_lookup_locked(vfs, canonical);
    if (node) {
        if (existed)
            *existed = TRUE;
        return node;
    }
    if (!vfs->write_virtual || !vfs->real_query || cag_path_is_root(canonical))
        return NULL;

    memset(&st, 0, sizeof(st));
    if (!vfs->real_query(vfs->real_user, canonical, &st) || !st.exists)
        return NULL; /* nothing on disk: the caller decides about a create */

    if (!cag_store_prepare_parent_locked(vfs, canonical, &local)) {
        if (status)
            *status = local;
        return NULL;
    }
    dir = walk_to_parent_locked(vfs, canonical, &leaf, &leaf_len, FALSE, &local);
    if (!dir || !leaf) {
        if (status)
            *status = CAG_NT_SUCCESS(local) ? STATUS_OBJECT_PATH_NOT_FOUND : local;
        return NULL;
    }

    node = node_alloc(vfs, leaf, leaf_len, st.is_dir, st.attrs);
    if (!node) {
        if (status)
            *status = STATUS_INSUFFICIENT_RESOURCES;
        return NULL;
    }
    node_apply_real_times(node, &st);

    if (!st.is_dir) {
        BYTE *data = NULL;
        size_t size = 0;
        cag_real_stat loaded;

        memset(&loaded, 0, sizeof(loaded));
        if (!vfs->real_load ||
            !vfs->real_load(vfs->real_user, canonical, &data, &size, &loaded)) {
            /* Never fall back to the disk: the caller asked for a write. */
            node_free(node);
            if (status)
                *status = STATUS_IO_DEVICE_ERROR;
            return NULL;
        }
        node->data = data;
        node->size = size;
        node->capacity = size;
        node->sealed_size = 0;
        if (loaded.exists) {
            node->attrs = loaded.attrs ? loaded.attrs : node->attrs;
            node_apply_real_times(node, &loaded);
        }
    }

    node->real_backed = TRUE;
    node_link(dir, node);
    if (existed)
        *existed = TRUE;
    return node;
}

/* ------------------------------------------------------------------ */
/* The live writable layer's bridge into the node tree                 */
/* ------------------------------------------------------------------ */

BOOL cag_store_live_active(cag_vfs *vfs)
{
    return vfs && vfs->live != NULL;
}

void cag_store_live_sync_locked(cag_vfs *vfs, cag_node *node)
{
    cag_live_ref ref;

    if (!vfs || !node || !node->data_shared)
        return;
    if (!cag_live_anchor(vfs, node->live_index, node->live_gen, &ref))
        return; /* deleted from the layer: the node keeps its last view */
    node->data = (BYTE *)ref.data;
    node->capacity = ref.capacity;
    node->size = ref.size;
    node->live_gen = ref.gen;
}

cag_result cag_store_live_attach_locked(cag_vfs *vfs, cag_node *node)
{
    wchar_t *path;
    cag_live_ref ref;
    cag_result rc;

    if (!vfs || !vfs->live || !node || node->data_shared)
        return CAG_OK;

    path = cag_node_path(node);
    if (!path)
        return CAG_ERR_OUT_OF_MEMORY;
    /* Containment: a name the canonicaliser could not have produced is never
     * registered. Nothing outside the entry table can be addressed at all, so
     * this is the whole of the layer's namespace rule. */
    if (!cag_live_name_ok(path)) {
        free(path);
        return CAG_ERR_INVALID_ARG;
    }
    rc = cag_live_put(vfs, path, node->is_dir ? NULL : node->data,
                      node->is_dir ? 0 : node->size, node->is_dir, &ref);
    free(path);
    if (rc != CAG_OK)
        return rc; /* at the cap: the caller fails the open, never the disk */

    if (!node->is_dir)
        free(node->data); /* the arena owns the bytes from here on */
    node->data = node->is_dir ? NULL : (BYTE *)ref.data;
    node->capacity = ref.capacity;
    node->size = ref.size;
    node->sealed_size = 0; /* a compressed entry stops being one: the bytes in
                            * the arena are the file, not a zlib stream */
    node->live_index = ref.index;
    node->live_gen = ref.gen;
    node->data_shared = TRUE;
    return CAG_OK;
}

void cag_store_live_detach_locked(cag_vfs *vfs, cag_node *node)
{
    wchar_t *path;

    if (!vfs || !vfs->live || !node || !node->data_shared)
        return;
    path = cag_node_path(node);
    if (path) {
        (void)cag_live_remove(vfs, path);
        free(path);
    }
    node->data_shared = FALSE;
    node->data = NULL;
    node->capacity = 0;
    node->live_index = 0;
    node->live_gen = 0;
}

BOOL cag_store_live_has(cag_vfs *vfs, const wchar_t *canonical)
{
    cag_live_ref ref;

    return cag_live_lookup(vfs, canonical, &ref);
}

cag_node *cag_store_mirror_live_locked(cag_vfs *vfs, const wchar_t *canonical,
                                       NTSTATUS *status)
{
    cag_live_ref ref;
    const wchar_t *leaf = NULL;
    size_t leaf_len = 0;
    cag_node *dir;
    cag_node *node;
    NTSTATUS local = STATUS_SUCCESS;
    BOOL is_dir;

    if (status)
        *status = STATUS_SUCCESS;
    if (!vfs || !vfs->live || !canonical)
        return NULL;
    if (!cag_live_lookup(vfs, canonical, &ref))
        return NULL;

    node = cag_store_lookup_locked(vfs, canonical);
    if (node)
        return node;

    if (!cag_store_prepare_parent_locked(vfs, canonical, &local)) {
        if (status)
            *status = local;
        return NULL;
    }
    dir = walk_to_parent_locked(vfs, canonical, &leaf, &leaf_len, FALSE, &local);
    if (!dir || !leaf) {
        if (status)
            *status = CAG_NT_SUCCESS(local) ? STATUS_OBJECT_PATH_NOT_FOUND : local;
        return NULL;
    }

    is_dir = (ref.attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    node = node_alloc(vfs, leaf, leaf_len, is_dir, ref.attrs);
    if (!node) {
        if (status)
            *status = STATUS_INSUFFICIENT_RESOURCES;
        return NULL;
    }
    node->data = is_dir ? NULL : (BYTE *)ref.data;
    node->capacity = ref.capacity;
    node->size = ref.size;
    node->live_index = ref.index;
    node->live_gen = ref.gen;
    node->data_shared = TRUE;
    node_link(dir, node);
    return node;
}

typedef struct live_enum_ctx {
    const wchar_t *dir;
    const wchar_t *pattern;
    cag_dir_entry *list;
    ULONG count;
    ULONG cap;
    BOOL failed;
} live_enum_ctx;

static BOOL live_enum_one(void *user, const wchar_t *canonical, const cag_live_ref *ref)
{
    live_enum_ctx *ctx = (live_enum_ctx *)user;
    wchar_t *parent;
    const wchar_t *leaf;
    cag_dir_entry *slot;
    cag_dir_entry *grown;
    ULONG new_cap;

    if (ctx->failed)
        return FALSE;
    parent = cag_path_parent(canonical);
    if (!parent)
        return TRUE;
    if (!cag_wcs_ieq(parent, ctx->dir)) {
        free(parent);
        return TRUE;
    }
    free(parent);

    leaf = cag_path_leaf(canonical);
    if (!leaf || !leaf[0])
        return TRUE;
    if (ctx->pattern && !cag_wildcard_match(ctx->pattern, leaf))
        return TRUE;

    if (ctx->count == ctx->cap) {
        new_cap = ctx->cap ? ctx->cap * 2 : 16;
        grown = (cag_dir_entry *)cag_realloc(ctx->list, new_cap * sizeof(*grown));
        if (!grown) {
            ctx->failed = TRUE;
            return FALSE;
        }
        ctx->list = grown;
        ctx->cap = new_cap;
    }
    slot = &ctx->list[ctx->count];
    memset(slot, 0, sizeof(*slot));
    slot->name = (wchar_t *)cag_malloc((wcslen(leaf) + 1) * sizeof(wchar_t));
    if (!slot->name) {
        ctx->failed = TRUE;
        return FALSE;
    }
    wcscpy(slot->name, leaf);
    slot->attrs = ref->attrs;
    slot->size = ref->size;
    slot->is_dir = (ref->attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    ctx->count++;
    return TRUE;
}

BOOL cag_store_live_enum(cag_vfs *vfs, const wchar_t *dir_canonical, const wchar_t *pattern,
                         cag_dir_entry **entries, ULONG *count)
{
    live_enum_ctx ctx;

    if (entries)
        *entries = NULL;
    if (count)
        *count = 0;
    if (!vfs || !vfs->live || !dir_canonical || !entries || !count)
        return FALSE;

    memset(&ctx, 0, sizeof(ctx));
    ctx.dir = dir_canonical;
    ctx.pattern = pattern && pattern[0] ? pattern : L"*";
    cag_live_enumerate(vfs, live_enum_one, &ctx);
    if (ctx.failed) {
        ULONG i;

        for (i = 0; i < ctx.count; i++)
            free(ctx.list[i].name);
        free(ctx.list);
        return FALSE;
    }
    *entries = ctx.list;
    *count = ctx.count;
    return TRUE;
}

BOOL cag_store_live_dir_is_empty(cag_vfs *vfs, const wchar_t *canonical)
{
    cag_dir_entry *entries = NULL;
    ULONG count = 0;
    ULONG i;

    if (!cag_store_live_enum(vfs, canonical, L"*", &entries, &count))
        return TRUE;
    for (i = 0; i < count; i++)
        free(entries[i].name);
    free(entries);
    return count == 0;
}

NTSTATUS cag_store_missing_status_any_locked(cag_vfs *vfs, const wchar_t *canonical)
{
    NTSTATUS status = cag_store_missing_status_locked(vfs, canonical);

    if (status == STATUS_OBJECT_PATH_NOT_FOUND && vfs && vfs->real_query) {
        wchar_t *parent = cag_path_parent(canonical);

        if (parent) {
            cag_real_stat st;

            memset(&st, 0, sizeof(st));
            if (vfs->real_query(vfs->real_user, parent, &st) && st.exists && st.is_dir)
                status = STATUS_OBJECT_NAME_NOT_FOUND;
            free(parent);
        }
    }
    return status;
}

BOOL cag_store_dir_is_empty_locked(cag_vfs *vfs, cag_node *node)
{
    cag_node *child;
    wchar_t *path;
    cag_dir_entry *entries = NULL;
    ULONG count = 0;
    BOOL empty = TRUE;
    ULONG i;

    if (!vfs || !node || !node->is_dir)
        return TRUE;

    for (child = node->first_child; child; child = child->next_sibling) {
        if (!child->deleted)
            return FALSE;
    }
    if (vfs->live) {
        path = cag_node_path(node);
        if (path) {
            if (!cag_store_live_dir_is_empty(vfs, path)) {
                free(path);
                return FALSE;
            }
            free(path);
        }
    }
    if (!vfs->write_virtual || !vfs->overlay_enum)
        return TRUE;

    path = cag_node_path(node);
    if (!path)
        return TRUE;
    if (!cag_path_is_overlay(vfs, path)) {
        free(path);
        return TRUE;
    }

    /* Names hidden by a tombstone are already gone from the payload's view, so
     * they do not make the directory non-empty. */
    if (vfs->overlay_enum(vfs->overlay_enum_user, path, L"*", &entries, &count)) {
        for (i = 0; i < count; i++) {
            if (!cag_vfs_child_is_deleted(vfs, path, entries[i].name)) {
                empty = FALSE;
                break;
            }
        }
    }
    for (i = 0; i < count; i++)
        free(entries[i].name);
    free(entries);
    free(path);
    return empty;
}

NTSTATUS cag_store_delete_locked(cag_vfs *vfs, cag_node *node, BOOL require_empty)
{
    wchar_t *path = NULL;
    BOOL hide_real = FALSE;
    BOOL was_real;
    BOOL was_shared;

    if (!vfs || !node)
        return STATUS_INVALID_HANDLE;
    if (node->deleted)
        return STATUS_SUCCESS;
    if (require_empty && node->is_dir && !cag_store_dir_is_empty_locked(vfs, node))
        return STATUS_DIRECTORY_NOT_EMPTY;

    /* Read everything off the node before unlinking it: the tree reference is
     * dropped there and a node nobody else holds is freed. */
    was_real = node->real_backed;
    was_shared = node->data_shared;
    if (vfs->write_virtual) {
        path = cag_node_path(node);
        /* Without the path the real entry cannot be hidden, so a delete would
         * report success while the payload keeps seeing the file on disk.
         * Fail before the unlink instead of leaving that half-state behind. */
        if (!path)
            return STATUS_INSUFFICIENT_RESOURCES;
    }

    if (!cag_store_unlink_locked(vfs, node)) {
        free(path);
        return STATUS_DIRECTORY_NOT_EMPTY;
    }

    if (path) {
        /* The delete is the environment's: the entry leaves the shared layer,
         * so the name stops existing for every participant, and the tombstone
         * below keeps the same name on the real disk out of the payload's
         * view. */
        if (was_shared)
            (void)cag_live_remove(vfs, path);
        if (was_real) {
            hide_real = TRUE;
        } else if (vfs->real_query) {
            cag_real_stat st;

            memset(&st, 0, sizeof(st));
            hide_real = vfs->real_query(vfs->real_user, path, &st) && st.exists;
        }
        /* The real entry is still on disk; the payload must not fall through
         * to it after the delete. Same tombstone machinery as --vdelete. */
        if (hide_real) {
            NTSTATUS hide = STATUS_SUCCESS;

            if (cag_vfs_hide_canonical(vfs, path) != CAG_OK)
                hide = STATUS_IO_DEVICE_ERROR;
            if (!CAG_NT_SUCCESS(hide)) {
                free(path);
                return hide;
            }
        }
        free(path);
    }
    return STATUS_SUCCESS;
}

/* TRUE when `path` lies strictly below the directory `ancestor`. */
static BOOL path_below(const wchar_t *path, const wchar_t *ancestor)
{
    size_t n = wcslen(ancestor);
    size_t i;

    if (wcslen(path) <= n)
        return FALSE;
    for (i = 0; i < n; i++) {
        if (cag_wcs_upper(path[i]) != cag_wcs_upper(ancestor[i]))
            return FALSE;
    }
    return path[n] == L'\\';
}

NTSTATUS cag_store_rename_locked(cag_vfs *vfs, cag_node *node, const wchar_t *target,
                                 BOOL replace)
{
    wchar_t *old_path;
    wchar_t *new_name;
    const wchar_t *leaf = NULL;
    size_t leaf_len = 0;
    cag_node *dir;
    cag_node *existing;
    NTSTATUS status = STATUS_SUCCESS;

    if (!vfs || !node || !target || !target[0])
        return STATUS_INVALID_PARAMETER;
    if (node->deleted)
        return STATUS_DELETE_PENDING;
    if (!node->parent)
        return STATUS_INVALID_PARAMETER; /* the volume root cannot be renamed */
    if (cag_path_is_root(target))
        return STATUS_OBJECT_NAME_INVALID;

    old_path = cag_node_path(node);
    if (!old_path)
        return STATUS_INSUFFICIENT_RESOURCES;
    if (cag_wcs_ieq(old_path, target)) {
        free(old_path);
        return STATUS_SUCCESS;
    }
    if (node->is_dir && path_below(target, old_path)) {
        free(old_path);
        return STATUS_INVALID_PARAMETER;
    }

    if (!cag_store_prepare_parent_locked(vfs, target, &status)) {
        free(old_path);
        return status;
    }
    dir = walk_to_parent_locked(vfs, target, &leaf, &leaf_len, FALSE, &status);
    if (!dir || !leaf) {
        free(old_path);
        return CAG_NT_SUCCESS(status) ? STATUS_OBJECT_PATH_NOT_FOUND : status;
    }

    existing = find_child_n(dir, leaf, leaf_len);
    if (existing && existing != node) {
        if (!replace) {
            free(old_path);
            return STATUS_OBJECT_NAME_COLLISION;
        }
        status = cag_store_delete_locked(vfs, existing, TRUE);
        if (!CAG_NT_SUCCESS(status)) {
            free(old_path);
            return status;
        }
    }

    new_name = (wchar_t *)cag_malloc((leaf_len + 1) * sizeof(wchar_t));
    if (!new_name) {
        free(old_path);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    memcpy(new_name, leaf, leaf_len * sizeof(wchar_t));
    new_name[leaf_len] = L'\0';

    node_detach(node);
    free(node->name);
    node->name = new_name;
    node_link(dir, node);
    cag_vfs_now(&node->change_time);

    /* The bytes did not move, only the name: the shared entry follows. */
    if (vfs->live && node->data_shared) {
        (void)cag_live_rename(vfs, old_path, target);
    } else if (vfs->live) {
        /* A container/process node now owns both names; a live entry for
         * either would shadow it in another process's view. */
        (void)cag_live_remove(vfs, old_path);
        (void)cag_live_remove(vfs, target);
    }

    if (vfs->write_virtual) {
        cag_real_stat st;

        /* The old name still exists on disk: hide it, or the payload would see
         * the "moved" file again as soon as it looks the old path up. */
        memset(&st, 0, sizeof(st));
        if ((node->real_backed ||
             (vfs->real_query && vfs->real_query(vfs->real_user, old_path, &st) && st.exists)))
            (void)cag_vfs_hide_canonical(vfs, old_path);
        /* A tombstone on the destination must not swallow the new name. */
        (void)cag_vfs_clear_deleted_canonical(vfs, target);
    }

    free(old_path);
    return STATUS_SUCCESS;
}

wchar_t *cag_node_path(cag_node *node)
{
    cag_node **chain;
    size_t depth = 0;
    size_t i;
    size_t total = 1;
    wchar_t *buf;
    size_t olen = 0;

    if (!node)
        return NULL;

    for (cag_node *n = node; n; n = n->parent)
        depth++;
    chain = (cag_node **)cag_malloc(depth * sizeof(cag_node *));
    if (!chain)
        return NULL;

    i = 0;
    for (cag_node *n = node; n; n = n->parent)
        chain[i++] = n;

    for (i = 0; i < depth; i++)
        total += wcslen(chain[i]->name) + 1;

    buf = (wchar_t *)cag_malloc(total * sizeof(wchar_t));
    if (!buf) {
        free(chain);
        return NULL;
    }

    wcscpy(buf, chain[depth - 1]->name);
    olen = wcslen(buf);
    if (depth == 1) {
        buf[olen++] = L'\\';
    } else {
        for (i = depth - 1; i > 0; i--) {
            buf[olen++] = L'\\';
            wcscpy(buf + olen, chain[i - 1]->name);
            olen += wcslen(chain[i - 1]->name);
        }
    }
    buf[olen] = L'\0';
    free(chain);
    return buf;
}

static void free_tree(cag_node *node)
{
    cag_node *child;

    if (!node)
        return;
    child = node->first_child;
    while (child) {
        cag_node *next = child->next_sibling;
        free_tree(child);
        child = next;
    }
    node_free(node);
}

/* ------------------------------------------------------------------ */
/* Public store API                                                    */
/* ------------------------------------------------------------------ */

cag_result cag_vfs_add_root_ex(cag_vfs *vfs, const wchar_t *root, uint32_t flags)
{
    wchar_t drive;
    cag_node *node;

    if (!vfs || !root || !root[0])
        return CAG_ERR_INVALID_ARG;
    if (!((root[0] >= L'A' && root[0] <= L'Z') || (root[0] >= L'a' && root[0] <= L'z')))
        return CAG_ERR_INVALID_ARG;
    if (root[1] != L'\0' && root[1] != L':')
        return CAG_ERR_INVALID_ARG;
    if (flags & ~(uint32_t)CAG_VFS_ROOT_OVERLAY)
        return CAG_ERR_INVALID_ARG;

    drive = cag_wcs_upper(root[0]);

    cag_vfs_lock(vfs);
    if (vfs->roots[drive - L'A']) {
        /* Overlay is sticky: a root that was claimed as an overlay stays one. */
        vfs->root_flags[drive - L'A'] |= flags;
        cag_vfs_unlock(vfs);
        return CAG_OK;
    }
    {
        wchar_t name[3];
        name[0] = drive;
        name[1] = L':';
        name[2] = L'\0';
        node = node_alloc(vfs, name, 2, TRUE, FILE_ATTRIBUTE_DIRECTORY);
        if (!node) {
            cag_vfs_unlock(vfs);
            return CAG_ERR_OUT_OF_MEMORY;
        }
        vfs->roots[drive - L'A'] = node;
        vfs->root_flags[drive - L'A'] = flags;
    }
    cag_vfs_unlock(vfs);
    return CAG_OK;
}

cag_result cag_vfs_add_root(cag_vfs *vfs, const wchar_t *root)
{
    return cag_vfs_add_root_ex(vfs, root, CAG_VFS_ROOT_VIRTUAL_ONLY);
}

cag_vfs *cag_vfs_create(void)
{
    cag_vfs *vfs = (cag_vfs *)cag_calloc(1, sizeof(*vfs));

    if (!vfs)
        return NULL;

    InitializeCriticalSection(&vfs->lock);
    vfs->next_file_id = 1;
    vfs->serial = 0xCA6F0001u;
    wcscpy(vfs->label, L"CAG");

    /* Z: is not a mounted drive on the target machines, so the whole
     * namespace is safe to claim by default. cag_vfs_add_root() registers
     * additional letters. */
    if (cag_vfs_add_root(vfs, L"Z:") != CAG_OK) {
        DeleteCriticalSection(&vfs->lock);
        free(vfs);
        return NULL;
    }
    return vfs;
}

void cag_vfs_destroy(cag_vfs *vfs)
{
    int i;

    if (!vfs)
        return;

    cag_handles_close_all(vfs);

    for (i = 0; i < 26; i++) {
        if (vfs->roots[i]) {
            free_tree(vfs->roots[i]);
            vfs->roots[i] = NULL;
        }
    }
    cag_delete_free_all(vfs);
    /* The nodes are gone, so nothing points into the shared arena any more:
     * detach last. The section itself lives while any other participant holds
     * it and is destroyed by the kernel when the last one closes. */
    cag_live_close(vfs);
    DeleteCriticalSection(&vfs->lock);
    free(vfs);
}

/*
 * Installs `data` (size bytes, or a zlib stream of size bytes when
 * sealed_size != 0) at `path`, creating the tree on the way. Ownership of
 * `data` passes to the store only on success.
 */
static cag_result store_attach(cag_vfs *vfs, const wchar_t *path, void *data, size_t size,
                              size_t sealed_size, DWORD attrs)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    const wchar_t *leaf;
    size_t leaf_len;
    NTSTATUS status;
    cag_node *dir;
    cag_node *node;
    cag_result result = CAG_OK;

    if (!vfs || !path)
        return CAG_ERR_INVALID_ARG;

    kind = cag_path_canonicalize(vfs, path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return CAG_ERR_INVALID_ARG;
    }

    cag_vfs_lock(vfs);
    dir = walk_to_parent_locked(vfs, canon, &leaf, &leaf_len, TRUE, &status);
    if (!dir) {
        cag_vfs_unlock(vfs);
        free(canon);
        return CAG_ERR_IO;
    }
    if (!leaf) {
        cag_vfs_unlock(vfs);
        free(canon);
        return CAG_ERR_ALREADY_EXISTS;
    }

    node = find_child_n(dir, leaf, leaf_len);
    if (node) {
        if (node->is_dir) {
            cag_vfs_unlock(vfs);
            free(canon);
            return CAG_ERR_ALREADY_EXISTS;
        }
        /* Whatever the node held before must go: a shared block leaves the
         * arena (detach clears the pointer, so nothing is freed twice), a view
         * is dropped, and heap bytes are freed. The new bytes are owned by the
         * node as before. */
        cag_store_live_detach_locked(vfs, node);
        node_release_bytes(node);
        node->data = (BYTE *)data;
        node->size = size;
        node->capacity = sealed_size ? sealed_size : size;
        node->sealed_size = sealed_size;
        node->attrs = attrs ? (attrs & ~FILE_ATTRIBUTE_DIRECTORY) : FILE_ATTRIBUTE_NORMAL;
        cag_store_touch_write(node);
    } else {
        node = node_alloc(vfs, leaf, leaf_len, FALSE,
                          attrs ? attrs : FILE_ATTRIBUTE_NORMAL);
        if (!node) {
            cag_vfs_unlock(vfs);
            free(canon);
            return CAG_ERR_OUT_OF_MEMORY;
        }
        node_link(dir, node);
        node->data = (BYTE *)data;
        node->size = size;
        node->capacity = sealed_size ? sealed_size : size;
        node->sealed_size = sealed_size;
    }

    cag_vfs_unlock(vfs);
    free(canon);
    return result;
}

cag_result cag_vfs_add_file_owned(cag_vfs *vfs, const wchar_t *path, void *data, size_t size,
                                  DWORD attrs)
{
    return store_attach(vfs, path, data, size, 0, attrs);
}

cag_result cag_vfs_add_file_sealed(cag_vfs *vfs, const wchar_t *path, const void *blob,
                                   size_t blob_size, size_t size, DWORD attrs)
{
    void *copy;
    cag_result result;

    if (!vfs || !path || !path[0])
        return CAG_ERR_INVALID_ARG;
    if (!blob || blob_size < 6 || size == 0)
        return CAG_ERR_INVALID_ARG;

    copy = cag_malloc(blob_size);
    if (!copy)
        return CAG_ERR_OUT_OF_MEMORY;
    memcpy(copy, blob, blob_size);

    result = store_attach(vfs, path, copy, size, blob_size, attrs);
    if (result != CAG_OK)
        free(copy);
    return result;
}

cag_result cag_vfs_add_file(cag_vfs *vfs, const wchar_t *path, const void *data, size_t size,
                            DWORD attrs)
{
    void *copy = NULL;
    cag_result result;

    if (size) {
        if (!data)
            return CAG_ERR_INVALID_ARG;
        copy = cag_malloc(size);
        if (!copy)
            return CAG_ERR_OUT_OF_MEMORY;
        memcpy(copy, data, size);
    }

    result = cag_vfs_add_file_owned(vfs, path, copy, size, attrs);
    if (result != CAG_OK)
        free(copy);
    return result;
}

/*
 * Registers a file whose bytes stay in a caller-owned mapping. See the public
 * comment in include/cagent/vfs.h: nothing is copied, the node reads straight
 * from `view`, and a write promotes a private heap copy first.
 */
cag_result cag_vfs_add_file_view(cag_vfs *vfs, const wchar_t *path, const void *view,
                                 size_t size, DWORD attrs)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    const wchar_t *leaf;
    size_t leaf_len;
    NTSTATUS status;
    cag_node *dir;
    cag_node *node;

    if (!vfs || !path || (size && !view))
        return CAG_ERR_INVALID_ARG;

    kind = cag_path_canonicalize(vfs, path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return CAG_ERR_INVALID_ARG;
    }

    cag_vfs_lock(vfs);
    dir = walk_to_parent_locked(vfs, canon, &leaf, &leaf_len, TRUE, &status);
    if (!dir) {
        cag_vfs_unlock(vfs);
        free(canon);
        return CAG_ERR_IO;
    }
    if (!leaf) {
        cag_vfs_unlock(vfs);
        free(canon);
        return CAG_ERR_ALREADY_EXISTS;
    }

    node = find_child_n(dir, leaf, leaf_len);
    if (node) {
        if (node->is_dir) {
            cag_vfs_unlock(vfs);
            free(canon);
            return CAG_ERR_ALREADY_EXISTS;
        }
        node_release_bytes(node);
    } else {
        node = node_alloc(vfs, leaf, leaf_len, FALSE,
                          attrs ? attrs : FILE_ATTRIBUTE_NORMAL);
        if (!node) {
            cag_vfs_unlock(vfs);
            free(canon);
            return CAG_ERR_OUT_OF_MEMORY;
        }
        node_link(dir, node);
    }

    node->attrs = attrs ? (attrs & ~FILE_ATTRIBUTE_DIRECTORY) : FILE_ATTRIBUTE_NORMAL;
    node->view = (const BYTE *)view;
    node->size = size;
    node->capacity = 0;
    node->sealed_size = 0;
    node->provider.ops = &g_view_provider_ops;
    node->provider.ctx = node;
    cag_store_touch_write(node);

    cag_vfs_unlock(vfs);
    free(canon);
    return CAG_OK;
}

cag_result cag_vfs_add_directory(cag_vfs *vfs, const wchar_t *path, DWORD attrs)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    const wchar_t *leaf;
    size_t leaf_len;
    NTSTATUS status;
    cag_node *dir;
    cag_node *node;

    if (!vfs || !path)
        return CAG_ERR_INVALID_ARG;

    kind = cag_path_canonicalize(vfs, path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return CAG_ERR_INVALID_ARG;
    }

    cag_vfs_lock(vfs);
    dir = walk_to_parent_locked(vfs, canon, &leaf, &leaf_len, TRUE, &status);
    if (!dir) {
        cag_vfs_unlock(vfs);
        free(canon);
        return CAG_ERR_IO;
    }
    if (!leaf) {
        cag_vfs_unlock(vfs);
        free(canon);
        return CAG_OK; /* the volume root already is a directory */
    }

    node = find_child_n(dir, leaf, leaf_len);
    if (node) {
        if (!node->is_dir) {
            cag_vfs_unlock(vfs);
            free(canon);
            return CAG_ERR_ALREADY_EXISTS;
        }
        node->attrs = FILE_ATTRIBUTE_DIRECTORY | (attrs & ~FILE_ATTRIBUTE_DIRECTORY);
        cag_vfs_unlock(vfs);
        free(canon);
        return CAG_OK;
    }

    node = node_alloc(vfs, leaf, leaf_len, TRUE, FILE_ATTRIBUTE_DIRECTORY);
    if (!node) {
        cag_vfs_unlock(vfs);
        free(canon);
        return CAG_ERR_OUT_OF_MEMORY;
    }
    node_link(dir, node);

    cag_vfs_unlock(vfs);
    free(canon);
    return CAG_OK;
}

cag_result cag_vfs_remove(cag_vfs *vfs, const wchar_t *path)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    cag_node *node;
    cag_result result;

    if (!vfs || !path)
        return CAG_ERR_INVALID_ARG;

    kind = cag_path_canonicalize(vfs, path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return CAG_ERR_NOT_FOUND;
    }

    cag_vfs_lock(vfs);
    node = cag_store_lookup_locked(vfs, canon);
    if (!node)
        result = CAG_ERR_NOT_FOUND;
    else if (!cag_store_unlink_locked(vfs, node))
        result = CAG_ERR_IO;
    else
        result = CAG_OK;
    cag_vfs_unlock(vfs);
    if (result == CAG_OK && vfs->live)
        (void)cag_live_remove(vfs, canon);

    free(canon);
    return result;
}

BOOL cag_vfs_path_is_virtual(cag_vfs *vfs, const wchar_t *path)
{
    wchar_t *canon = NULL;
    cag_path_kind kind = cag_path_canonicalize(vfs, path, &canon);

    free(canon);
    return kind == CAG_PATH_VIRTUAL;
}

BOOL cag_vfs_lookup_file(cag_vfs *vfs, const wchar_t *path, const void **data, size_t *size)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    cag_node *node;
    BOOL found;

    if (data)
        *data = NULL;
    if (size)
        *size = 0;
    if (!vfs || !path)
        return FALSE;

    kind = cag_path_canonicalize(vfs, path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return FALSE;
    }
    if (cag_vfs_deleted_status_canonical(vfs, canon) != STATUS_SUCCESS) {
        free(canon);
        return FALSE;
    }

    cag_vfs_lock(vfs);
    node = cag_store_lookup_locked(vfs, canon);
    if (!node && vfs->live)
        node = cag_store_mirror_live_locked(vfs, canon, NULL);
    found = FALSE;
    if (node && !node->is_dir) {
        /* A shared node's bytes belong to the arena; pick up the size another
         * participant may have changed before reporting it. A view-backed node
         * borrows the packed image's mapping, so report that pointer, not the
         * (empty) owned buffer. */
        if (node->data_shared)
            cag_store_live_sync_locked(vfs, node);
        if (node_materialize(node)) {
            if (data)
                *data = node->view ? (const void *)node->view : (const void *)node->data;
            if (size)
                *size = node->size;
            found = TRUE;
        }
    }
    cag_vfs_unlock(vfs);
    free(canon);
    return found;
}

/*
 * Provider read for consumers that must not assume node->data (the spawn
 * snapshot). A memory node reads its bytes, a sealed node inflates once into
 * memory first, and a view node copies straight out of the mapping.
 */
BOOL cag_node_read_bytes(cag_node *node, uint64_t offset, void *buf, size_t len)
{
    ULONG done = 0;

    if (!node || node->is_dir || !buf)
        return FALSE;
    if (len > 0xFFFFFFFFu)
        return FALSE;
    if (!node->provider.ops->read(&node->provider, offset, buf, (ULONG)len, &done))
        return FALSE;
    return done == (ULONG)len;
}

BOOL cag_vfs_lookup_dir(cag_vfs *vfs, const wchar_t *path)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    cag_node *node;
    BOOL found;

    if (!vfs || !path)
        return FALSE;

    kind = cag_path_canonicalize(vfs, path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return FALSE;
    }
    if (cag_vfs_deleted_status_canonical(vfs, canon) != STATUS_SUCCESS) {
        free(canon);
        return FALSE;
    }

    cag_vfs_lock(vfs);
    node = cag_store_lookup_locked(vfs, canon);
    if (!node && vfs->live)
        node = cag_store_mirror_live_locked(vfs, canon, NULL);
    found = node && node->is_dir;
    cag_vfs_unlock(vfs);
    free(canon);
    return found;
}

typedef struct enum_item {
    wchar_t *name;
    DWORD attrs;
    size_t size;
    BOOL is_dir;
} enum_item;

cag_result cag_vfs_enumerate_dir(cag_vfs *vfs, const wchar_t *dir_path,
                                 cag_vfs_enum_cb cb, void *user)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    cag_node *node;
    cag_node *child;
    enum_item *items = NULL;
    size_t count = 0;
    size_t i;
    cag_result result = CAG_OK;
    BOOL overlay;

    if (!vfs || !dir_path || !cb)
        return CAG_ERR_INVALID_ARG;

    kind = cag_path_canonicalize(vfs, dir_path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return CAG_ERR_NOT_FOUND;
    }

    cag_vfs_lock(vfs);
    node = cag_store_lookup_locked(vfs, canon);
    if (!node || !node->is_dir) {
        cag_vfs_unlock(vfs);
        free(canon);
        return CAG_ERR_NOT_FOUND;
    }

    for (child = node->first_child; child; child = child->next_sibling)
        if (!child->deleted && !cag_vfs_child_is_deleted(vfs, canon, child->name) &&
            !cag_dialog_hides_name(vfs, canon, child->name))
            count++;

    if (count) {
        items = (enum_item *)cag_calloc(count, sizeof(*items));
        if (!items) {
            cag_vfs_unlock(vfs);
            free(canon);
            return CAG_ERR_OUT_OF_MEMORY;
        }
    }

    i = 0;
    for (child = node->first_child; child; child = child->next_sibling) {
        if (child->deleted || cag_vfs_child_is_deleted(vfs, canon, child->name))
            continue;
        if (cag_dialog_hides_name(vfs, canon, child->name))
            continue;
        items[i].name = (wchar_t *)cag_malloc((wcslen(child->name) + 1) * sizeof(wchar_t));
        if (!items[i].name) {
            result = CAG_ERR_OUT_OF_MEMORY;
            break;
        }
        wcscpy(items[i].name, child->name);
        items[i].attrs = child->attrs;
        items[i].size = child->size;
        items[i].is_dir = child->is_dir;
        i++;
    }
    overlay = cag_path_is_overlay(vfs, canon) && vfs->overlay_enum != NULL;
    cag_vfs_unlock(vfs);

    /* Live layer: names another participant created or changed, after the
     * store's own children (which win) and before the real listing. */
    if (result == CAG_OK && vfs->live) {
        cag_dir_entry *shared = NULL;
        ULONG shared_count = 0;

        if (cag_store_live_enum(vfs, canon, L"*", &shared, &shared_count) && shared_count) {
            enum_item *grown = (enum_item *)cag_realloc(items, (count + shared_count) * sizeof(*items));
            ULONG s;

            if (!grown) {
                result = CAG_ERR_OUT_OF_MEMORY;
            } else {
                items = grown;
                for (s = 0; s < shared_count; s++) {
                    size_t k;
                    BOOL shadowed = FALSE;

                    if (cag_vfs_child_is_deleted(vfs, canon, shared[s].name))
                        continue;
                    if (cag_dialog_hides_name(vfs, canon, shared[s].name))
                        continue;
                    for (k = 0; k < count; k++) {
                        if (cag_wcs_ieq(items[k].name, shared[s].name)) {
                            shadowed = TRUE;
                            break;
                        }
                    }
                    if (shadowed)
                        continue;
                    items[count].name = shared[s].name;
                    shared[s].name = NULL;
                    items[count].attrs = shared[s].attrs;
                    items[count].size = (size_t)shared[s].size;
                    items[count].is_dir = shared[s].is_dir;
                    count++;
                }
            }
        }
        for (i = 0; i < shared_count; i++)
            free(shared[i].name);
        free(shared);
    }

    /* Overlay: append the real directory listing, keeping virtual names. */
    if (result == CAG_OK && overlay) {
        cag_dir_entry *real = NULL;
        ULONG real_count = 0;

        if (vfs->overlay_enum(vfs->overlay_enum_user, canon, L"*", &real, &real_count) &&
            real_count) {
            enum_item *grown = (enum_item *)cag_realloc(items, (count + real_count) * sizeof(*items));
            ULONG r;

            if (!grown) {
                result = CAG_ERR_OUT_OF_MEMORY;
            } else {
                items = grown;
                for (r = 0; r < real_count; r++) {
                    size_t k;
                    BOOL shadowed = FALSE;

                    if (cag_vfs_child_is_deleted(vfs, canon, real[r].name))
                        continue;   /* hidden by a --vdelete entry */
                    for (k = 0; k < count; k++) {
                        if (cag_wcs_ieq(items[k].name, real[r].name)) {
                            shadowed = TRUE;
                            break;
                        }
                    }
                    if (shadowed)
                        continue;
                    items[count].name = real[r].name;
                    real[r].name = NULL;
                    items[count].attrs = real[r].attrs;
                    items[count].size = (size_t)real[r].size;
                    items[count].is_dir = real[r].is_dir;
                    count++;
                }
            }
        }
        for (i = 0; i < real_count; i++)
            free(real[i].name);
        free(real);
    }
    free(canon);

    if (result == CAG_OK) {
        for (i = 0; i < count; i++)
            cb(user, items[i].name, items[i].attrs, items[i].size, items[i].is_dir);
    }

    for (i = 0; i < count; i++)
        free(items[i].name);
    free(items);
    return result;
}
