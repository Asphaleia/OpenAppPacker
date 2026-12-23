/*
 * Virtual delete: paths that must not exist for the payload.
 *
 * A packed application may be shipped with a list of files and directories
 * that are hidden from it even though they exist on the machine (the GUI's
 * "Virtually Deleted" property). The list comes from the container's
 * CAG_CONTAINER_KIND_DELETE_FILE entries and is applied here, before the
 * payload starts, through cag_vfs_add_deleted_path().
 *
 * Matching rules:
 *
 *   - Paths are canonicalized by vfs_path.c and compared case-insensitively,
 *     so every spelling the store accepts ("\\??\\C:\\x", "c:/X", "C:\\x\\",
 *     "." / ".." folding) matches the same entry.
 *   - An entry covers the path itself and its whole subtree: hiding a
 *     directory hides everything inside it.
 *   - A path the container itself carries -- an embedded file, or a directory
 *     created on the way to one -- wins over an entry naming exactly that
 *     path: the embedded copy is a replacement, not a deletion. A path below
 *     a deleted directory stays hidden, because a directory that does not
 *     exist cannot contain anything.
 *   - The status an open must fail with is the one Windows would report:
 *     STATUS_OBJECT_NAME_NOT_FOUND when the entry names the path, and
 *     STATUS_OBJECT_PATH_NOT_FOUND when an ancestor is the deleted one.
 *
 * The list is append-only and is filled before the detours go in; the store
 * lock protects it against a late cag_vfs_add_deleted_path() while the hooks
 * are live.
 *
 * With write redirection on the list also receives
 * the names the payload deletes while it runs: cag_vfs_hide_canonical() is the
 * already-canonical form, so a redirected delete hides the real file through
 * exactly the same tombstones a pack-time --vdelete entry uses.
 */

#include <stdlib.h>
#include "cagent/cag_alloc.h"
#include <string.h>
#include <wchar.h>

#include "vfs_internal.h"

struct cag_vdelete {
    wchar_t *canonical;
};

/*
 * 0 = no match, 1 = the entry is exactly this path, 2 = the entry is a strict
 * ancestor (its subtree covers the path).
 */
static int entry_match(const wchar_t *entry, const wchar_t *canonical)
{
    size_t i;

    for (i = 0; entry[i]; i++) {
        if (canonical[i] == L'\0')
            return 0;
        if (cag_wcs_upper(entry[i]) != cag_wcs_upper(canonical[i]))
            return 0;
    }
    if (canonical[i] == L'\0')
        return 1;
    if (canonical[i] == L'\\')
        return 2;
    /* A canonical volume root ("C:\") is the parent of every path on it. */
    if (i == 3 && entry[1] == L':' && entry[2] == L'\\')
        return 2;
    return 0;
}

NTSTATUS cag_vfs_deleted_status_canonical(cag_vfs *vfs, const wchar_t *canonical)
{
    size_t i;
    BOOL exact = FALSE;
    BOOL ancestor = FALSE;

    if (!vfs || !canonical || !canonical[0] || !vfs->delete_count)
        return STATUS_SUCCESS;
    if (canonical[1] != L':')
        return STATUS_SUCCESS;

    cag_vfs_lock(vfs);
    for (i = 0; i < vfs->delete_count; i++) {
        switch (entry_match(vfs->deletes[i].canonical, canonical)) {
        case 1:
            exact = TRUE;
            break;
        case 2:
            ancestor = TRUE;
            break;
        default:
            break;
        }
    }

    if (ancestor) {
        /* An intermediate component is the deleted one: the path cannot be
         * resolved, no matter what the leaf is. */
        cag_vfs_unlock(vfs);
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    if (exact) {
        /* Precedence: a copy the container carries replaces the deletion. */
        cag_node *node = cag_store_lookup_locked(vfs, canonical);

        cag_vfs_unlock(vfs);
        return node ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
    }
    cag_vfs_unlock(vfs);
    return STATUS_SUCCESS;
}

NTSTATUS cag_vfs_deleted_status(cag_vfs *vfs, const wchar_t *path)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    NTSTATUS status;

    if (!vfs || !path || !path[0] || !vfs->delete_count)
        return STATUS_SUCCESS;

    kind = cag_path_canonicalize(vfs, path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return STATUS_SUCCESS;
    }
    status = cag_vfs_deleted_status_canonical(vfs, canon);
    free(canon);
    return status;
}

BOOL cag_vfs_clear_deleted(cag_vfs *vfs, const wchar_t *path)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    BOOL cleared;

    if (!vfs || !path || !path[0])
        return FALSE;
    kind = cag_path_canonicalize(vfs, path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return FALSE;
    }
    cleared = cag_vfs_clear_deleted_canonical(vfs, canon);
    free(canon);
    return cleared;
}

/* Appends one already-canonicalized path; duplicates are ignored. Lock held. */
static cag_result delete_append_locked(cag_vfs *vfs, const wchar_t *canonical)
{
    size_t i;
    wchar_t *copy;
    cag_vdelete *grown;
    size_t cap;

    for (i = 0; i < vfs->delete_count; i++) {
        if (cag_wcs_ieq(vfs->deletes[i].canonical, canonical))
            return CAG_OK;
    }

    if (vfs->delete_count == vfs->delete_cap) {
        cap = vfs->delete_cap ? vfs->delete_cap * 2 : 8;
        grown = (cag_vdelete *)cag_realloc(vfs->deletes, cap * sizeof(*grown));
        if (!grown)
            return CAG_ERR_OUT_OF_MEMORY;
        vfs->deletes = grown;
        vfs->delete_cap = cap;
    }

    copy = (wchar_t *)cag_malloc((wcslen(canonical) + 1) * sizeof(wchar_t));
    if (!copy)
        return CAG_ERR_OUT_OF_MEMORY;
    wcscpy(copy, canonical);

    vfs->deletes[vfs->delete_count].canonical = copy;
    vfs->delete_count++;
    return CAG_OK;
}

static cag_result delete_add_one(cag_vfs *vfs, const wchar_t *path)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    cag_result rc;

    kind = cag_path_canonicalize(vfs, path, &canon);
    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return CAG_ERR_INVALID_ARG;
    }
    rc = cag_vfs_hide_canonical(vfs, canon);
    free(canon);
    return rc;
}

/*
 * The run-time form used by write redirection (a delete the payload performs):
 * the path is already canonical, and the parent anchor matters for exactly the
 * same reason as at pack time -- a real directory handle would otherwise be
 * enumerated by the kernel and the hidden name would come straight back.
 */
cag_result cag_vfs_hide_canonical(cag_vfs *vfs, const wchar_t *canonical)
{
    cag_result rc;
    wchar_t *parent;

    if (!vfs || !canonical || !canonical[0] || canonical[1] != L':')
        return CAG_ERR_INVALID_ARG;
    if (cag_path_is_root(canonical)) {
        /* Hiding a whole drive would hide the payload itself; refusing is
         * safer than obeying a path that is almost certainly a mistake. */
        return CAG_ERR_INVALID_ARG;
    }

    /* Everything that can fail is done before the tombstone is recorded: a
     * tombstone without its parent anchor hides the name from opens but not
     * from an enumeration of the real directory, which is a half-applied
     * delete the caller could never repair. */
    parent = cag_path_parent(canonical);
    if (!parent)
        return CAG_ERR_OUT_OF_MEMORY;
    if (!cag_path_is_root(parent)) {
        rc = cag_vfs_add_directory(vfs, parent, FILE_ATTRIBUTE_DIRECTORY);
        if (rc != CAG_OK) {
            free(parent);
            return rc;
        }
    }
    free(parent);

    cag_vfs_lock(vfs);
    rc = delete_append_locked(vfs, canonical);
    cag_vfs_unlock(vfs);
    return rc;
}

BOOL cag_vfs_clear_deleted_canonical(cag_vfs *vfs, const wchar_t *canonical)
{
    size_t i;
    BOOL removed = FALSE;

    if (!vfs || !canonical || !canonical[0] || !vfs->delete_count)
        return FALSE;

    cag_vfs_lock(vfs);
    for (i = 0; i < vfs->delete_count;) {
        if (cag_wcs_ieq(vfs->deletes[i].canonical, canonical)) {
            free(vfs->deletes[i].canonical);
            memmove(&vfs->deletes[i], &vfs->deletes[i + 1],
                    (vfs->delete_count - i - 1) * sizeof(*vfs->deletes));
            vfs->delete_count--;
            removed = TRUE;
            continue;
        }
        i++;
    }
    cag_vfs_unlock(vfs);
    return removed;
}

cag_result cag_vfs_add_deleted_path(cag_vfs *vfs, const wchar_t *path, const wchar_t *real_path)
{
    cag_result rc;

    if (!vfs || !path || !path[0])
        return CAG_ERR_INVALID_ARG;

    rc = delete_add_one(vfs, path);
    if (rc != CAG_OK)
        return rc;
    if (real_path && real_path[0]) {
        rc = delete_add_one(vfs, real_path);
        if (rc != CAG_OK)
            return rc;
    }
    return CAG_OK;
}

BOOL cag_vfs_child_is_deleted(cag_vfs *vfs, const wchar_t *dir_canonical, const wchar_t *name)
{
    size_t dl;
    size_t nl;
    size_t pos;
    wchar_t *path;
    NTSTATUS status;

    if (!vfs || !dir_canonical || !name || !name[0] || !vfs->delete_count)
        return FALSE;

    dl = wcslen(dir_canonical);
    nl = wcslen(name);
    path = (wchar_t *)cag_malloc((dl + nl + 2) * sizeof(wchar_t));
    if (!path)
        return FALSE;

    memcpy(path, dir_canonical, dl * sizeof(wchar_t));
    pos = dl;
    if (pos && path[pos - 1] != L'\\')
        path[pos++] = L'\\';
    memcpy(path + pos, name, (nl + 1) * sizeof(wchar_t));

    status = cag_vfs_deleted_status_canonical(vfs, path);
    free(path);
    return status != STATUS_SUCCESS;
}

void cag_delete_free_all(cag_vfs *vfs)
{
    size_t i;

    if (!vfs)
        return;
    for (i = 0; i < vfs->delete_count; i++)
        free(vfs->deletes[i].canonical);
    free(vfs->deletes);
    vfs->deletes = NULL;
    vfs->delete_count = 0;
    vfs->delete_cap = 0;
}

size_t cag_vfs_deleted_count(cag_vfs *vfs)
{
    return vfs ? vfs->delete_count : 0;
}

const wchar_t *cag_vfs_deleted_at(cag_vfs *vfs, size_t index, wchar_t *out, size_t out_cch)
{
    const wchar_t *canonical;
    size_t len;

    if (!vfs || !out || out_cch == 0 || index >= vfs->delete_count)
        return NULL;
    canonical = vfs->deletes[index].canonical;
    if (!canonical)
        return NULL;
    len = wcslen(canonical);
    if (len + 1 > out_cch)
        return NULL;
    memcpy(out, canonical, (len + 1) * sizeof(wchar_t));
    return out;
}
