/*
 * Open-file objects and the token table.
 *
 * A virtual open is represented by a real kernel event handle (the "token")
 * returned to the caller as a real handle. The kernel therefore tracks
 * handle inheritance, duplication and waitability for us; our table maps the
 * token value to the internal cag_vfile. Any handle that is not in the table
 * is somebody else's and every detour forwards it untouched.
 */

#include <stdlib.h>
#include "cagent/cag_alloc.h"
#include <string.h>
#include <wchar.h>

#include "vfs_internal.h"

static ULONG bucket_for(HANDLE token)
{
    ULONG_PTR value = (ULONG_PTR)token;

    return (ULONG)((value >> 4) & (CAG_HANDLE_BUCKETS - 1));
}

cag_vfile *cag_handle_lookup_locked(cag_vfs *vfs, HANDLE token)
{
    cag_vfile *vf;
    ULONG bucket;

    if (!vfs || !token || token == INVALID_HANDLE_VALUE)
        return NULL;

    bucket = bucket_for(token);
    for (vf = vfs->handle_table[bucket]; vf; vf = vf->next) {
        if (vf->token == token && !vf->closed)
            return vf;
    }
    return NULL;
}

cag_vfile *cag_handle_create_locked(cag_vfs *vfs, cag_node *node, ACCESS_MASK access,
                                    ULONG share, HANDLE token)
{
    cag_vfile *vf;
    ULONG bucket;

    if (!vfs || !node || !token)
        return NULL;

    vf = (cag_vfile *)cag_calloc(1, sizeof(*vf));
    if (!vf)
        return NULL;

    vf->token = token;
    vf->node = node;
    vf->access = access;
    vf->share = share;
    vf->refs = 1;
    vf->position.QuadPart = 0;

    cag_store_node_ref(node);

    bucket = bucket_for(token);
    vf->next = vfs->handle_table[bucket];
    vfs->handle_table[bucket] = vf;
    vfs->handle_count++;
    return vf;
}

void cag_handle_remove_locked(cag_vfs *vfs, cag_vfile *vf)
{
    cag_vfile **slot;
    ULONG bucket;

    if (!vfs || !vf)
        return;
    bucket = bucket_for(vf->token);
    slot = &vfs->handle_table[bucket];
    while (*slot) {
        if (*slot == vf) {
            *slot = vf->next;
            vf->next = NULL;
            if (!vf->closed)
                vf->closed = TRUE;
            if (vfs->handle_count)
                vfs->handle_count--;
            return;
        }
        slot = &(*slot)->next;
    }
}

void cag_vfile_clear_scan(cag_vfile *vf)
{
    ULONG i;

    if (!vf)
        return;
    for (i = 0; i < vf->entry_count; i++)
        free(vf->entries[i].name);
    free(vf->entries);
    vf->entries = NULL;
    vf->entry_count = 0;
    vf->entry_index = 0;
    vf->scan_active = FALSE;
    free(vf->pattern);
    vf->pattern = NULL;
}

void cag_handle_free_locked(cag_vfs *vfs, cag_vfile *vf)
{
    if (!vf)
        return;
    cag_vfile_clear_scan(vf);
    if (vf->node) {
        cag_store_node_unref_locked(vfs, vf->node);
        vf->node = NULL;
    }
    free(vf);
}

void cag_handles_close_all(cag_vfs *vfs)
{
    int i;

    if (!vfs)
        return;

    for (;;) {
        cag_vfile *vf = NULL;
        HANDLE token = NULL;

        cag_vfs_lock(vfs);
        for (i = 0; i < CAG_HANDLE_BUCKETS; i++) {
            if (vfs->handle_table[i]) {
                vf = vfs->handle_table[i];
                break;
            }
        }
        if (vf) {
            cag_handle_remove_locked(vfs, vf);
            if (vf->delete_on_close && vf->node && !vf->node->deleted)
                (void)cag_store_delete_locked(vfs, vf->node, TRUE);
            token = vf->token;
            cag_handle_free_locked(vfs, vf);
        }
        cag_vfs_unlock(vfs);

        if (!vf)
            break;
        if (token)
            CloseHandle(token);
    }
}

BOOL cag_access_allows_read(ACCESS_MASK access)
{
    return (access & (FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_EXECUTE |
                      MAXIMUM_ALLOWED)) != 0;
}

BOOL cag_access_allows_write(ACCESS_MASK access)
{
    return (access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL |
                      MAXIMUM_ALLOWED)) != 0;
}
