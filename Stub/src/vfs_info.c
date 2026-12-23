/*
 * NT information-class serialization for virtual handles and paths.
 *
 * All functions here run with the store lock held (the caller takes it), so
 * they may read node fields and mutate the store directly. They never call a
 * hooked API.
 */

#include <stdlib.h>
#include "cagent/cag_alloc.h"
#include <string.h>
#include <wchar.h>

#include "vfs_internal.h"

static LARGE_INTEGER li_from_ft(FILETIME ft)
{
    LARGE_INTEGER li;

    li.HighPart = (LONG)ft.dwHighDateTime;
    li.LowPart = ft.dwLowDateTime;
    return li;
}

static BOOL ft_is_special(LARGE_INTEGER value)
{
    return value.QuadPart == 0 || value.QuadPart == -1;
}

static void fill_basic(cag_node *node, cag_file_basic_information *bi)
{
    memset(bi, 0, sizeof(*bi));
    bi->CreationTime = li_from_ft(node->creation_time);
    bi->LastAccessTime = li_from_ft(node->access_time);
    bi->LastWriteTime = li_from_ft(node->write_time);
    bi->ChangeTime = li_from_ft(node->change_time);
    bi->FileAttributes = node->attrs;
}

static void fill_network(cag_node *node, cag_file_network_open_information *ni)
{
    memset(ni, 0, sizeof(*ni));
    ni->CreationTime = li_from_ft(node->creation_time);
    ni->LastAccessTime = li_from_ft(node->access_time);
    ni->LastWriteTime = li_from_ft(node->write_time);
    ni->ChangeTime = li_from_ft(node->change_time);
    ni->AllocationSize.QuadPart = (LONGLONG)cag_node_allocation_size(node);
    ni->EndOfFile.QuadPart = (LONGLONG)cag_node_size(node);
    ni->FileAttributes = node->attrs;
}

/*
 * FILE_ID_INFORMATION (FileIdInformation, class 59) is what
 * GetFileInformationByHandleEx(FileIdInfo) asks for. It carries the 64-bit
 * volume serial plus a 128-bit file id. The store has one stable 64-bit id per
 * node, so the low half of the identifier is that id and the high half stays
 * zero: every open of the same node reports the same identity, and different
 * nodes never collide. The volume serial repeats the 32-bit serial in both
 * halves, the way an NTFS volume id carries its 32-bit serial in the low half.
 */
typedef struct cag_file_id_128 {
    BYTE Identifier[16];
} cag_file_id_128;

typedef struct cag_file_id_information {
    ULONGLONG VolumeSerialNumber;
    cag_file_id_128 FileId;
} cag_file_id_information; /* 24 bytes */

#ifndef CAG_FileIdInformation
#define CAG_FileIdInformation 59
#endif

NTSTATUS cag_info_query_basic(cag_vfs *vfs, cag_node *node, BOOL network, PVOID buf,
                              ULONG len)
{
    (void)vfs;

    if (!node || !buf)
        return STATUS_INVALID_PARAMETER;

    if (network) {
        if (len < sizeof(cag_file_network_open_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        fill_network(node, (cag_file_network_open_information *)buf);
    } else {
        if (len < sizeof(cag_file_basic_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        fill_basic(node, (cag_file_basic_information *)buf);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS query_name(PVOID buf, ULONG len, const wchar_t *path, BOOL nt_prefix,
                           ULONG *written)
{
    size_t path_chars = wcslen(path);
    size_t prefix_chars = nt_prefix ? 4 : 0;
    size_t bytes = (path_chars + prefix_chars) * sizeof(wchar_t);
    cag_file_name_information *ni = (cag_file_name_information *)buf;

    if (bytes > 0xFFFFFFFFu)
        return STATUS_INVALID_PARAMETER;
    if (len < (ULONG)offsetof(cag_file_name_information, FileName) + (ULONG)bytes)
        return STATUS_INFO_LENGTH_MISMATCH;

    ni->FileNameLength = (ULONG)bytes;
    if (nt_prefix)
        memcpy(ni->FileName, L"\\??\\", prefix_chars * sizeof(wchar_t));
    memcpy((BYTE *)ni->FileName + prefix_chars * sizeof(wchar_t), path,
           path_chars * sizeof(wchar_t));
    *written = (ULONG)offsetof(cag_file_name_information, FileName) + (ULONG)bytes;
    return STATUS_SUCCESS;
}

NTSTATUS cag_info_query_file(cag_vfs *vfs, cag_vfile *vf, PVOID buf, ULONG len,
                             ULONG info_class, ULONG *written)
{
    cag_node *node;
    wchar_t *path;

    if (written)
        *written = 0;
    if (!vf || !vf->node)
        return STATUS_INVALID_HANDLE;
    node = vf->node;

    switch (info_class) {
    case CAG_FileBasicInformation:
        if (len < sizeof(cag_file_basic_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        fill_basic(node, (cag_file_basic_information *)buf);
        if (written)
            *written = sizeof(cag_file_basic_information);
        return STATUS_SUCCESS;

    case CAG_FileStandardInformation: {
        cag_file_standard_information *si;

        if (len < sizeof(cag_file_standard_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        si = (cag_file_standard_information *)buf;
        memset(si, 0, sizeof(*si));
        si->AllocationSize.QuadPart = (LONGLONG)cag_node_allocation_size(node);
        si->EndOfFile.QuadPart = (LONGLONG)cag_node_size(node);
        si->NumberOfLinks = 1;
        si->DeletePending = (BOOLEAN)(vf->delete_on_close || node->deleted);
        si->Directory = (BOOLEAN)node->is_dir;
        if (written)
            *written = sizeof(cag_file_standard_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileInternalInformation: {
        cag_file_internal_information *ii;

        if (len < sizeof(cag_file_internal_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        ii = (cag_file_internal_information *)buf;
        ii->IndexNumber.QuadPart = (LONGLONG)node->file_id;
        if (written)
            *written = sizeof(cag_file_internal_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileIdInformation: {
        cag_file_id_information *fi;

        if (len < sizeof(cag_file_id_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        fi = (cag_file_id_information *)buf;
        memset(fi, 0, sizeof(*fi));
        fi->VolumeSerialNumber = vfs ? (((ULONGLONG)vfs->serial << 32) | vfs->serial) : 0;
        memcpy(fi->FileId.Identifier, &node->file_id, sizeof(node->file_id));
        if (written)
            *written = sizeof(*fi);
        return STATUS_SUCCESS;
    }

    case CAG_FileAccessInformation: {
        cag_file_access_information *ai;

        if (len < sizeof(cag_file_access_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        ai = (cag_file_access_information *)buf;
        ai->AccessFlags = vf->access;
        if (written)
            *written = sizeof(cag_file_access_information);
        return STATUS_SUCCESS;
    }

    case CAG_FilePositionInformation: {
        cag_file_position_information *pi;

        if (len < sizeof(cag_file_position_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        pi = (cag_file_position_information *)buf;
        pi->CurrentByteOffset = vf->position;
        if (written)
            *written = sizeof(cag_file_position_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileModeInformation: {
        cag_file_mode_information *mi;

        if (len < sizeof(cag_file_mode_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        mi = (cag_file_mode_information *)buf;
        mi->Mode = 0;
        if (written)
            *written = sizeof(cag_file_mode_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileAlignmentInformation: {
        cag_file_alignment_information *ai;

        if (len < sizeof(cag_file_alignment_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        ai = (cag_file_alignment_information *)buf;
        ai->AlignmentRequirement = 0;
        if (written)
            *written = sizeof(cag_file_alignment_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileNetworkOpenInformation:
        if (len < sizeof(cag_file_network_open_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        fill_network(node, (cag_file_network_open_information *)buf);
        if (written)
            *written = sizeof(cag_file_network_open_information);
        return STATUS_SUCCESS;

    case CAG_FileAttributeTagInformation: {
        cag_file_attribute_tag_information *ti;

        if (len < sizeof(cag_file_attribute_tag_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        ti = (cag_file_attribute_tag_information *)buf;
        ti->FileAttributes = node->attrs;
        ti->ReparseTag = 0;
        if (written)
            *written = sizeof(cag_file_attribute_tag_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileEaInformation: {
        cag_file_ea_information *ei;

        if (len < sizeof(cag_file_ea_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        ei = (cag_file_ea_information *)buf;
        ei->EaSize = 0;
        if (written)
            *written = sizeof(cag_file_ea_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileNamesInformation: {
        /* FILE_NAMES_INFORMATION: NextEntryOffset, FileIndex, FileNameLength, name */
        wchar_t *item = cag_node_path(node);
        ULONG bytes;
        ULONG need;

        if (!item)
            return STATUS_INSUFFICIENT_RESOURCES;
        bytes = (ULONG)(wcslen(item) * sizeof(wchar_t));
        need = 12 + bytes;
        if (len < need) {
            free(item);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        memset(buf, 0, need);
        *(ULONG *)((BYTE *)buf + 0) = 0;
        *(ULONG *)((BYTE *)buf + 4) = 0;
        *(ULONG *)((BYTE *)buf + 8) = bytes;
        memcpy((BYTE *)buf + 12, item, bytes);
        free(item);
        if (written)
            *written = need;
        return STATUS_SUCCESS;
    }

    case CAG_FileAllInformation: {
        ULONG name_bytes;
        ULONG base;
        ULONG need;
        cag_file_all_information *ai;

        path = cag_node_path(node);
        if (!path)
            return STATUS_INSUFFICIENT_RESOURCES;
        name_bytes = (ULONG)(wcslen(path) * sizeof(wchar_t));
        base = (ULONG)offsetof(cag_file_all_information, NameInformation) +
               (ULONG)offsetof(cag_file_name_information, FileName);
        need = base + name_bytes;

        ai = (cag_file_all_information *)buf;
        if (len < base) {
            free(path);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        memset(ai, 0, len < need ? len : need);
        fill_basic(node, &ai->BasicInformation);
        ai->StandardInformation.AllocationSize.QuadPart =
            (LONGLONG)cag_node_allocation_size(node);
        ai->StandardInformation.EndOfFile.QuadPart = (LONGLONG)cag_node_size(node);
        ai->StandardInformation.NumberOfLinks = 1;
        ai->StandardInformation.DeletePending =
            (BOOLEAN)(vf->delete_on_close || node->deleted);
        ai->StandardInformation.Directory = (BOOLEAN)node->is_dir;
        ai->InternalInformation.IndexNumber.QuadPart = (LONGLONG)node->file_id;
        ai->EaInformation.EaSize = 0;
        ai->AccessInformation.AccessFlags = vf->access;
        ai->PositionInformation.CurrentByteOffset = vf->position;
        ai->ModeInformation.Mode = 0;
        ai->AlignmentInformation.AlignmentRequirement = 0;

        {
            /* The name lives at the tail of the caller's buffer. Truncate it
             * and report STATUS_BUFFER_OVERFLOW like NT does; Win32
             * GetFileInformationByHandle passes sizeof(FILE_ALL_INFORMATION)
             * and relies on that being a success status. */
            ULONG space = len - base;
            ULONG copied = name_bytes < space ? name_bytes : space;

            ai->NameInformation.FileNameLength = copied;
            memcpy(ai->NameInformation.FileName, path, copied);
            if (written)
                *written = base + copied;
            free(path);
            return copied < name_bytes ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
        }
    }

    case CAG_FileNormalizedNameInformation:
        path = cag_node_path(node);
        if (!path)
            return STATUS_INSUFFICIENT_RESOURCES;
        {
            NTSTATUS status = query_name(buf, len, path, TRUE, written);
            free(path);
            return status;
        }

    case CAG_FileNameInformation:
        /* FILE_NAME_INFORMATION is class 9. The store reports the DOS path
         * ("Z:\\dir\\file.bin"); NT itself reports it volume-relative
         * ("\\dir\\file.bin"). GetFinalPathNameByHandleW does not consume
         * this class through the VFS (it is answered directly, see
         * hooks_ntfile.c), so keeping the absolute form is a documented
         * emulation difference rather than a wrong path. */
        path = cag_node_path(node);
        if (!path)
            return STATUS_INSUFFICIENT_RESOURCES;
        {
            NTSTATUS status = query_name(buf, len, path, FALSE, written);
            free(path);
            return status;
        }

    case CAG_FileDispositionInformation:
        /* Querying disposition is not supported by NT either. */
        return STATUS_INVALID_INFO_CLASS;

    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}
/* ------------------------------------------------------------------ */
/* Set information                                                     */
/* ------------------------------------------------------------------ */

static NTSTATUS set_delete_state(cag_vfs *vfs, cag_vfile *vf, BOOL immediate)
{
    cag_node *node = vf->node;

    if (!node)
        return STATUS_INVALID_HANDLE;
    if (node->is_dir && !cag_store_dir_is_empty_locked(vfs, node))
        return STATUS_DIRECTORY_NOT_EMPTY;

    vf->delete_on_close = TRUE;
    if (immediate)
        return cag_store_delete_locked(vfs, node, TRUE);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Rename                                                              */
/* ------------------------------------------------------------------ */

/* Drive-rooted or namespace-prefixed: the RootDirectory does not apply. */
static BOOL rename_name_is_absolute(const wchar_t *name, size_t chars)
{
    if (chars >= 2 && name[0] == L'\\' && (name[1] == L'\\' || name[1] == L'?'))
        return TRUE;
    if (chars >= 2 && name[1] == L':' && ((name[0] >= L'a' && name[0] <= L'z') ||
                                          (name[0] >= L'A' && name[0] <= L'Z')))
        return TRUE;
    return FALSE;
}

/*
 * Canonical form of a rename destination. A relative name resolves against the
 * RootDirectory when that is one of our directory tokens; anything that ends
 * up outside the virtual namespace is refused (NULL), because moving a virtual
 * file onto a path we cannot intercept would mean touching the disk.
 */
static wchar_t *rename_target_canonical(cag_vfs *vfs, HANDLE root, const wchar_t *name,
                                        ULONG bytes)
{
    wchar_t *canon = NULL;
    cag_path_kind kind;
    size_t chars;

    if (!name || bytes == 0 || (bytes & 1u) != 0)
        return NULL;
    chars = bytes / sizeof(wchar_t);
    if (chars > 0xFFFE)
        return NULL;

    if (root && !rename_name_is_absolute(name, chars)) {
        cag_vfile *dir = cag_handle_lookup_locked(vfs, root);
        wchar_t *base;
        wchar_t *joined;
        size_t blen;
        size_t i;
        size_t pos;

        if (!dir || !dir->node || !dir->node->is_dir)
            return NULL;
        base = cag_node_path(dir->node);
        if (!base)
            return NULL;
        blen = wcslen(base);
        joined = (wchar_t *)cag_malloc((blen + chars + 3) * sizeof(wchar_t));
        if (!joined) {
            free(base);
            return NULL;
        }
        for (i = 0; i < blen; i++)
            joined[i] = base[i] == L'/' ? L'\\' : base[i];
        if (name[0] == L'\\') {
            /* volume-relative: keep the drive of the base path */
            joined[0] = base[0];
            joined[1] = L':';
            memcpy(joined + 2, name, chars * sizeof(wchar_t));
            joined[2 + chars] = L'\0';
        } else {
            pos = blen;
            if (pos && joined[pos - 1] != L'\\')
                joined[pos++] = L'\\';
            memcpy(joined + pos, name, chars * sizeof(wchar_t));
            joined[pos + chars] = L'\0';
        }
        free(base);
        kind = cag_path_canonicalize(vfs, joined, &canon);
        free(joined);
    } else {
        kind = cag_path_canonicalize_len(vfs, name, chars, &canon);
    }

    if (kind != CAG_PATH_VIRTUAL) {
        free(canon);
        return NULL;
    }
    return canon;
}

NTSTATUS cag_info_set_file(cag_vfs *vfs, cag_vfile *vf, PVOID buf, ULONG len,
                           ULONG info_class)
{
    cag_node *node;

    if (!vf || !vf->node || !buf)
        return STATUS_INVALID_PARAMETER;
    node = vf->node;

    switch (info_class) {
    case CAG_FilePositionInformation: {
        cag_file_position_information *pi = (cag_file_position_information *)buf;

        if (len < sizeof(*pi))
            return STATUS_INFO_LENGTH_MISMATCH;
        if (pi->CurrentByteOffset.QuadPart < 0)
            return STATUS_INVALID_PARAMETER;
        vf->position = pi->CurrentByteOffset;
        return STATUS_SUCCESS;
    }

    case CAG_FileBasicInformation: {
        cag_file_basic_information *bi = (cag_file_basic_information *)buf;
        FILETIME ft;

        if (len < sizeof(*bi))
            return STATUS_INFO_LENGTH_MISMATCH;
        if (!ft_is_special(bi->CreationTime)) {
            ft.dwLowDateTime = (DWORD)bi->CreationTime.LowPart;
            ft.dwHighDateTime = (DWORD)bi->CreationTime.HighPart;
            node->creation_time = ft;
        }
        if (!ft_is_special(bi->LastAccessTime)) {
            ft.dwLowDateTime = (DWORD)bi->LastAccessTime.LowPart;
            ft.dwHighDateTime = (DWORD)bi->LastAccessTime.HighPart;
            node->access_time = ft;
        }
        if (!ft_is_special(bi->LastWriteTime)) {
            ft.dwLowDateTime = (DWORD)bi->LastWriteTime.LowPart;
            ft.dwHighDateTime = (DWORD)bi->LastWriteTime.HighPart;
            node->write_time = ft;
        }
        if (!ft_is_special(bi->ChangeTime)) {
            ft.dwLowDateTime = (DWORD)bi->ChangeTime.LowPart;
            ft.dwHighDateTime = (DWORD)bi->ChangeTime.HighPart;
            node->change_time = ft;
        }
        if (bi->FileAttributes != 0) {
            node->attrs = bi->FileAttributes;
            if (node->is_dir)
                node->attrs |= FILE_ATTRIBUTE_DIRECTORY;
            else
                node->attrs &= ~FILE_ATTRIBUTE_DIRECTORY;
        }
        return STATUS_SUCCESS;
    }

    case CAG_FileEndOfFileInformation: {
        cag_file_end_of_file_information *ei = (cag_file_end_of_file_information *)buf;

        if (len < sizeof(*ei))
            return STATUS_INFO_LENGTH_MISMATCH;
        if (node->is_dir)
            return STATUS_INVALID_PARAMETER;
        if (ei->EndOfFile.QuadPart < 0)
            return STATUS_INVALID_PARAMETER;
        {
            cag_provider *provider = &node->provider;

            if (!provider->ops->set_size(provider, (uint64_t)ei->EndOfFile.QuadPart))
                return STATUS_DISK_FULL;
        }
        cag_store_touch_write(node);
        return STATUS_SUCCESS;
    }

    case CAG_FileDispositionInformation: {
        cag_file_disposition_information *di = (cag_file_disposition_information *)buf;

        if (len < sizeof(*di))
            return STATUS_INFO_LENGTH_MISMATCH;
        if (!di->DeleteFile) {
            vf->delete_on_close = FALSE;
            return STATUS_SUCCESS;
        }
        return set_delete_state(vfs, vf, FALSE);
    }

    case CAG_FileDispositionInformationEx: {
        cag_file_disposition_information_ex *di =
            (cag_file_disposition_information_ex *)buf;
        BOOL immediate;

        if (len < sizeof(*di))
            return STATUS_INFO_LENGTH_MISMATCH;
        if (!(di->Flags & CAG_FILE_DISPOSITION_DELETE)) {
            vf->delete_on_close = FALSE;
            return STATUS_SUCCESS;
        }
        immediate = (di->Flags & CAG_FILE_DISPOSITION_POSIX_SEMANTICS) != 0;
        return set_delete_state(vfs, vf, immediate);
    }

    case CAG_FileAllocationInformation:
    case CAG_FileValidDataLengthInformation:
        /* Purely advisory for a memory-backed store. SetEndOfFile() issues a
         * FileAllocationInformation call after FileEndOfFileInformation and
         * treats an error as failure, so these must succeed. */
        if (len < sizeof(LARGE_INTEGER))
            return STATUS_INFO_LENGTH_MISMATCH;
        return STATUS_SUCCESS;

    case CAG_FileRenameInformation: {
        cag_file_rename_information *ri = (cag_file_rename_information *)buf;
        size_t base = offsetof(cag_file_rename_information, FileName);
        wchar_t *target;
        NTSTATUS status;

        if (len < base)
            return STATUS_INFO_LENGTH_MISMATCH;
        if (ri->FileNameLength > len - base || (ri->FileNameLength & 1u) != 0)
            return STATUS_INFO_LENGTH_MISMATCH;
        if (!vfs->write_virtual)
            return STATUS_INVALID_INFO_CLASS;
        target = rename_target_canonical(vfs, ri->RootDirectory, ri->FileName,
                                         ri->FileNameLength);
        if (!target)
            return STATUS_ACCESS_DENIED;
        status = cag_store_rename_locked(vfs, node, target, ri->ReplaceIfExists != 0);
        free(target);
        return status;
    }

    case CAG_FileRenameInformationEx: {
        cag_file_rename_information_ex *ri = (cag_file_rename_information_ex *)buf;
        size_t base = offsetof(cag_file_rename_information_ex, FileName);
        wchar_t *target;
        NTSTATUS status;

        if (len < base)
            return STATUS_INFO_LENGTH_MISMATCH;
        if (ri->FileNameLength > len - base || (ri->FileNameLength & 1u) != 0)
            return STATUS_INFO_LENGTH_MISMATCH;
        if (!vfs->write_virtual)
            return STATUS_INVALID_INFO_CLASS;
        target = rename_target_canonical(vfs, ri->RootDirectory, ri->FileName,
                                         ri->FileNameLength);
        if (!target)
            return STATUS_ACCESS_DENIED;
        status = cag_store_rename_locked(
            vfs, node, target, (ri->Flags & CAG_FILE_RENAME_REPLACE_IF_EXISTS) != 0);
        free(target);
        return status;
    }

    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}

/* ------------------------------------------------------------------ */
/* Directory enumeration                                               */
/* ------------------------------------------------------------------ */

static int entry_compare(const void *a, const void *b)
{
    const cag_dir_entry *ea = (const cag_dir_entry *)a;
    const cag_dir_entry *eb = (const cag_dir_entry *)b;
    const wchar_t *pa = ea->name;
    const wchar_t *pb = eb->name;

    while (*pa && *pb) {
        wchar_t ca = cag_wcs_upper(*pa);
        wchar_t cb = cag_wcs_upper(*pb);

        if (ca != cb)
            return ca < cb ? -1 : 1;
        pa++;
        pb++;
    }
    if (*pa)
        return 1;
    if (*pb)
        return -1;
    return 0;
}

static void free_entry_list(cag_dir_entry *list, ULONG count)
{
    ULONG i;

    for (i = 0; i < count; i++)
        free(list[i].name);
    free(list);
}

static BOOL entry_list_add(cag_dir_entry **list, ULONG *count, ULONG *cap,
                           const cag_dir_entry *src)
{
    cag_dir_entry *grown;
    ULONG new_cap;

    if (*count == *cap) {
        new_cap = *cap ? *cap * 2 : 16;
        grown = (cag_dir_entry *)cag_realloc(*list, new_cap * sizeof(*grown));
        if (!grown)
            return FALSE;
        *list = grown;
        *cap = new_cap;
    }

    (*list)[*count] = *src;
    (*list)[*count].name = (wchar_t *)cag_malloc((wcslen(src->name) + 1) * sizeof(wchar_t));
    if (!(*list)[*count].name)
        return FALSE;
    wcscpy((*list)[*count].name, src->name);
    (*count)++;
    return TRUE;
}

static BOOL entry_list_has(const cag_dir_entry *list, ULONG count, const wchar_t *name)
{
    ULONG i;

    for (i = 0; i < count; i++) {
        if (cag_wcs_ieq(list[i].name, name))
            return TRUE;
    }
    return FALSE;
}

static NTSTATUS build_scan(cag_vfs *vfs, cag_vfile *vf, const wchar_t *pattern)
{
    cag_node *dir = vf->node;
    cag_node *child;
    cag_dir_entry *list = NULL;
    ULONG count = 0;
    ULONG cap = 0;
    ULONG i;
    wchar_t *pattern_copy;
    wchar_t *dir_path;

    if (!dir || !dir->is_dir)
        return STATUS_INVALID_PARAMETER;

    if (!pattern)
        pattern = L"*";

    pattern_copy = (wchar_t *)cag_malloc((wcslen(pattern) + 1) * sizeof(wchar_t));
    if (!pattern_copy)
        return STATUS_INSUFFICIENT_RESOURCES;
    wcscpy(pattern_copy, pattern);

    /* The directory's own path, for the virtual-delete check on each name. */
    dir_path = cag_node_path(dir);
    if (!dir_path) {
        free(pattern_copy);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    for (child = dir->first_child; child; child = child->next_sibling) {
        cag_dir_entry item;

        if (child->deleted)
            continue;
        if (!cag_wildcard_match(pattern_copy, child->name))
            continue;
        /* A --vdelete entry hides the name whether it lives in the store or on
         * disk: a hidden file must not come back through a FindFirstFile loop. */
        if (cag_vfs_child_is_deleted(vfs, dir_path, child->name))
            continue;
        /* A file dialog must not list a name that is not on disk. Outside a
         * dialog scope this is a no-op. */
        if (cag_dialog_hides_name(vfs, dir_path, child->name))
            continue;
        memset(&item, 0, sizeof(item));
        item.name = child->name;
        item.attrs = child->attrs;
        item.size = child->size;
        item.file_id = child->file_id;
        item.is_dir = child->is_dir;
        item.creation_time = child->creation_time;
        item.access_time = child->access_time;
        item.write_time = child->write_time;
        item.change_time = child->change_time;
        if (!entry_list_add(&list, &count, &cap, &item))
            goto out_of_memory;
    }

    /* Live layer: names any participant created or changed. After the store's
     * own children (which win) and before the real listing, so the shared layer
     * is visible in a scan and still below an embedded entry. */
    if (vfs->live) {
        cag_dir_entry *shared = NULL;
        ULONG shared_count = 0;

        if (cag_store_live_enum(vfs, dir_path, pattern_copy, &shared, &shared_count)) {
            for (i = 0; i < shared_count; i++) {
                if (cag_vfs_child_is_deleted(vfs, dir_path, shared[i].name))
                    continue;
                if (cag_dialog_hides_name(vfs, dir_path, shared[i].name))
                    continue;
                if (entry_list_has(list, count, shared[i].name))
                    continue;
                if (!entry_list_add(&list, &count, &cap, &shared[i])) {
                    free_entry_list(shared, shared_count);
                    goto out_of_memory;
                }
            }
        }
        free_entry_list(shared, shared_count);
    }

    /* Overlay: merge in the real directory listing. Virtual entries were
     * added first, so a real name that is already present is shadowed. */
    if (vf->overlay_dir && vfs && vfs->overlay_enum) {
        cag_dir_entry *real = NULL;
        ULONG real_count = 0;

        if (vfs->overlay_enum(vfs->overlay_enum_user, dir_path, pattern_copy, &real,
                              &real_count)) {
            for (i = 0; i < real_count; i++) {
                if (cag_vfs_child_is_deleted(vfs, dir_path, real[i].name))
                    continue;
                if (entry_list_has(list, count, real[i].name))
                    continue;
                if (!entry_list_add(&list, &count, &cap, &real[i])) {
                    free_entry_list(real, real_count);
                    goto out_of_memory;
                }
            }
        }
        free_entry_list(real, real_count);
    }

    if (count > 1)
        qsort(list, count, sizeof(cag_dir_entry), entry_compare);

    free(dir_path);
    cag_vfile_clear_scan(vf);
    vf->entries = list;
    vf->entry_count = count;
    vf->entry_index = 0;
    vf->pattern = pattern_copy;
    vf->scan_active = TRUE;
    return STATUS_SUCCESS;

out_of_memory:
    free(dir_path);
    free(pattern_copy);
    free_entry_list(list, count);
    return STATUS_INSUFFICIENT_RESOURCES;
}

static ULONG dir_fixed_size(ULONG info_class)
{
    switch (info_class) {
    case CAG_FileDirectoryInformation:
        return (ULONG)offsetof(cag_file_directory_information, FileName);
    case CAG_FileFullDirectoryInformation:
        return (ULONG)offsetof(cag_file_full_directory_information, FileName);
    case CAG_FileBothDirectoryInformation:
        return (ULONG)offsetof(cag_file_both_directory_information, FileName);
    case CAG_FileIdBothDirectoryInformation:
        return (ULONG)offsetof(cag_file_id_both_directory_information, FileName);
    case CAG_FileIdFullDirectoryInformation:
        return (ULONG)offsetof(cag_file_id_full_directory_information, FileName);
    default:
        return 0;
    }
}

#define FILL_DIR_TIMES(e, ent)                                                  \
    do {                                                                        \
        (e)->CreationTime = li_from_ft((ent)->creation_time);                   \
        (e)->LastAccessTime = li_from_ft((ent)->access_time);                   \
        (e)->LastWriteTime = li_from_ft((ent)->write_time);                     \
        (e)->ChangeTime = li_from_ft((ent)->change_time);                       \
        (e)->EndOfFile.QuadPart = (LONGLONG)((ent)->is_dir ? 0 : (ent)->size);  \
        (e)->AllocationSize.QuadPart =                                          \
            (LONGLONG)((ent)->is_dir                                            \
                           ? 0                                                  \
                           : (((ent)->size > (uint64_t)INT64_MAX - 4095)        \
                                  ? ((uint64_t)INT64_MAX & ~(uint64_t)4095)     \
                                  : (((ent)->size + 4095) & ~(uint64_t)4095))); \
        (e)->FileAttributes = (ent)->attrs;                                     \
    } while (0)

static NTSTATUS format_entry(const cag_dir_entry *entry, ULONG index, ULONG info_class,
                             BYTE *dst, ULONG avail, ULONG *entry_len)
{
    ULONG fixed = dir_fixed_size(info_class);
    ULONG name_bytes;
    ULONG total;

    *entry_len = 0;
    if (fixed == 0)
        return STATUS_INVALID_INFO_CLASS;
    if (wcslen(entry->name) > 0xFFFE)
        return STATUS_OBJECT_NAME_INVALID;

    name_bytes = (ULONG)(wcslen(entry->name) * sizeof(wchar_t));
    total = (fixed + name_bytes + 7u) & ~7u;
    if (total > avail)
        return STATUS_INFO_LENGTH_MISMATCH;

    memset(dst, 0, total);

    switch (info_class) {
    case CAG_FileDirectoryInformation: {
        cag_file_directory_information *e = (cag_file_directory_information *)dst;

        e->NextEntryOffset = 0;
        e->FileIndex = index;
        FILL_DIR_TIMES(e, entry);
        e->FileNameLength = name_bytes;
        memcpy(e->FileName, entry->name, name_bytes);
        break;
    }
    case CAG_FileFullDirectoryInformation: {
        cag_file_full_directory_information *e =
            (cag_file_full_directory_information *)dst;

        e->NextEntryOffset = 0;
        e->FileIndex = index;
        FILL_DIR_TIMES(e, entry);
        e->FileNameLength = name_bytes;
        e->EaSize = 0;
        memcpy(e->FileName, entry->name, name_bytes);
        break;
    }
    case CAG_FileBothDirectoryInformation: {
        cag_file_both_directory_information *e =
            (cag_file_both_directory_information *)dst;

        e->NextEntryOffset = 0;
        e->FileIndex = index;
        FILL_DIR_TIMES(e, entry);
        e->FileNameLength = name_bytes;
        e->EaSize = 0;
        e->ShortNameLength = 0;
        memcpy(e->FileName, entry->name, name_bytes);
        break;
    }
    case CAG_FileIdBothDirectoryInformation: {
        cag_file_id_both_directory_information *e =
            (cag_file_id_both_directory_information *)dst;

        e->NextEntryOffset = 0;
        e->FileIndex = index;
        FILL_DIR_TIMES(e, entry);
        e->FileNameLength = name_bytes;
        e->EaSize = 0;
        e->ShortNameLength = 0;
        e->FileId.QuadPart = (LONGLONG)entry->file_id;
        memcpy(e->FileName, entry->name, name_bytes);
        break;
    }
    case CAG_FileIdFullDirectoryInformation: {
        cag_file_id_full_directory_information *e =
            (cag_file_id_full_directory_information *)dst;

        e->NextEntryOffset = 0;
        e->FileIndex = index;
        FILL_DIR_TIMES(e, entry);
        e->FileNameLength = name_bytes;
        e->EaSize = 0;
        e->FileId.QuadPart = (LONGLONG)entry->file_id;
        memcpy(e->FileName, entry->name, name_bytes);
        break;
    }
    default:
        return STATUS_INVALID_INFO_CLASS;
    }

    *entry_len = total;
    return STATUS_SUCCESS;
}

NTSTATUS cag_info_query_directory(cag_vfs *vfs, cag_vfile *vf, PVOID buf, ULONG len,
                                  ULONG info_class, BOOLEAN single_entry,
                                  const wchar_t *pattern, BOOLEAN restart_scan,
                                  ULONG *written)
{
    const wchar_t *mask = pattern;
    ULONG used = 0;
    ULONG previous_offset = 0;
    BOOLEAN have_previous = FALSE;
    ULONG count = 0;

    if (written)
        *written = 0;
    if (!vf || !vf->node)
        return STATUS_INVALID_HANDLE;
    if (!vf->node->is_dir)
        return STATUS_INVALID_PARAMETER;
    if (dir_fixed_size(info_class) == 0)
        return STATUS_INVALID_INFO_CLASS;
    if (len == 0 || !buf)
        return STATUS_INFO_LENGTH_MISMATCH;

    if (mask) {
        const wchar_t *slash = wcsrchr(mask, L'\\');

        if (slash)
            mask = slash + 1;
        if (!*mask)
            mask = L"*";
    }

    if (!vf->scan_active || restart_scan ||
        (mask && (!vf->pattern || !cag_wcs_ieq(vf->pattern, mask)))) {
        NTSTATUS status = build_scan(vfs, vf,
                                     mask ? mask : (vf->pattern ? vf->pattern : L"*"));

        if (status != STATUS_SUCCESS)
            return status;
        if (vf->entry_count == 0)
            return STATUS_NO_SUCH_FILE;
    }

    if (vf->entry_index >= vf->entry_count)
        return STATUS_NO_MORE_FILES;

    while (vf->entry_index < vf->entry_count) {
        ULONG entry_len = 0;
        NTSTATUS status;

        status = format_entry(&vf->entries[vf->entry_index], vf->entry_index, info_class,
                              (BYTE *)buf + used, len - used, &entry_len);
        if (status != STATUS_SUCCESS) {
            if (count == 0)
                return status;
            break;
        }
        if (have_previous)
            *(ULONG *)((BYTE *)buf + previous_offset) = used - previous_offset;

        previous_offset = used;
        have_previous = TRUE;
        used += entry_len;
        vf->entry_index++;
        count++;

        if (single_entry)
            break;
    }

    if (written)
        *written = used;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Volume information                                                  */
/* ------------------------------------------------------------------ */

NTSTATUS cag_info_query_volume(cag_vfs *vfs, cag_vfile *vf, PVOID buf, ULONG len,
                               ULONG fs_class, ULONG *written)
{
    static const wchar_t fs_name[] = L"CAGFS";

    if (written)
        *written = 0;
    if (!vfs || !vf)
        return STATUS_INVALID_HANDLE;
    if (!buf)
        return STATUS_INVALID_PARAMETER;

    switch (fs_class) {
    case CAG_FileFsVolumeInformation: {
        cag_file_fs_volume_information *vi;
        ULONG label_bytes = (ULONG)(wcslen(vfs->label) * sizeof(wchar_t));
        ULONG need = (ULONG)offsetof(cag_file_fs_volume_information, VolumeLabel) +
                     label_bytes;

        if (len < need)
            return STATUS_INFO_LENGTH_MISMATCH;
        vi = (cag_file_fs_volume_information *)buf;
        memset(vi, 0, need);
        vi->VolumeCreationTime.QuadPart = 0;
        vi->VolumeSerialNumber = vfs->serial;
        vi->VolumeLabelLength = label_bytes;
        vi->SupportsObjects = FALSE;
        memcpy(vi->VolumeLabel, vfs->label, label_bytes);
        if (written)
            *written = need;
        return STATUS_SUCCESS;
    }

    case CAG_FileFsSizeInformation: {
        cag_file_fs_size_information *si;

        if (len < sizeof(cag_file_fs_size_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        si = (cag_file_fs_size_information *)buf;
        memset(si, 0, sizeof(*si));
        /* 1 GiB volume, 512 MiB free, 4 KiB clusters. */
        si->TotalAllocationUnits.QuadPart = 262144;
        si->AvailableAllocationUnits.QuadPart = 131072;
        si->SectorsPerAllocationUnit = 8;
        si->BytesPerSector = 512;
        if (written)
            *written = sizeof(cag_file_fs_size_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileFsFullSizeInformation: {
        cag_file_fs_full_size_information *si;

        if (len < sizeof(cag_file_fs_full_size_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        si = (cag_file_fs_full_size_information *)buf;
        memset(si, 0, sizeof(*si));
        si->TotalAllocationUnits.QuadPart = 262144;
        si->CallerAvailableAllocationUnits.QuadPart = 131072;
        si->ActualAvailableAllocationUnits.QuadPart = 131072;
        si->SectorsPerAllocationUnit = 8;
        si->BytesPerSector = 512;
        if (written)
            *written = sizeof(cag_file_fs_full_size_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileFsDeviceInformation: {
        cag_file_fs_device_information *di;

        if (len < sizeof(cag_file_fs_device_information))
            return STATUS_INFO_LENGTH_MISMATCH;
        di = (cag_file_fs_device_information *)buf;
        di->DeviceType = FILE_DEVICE_DISK;
        di->Characteristics = FILE_DEVICE_IS_MOUNTED;
        if (written)
            *written = sizeof(cag_file_fs_device_information);
        return STATUS_SUCCESS;
    }

    case CAG_FileFsAttributeInformation: {
        cag_file_fs_attribute_information *ai;
        ULONG name_bytes = (ULONG)((wcslen(fs_name)) * sizeof(wchar_t));
        ULONG need = (ULONG)offsetof(cag_file_fs_attribute_information, FileSystemName) +
                     name_bytes;

        if (len < need)
            return STATUS_INFO_LENGTH_MISMATCH;
        ai = (cag_file_fs_attribute_information *)buf;
        memset(ai, 0, need);
        ai->FileSystemAttributes = FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK;
        ai->MaximumComponentNameLength = 255;
        ai->FileSystemNameLength = name_bytes;
        memcpy(ai->FileSystemName, fs_name, name_bytes);
        if (written)
            *written = need;
        return STATUS_SUCCESS;
    }

    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}
