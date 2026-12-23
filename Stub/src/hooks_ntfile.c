/*
 * ntdll / kernel32 detours.
 *
 * Every detour starts with "is this handle / path mine?". If not, the call is
 * forwarded to the MinHook trampoline with the original arguments untouched.
 * That single rule is what keeps the rest of the process working while the
 * virtual namespace is live.
 */

#include <windows.h>
#include <winternl.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/engine.h"
#include "cagent/vfs.h"
#include "cagent/close_hub.h"
#include "cagent/debuglog.h"
#include "cagent/cag_alloc.h"
#include "vfs_internal.h"
#include "cag_internal.h"
#include "MinHook.h"

/* ------------------------------------------------------------------ */
/* NT prototypes (winternl.h declares only a subset)                   */
/* ------------------------------------------------------------------ */

typedef NTSTATUS(NTAPI *PFN_NtCreateFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                          PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG,
                                          ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI *PFN_NtOpenFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                        PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS(NTAPI *PFN_NtReadFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                        PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER,
                                        PULONG);
typedef NTSTATUS(NTAPI *PFN_NtWriteFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                         PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER,
                                         PULONG);
typedef NTSTATUS(NTAPI *PFN_NtQueryInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                                    FILE_INFORMATION_CLASS);
typedef NTSTATUS(NTAPI *PFN_NtSetInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                                  FILE_INFORMATION_CLASS);
typedef NTSTATUS(NTAPI *PFN_NtQueryDirectoryFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                                  PIO_STATUS_BLOCK, PVOID, ULONG,
                                                  FILE_INFORMATION_CLASS, BOOLEAN,
                                                  PUNICODE_STRING, BOOLEAN);
typedef NTSTATUS(NTAPI *PFN_NtQueryDirectoryFileEx)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                                    PIO_STATUS_BLOCK, PVOID, ULONG,
                                                    FILE_INFORMATION_CLASS, ULONG,
                                                    PUNICODE_STRING);
typedef NTSTATUS(NTAPI *PFN_NtQueryVolumeInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID,
                                                          ULONG, ULONG);
typedef NTSTATUS(NTAPI *PFN_NtQueryAttributesFile)(POBJECT_ATTRIBUTES, PVOID);
typedef NTSTATUS(NTAPI *PFN_NtQueryFullAttributesFile)(POBJECT_ATTRIBUTES, PVOID);
typedef NTSTATUS(NTAPI *PFN_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI *PFN_NtClose)(HANDLE);
typedef NTSTATUS(NTAPI *PFN_NtFlushBuffersFile)(HANDLE, PIO_STATUS_BLOCK);
typedef NTSTATUS(NTAPI *PFN_NtCreateSection)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                             PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS(NTAPI *PFN_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T,
                                                PLARGE_INTEGER, PSIZE_T, ULONG, ULONG,
                                                ULONG);
typedef NTSTATUS(NTAPI *PFN_NtUnmapViewOfSection)(HANDLE, PVOID);
typedef NTSTATUS(NTAPI *PFN_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);

typedef HMODULE(WINAPI *PFN_LoadLibraryW)(LPCWSTR);
typedef HMODULE(WINAPI *PFN_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD);

static PFN_NtCreateFile orig_NtCreateFile;
static PFN_NtOpenFile orig_NtOpenFile;
static PFN_NtReadFile orig_NtReadFile;
static PFN_NtWriteFile orig_NtWriteFile;
static PFN_NtQueryInformationFile orig_NtQueryInformationFile;
static PFN_NtSetInformationFile orig_NtSetInformationFile;
static PFN_NtQueryDirectoryFile orig_NtQueryDirectoryFile;
static PFN_NtQueryDirectoryFileEx orig_NtQueryDirectoryFileEx;
static PFN_NtQueryVolumeInformationFile orig_NtQueryVolumeInformationFile;
static PFN_NtQueryAttributesFile orig_NtQueryAttributesFile;
static PFN_NtQueryFullAttributesFile orig_NtQueryFullAttributesFile;
static PFN_NtQueryObject orig_NtQueryObject;
static PFN_NtFlushBuffersFile orig_NtFlushBuffersFile;
static PFN_NtCreateSection orig_NtCreateSection;
static PFN_NtMapViewOfSection orig_NtMapViewOfSection;
static PFN_NtUnmapViewOfSection orig_NtUnmapViewOfSection;
static PFN_NtQuerySection orig_NtQuerySection;
static PFN_LoadLibraryW orig_LoadLibraryW;
static PFN_LoadLibraryExW orig_LoadLibraryExW;

/* CAG_DISABLE_LOADLIB_HOOK=1 leaves LoadLibraryW/ExW alone so a virtual path
 * reaches the real loader (which then uses the SEC_IMAGE substitution). */
static BOOL g_loadlib_hook = TRUE;

#define SL_RESTART_SCAN 0x01
#define SL_RETURN_SINGLE_ENTRY 0x02

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static NTSTATUS complete(PIO_STATUS_BLOCK iob, NTSTATUS status, ULONG_PTR information)
{
    if (iob) {
        iob->Status = status;
        iob->Information = information;
    }
    return status;
}

static BOOL name_looks_absolute(const wchar_t *name)
{
    if (!name || !name[0])
        return FALSE;
    if (name[0] == L'\\' && name[1] == L'\\')
        return TRUE; /* \\?\ , \\??\ , \\server */
    if (name[0] == L'\\' && name[1] == L'?')
        return TRUE; /* \??\ */
    if (((name[0] >= L'a' && name[0] <= L'z') || (name[0] >= L'A' && name[0] <= L'Z')) &&
        name[1] == L':')
        return TRUE;
    return FALSE;
}

/*
 * TRUE when the open can name a file the VFS could own.
 *
 * A pipe, a console or any \Device\ object is not a file on a virtual volume,
 * so the dispatch decision is made here, before resolve_path() ever
 * canonicalises a name. Anything this returns FALSE for is forwarded to the
 * kernel with the caller's arguments untouched: it never becomes a store
 * node, a cache entry, a dialog-filter candidate or a virtual file.
 *
 *   - no ObjectName at all: nothing to resolve (the kernel decides).
 *   - an empty name (Length == 0, Buffer == NULL): the kernel idiom for
 *     "anonymous object relative to a directory handle". CreatePipe uses it
 *     to open the client end of the pipe it just created, relative to a
 *     handle on \Device\NamedPipe. It is not a zero-length path, so it must
 *     not reach the canonicaliser (which would call it malformed) and it must
 *     not be treated as a zero-length virtual file.
 *   - a name that starts with one backslash (\Device\NamedPipe\..., \Device\...,
 *     \Driver\..., \BaseNamedObjects\..., \SystemRoot\...): the NT device
 *     namespace. A file system name is X:, \??\X: or \\?\X:, so a bare
 *     leading backslash can only be a device or object-manager path.
 *
 * Everything else -- a drive path in any of its accepted spellings, a UNC
 * name, a relative name -- is a VFS candidate and is resolved as before. A
 * malformed candidate is still reported by resolve_path() as
 * STATUS_OBJECT_NAME_INVALID rather than being handed to the kernel.
 */
static BOOL open_names_vfs_file(POBJECT_ATTRIBUTES oa)
{
    UNICODE_STRING *us;

    if (!oa || !oa->ObjectName)
        return FALSE;
    us = oa->ObjectName;
    if (!us->Buffer || us->Length == 0)
        return FALSE;
    if (us->Length & 1)
        return TRUE; /* malformed: resolve_path answers STATUS_OBJECT_NAME_INVALID */
    if (us->Length >= 2 * sizeof(wchar_t) && us->Buffer[0] == L'\\' &&
        us->Buffer[1] != L'\\' && us->Buffer[1] != L'?')
        return FALSE; /* \Device\..., \Driver\..., \BaseNamedObjects\... */
    return TRUE;
}

static wchar_t *copy_unicode_dup(const UNICODE_STRING *us)
{
    wchar_t *copy;
    size_t chars;

    if (!us || !us->Buffer || us->Length == 0 || (us->Length & 1))
        return NULL;
    chars = us->Length / sizeof(wchar_t);
    copy = (wchar_t *)cag_malloc((chars + 1) * sizeof(wchar_t));
    if (!copy)
        return NULL;
    memcpy(copy, us->Buffer, us->Length);
    copy[chars] = L'\0';
    return copy;
}

typedef enum cag_resolve_result {
    CAG_RESOLVE_PASS = 0, /* not ours: forward untouched */
    CAG_RESOLVE_OK = 1,   /* canonical path produced */
    CAG_RESOLVE_BAD = 2   /* ours but malformed */
} cag_resolve_result;

static cag_resolve_result resolve_path(cag_vfs *vfs, POBJECT_ATTRIBUTES oa, wchar_t **canon)
{
    UNICODE_STRING *us;
    wchar_t *name;
    wchar_t *base = NULL;
    cag_path_kind kind;

    *canon = NULL;
    if (!oa || !oa->ObjectName)
        return CAG_RESOLVE_BAD;

    us = oa->ObjectName;
    if (!us->Buffer || us->Length == 0 || (us->Length & 1) || us->Length > 0xFFFE)
        return CAG_RESOLVE_BAD;

    name = (wchar_t *)cag_malloc(us->Length + sizeof(wchar_t));
    if (!name)
        return CAG_RESOLVE_BAD;
    memcpy(name, us->Buffer, us->Length);
    name[us->Length / sizeof(wchar_t)] = L'\0';

    if (oa->RootDirectory && !name_looks_absolute(name)) {
        cag_vfile *vf;

        cag_vfs_lock(vfs);
        vf = cag_handle_lookup_locked(vfs, oa->RootDirectory);
        if (vf)
            base = cag_node_path(vf->node);
        cag_vfs_unlock(vfs);

        if (!base) {
            /* Relative to a real directory handle: let the kernel resolve it. */
            free(name);
            return CAG_RESOLVE_PASS;
        }

        {
            size_t blen = wcslen(base);
            size_t nlen = wcslen(name);
            wchar_t *joined = (wchar_t *)cag_malloc((blen + nlen + 3) * sizeof(wchar_t));

            if (!joined) {
                free(name);
                free(base);
                return CAG_RESOLVE_BAD;
            }
            if (name[0] == L'\\') {
                /* volume-relative: keep the drive of the base path */
                joined[0] = base[0];
                joined[1] = L':';
                joined[2] = L'\0';
                wcscat(joined, name);
            } else {
                wcscpy(joined, base);
                if (blen && joined[blen - 1] != L'\\')
                    wcscat(joined, L"\\");
                wcscat(joined, name);
            }
            free(name);
            free(base);
            kind = cag_path_canonicalize(vfs, joined, canon);
            free(joined);
        }
    } else {
        kind = cag_path_canonicalize(vfs, name, canon);
        free(name);
    }

    if (kind == CAG_PATH_NOT_VIRTUAL) {
        free(*canon);
        *canon = NULL;
        return CAG_RESOLVE_PASS;
    }
    if (kind == CAG_PATH_INVALID) {
        free(*canon);
        *canon = NULL;
        return CAG_RESOLVE_BAD;
    }
    return CAG_RESOLVE_OK;
}

/* ------------------------------------------------------------------ */
/* Overlay helpers                                                     */
/* ------------------------------------------------------------------ */

/* "C:\dir\name" -> "\??\C:\dir\name" (NT object-manager form). */
static wchar_t *nt_path_from_canonical(const wchar_t *canonical)
{
    size_t len;
    wchar_t *nt;

    if (!canonical)
        return NULL;
    len = wcslen(canonical);
    if (len + 4 > 0x7FFF)
        return NULL;
    nt = (wchar_t *)cag_malloc((len + 5) * sizeof(wchar_t));
    if (!nt)
        return NULL;
    nt[0] = L'\\';
    nt[1] = L'?';
    nt[2] = L'?';
    nt[3] = L'\\';
    memcpy(nt + 4, canonical, (len + 1) * sizeof(wchar_t));
    return nt;
}

/* Does the canonical path exist on the real filesystem? Uses the untampered
 * NtQueryAttributesFile trampoline, so it never consults the store. */
static BOOL real_path_exists(const wchar_t *canonical)
{
    wchar_t *nt;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    cag_file_basic_information info;
    NTSTATUS status;

    if (!canonical || !orig_NtQueryAttributesFile)
        return FALSE;
    nt = nt_path_from_canonical(canonical);
    if (!nt)
        return FALSE;

    name.Buffer = nt;
    name.Length = (USHORT)(wcslen(nt) * sizeof(wchar_t));
    name.MaximumLength = (USHORT)(name.Length + sizeof(wchar_t));
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = orig_NtQueryAttributesFile(&oa, &info);
    free(nt);
    return CAG_NT_SUCCESS(status);
}

/* ------------------------------------------------------------------ */
/* Real-file access for write redirection                              */
/* ------------------------------------------------------------------ */

/*
 * The store answers a redirected open from memory, so it has to be able to ask
 * the real filesystem for metadata and for a file's bytes. Both go through the
 * trampolines: calling the hooked entry points would route straight back into
 * the store (and, for a create, would be the write we are preventing).
 */

static BOOL real_query_path(const wchar_t *canonical, cag_real_stat *out)
{
    wchar_t *nt;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    cag_file_network_open_information info;
    NTSTATUS status;

    if (!out)
        return FALSE;
    memset(out, 0, sizeof(*out));
    if (!canonical || !orig_NtQueryFullAttributesFile)
        return FALSE;

    nt = nt_path_from_canonical(canonical);
    if (!nt)
        return FALSE;

    name.Buffer = nt;
    name.Length = (USHORT)(wcslen(nt) * sizeof(wchar_t));
    name.MaximumLength = (USHORT)(name.Length + sizeof(wchar_t));
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);

    memset(&info, 0, sizeof(info));
    status = orig_NtQueryFullAttributesFile(&oa, &info);
    free(nt);
    if (!CAG_NT_SUCCESS(status))
        return FALSE; /* absent, or a path the kernel will not look at */

    out->exists = TRUE;
    out->attrs = info.FileAttributes;
    out->is_dir = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out->size = info.EndOfFile.QuadPart > 0 ? (uint64_t)info.EndOfFile.QuadPart : 0;
    out->creation_time.dwLowDateTime = (DWORD)info.CreationTime.LowPart;
    out->creation_time.dwHighDateTime = (DWORD)info.CreationTime.HighPart;
    out->access_time.dwLowDateTime = (DWORD)info.LastAccessTime.LowPart;
    out->access_time.dwHighDateTime = (DWORD)info.LastAccessTime.HighPart;
    out->write_time.dwLowDateTime = (DWORD)info.LastWriteTime.LowPart;
    out->write_time.dwHighDateTime = (DWORD)info.LastWriteTime.HighPart;
    out->change_time.dwLowDateTime = (DWORD)info.ChangeTime.LowPart;
    out->change_time.dwHighDateTime = (DWORD)info.ChangeTime.HighPart;
    return TRUE;
}

static BOOL real_load_file(const wchar_t *canonical, BYTE **data, size_t *size,
                           cag_real_stat *stat)
{
    HANDLE file = NULL;
    wchar_t *nt;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    cag_real_stat st;
    BYTE *buffer = NULL;
    size_t total = 0;
    size_t capacity;
    NTSTATUS status;

    if (data)
        *data = NULL;
    if (size)
        *size = 0;
    if (!canonical || !data || !size)
        return FALSE;
    if (!real_query_path(canonical, &st) || !st.exists || st.is_dir)
        return FALSE;
    if (stat)
        *stat = st;
    if (st.size > (uint64_t)SIZE_MAX)
        return FALSE;

    nt = nt_path_from_canonical(canonical);
    if (!nt)
        return FALSE;
    name.Buffer = nt;
    name.Length = (USHORT)(wcslen(nt) * sizeof(wchar_t));
    name.MaximumLength = (USHORT)(name.Length + sizeof(wchar_t));
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);

    memset(&iosb, 0, sizeof(iosb));
    status = orig_NtCreateFile(&file, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa,
                               &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               FILE_OPEN,
                               FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    free(nt);
    if (!CAG_NT_SUCCESS(status))
        return FALSE;

    capacity = (size_t)st.size;
    if (capacity) {
        buffer = (BYTE *)cag_malloc(capacity);
        if (!buffer) {
            cag_close_hub_close_original(file);
            return FALSE;
        }
        for (;;) {
            ULONG want;
            ULONG got;

            if (total >= capacity)
                break;
            want = (ULONG)((capacity - total) > 0x100000u ? 0x100000u : (capacity - total));
            memset(&iosb, 0, sizeof(iosb));
            status = orig_NtReadFile(file, NULL, NULL, NULL, &iosb, buffer + total, want, NULL,
                                     NULL);
            if (!CAG_NT_SUCCESS(status))
                break;
            got = (ULONG)iosb.Information;
            if (got == 0)
                break;
            total += got;
            if (got < want)
                break; /* short read: the file ended */
        }
    }

    cag_close_hub_close_original(file);

    if (total != capacity) {
        /* The file changed size under us; never hand back a partial copy. */
        free(buffer);
        return FALSE;
    }
    *data = buffer;
    *size = total;
    return TRUE;
}

static BOOL real_query_cb(void *user, const wchar_t *canonical, cag_real_stat *out)
{
    (void)user;
    return real_query_path(canonical, out);
}

static BOOL real_load_cb(void *user, const wchar_t *canonical, BYTE **data, size_t *size,
                         cag_real_stat *stat)
{
    (void)user;
    return real_load_file(canonical, data, size, stat);
}

/* Parent directory of a canonical path, or NULL for a volume root. */
static wchar_t *parent_path_of(const wchar_t *canonical)
{
    const wchar_t *slash;
    size_t len;
    wchar_t *parent;

    if (!canonical || cag_path_is_root(canonical))
        return NULL;
    slash = wcsrchr(canonical, L'\\');
    if (!slash)
        return NULL;

    len = (slash == canonical + 2) ? 3 : (size_t)(slash - canonical);
    parent = (wchar_t *)cag_malloc((len + 1) * sizeof(wchar_t));
    if (!parent)
        return NULL;
    memcpy(parent, canonical, len * sizeof(wchar_t));
    parent[len] = L'\0';
    return parent;
}

/*
 * TRUE when the immediate parent of an absent overlay path exists in the
 * store and has no real counterpart on disk. Such a subtree is virtual-only:
 * a missing child is a definite "file not found" and must not be handed to
 * the real filesystem (which would report a path error or, worse, create the
 * directory). A parent that also exists on disk is a merged directory, so a
 * missing child falls through and the real answer wins.
 */
static BOOL overlay_parent_is_virtual_only(cag_vfs *vfs, const wchar_t *canonical)
{
    wchar_t *parent_path;
    cag_node *parent;
    BOOL virtual_only = FALSE;

    parent_path = parent_path_of(canonical);
    if (!parent_path)
        return FALSE;

    cag_vfs_lock(vfs);
    parent = cag_store_lookup_locked(vfs, parent_path);
    if (parent && parent->is_dir)
        virtual_only = !real_path_exists(parent_path);
    cag_vfs_unlock(vfs);

    free(parent_path);
    return virtual_only;
}

typedef enum cag_open_route {
    CAG_ROUTE_PASS = 0,    /* not ours: forward to the original call */
    CAG_ROUTE_VIRTUAL = 1, /* answer from the store */
    CAG_ROUTE_MISS = 2     /* ours and absent: fail without touching disk */
} cag_open_route;

/* The route name the debug log records. */
static const wchar_t *route_name(cag_open_route route)
{
    switch (route) {
    case CAG_ROUTE_VIRTUAL: return L"virtual (answered from the store)";
    case CAG_ROUTE_MISS:    return L"hidden/miss (failed without touching disk)";
    default:                return L"pass (real file)";
    }
}

/*
 * Access bits that mean "this open may change the file", so with write
 * redirection on it must not become a real handle. MAXIMUM_ALLOWED is included
 * because the kernel may grant write access for it: treating it as a write is
 * the safe direction (the copy is still byte-identical to the real file).
 */
#define CAG_WRITE_INTENT                                                                  \
    (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | \
     FILE_WRITE_EA | DELETE | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED)

/* A directory is redirected when the caller is going to list it (so names
 * created in the store show up) or to change it. */
#define CAG_DIR_INTENT                                                                    \
    (FILE_LIST_DIRECTORY | GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_ATTRIBUTES | DELETE |  \
     WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED)

static BOOL access_wants_write(ACCESS_MASK access)
{
    return (access & CAG_WRITE_INTENT) != 0;
}

static BOOL disposition_creates(ULONG disposition)
{
    return disposition == FILE_CREATE || disposition == FILE_OPEN_IF ||
           disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE;
}

/*
 * Decides how NtCreateFile/NtOpenFile handles one name.
 *
 *   - a name present in the store is always virtual,
 *   - a name under a virtual-only root (Z:) is virtual or missing, never real,
 *   - under an overlay root (C:) a create whose parent directory is virtual
 *     becomes a virtual create; everything else without virtual presence
 *     passes through, except a miss inside a virtual-only subtree, which is
 *     reported as STATUS_OBJECT_NAME_NOT_FOUND,
 *   - with --virtualize-writes a real entry opened with write intent is copied
 *     into the store instead of being opened for real, a real directory that
 *     is being listed or changed becomes a store directory (whose listing
 *     merges the real children), and a create below a real directory becomes a
 *     virtual create. A name that is neither virtual nor real fails here rather
 *     than reaching the disk.
 */
static cag_open_route route_open(cag_vfs *vfs, const wchar_t *canonical, ACCESS_MASK access,
                                 ULONG disposition, NTSTATUS *miss_status)
{
    cag_node *node;
    cag_node *parent = NULL;
    wchar_t *parent_path = NULL;
    BOOL overlay;
    BOOL parent_is_virtual = FALSE;

    *miss_status = STATUS_OBJECT_NAME_NOT_FOUND;
    overlay = cag_path_is_overlay(vfs, canonical);

    cag_vfs_lock(vfs);
    node = cag_store_lookup_locked(vfs, canonical);
    if (node) {
        cag_vfs_unlock(vfs);
        return CAG_ROUTE_VIRTUAL;
    }
    /* The live layer sits above the real disk: a name another participant
     * created or wrote is ours, even when the disk has nothing (or an older
     * copy) at that path. */
    if (vfs->live && cag_store_live_has(vfs, canonical)) {
        cag_vfs_unlock(vfs);
        return CAG_ROUTE_VIRTUAL;
    }
    if (!overlay) {
        /* Virtual-only root: vfs_open_locked answers create, collision and
         * missing statuses exactly as before. */
        cag_vfs_unlock(vfs);
        return CAG_ROUTE_VIRTUAL;
    }

    parent_path = parent_path_of(canonical);
    if (parent_path) {
        parent = cag_store_lookup_locked(vfs, parent_path);
        parent_is_virtual = parent && parent->is_dir;
    }

    if (vfs->write_virtual && vfs->real_query) {
        cag_real_stat st;

        memset(&st, 0, sizeof(st));
        if (vfs->real_query(vfs->real_user, canonical, &st) && st.exists) {
            /* Copy on write: an existing entry that may be changed, or a
             * directory that is about to be listed or modified. */
            if (access_wants_write(access) ||
                (st.is_dir && (access & CAG_DIR_INTENT) != 0)) {
                cag_vfs_unlock(vfs);
                free(parent_path);
                return CAG_ROUTE_VIRTUAL;
            }
        } else if (access_wants_write(access) || disposition_creates(disposition)) {
            /* The name is not on disk. A create below a directory that exists
             * (virtual or real) lands in the store; anything else is missing,
             * and must not be handed to the disk either. */
            BOOL parent_real = FALSE;

            if (!parent_is_virtual && parent_path) {
                cag_real_stat ps;

                memset(&ps, 0, sizeof(ps));
                parent_real = vfs->real_query(vfs->real_user, parent_path, &ps) &&
                              ps.exists && ps.is_dir;
            }
            cag_vfs_unlock(vfs);
            if (parent_is_virtual || parent_real) {
                free(parent_path);
                return CAG_ROUTE_VIRTUAL;
            }
            free(parent_path);
            *miss_status = STATUS_OBJECT_PATH_NOT_FOUND;
            return CAG_ROUTE_MISS;
        }
    }

    if (parent_is_virtual) {
        BOOL createish = disposition_creates(disposition);

        if (createish) {
            cag_vfs_unlock(vfs);
            free(parent_path);
            return CAG_ROUTE_VIRTUAL;
        }
        if (!real_path_exists(parent_path)) {
            cag_vfs_unlock(vfs);
            free(parent_path);
            return CAG_ROUTE_MISS;
        }
    }

    cag_vfs_unlock(vfs);
    free(parent_path);
    return CAG_ROUTE_PASS;
}

/* TRUE when `path` is a virtual *file* the store should serve, i.e. it lives
 * under a registered root and either the root is virtual-only or the overlay
 * actually holds the name. A C:\ DLL with no virtual presence must reach the
 * real loader. */
static BOOL store_has_virtual_file(cag_vfs *vfs, const wchar_t *canonical)
{
    cag_node *node;
    BOOL found;

    cag_vfs_lock(vfs);
    node = cag_store_lookup_locked(vfs, canonical);
    found = node && !node->is_dir;
    cag_vfs_unlock(vfs);
    return found;
}

/* ------------------------------------------------------------------ */
/* Open                                                                */
/* ------------------------------------------------------------------ */

typedef struct cag_open_params {
    ACCESS_MASK access;
    ULONG share;
    ULONG disposition;
    ULONG options;
    ULONG attrs;
    BOOL virtualize; /* --virtualize-writes is on: copy the real entry in first */
} cag_open_params;

static NTSTATUS vfs_open_locked(cag_vfs *vfs, const wchar_t *canonical,
                                const cag_open_params *params, HANDLE token, ULONG *info)
{
    cag_node *node;
    cag_node *created_node = NULL;
    cag_vfile *vf;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG disposition = params->disposition;
    BOOL mirrored = FALSE;

    node = cag_store_lookup_locked(vfs, canonical);

    /*
     * Copy on write. A missing node that exists on the real filesystem is
     * materialised before the disposition is applied, so FILE_OVERWRITE /
     * FILE_SUPERSEDE truncate the store copy and never the disk. A failure
     * here is final: falling through would open the real file for writing.
     *
     * The live layer is consulted before the disk: a name another participant
     * of the same environment wrote is the current content, and the disk may be
     * older or absent.
     */
    if (!node && params->virtualize && vfs->write_virtual) {
        NTSTATUS mirror_status = STATUS_SUCCESS;

        if (vfs->live)
            node = cag_store_mirror_live_locked(vfs, canonical, &mirror_status);
        if (!node && !CAG_NT_SUCCESS(mirror_status))
            return mirror_status;
        if (!node) {
            node = cag_store_mirror_real_locked(vfs, canonical, NULL, &mirror_status);
            if (!node && !CAG_NT_SUCCESS(mirror_status))
                return mirror_status;
            mirrored = node != NULL;
        }
    }

    if (node) {
        if (node->is_dir) {
            if (params->options & FILE_NON_DIRECTORY_FILE)
                return STATUS_FILE_IS_A_DIRECTORY;
            switch (disposition) {
            case FILE_OPEN:
            case FILE_OPEN_IF:
            case FILE_SUPERSEDE:
                *info = FILE_OPENED;
                break;
            case FILE_CREATE:
                return STATUS_OBJECT_NAME_COLLISION;
            case FILE_OVERWRITE:
            case FILE_OVERWRITE_IF:
                return STATUS_ACCESS_DENIED;
            default:
                return STATUS_INVALID_PARAMETER;
            }
        } else {
            if (params->options & FILE_DIRECTORY_FILE)
                return STATUS_NOT_A_DIRECTORY;
            switch (disposition) {
            case FILE_OPEN:
            case FILE_OPEN_IF:
                *info = FILE_OPENED;
                break;
            case FILE_CREATE:
                return STATUS_OBJECT_NAME_COLLISION;
            case FILE_OVERWRITE:
            case FILE_OVERWRITE_IF:
                *info = FILE_OVERWRITTEN;
                if (!node->provider.ops->set_size(&node->provider, 0))
                    return STATUS_DISK_FULL;
                cag_store_touch_write(node);
                break;
            case FILE_SUPERSEDE:
                *info = FILE_SUPERSEDED;
                if (!node->provider.ops->set_size(&node->provider, 0))
                    return STATUS_DISK_FULL;
                cag_store_touch_write(node);
                break;
            default:
                return STATUS_INVALID_PARAMETER;
            }
        }
    } else {
        BOOL as_dir = (params->options & FILE_DIRECTORY_FILE) != 0;

        /* FILE_SUPERSEDE also creates when the name is absent. */
        if (disposition == FILE_OPEN || disposition == FILE_OVERWRITE)
            return cag_store_missing_status_any_locked(vfs, canonical);
        if (disposition != FILE_CREATE && disposition != FILE_OPEN_IF &&
            disposition != FILE_OVERWRITE_IF && disposition != FILE_SUPERSEDE)
            return STATUS_INVALID_PARAMETER;

        /*
         * A new name below a real directory needs that directory (and every
         * ancestor) to exist in the store: the node is what makes the parent's
         * enumeration merge the real children with the ones created here. A
         * component that is nowhere is a path error, exactly as on disk.
         */
        if (params->virtualize && vfs->write_virtual && cag_path_is_overlay(vfs, canonical)) {
            NTSTATUS parent_status = STATUS_SUCCESS;

            if (!cag_store_prepare_parent_locked(vfs, canonical, &parent_status))
                return parent_status;
        }

        created_node = cag_store_create_locked(vfs, canonical, as_dir, params->attrs,
                                               &status);
        if (!created_node)
            return status;
        node = created_node;
        *info = FILE_CREATED;
    }

    /*
     * Join the live layer. A node this open created, mirrored from the disk or
     * is about to change must have its bytes in the environment's shared arena
     * before the payload can touch them, so every participant sees them. An
     * arena at its cap fails the open with STATUS_DISK_FULL: a write that only
     * reached this process's heap would be exactly the invisibility this layer
     * removes.
     */
    if (vfs->live && !node->data_shared &&
        (created_node || mirrored || access_wants_write(params->access))) {
        if (cag_store_live_attach_locked(vfs, node) != CAG_OK) {
            if (created_node)
                (void)cag_store_unlink_locked(vfs, created_node);
            return STATUS_DISK_FULL;
        }
    }

    vf = cag_handle_create_locked(vfs, node, params->access, params->share, token);
    if (!vf) {
        if (created_node)
            (void)cag_store_unlink_locked(vfs, created_node);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    vf->overlay_dir = node->is_dir && cag_path_is_overlay(vfs, canonical);
    if (params->options & FILE_DELETE_ON_CLOSE)
        vf->delete_on_close = TRUE;
    /* An append-only handle starts at the end of the file, which is where NT
     * puts it for FILE_APPEND_DATA without FILE_WRITE_DATA. */
    if ((params->access & FILE_APPEND_DATA) && !(params->access & FILE_WRITE_DATA))
        vf->position.QuadPart = (LONGLONG)node->size;
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI DetourNtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                         POBJECT_ATTRIBUTES ObjectAttributes,
                                         PIO_STATUS_BLOCK IoStatusBlock,
                                         PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
                                         ULONG ShareAccess, ULONG CreateDisposition,
                                         ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    cag_open_params params;
    wchar_t *canon = NULL;
    HANDLE token;
    NTSTATUS status;
    ULONG info = 0;
    cag_resolve_result resolved;

    if (!vfs || !IoStatusBlock || !FileHandle || !open_names_vfs_file(ObjectAttributes))
        goto pass;

    resolved = resolve_path(vfs, ObjectAttributes, &canon);
    if (resolved == CAG_RESOLVE_PASS)
        goto pass;
    if (resolved == CAG_RESOLVE_BAD)
        return complete(IoStatusBlock, STATUS_OBJECT_NAME_INVALID, 0);
    if (CreateDisposition > FILE_OVERWRITE_IF) {
        free(canon);
        return complete(IoStatusBlock, STATUS_INVALID_PARAMETER, 0);
    }

    /* A path hidden by --vdelete does not exist: no disposition may open,
     * create or overwrite it, and the failure is the one the filesystem would
     * report for a name (or a parent) that is not there. With write
     * redirection on, re-creating a tombstoned name clears the tombstone --
     * the same rule the registry store applies to a deleted key. */
    {
        NTSTATUS hidden = cag_vfs_deleted_status_canonical(vfs, canon);

        if (hidden != STATUS_SUCCESS) {
            BOOL cleared = vfs->write_virtual && disposition_creates(CreateDisposition) &&
                           hidden == STATUS_OBJECT_NAME_NOT_FOUND &&
                           cag_vfs_clear_deleted_canonical(vfs, canon);

            if (!cleared) {
                cag_dbglog_write(L"file    : create %ls (access 0x%lx, disp %lu) -> hidden, 0x%08lx",
                                 canon, (unsigned long)DesiredAccess, (unsigned long)CreateDisposition,
                                 (unsigned long)hidden);
                free(canon);
                return complete(IoStatusBlock, hidden, 0);
            }
            cag_dbglog_write(L"file    : create %ls -> hidden name re-created (tombstone cleared)",
                             canon);
        }
    }

    {
        cag_open_route route;
        NTSTATUS miss_status = STATUS_OBJECT_NAME_NOT_FOUND;

        route = route_open(vfs, canon, DesiredAccess, CreateDisposition, &miss_status);
        cag_dbglog_write(L"file    : create %ls (access 0x%lx, disp %lu) -> %ls", canon,
                         (unsigned long)DesiredAccess, (unsigned long)CreateDisposition,
                         route_name(route));
        if (route == CAG_ROUTE_PASS) {
            free(canon);
            goto pass;
        }
        if (route == CAG_ROUTE_MISS) {
            free(canon);
            return complete(IoStatusBlock, miss_status, 0);
        }
    }

    token = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!token) {
        free(canon);
        return complete(IoStatusBlock, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    params.access = DesiredAccess;
    params.share = ShareAccess;
    params.disposition = CreateDisposition;
    params.options = CreateOptions;
    params.attrs = FileAttributes;
    params.virtualize = vfs->write_virtual;

    cag_vfs_lock(vfs);
    status = vfs_open_locked(vfs, canon, &params, token, &info);
    cag_vfs_unlock(vfs);
    cag_dbglog_write(L"file    : store open %ls (access 0x%lx, disp %lu) -> status 0x%08lx%s",
                     canon, (unsigned long)DesiredAccess, (unsigned long)CreateDisposition,
                     (unsigned long)status,
                     vfs->write_virtual && access_wants_write(DesiredAccess)
                         ? L" (write intent: served from the store, never the disk)" : L"");
    free(canon);

    if (!CAG_NT_SUCCESS(status)) {
        cag_close_hub_close_original(token);
        return complete(IoStatusBlock, status, 0);
    }

    *FileHandle = token;
    (void)AllocationSize;
    (void)EaBuffer;
    (void)EaLength;
    return complete(IoStatusBlock, STATUS_SUCCESS, info);

pass:
    return orig_NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                             AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
                             CreateOptions, EaBuffer, EaLength);
}

static NTSTATUS NTAPI DetourNtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                       POBJECT_ATTRIBUTES ObjectAttributes,
                                       PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess,
                                       ULONG OpenOptions)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    cag_open_params params;
    wchar_t *canon = NULL;
    HANDLE token;
    NTSTATUS status;
    ULONG info = 0;
    cag_resolve_result resolved;

    if (!vfs || !IoStatusBlock || !FileHandle || !open_names_vfs_file(ObjectAttributes))
        goto pass;

    resolved = resolve_path(vfs, ObjectAttributes, &canon);
    if (resolved == CAG_RESOLVE_PASS)
        goto pass;
    if (resolved == CAG_RESOLVE_BAD)
        return complete(IoStatusBlock, STATUS_OBJECT_NAME_INVALID, 0);

    {
        NTSTATUS hidden = cag_vfs_deleted_status_canonical(vfs, canon);

        if (hidden != STATUS_SUCCESS) {
            cag_dbglog_write(L"file    : open %ls (access 0x%lx) -> hidden, 0x%08lx", canon,
                             (unsigned long)DesiredAccess, (unsigned long)hidden);
            free(canon);
            return complete(IoStatusBlock, hidden, 0);
        }
    }

    {
        cag_open_route route;
        NTSTATUS miss_status = STATUS_OBJECT_NAME_NOT_FOUND;

        route = route_open(vfs, canon, DesiredAccess, FILE_OPEN, &miss_status);
        cag_dbglog_write(L"file    : open %ls (access 0x%lx) -> %ls", canon,
                         (unsigned long)DesiredAccess, route_name(route));
        if (route == CAG_ROUTE_PASS) {
            free(canon);
            goto pass;
        }
        if (route == CAG_ROUTE_MISS) {
            free(canon);
            return complete(IoStatusBlock, miss_status, 0);
        }
    }

    token = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!token) {
        free(canon);
        return complete(IoStatusBlock, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    params.access = DesiredAccess;
    params.share = ShareAccess;
    params.disposition = FILE_OPEN;
    params.options = OpenOptions;
    params.attrs = 0;
    params.virtualize = vfs->write_virtual;

    cag_vfs_lock(vfs);
    status = vfs_open_locked(vfs, canon, &params, token, &info);
    cag_vfs_unlock(vfs);
    cag_dbglog_write(L"file    : store open %ls (access 0x%lx) -> status 0x%08lx%s", canon,
                     (unsigned long)DesiredAccess, (unsigned long)status,
                     vfs->write_virtual && access_wants_write(DesiredAccess)
                         ? L" (write intent: copy-on-write into the store)" : L"");
    free(canon);

    if (!CAG_NT_SUCCESS(status)) {
        cag_close_hub_close_original(token);
        return complete(IoStatusBlock, status, 0);
    }

    *FileHandle = token;
    return complete(IoStatusBlock, STATUS_SUCCESS, info);

pass:
    return orig_NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                           ShareAccess, OpenOptions);
}

/*
 * NtClose handler registered with the shared close hub (close_hub.c owns the
 * single detour). Returns TRUE when the handle was one of our open-file tokens
 * or one of the sections we built for a virtual file.
 */
static BOOL vfs_close_handler(void *user, HANDLE Handle)
{
    cag_vfs *vfs = (cag_vfs *)user;
    BOOL was_token = FALSE;

    if (cag_section_close(Handle)) {
        cag_close_hub_close_original(Handle);
        return TRUE;
    }

    if (vfs) {
        cag_vfs_lock(vfs);
        {
            cag_vfile *vf = cag_handle_lookup_locked(vfs, Handle);

            if (vf) {
                cag_handle_remove_locked(vfs, vf);
                if (vf->delete_on_close && vf->node && !vf->node->deleted)
                    (void)cag_store_delete_locked(vfs, vf->node, TRUE);
                cag_handle_free_locked(vfs, vf);
                was_token = TRUE;
            }
        }
        cag_vfs_unlock(vfs);
    }

    if (was_token) {
        cag_close_hub_close_original(Handle);
        return TRUE;
    }
    return FALSE;
}

/* ------------------------------------------------------------------ */
/* Read / write                                                        */
/* ------------------------------------------------------------------ */

static NTSTATUS NTAPI DetourNtReadFile(HANDLE FileHandle, HANDLE Event,
                                       PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
                                       PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer,
                                       ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    cag_vfile *vf;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG transferred = 0;
    uint64_t offset = 0;
    BOOL use_explicit = FALSE;

    (void)Key;
    if (!vfs || !IoStatusBlock)
        goto pass;

    cag_vfs_lock(vfs);
    vf = cag_handle_lookup_locked(vfs, FileHandle);
    if (!vf) {
        cag_vfs_unlock(vfs);
        goto pass;
    }

    if (ApcRoutine) {
        status = STATUS_NOT_IMPLEMENTED;
    } else if (vf->node->is_dir) {
        status = STATUS_INVALID_DEVICE_REQUEST;
    } else if (!cag_access_allows_read(vf->access)) {
        status = STATUS_ACCESS_DENIED;
    } else if (Length != 0 && !Buffer) {
        status = STATUS_INVALID_PARAMETER;
    } else if (Length == 0) {
        status = STATUS_SUCCESS;
    } else {
        if (ByteOffset) {
            if (ByteOffset->QuadPart < 0) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                offset = (uint64_t)ByteOffset->QuadPart;
                use_explicit = TRUE;
            }
        } else {
            offset = vf->position.QuadPart < 0 ? 0 : (uint64_t)vf->position.QuadPart;
        }

        if (status == STATUS_SUCCESS) {
            uint64_t file_size = vf->node->provider.ops->get_size(&vf->node->provider);

            if (offset >= file_size) {
                status = STATUS_END_OF_FILE;
            } else {
                ULONG to_read = Length;
                ULONG done = 0;

                if ((uint64_t)to_read > file_size - offset)
                    to_read = (ULONG)(file_size - offset);
                if (!vf->node->provider.ops->read(&vf->node->provider, offset, Buffer,
                                                  to_read, &done)) {
                    status = STATUS_IO_DEVICE_ERROR;
                } else {
                    transferred = done;
                    if (!use_explicit)
                        vf->position.QuadPart = (LONGLONG)(offset + done);
                    cag_store_touch_access(vf->node);
                }
            }
        }
    }
    cag_vfs_unlock(vfs);

    if (Event)
        SetEvent(Event);
    return complete(IoStatusBlock, status, transferred);

pass:
    return orig_NtReadFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
                           Length, ByteOffset, Key);
}

static NTSTATUS NTAPI DetourNtWriteFile(HANDLE FileHandle, HANDLE Event,
                                        PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
                                        PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer,
                                        ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    cag_vfile *vf;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG transferred = 0;
    uint64_t offset = 0;
    BOOL use_explicit = FALSE;

    (void)Key;
    if (!vfs || !IoStatusBlock)
        goto pass;

    cag_vfs_lock(vfs);
    vf = cag_handle_lookup_locked(vfs, FileHandle);
    if (!vf) {
        cag_vfs_unlock(vfs);
        goto pass;
    }

    if (ApcRoutine) {
        status = STATUS_NOT_IMPLEMENTED;
    } else if (vf->node->is_dir) {
        status = STATUS_INVALID_DEVICE_REQUEST;
    } else if (!cag_access_allows_write(vf->access)) {
        status = STATUS_ACCESS_DENIED;
    } else if (Length != 0 && !Buffer) {
        status = STATUS_INVALID_PARAMETER;
    } else if (Length == 0) {
        status = STATUS_SUCCESS;
    } else {
        if (ByteOffset) {
            if (ByteOffset->QuadPart < 0) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                offset = (uint64_t)ByteOffset->QuadPart;
                use_explicit = TRUE;
            }
        } else {
            offset = vf->position.QuadPart < 0 ? 0 : (uint64_t)vf->position.QuadPart;
        }

        if (status == STATUS_SUCCESS) {
            ULONG done = 0;

            if (!vf->node->provider.ops->write(&vf->node->provider, offset, Buffer, Length,
                                               &done)) {
                status = STATUS_DISK_FULL;
            } else {
                transferred = done;
                if (!use_explicit)
                    vf->position.QuadPart = (LONGLONG)(offset + done);
                cag_store_touch_write(vf->node);
            }
        }
    }
    cag_vfs_unlock(vfs);

    if (Event)
        SetEvent(Event);
    return complete(IoStatusBlock, status, transferred);

pass:
    return orig_NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
                            Length, ByteOffset, Key);
}

/* ------------------------------------------------------------------ */
/* Query / set information                                             */
/* ------------------------------------------------------------------ */

static NTSTATUS NTAPI DetourNtQueryInformationFile(HANDLE FileHandle,
                                                   PIO_STATUS_BLOCK IoStatusBlock,
                                                   PVOID FileInformation, ULONG Length,
                                                   FILE_INFORMATION_CLASS FileInformationClass)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    cag_vfile *vf;
    NTSTATUS status;
    ULONG written = 0;

    if (!vfs || !IoStatusBlock)
        goto pass;

    cag_vfs_lock(vfs);
    vf = cag_handle_lookup_locked(vfs, FileHandle);
    if (!vf) {
        cag_vfs_unlock(vfs);
        goto pass;
    }
    status = cag_info_query_file(vfs, vf, FileInformation, Length,
                                 (ULONG)FileInformationClass, &written);
    cag_vfs_unlock(vfs);

    return complete(IoStatusBlock, status, CAG_NT_SUCCESS(status) ? written : 0);

pass:
    return orig_NtQueryInformationFile(FileHandle, IoStatusBlock, FileInformation, Length,
                                       FileInformationClass);
}

static NTSTATUS NTAPI DetourNtSetInformationFile(HANDLE FileHandle,
                                                 PIO_STATUS_BLOCK IoStatusBlock,
                                                 PVOID FileInformation, ULONG Length,
                                                 FILE_INFORMATION_CLASS FileInformationClass)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    cag_vfile *vf;
    NTSTATUS status;

    if (!vfs || !IoStatusBlock)
        goto pass;

    cag_vfs_lock(vfs);
    vf = cag_handle_lookup_locked(vfs, FileHandle);
    if (!vf) {
        cag_vfs_unlock(vfs);
        goto pass;
    }
    status = cag_info_set_file(vfs, vf, FileInformation, Length,
                               (ULONG)FileInformationClass);
    cag_vfs_unlock(vfs);

    return complete(IoStatusBlock, status, 0);

pass:
    return orig_NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length,
                                     FileInformationClass);
}

/* ------------------------------------------------------------------ */
/* Path-based attributes                                               */
/* ------------------------------------------------------------------ */

static NTSTATUS query_attributes_common(POBJECT_ATTRIBUTES ObjectAttributes, PVOID Buffer,
                                        ULONG Length, BOOL network)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    wchar_t *canon = NULL;
    cag_resolve_result resolved;
    NTSTATUS status;
    cag_node *node;

    if (!vfs)
        return network ? orig_NtQueryFullAttributesFile(ObjectAttributes, Buffer)
                       : orig_NtQueryAttributesFile(ObjectAttributes, Buffer);

    if (!open_names_vfs_file(ObjectAttributes))
        return network ? orig_NtQueryFullAttributesFile(ObjectAttributes, Buffer)
                       : orig_NtQueryAttributesFile(ObjectAttributes, Buffer);

    resolved = resolve_path(vfs, ObjectAttributes, &canon);
    if (resolved == CAG_RESOLVE_BAD)
        return STATUS_OBJECT_NAME_INVALID;
    if (resolved == CAG_RESOLVE_PASS)
        return network ? orig_NtQueryFullAttributesFile(ObjectAttributes, Buffer)
                       : orig_NtQueryAttributesFile(ObjectAttributes, Buffer);

    /* GetFileAttributes(Ex) reaches the store through here. A --vdelete entry
     * answers exactly as the filesystem would for a name that is not there. */
    {
        NTSTATUS hidden = cag_vfs_deleted_status_canonical(vfs, canon);

        if (hidden != STATUS_SUCCESS) {
            free(canon);
            return hidden;
        }
    }

    cag_vfs_lock(vfs);
    node = cag_store_lookup_locked(vfs, canon);
    if (!node && vfs->live)
        node = cag_store_mirror_live_locked(vfs, canon, NULL);
    if (!node) {
        if (cag_path_is_overlay(vfs, canon))
            status = STATUS_OBJECT_NAME_NOT_FOUND; /* provisional: may fall through */
        else
            status = cag_store_missing_status_locked(vfs, canon);
    } else {
        status = cag_info_query_basic(vfs, node, network, Buffer, Length);
    }
    cag_vfs_unlock(vfs);

    if (!node && cag_path_is_overlay(vfs, canon)) {
        if (overlay_parent_is_virtual_only(vfs, canon)) {
            free(canon);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        free(canon);
        return network ? orig_NtQueryFullAttributesFile(ObjectAttributes, Buffer)
                       : orig_NtQueryAttributesFile(ObjectAttributes, Buffer);
    }

    free(canon);
    return status;
}

static NTSTATUS NTAPI DetourNtQueryAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes,
                                                  PVOID FileBasicInformation)
{
    return query_attributes_common(ObjectAttributes, FileBasicInformation,
                                   sizeof(cag_file_basic_information), FALSE);
}

static NTSTATUS NTAPI DetourNtQueryFullAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes,
                                                      PVOID FileNetworkOpenInformation)
{
    return query_attributes_common(ObjectAttributes, FileNetworkOpenInformation,
                                   sizeof(cag_file_network_open_information), TRUE);
}

/* ------------------------------------------------------------------ */
/* Object queries                                                      */
/* ------------------------------------------------------------------ */

/*
 * A virtual file handle is an event token, so the kernel reports an anonymous
 * "Event" object. File identity walkers - GetFinalPathNameByHandleW in
 * particular - ask NtQueryObject for the object's name and type, and a real
 * file answers \Device\HarddiskVolumeN\... and "File". Answer the same three
 * object-information classes for tokens and let everything else through:
 *
 *   0 ObjectBasicInformation  - the private 96-byte layout Win11 returns
 *   1 ObjectNameInformation   - "\??\" + the virtual path (NT DOS form)
 *   2 ObjectTypeInformation   - type name "File"
 *
 * The name is what GetFinalPathNameByHandleW turns into "\\?\Z:\...". This is
 * an emulation of the kernel's bookkeeping, not of any answer: the path is the
 * one the handle is actually bound to.
 */

#define CAG_ObjectBasicInformation 0
#define CAG_ObjectNameInformation 1
#define CAG_ObjectTypeInformation 2

/* The SDK only declares the public prefixes of these two; the rest is the
 * kernel's private tail, kept so the sizes match what NT reports. */
typedef struct cag_object_type_information {
    UNICODE_STRING TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    ULONG TotalPagedPoolUsage;
    ULONG TotalNonPagedPoolUsage;
    ULONG TotalNamePoolUsage;
    ULONG TotalHandleTableUsage;
    ULONG HighWaterNumberOfObjects;
    ULONG HighWaterNumberOfHandles;
    ULONG HighWaterPagedPoolUsage;
    ULONG HighWaterNonPagedPoolUsage;
    ULONG HighWaterNamePoolUsage;
    ULONG HighWaterHandleTableUsage;
    ULONG InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG ValidAccessMask;
    BOOLEAN SecurityRequired;
    BOOLEAN MaintainHandleCount;
    UCHAR TypeIndex;
    CHAR ReservedByte;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
} cag_object_type_information; /* 104 bytes */

typedef struct cag_object_basic_information {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolUsage;
    ULONG NonPagedPoolUsage;
    ULONG Reserved[3];
    ULONG NameInformationLength;
    ULONG TypeInformationLength;
    ULONG SecurityDescriptorLength;
    LARGE_INTEGER CreateTime;
    ULONG Reserved2[9]; /* Win11 returns 96 bytes; zero the private tail */
} cag_object_basic_information; /* 96 bytes */

static const wchar_t g_object_type_file[] = L"File";

static ULONG align8(ULONG value)
{
    return (value + 7u) & ~7u;
}

typedef struct cag_object_name_information {
    UNICODE_STRING Name;
} cag_object_name_information;

/* Byte length of "\??\" + path, or 0 when a UNICODE_STRING cannot carry it.
 * UNICODE_STRING.Length is 16 bits, so a name of 32766 characters or more has
 * no representable length; truncating the field would hand the caller a prefix
 * of the path as if it were the whole name. */
static ULONG object_name_bytes(const wchar_t *path)
{
    size_t chars = wcslen(path) + 4;

    if (chars > 0xFFFFu / sizeof(wchar_t))
        return 0;
    return (ULONG)(chars * sizeof(wchar_t));
}

static ULONG name_information_length(cag_vfile *vf)
{
    wchar_t *path = cag_node_path(vf->node);
    ULONG bytes;

    if (!path)
        return 0;
    bytes = object_name_bytes(path);
    free(path);
    if (!bytes)
        return 0;
    return align8(sizeof(UNICODE_STRING) + bytes);
}

static NTSTATUS query_object_name(cag_vfile *vf, PVOID buf, ULONG len, PULONG ret)
{
    wchar_t *path = cag_node_path(vf->node);
    size_t chars;
    ULONG bytes;
    ULONG need;
    cag_object_name_information *ni;

    if (!path)
        return STATUS_INSUFFICIENT_RESOURCES;
    chars = wcslen(path);
    bytes = object_name_bytes(path);
    if (!bytes) {
        free(path);
        return STATUS_OBJECT_NAME_INVALID; /* not representable in a UNICODE_STRING */
    }
    need = align8(sizeof(UNICODE_STRING) + bytes);
    if (ret)
        *ret = need;
    if (!buf || len < sizeof(UNICODE_STRING)) {
        free(path);
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    ni = (cag_object_name_information *)buf;
    ni->Name.Length = 0;
    ni->Name.MaximumLength = (USHORT)bytes;
    ni->Name.Buffer = NULL;
    if (len < need) {
        /* NT fills the lengths it would need and asks for a bigger buffer. */
        ni->Name.Length = (USHORT)bytes;
        free(path);
        return STATUS_BUFFER_OVERFLOW;
    }
    ni->Name.Length = (USHORT)bytes;
    ni->Name.MaximumLength = (USHORT)bytes;
    ni->Name.Buffer = (PWSTR)((BYTE *)buf + sizeof(UNICODE_STRING));
    memcpy(ni->Name.Buffer, L"\\??\\", 4 * sizeof(wchar_t));
    memcpy(ni->Name.Buffer + 4, path, chars * sizeof(wchar_t));
    free(path);
    return STATUS_SUCCESS;
}

static NTSTATUS query_object_type(PVOID buf, ULONG len, PULONG ret)
{
    ULONG bytes = (ULONG)(wcslen(g_object_type_file) * sizeof(wchar_t));
    ULONG need = align8(sizeof(cag_object_type_information) + bytes);
    cag_object_type_information *ti;

    if (ret)
        *ret = need;
    if (!buf || len < sizeof(cag_object_type_information))
        return STATUS_INFO_LENGTH_MISMATCH;
    ti = (cag_object_type_information *)buf;
    memset(ti, 0, len < need ? len : need);
    ti->TypeName.Length = (USHORT)bytes;
    ti->TypeName.MaximumLength = (USHORT)bytes;
    ti->TypeName.Buffer = (PWSTR)((BYTE *)buf + sizeof(cag_object_type_information));
    memcpy(ti->TypeName.Buffer, g_object_type_file, bytes);
    ti->InvalidAttributes = 0xFFFFFFFFu;
    ti->GenericMapping.GenericRead = FILE_GENERIC_READ;
    ti->GenericMapping.GenericWrite = FILE_GENERIC_WRITE;
    ti->GenericMapping.GenericExecute = FILE_GENERIC_EXECUTE;
    ti->GenericMapping.GenericAll = FILE_ALL_ACCESS;
    ti->ValidAccessMask = FILE_ALL_ACCESS;
    ti->PoolType = 1; /* NonPagedPool */
    if (len < need)
        return STATUS_BUFFER_OVERFLOW;
    return STATUS_SUCCESS;
}

static NTSTATUS query_object_basic(cag_vfile *vf, PVOID buf, ULONG len, PULONG ret)
{
    cag_object_basic_information *bi;
    ULONG name_len = name_information_length(vf);
    ULONG type_len = align8(sizeof(cag_object_type_information) +
                            (ULONG)(wcslen(g_object_type_file) * sizeof(wchar_t)));
    ULONG need = sizeof(cag_object_basic_information);

    if (ret)
        *ret = need;
    if (!buf || len < need)
        return STATUS_INFO_LENGTH_MISMATCH;
    bi = (cag_object_basic_information *)buf;
    memset(bi, 0, need);
    bi->Attributes = 0;
    /* The granted access of the open, plus what every file handle carries. */
    bi->GrantedAccess = vf->access | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    bi->HandleCount = 1;
    bi->PointerCount = 1;
    bi->NameInformationLength = name_len;
    bi->TypeInformationLength = type_len;
    bi->SecurityDescriptorLength = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS query_object_locked(cag_vfile *vf, ULONG info_class, PVOID buf, ULONG len,
                                    PULONG ret)
{
    switch (info_class) {
    case CAG_ObjectBasicInformation:
        return query_object_basic(vf, buf, len, ret);
    case CAG_ObjectNameInformation:
        return query_object_name(vf, buf, len, ret);
    case CAG_ObjectTypeInformation:
        return query_object_type(buf, len, ret);
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}

static NTSTATUS NTAPI DetourNtQueryObject(HANDLE Handle, ULONG ObjectInformationClass,
                                          PVOID ObjectInformation, ULONG ObjectInformationLength,
                                          PULONG ReturnLength)
{
    cag_vfs *vfs = cag_engine_vfs_internal();

    if (vfs && (ObjectInformationClass == CAG_ObjectBasicInformation ||
                ObjectInformationClass == CAG_ObjectNameInformation ||
                ObjectInformationClass == CAG_ObjectTypeInformation)) {
        cag_vfile *vf;
        NTSTATUS status = STATUS_INVALID_HANDLE;

        cag_vfs_lock(vfs);
        vf = cag_handle_lookup_locked(vfs, Handle);
        if (vf)
            status = query_object_locked(vf, ObjectInformationClass, ObjectInformation,
                                         ObjectInformationLength, ReturnLength);
        cag_vfs_unlock(vfs);
        if (vf)
            return status;
    }

    return orig_NtQueryObject(Handle, ObjectInformationClass, ObjectInformation,
                              ObjectInformationLength, ReturnLength);
}

/* ------------------------------------------------------------------ */
/* Directory enumeration                                               */
/* ------------------------------------------------------------------ */

/* Caller must hold the store lock. */
static NTSTATUS query_directory_locked(cag_vfs *vfs, cag_vfile *vf,
                                       PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
                                       ULONG Length, FILE_INFORMATION_CLASS FileInformationClass,
                                       BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName,
                                       BOOLEAN RestartScan)
{
    wchar_t *pattern = NULL;
    NTSTATUS status;
    ULONG written = 0;

    if (FileName && FileName->Length) {
        pattern = copy_unicode_dup(FileName);
        if (!pattern)
            return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = cag_info_query_directory(vfs, vf, FileInformation, Length,
                                      (ULONG)FileInformationClass, ReturnSingleEntry,
                                      pattern, RestartScan, &written);
    free(pattern);
    return complete(IoStatusBlock, status, CAG_NT_SUCCESS(status) ? written : 0);
}

static NTSTATUS NTAPI DetourNtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event,
                                                 PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
                                                 PIO_STATUS_BLOCK IoStatusBlock,
                                                 PVOID FileInformation, ULONG Length,
                                                 FILE_INFORMATION_CLASS FileInformationClass,
                                                 BOOLEAN ReturnSingleEntry,
                                                 PUNICODE_STRING FileName, BOOLEAN RestartScan)
{
    cag_vfs *vfs = cag_engine_vfs_internal();

    if (vfs) {
        cag_vfile *vf;
        NTSTATUS status;

        cag_vfs_lock(vfs);
        vf = cag_handle_lookup_locked(vfs, FileHandle);
        if (vf) {
            status = query_directory_locked(vfs, vf, IoStatusBlock, FileInformation, Length,
                                            FileInformationClass, ReturnSingleEntry, FileName,
                                            RestartScan);
            cag_vfs_unlock(vfs);
            return status;
        }
        cag_vfs_unlock(vfs);
    }
    return orig_NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                                     FileInformation, Length, FileInformationClass,
                                     ReturnSingleEntry, FileName, RestartScan);
}

static NTSTATUS NTAPI DetourNtQueryDirectoryFileEx(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, ULONG QueryFlags, PUNICODE_STRING FileName)
{
    cag_vfs *vfs = cag_engine_vfs_internal();

    if (vfs) {
        cag_vfile *vf;
        NTSTATUS status;

        cag_vfs_lock(vfs);
        vf = cag_handle_lookup_locked(vfs, FileHandle);
        if (vf) {
            status = query_directory_locked(
                vfs, vf, IoStatusBlock, FileInformation, Length, FileInformationClass,
                (QueryFlags & SL_RETURN_SINGLE_ENTRY) != 0, FileName,
                (QueryFlags & SL_RESTART_SCAN) != 0);
            cag_vfs_unlock(vfs);
            return status;
        }
        cag_vfs_unlock(vfs);
    }
    return orig_NtQueryDirectoryFileEx(FileHandle, Event, ApcRoutine, ApcContext,
                                       IoStatusBlock, FileInformation, Length,
                                       FileInformationClass, QueryFlags, FileName);
}

/* ------------------------------------------------------------------ */
/* Volume / flush                                                      */
/* ------------------------------------------------------------------ */

static NTSTATUS NTAPI DetourNtQueryVolumeInformationFile(
    HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FsInformation, ULONG Length,
    ULONG FsInformationClass)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    cag_vfile *vf;
    NTSTATUS status;
    ULONG written = 0;

    if (!vfs || !IoStatusBlock)
        goto pass;

    cag_vfs_lock(vfs);
    vf = cag_handle_lookup_locked(vfs, FileHandle);
    if (!vf) {
        cag_vfs_unlock(vfs);
        goto pass;
    }
    status = cag_info_query_volume(vfs, vf, FsInformation, Length,
                                   (ULONG)FsInformationClass, &written);
    cag_vfs_unlock(vfs);

    return complete(IoStatusBlock, status, CAG_NT_SUCCESS(status) ? written : 0);

pass:
    return orig_NtQueryVolumeInformationFile(FileHandle, IoStatusBlock, FsInformation,
                                             Length, FsInformationClass);
}

static NTSTATUS NTAPI DetourNtFlushBuffersFile(HANDLE FileHandle,
                                                PIO_STATUS_BLOCK IoStatusBlock)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    BOOL is_token = FALSE;

    if (vfs) {
        cag_vfs_lock(vfs);
        is_token = cag_handle_lookup_locked(vfs, FileHandle) != NULL;
        cag_vfs_unlock(vfs);
    }
    if (!is_token)
        return orig_NtFlushBuffersFile(FileHandle, IoStatusBlock);
    return complete(IoStatusBlock, STATUS_SUCCESS, 0);
}

/* ------------------------------------------------------------------ */
/* Sections (memory-mapped virtual files)                              */
/* ------------------------------------------------------------------ */

/*
 * A virtual file handle is an event token, so the kernel cannot section it.
 * For a token, build an anonymous section that already contains the file and
 * hand that back instead. SEC_IMAGE goes through the image substitution in
 * vfs_section.c: an anonymous SizeOfImage section plus PE expansion at map
 * time, which keeps the real loader in charge of the load. IL-only images are
 * still refused so the CLR maps the file flat instead. Every other call - the
 * overwhelming majority - goes straight to the original.
 */
static NTSTATUS NTAPI DetourNtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
                                            POBJECT_ATTRIBUTES ObjectAttributes,
                                            PLARGE_INTEGER MaximumSize,
                                            ULONG SectionPageProtection,
                                            ULONG AllocationAttributes, HANDLE FileHandle)
{
    cag_vfs *vfs = cag_engine_vfs_internal();

    if (vfs && FileHandle && SectionHandle) {
        BOOL is_token;

        cag_vfs_lock(vfs);
        is_token = cag_handle_lookup_locked(vfs, FileHandle) != NULL;
        cag_vfs_unlock(vfs);

        if (is_token) {
            NTSTATUS status;
            BOOL image = (AllocationAttributes & SEC_IMAGE) == SEC_IMAGE;

            status = cag_section_create_for_token(
                vfs, FileHandle, image,
                MaximumSize && MaximumSize->QuadPart > 0 ? (ULONG64)MaximumSize->QuadPart : 0,
                SectionPageProtection, DesiredAccess, SectionHandle);

            if (CAG_NT_SUCCESS(status)) {
                cag_log(image ? "vfs: image section substituted for a virtual file"
                              : "vfs: data section for a virtual file");
                return status;
            }
            if (image) {
                /* Not a native image (IL-only, or not a PE at all): the caller
                 * gets STATUS_INVALID_IMAGE_FORMAT and takes its flat path. */
                cag_log("vfs: image mapping refused for a virtual file (status 0x%08lx)",
                        (unsigned long)status);
                return status;
            }
            /* Otherwise forward: the original returns the proper NTSTATUS for
             * a handle that is not a file object. */
        }
    }

    return orig_NtCreateSection(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize,
                                SectionPageProtection, AllocationAttributes, FileHandle);
}

/* Map a substituted image section: the real mapping, then PE expansion. */
static NTSTATUS NTAPI DetourNtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle,
                                               PVOID *BaseAddress, ULONG_PTR ZeroBits,
                                               SIZE_T CommitSize, PLARGE_INTEGER SectionOffset,
                                               PSIZE_T ViewSize, ULONG InheritDisposition,
                                               ULONG AllocationType, ULONG Win32Protect)
{
    NTSTATUS status;

    if (SectionHandle &&
        cag_section_map_view(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize,
                             SectionOffset, ViewSize, InheritDisposition, AllocationType,
                             Win32Protect, &status))
        return status;

    return orig_NtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits,
                                   CommitSize, SectionOffset, ViewSize, InheritDisposition,
                                   AllocationType, Win32Protect);
}

static NTSTATUS NTAPI DetourNtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress)
{
    NTSTATUS status = orig_NtUnmapViewOfSection(ProcessHandle, BaseAddress);

    if (CAG_NT_SUCCESS(status))
        cag_section_unmap_view(ProcessHandle, BaseAddress);
    return status;
}

/* The loader believes it mapped an image section: answer from the PE. */
static NTSTATUS NTAPI DetourNtQuerySection(HANDLE SectionHandle, ULONG SectionInformationClass,
                                           PVOID SectionInformation,
                                           SIZE_T SectionInformationLength,
                                           PSIZE_T ReturnLength)
{
    NTSTATUS status;

    if (SectionHandle &&
        cag_section_query(SectionHandle, SectionInformationClass, SectionInformation,
                          SectionInformationLength, ReturnLength, &status))
        return status;

    return orig_NtQuerySection(SectionHandle, SectionInformationClass, SectionInformation,
                               SectionInformationLength, ReturnLength);
}

/* ------------------------------------------------------------------ */
/* Real directory listing for overlay roots                            */
/* ------------------------------------------------------------------ */

static BOOL real_entry_append(cag_dir_entry **list, ULONG *count, ULONG *cap,
                              const cag_file_id_both_directory_information *e, size_t chars)
{
    cag_dir_entry *slot;
    cag_dir_entry *grown;
    ULONG new_cap;

    if (*count == *cap) {
        new_cap = *cap ? *cap * 2 : 32;
        grown = (cag_dir_entry *)cag_realloc(*list, new_cap * sizeof(*grown));
        if (!grown)
            return FALSE;
        *list = grown;
        *cap = new_cap;
    }

    slot = &(*list)[*count];
    memset(slot, 0, sizeof(*slot));
    slot->name = (wchar_t *)cag_malloc((chars + 1) * sizeof(wchar_t));
    if (!slot->name)
        return FALSE;
    memcpy(slot->name, e->FileName, chars * sizeof(wchar_t));
    slot->name[chars] = L'\0';
    slot->attrs = e->FileAttributes;
    slot->size = (uint64_t)e->EndOfFile.QuadPart;
    slot->file_id = (uint64_t)e->FileId.QuadPart;
    slot->is_dir = (e->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    slot->real = TRUE;
    slot->creation_time.dwLowDateTime = (DWORD)e->CreationTime.LowPart;
    slot->creation_time.dwHighDateTime = (DWORD)e->CreationTime.HighPart;
    slot->access_time.dwLowDateTime = (DWORD)e->LastAccessTime.LowPart;
    slot->access_time.dwHighDateTime = (DWORD)e->LastAccessTime.HighPart;
    slot->write_time.dwLowDateTime = (DWORD)e->LastWriteTime.LowPart;
    slot->write_time.dwHighDateTime = (DWORD)e->LastWriteTime.HighPart;
    slot->change_time.dwLowDateTime = (DWORD)e->ChangeTime.LowPart;
    slot->change_time.dwHighDateTime = (DWORD)e->ChangeTime.HighPart;
    (*count)++;
    return TRUE;
}

/*
 * Lists a real directory through the untampered trampolines, for the merge in
 * vfs_info.c. Returns FALSE when the directory does not exist on disk (a
 * purely virtual directory), TRUE with zero entries when it exists but the
 * pattern matches nothing. Names are heap copies owned by the caller.
 */
static BOOL enum_real_dir(void *user, const wchar_t *canonical_dir,
                          const wchar_t *pattern, cag_dir_entry **out, ULONG *out_count)
{
    HANDLE dir = NULL;
    wchar_t *nt;
    UNICODE_STRING name;
    UNICODE_STRING mask;
    UNICODE_STRING *mask_ptr = NULL;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    BYTE *buffer;
    ULONG buffer_len = 64 * 1024;
    cag_dir_entry *list = NULL;
    ULONG count = 0;
    ULONG cap = 0;
    BOOLEAN first = TRUE;
    NTSTATUS status;

    (void)user;
    *out = NULL;
    *out_count = 0;
    if (!canonical_dir || !orig_NtCreateFile || !orig_NtQueryDirectoryFile)
        return FALSE;

    nt = nt_path_from_canonical(canonical_dir);
    if (!nt)
        return FALSE;
    name.Buffer = nt;
    name.Length = (USHORT)(wcslen(nt) * sizeof(wchar_t));
    name.MaximumLength = (USHORT)(name.Length + sizeof(wchar_t));
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);

    status = orig_NtCreateFile(&dir,
                               FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa,
                               &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               FILE_OPEN,
                               FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    free(nt);
    if (!CAG_NT_SUCCESS(status))
        return FALSE;

    buffer = (BYTE *)cag_malloc(buffer_len);
    if (!buffer) {
        cag_close_hub_close_original(dir);
        return FALSE;
    }

    memset(&mask, 0, sizeof(mask));
    if (pattern && pattern[0]) {
        mask.Buffer = (PWSTR)pattern;
        mask.Length = (USHORT)(wcslen(pattern) * sizeof(wchar_t));
        mask.MaximumLength = (USHORT)(mask.Length + sizeof(wchar_t));
        mask_ptr = &mask;
    }

    for (;;) {
        ULONG_PTR offset = 0;

        status = orig_NtQueryDirectoryFile(
            dir, NULL, NULL, NULL, &iosb, buffer, buffer_len,
            (FILE_INFORMATION_CLASS)CAG_FileIdBothDirectoryInformation, FALSE,
            first ? mask_ptr : NULL, first);
        if (!CAG_NT_SUCCESS(status))
            break;

        while (offset < iosb.Information) {
            cag_file_id_both_directory_information *e =
                (cag_file_id_both_directory_information *)(void *)(buffer + offset);
            size_t chars;

            if (offset + offsetof(cag_file_id_both_directory_information, FileName) >
                iosb.Information)
                break;
            chars = e->FileNameLength / sizeof(wchar_t);
            if (chars == 0 || chars > 0xFFFE)
                break;
            if (!(chars == 1 && e->FileName[0] == L'.') &&
                !(chars == 2 && e->FileName[0] == L'.' && e->FileName[1] == L'.')) {
                if (!real_entry_append(&list, &count, &cap, e, chars)) {
                    status = STATUS_INSUFFICIENT_RESOURCES;
                    offset = iosb.Information;
                    break;
                }
            }
            if (e->NextEntryOffset == 0)
                break;
            offset += e->NextEntryOffset;
        }

        first = FALSE;
        if (iosb.Information == 0 || offset >= iosb.Information)
            break;
    }

    cag_close_hub_close_original(dir);
    free(buffer);

    if (status == STATUS_INSUFFICIENT_RESOURCES) {
        ULONG i;

        for (i = 0; i < count; i++)
            free(list[i].name);
        free(list);
        return FALSE;
    }

    *out = list;
    *out_count = count;
    return TRUE;
}

/* ------------------------------------------------------------------ */
/* LoadLibrary                                                         */
/* ------------------------------------------------------------------ */

static HMODULE load_virtual_library(const wchar_t *canonical)
{
    void *user = NULL;
    cag_virtual_dll_loader_fn loader;
    HMODULE module = NULL;

    if (!canonical)
        return NULL;

    loader = cag_engine_loader_internal(&user);
    if (loader)
        module = loader(user, canonical);

    if (!module)
        SetLastError(ERROR_MOD_NOT_FOUND);
    return module;
}

/*
 * TRUE when LoadLibrary must be served from the store: the path is inside a
 * registered root and either the root is virtual-only or the overlay holds the
 * name. Everything else (a real C:\ DLL, an unrelated path) goes to the real
 * loader untouched.
 */
static BOOL resolve_virtual_library_path(const wchar_t *path, wchar_t **canon_out)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    cag_path_kind kind;

    *canon_out = NULL;
    if (!vfs || !path)
        return FALSE;

    kind = cag_path_canonicalize(vfs, path, canon_out);
    if (kind != CAG_PATH_VIRTUAL) {
        free(*canon_out);
        *canon_out = NULL;
        return FALSE;
    }
    if (cag_path_is_overlay(vfs, *canon_out) && !store_has_virtual_file(vfs, *canon_out)) {
        free(*canon_out);
        *canon_out = NULL;
        return FALSE;
    }
    return TRUE;
}

static HMODULE WINAPI DetourLoadLibraryW(LPCWSTR lpLibFileName)
{
    wchar_t *canon = NULL;

    /* A --vdelete entry hides the module from the loader too: LoadLibrary must
     * fail with ERROR_MOD_NOT_FOUND instead of mapping the real file. */
    if (lpLibFileName && lpLibFileName[0] &&
        cag_vfs_deleted_status(cag_engine_vfs_internal(), lpLibFileName) != STATUS_SUCCESS) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return NULL;
    }

    if (resolve_virtual_library_path(lpLibFileName, &canon)) {
        HMODULE module = load_virtual_library(canon);

        free(canon);
        return module;
    }
    {
        /* A payload import lands here too (the manual loader resolves imports
         * through LoadLibrary). comdlg32/ole32 are hooked the moment they are
         * loaded, so a dialog opened later is already bracketed. */
        HMODULE module = orig_LoadLibraryW(lpLibFileName);

        cag_dialog_on_module_loaded(module);
        return module;
    }
}

static HMODULE WINAPI DetourLoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile,
                                           DWORD dwFlags)
{
    wchar_t *canon = NULL;

    if (lpLibFileName && lpLibFileName[0] &&
        cag_vfs_deleted_status(cag_engine_vfs_internal(), lpLibFileName) != STATUS_SUCCESS) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return NULL;
    }

    if (resolve_virtual_library_path(lpLibFileName, &canon)) {
        HMODULE module = load_virtual_library(canon);

        free(canon);
        return module;
    }
    {
        HMODULE module = orig_LoadLibraryExW(lpLibFileName, hFile, dwFlags);

        cag_dialog_on_module_loaded(module);
        return module;
    }
}

/* ------------------------------------------------------------------ */
/* Final path name                                                     */
/* ------------------------------------------------------------------ */

/*
 * GetFinalPathNameByHandleW asks the kernel for the file object's device name
 * (NtQueryObject), strips the volume-relative FILE_NAME_INFORMATION to find
 * the volume, and maps that volume to a DOS drive through the mount manager.
 * A token is an event, and the virtual volume is not a mounted device, so the
 * last step cannot succeed no matter what NtQueryObject reports. Answer the
 * Win32 call directly for tokens - the bound virtual path is the only correct
 * final path - and forward every other handle. All VOLUME_NAME_* forms come
 * from the node path; VOLUME_NAME_GUID has no equivalent for a volume the
 * mount manager does not know and fails with ERROR_NOT_SUPPORTED.
 */

typedef DWORD(WINAPI *PFN_GetFinalPathNameByHandleW)(HANDLE, LPWSTR, DWORD, DWORD);

static PFN_GetFinalPathNameByHandleW orig_GetFinalPathNameByHandleW;

static DWORD final_path_copy(const wchar_t *text, LPWSTR path, DWORD count)
{
    DWORD chars = (DWORD)wcslen(text);

    if (!path || count < chars + 1) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return chars + 1;
    }
    memcpy(path, text, ((size_t)chars + 1) * sizeof(wchar_t));
    return chars;
}

static DWORD WINAPI DetourGetFinalPathNameByHandleW(HANDLE hFile, LPWSTR path, DWORD count,
                                                    DWORD flags)
{
    cag_vfs *vfs = cag_engine_vfs_internal();
    wchar_t *node_path = NULL;
    wchar_t *text;
    DWORD result;
    size_t chars;

    if (flags & ~(DWORD)(FILE_NAME_OPENED | VOLUME_NAME_GUID | VOLUME_NAME_NONE |
                         VOLUME_NAME_NT)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (vfs) {
        cag_vfile *vf;

        cag_vfs_lock(vfs);
        vf = cag_handle_lookup_locked(vfs, hFile);
        if (vf)
            node_path = cag_node_path(vf->node);
        cag_vfs_unlock(vfs);
    }
    if (!node_path)
        return orig_GetFinalPathNameByHandleW(hFile, path, count, flags);

    chars = wcslen(node_path);
    text = (wchar_t *)cag_malloc((chars + 8) * sizeof(wchar_t));
    if (!text) {
        free(node_path);
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }

    switch (flags & (VOLUME_NAME_GUID | VOLUME_NAME_NONE | VOLUME_NAME_NT)) {
    case VOLUME_NAME_NONE:
        wcscpy(text, node_path + (node_path[1] == L':' ? 2 : 0));
        break;
    case VOLUME_NAME_NT:
        wcscpy(text, L"\\??\\");
        wcscat(text, node_path);
        break;
    case VOLUME_NAME_GUID:
        free(text);
        free(node_path);
        SetLastError(ERROR_NOT_SUPPORTED);
        return 0;
    default: /* VOLUME_NAME_DOS */
        wcscpy(text, L"\\\\?\\");
        wcscat(text, node_path);
        break;
    }

    result = final_path_copy(text, path, count);
    free(text);
    free(node_path);
    return result;
}

/* ------------------------------------------------------------------ */
/* Hook installation                                                   */
/* ------------------------------------------------------------------ */

typedef struct cag_hook_entry {
    const wchar_t *module;
    const char *name;
    LPVOID detour;
    LPVOID *original;
    BOOL required;
    LPVOID target;
    BOOL created;
} cag_hook_entry;

static cag_hook_entry g_hooks[] = {
    { L"ntdll.dll", "NtCreateFile", (LPVOID)DetourNtCreateFile,
      (LPVOID *)&orig_NtCreateFile, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtOpenFile", (LPVOID)DetourNtOpenFile, (LPVOID *)&orig_NtOpenFile,
      TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtReadFile", (LPVOID)DetourNtReadFile, (LPVOID *)&orig_NtReadFile, TRUE,
      NULL, FALSE },
    { L"ntdll.dll", "NtWriteFile", (LPVOID)DetourNtWriteFile, (LPVOID *)&orig_NtWriteFile,
      TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtQueryInformationFile", (LPVOID)DetourNtQueryInformationFile,
      (LPVOID *)&orig_NtQueryInformationFile, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtSetInformationFile", (LPVOID)DetourNtSetInformationFile,
      (LPVOID *)&orig_NtSetInformationFile, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtQueryAttributesFile", (LPVOID)DetourNtQueryAttributesFile,
      (LPVOID *)&orig_NtQueryAttributesFile, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtQueryFullAttributesFile", (LPVOID)DetourNtQueryFullAttributesFile,
      (LPVOID *)&orig_NtQueryFullAttributesFile, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtQueryObject", (LPVOID)DetourNtQueryObject,
      (LPVOID *)&orig_NtQueryObject, FALSE, NULL, FALSE },
    { L"ntdll.dll", "NtQueryDirectoryFile", (LPVOID)DetourNtQueryDirectoryFile,
      (LPVOID *)&orig_NtQueryDirectoryFile, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtQueryDirectoryFileEx", (LPVOID)DetourNtQueryDirectoryFileEx,
      (LPVOID *)&orig_NtQueryDirectoryFileEx, FALSE, NULL, FALSE },
    { L"ntdll.dll", "NtQueryVolumeInformationFile",
      (LPVOID)DetourNtQueryVolumeInformationFile,
      (LPVOID *)&orig_NtQueryVolumeInformationFile, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtFlushBuffersFile", (LPVOID)DetourNtFlushBuffersFile,
      (LPVOID *)&orig_NtFlushBuffersFile, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtCreateSection", (LPVOID)DetourNtCreateSection,
      (LPVOID *)&orig_NtCreateSection, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtMapViewOfSection", (LPVOID)DetourNtMapViewOfSection,
      (LPVOID *)&orig_NtMapViewOfSection, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtUnmapViewOfSection", (LPVOID)DetourNtUnmapViewOfSection,
      (LPVOID *)&orig_NtUnmapViewOfSection, TRUE, NULL, FALSE },
    { L"ntdll.dll", "NtQuerySection", (LPVOID)DetourNtQuerySection,
      (LPVOID *)&orig_NtQuerySection, TRUE, NULL, FALSE },
    { L"kernel32.dll", "LoadLibraryW", (LPVOID)DetourLoadLibraryW,
      (LPVOID *)&orig_LoadLibraryW, TRUE, NULL, FALSE },
    { L"kernel32.dll", "LoadLibraryExW", (LPVOID)DetourLoadLibraryExW,
      (LPVOID *)&orig_LoadLibraryExW, TRUE, NULL, FALSE },
    { L"kernelbase.dll", "GetFinalPathNameByHandleW",
      (LPVOID)DetourGetFinalPathNameByHandleW,
      (LPVOID *)&orig_GetFinalPathNameByHandleW, FALSE, NULL, FALSE },
};

static void hooks_teardown(void)
{
    size_t i;
    size_t count = sizeof(g_hooks) / sizeof(g_hooks[0]);
    cag_vfs *vfs = cag_engine_vfs_internal();

    /* Stop answering NtClose before the store goes away. Taken before the
     * store lock on purpose: the hub's detour takes its own lock and then the
     * store's, so the reverse order here would be an inversion. */
    if (vfs)
        cag_close_hub_unregister(vfs_close_handler, vfs);

    /*
     * Quiesce the store before its callbacks are cleared and before MinHook
     * frees the trampolines they point at. A detour that is inside a store
     * operation holds this lock; taking it waits for that operation to finish
     * and blocks every detour that arrives afterwards. Those late arrivals
     * then find the callbacks NULL and answer from the store alone instead of
     * calling a trampoline that is about to be freed. Without this, an
     * uninstall racing a thread that is opening a virtual file dereferences a
     * freed trampoline (or a NULL pointer) and takes the process down.
     */
    if (vfs) {
        cag_vfs_lock(vfs);
        cag_section_forget_vfs(vfs);
        vfs->overlay_enum = NULL;
        vfs->overlay_enum_user = NULL;
        vfs->real_query = NULL;
        vfs->real_load = NULL;
        vfs->real_user = NULL;
        cag_vfs_unlock(vfs);
    }
    cag_section_set_ntapi(NULL);
    cag_cache_set_ntapi(NULL);
    cag_dialog_hooks_uninstall();
    g_loadlib_hook = TRUE;

    /* Remove only the hooks this module created: the loader's module-identity
     * hooks and the registry's key hooks live in the same MinHook instance and
     * must survive a VFS uninstall. MH_RemoveHook disables first. */
    for (i = 0; i < count; i++) {
        if (g_hooks[i].created && g_hooks[i].target) {
            MH_RemoveHook(g_hooks[i].target);
            g_hooks[i].created = FALSE;
            g_hooks[i].target = NULL;
        }
    }
}

cag_result cag_hooks_install_all(void)
{
    size_t i;
    size_t count = sizeof(g_hooks) / sizeof(g_hooks[0]);
    MH_STATUS mh;
    cag_vfs *vfs = cag_engine_vfs_internal();

    if (cag_mh_acquire() != CAG_OK)
        return CAG_ERR_HOOK;

    for (i = 0; i < count; i++) {
        cag_hook_entry *hook = &g_hooks[i];
        HMODULE module = GetModuleHandleW(hook->module);
        FARPROC proc;

        if (!g_loadlib_hook &&
            (strcmp(hook->name, "LoadLibraryW") == 0 ||
             strcmp(hook->name, "LoadLibraryExW") == 0))
            continue;

        if (!module) {
            if (hook->required)
                goto fail;
            continue;
        }
        proc = GetProcAddress(module, hook->name);
        if (!proc) {
            if (hook->required)
                goto fail;
            continue;
        }
        mh = MH_CreateHook((LPVOID)proc, hook->detour, hook->original);
        if (mh != MH_OK) {
            if (hook->required)
                goto fail;
            continue;
        }
        hook->target = (LPVOID)proc;
        hook->created = TRUE;
    }

    for (i = 0; i < count; i++) {
        if (g_hooks[i].created && g_hooks[i].target) {
            if (MH_EnableHook(g_hooks[i].target) != MH_OK)
                goto fail;
        }
    }

    /* Hand the section code the trampolines it must use to create and map the
     * anonymous sections (calling the hooked entry points would recurse). */
    {
        cag_section_ntapi api;

        memset(&api, 0, sizeof(api));
        api.create = orig_NtCreateSection;
        api.map = orig_NtMapViewOfSection;
        api.unmap = orig_NtUnmapViewOfSection;
        api.query = orig_NtQuerySection;
        cag_section_set_ntapi(&api);
    }

    /* The cache must reach the disk even when write redirection would claim
     * the cache directory, so it gets the same untampered entry points. */
    {
        cag_cache_ntapi cache_api;

        memset(&cache_api, 0, sizeof(cache_api));
        cache_api.create_file = orig_NtCreateFile;
        cache_api.read_file = orig_NtReadFile;
        cache_api.write_file = orig_NtWriteFile;
        cache_api.set_information_file = orig_NtSetInformationFile;
        cache_api.query_directory_file = orig_NtQueryDirectoryFile;
        cag_cache_set_ntapi(&cache_api);
    }

    /* File-dialog detours: comdlg32/ole32 if they are already loaded; the
     * LoadLibrary detours call back for the ones loaded later. Never fatal. */
    cag_dialog_hooks_install();

    /* Overlay directory enumeration reads the real listing through the
     * trampolines; the store calls back through this pointer. Write
     * redirection uses the same arrangement to copy a real file's metadata and
     * bytes into the store. */
    if (vfs) {
        vfs->overlay_enum = enum_real_dir;
        vfs->overlay_enum_user = NULL;
        vfs->real_query = real_query_cb;
        vfs->real_load = real_load_cb;
        vfs->real_user = NULL;
    }

    /* The single NtClose detour is owned by close_hub.c; register the store as
     * one of its handlers instead of hooking NtClose here. */
    if (!vfs || cag_close_hub_register(vfs_close_handler, vfs) != CAG_OK)
        goto fail;
    return CAG_OK;

fail:
    hooks_teardown();
    cag_mh_release();
    return CAG_ERR_HOOK;
}

void cag_hooks_uninstall_all(void)
{
    hooks_teardown();
    cag_mh_release();
}

void cag_hooks_set_loadlib_hook(BOOL enable)
{
    g_loadlib_hook = enable ? TRUE : FALSE;
}
