#ifndef CAG_VFS_H
#define CAG_VFS_H

#include <winternl.h>   /* NTSTATUS, used by the virtual-delete query */

#include "cag.h"

/*
 * In-memory virtual file system.
 *
 * Paths are DOS/NT forms of a registered virtual root, e.g.
 *   L"Z:\\dir\\file.txt", L"\\??\\C:\\dir\\file.txt", L"\\\\?\\C:\\dir\\file.txt".
 * Anything outside a registered virtual root is "not virtual" and must
 * fall through to the real system.
 *
 * Two root kinds exist:
 *
 *   CAG_VFS_ROOT_VIRTUAL_ONLY (default, used for Z:)
 *       The drive exists only in the store. A path under it is always
 *       answered from memory; a missing name is STATUS_OBJECT_NAME_NOT_FOUND
 *       and never reaches the disk.
 *
 *   CAG_VFS_ROOT_OVERLAY (used for C:)
 *       The drive is real, and the store overlays it. A virtual entry wins
 *       over the real file of the same name; a path with no virtual presence
 *       falls through to the original NT call untouched, so the real
 *       filesystem keeps working. Directory enumeration merges virtual
 *       children with the real directory listing, de-duplicated
 *       case-insensitively, with the virtual entry winning.
 *
 * Write semantics under an overlay root:
 *   - creating a name whose parent directory exists in the store creates a
 *     virtual file/directory; nothing is written to disk,
 *   - creating a name whose parent has no virtual presence passes through,
 *   - deletes only ever remove virtual entries. A handle to a real file is a
 *     real handle (the store never wraps it), so deleting a pure real path
 *     passes through untouched.
 *
 * Write redirection (cag_vfs_enable_write_virtualization):
 *   When enabled -- the packer's --virtualize-writes, carried in the container
 *   -- the rules above are replaced by "the payload never writes the disk".
 *   Any open with write / delete / append intent (GENERIC_WRITE, GENERIC_ALL,
 *   FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA,
 *   DELETE, WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED) is answered from the
 *   store: an existing real file is copied in first (copy on write) and the
 *   writes land on that copy, so every later open in the process -- by any
 *   path spelling -- sees the stored bytes. New names, deletes, renames and
 *   directories are virtualized the same way; a delete hides the real path
 *   with the --vdelete tombstone machinery, so the real file is untouched but
 *   invisible. Reads of a real file that was never written still go to the
 *   real disk.
 *
 *   With the live layer attached (cag_vfs_enable_write_virtualization plus
 *   cag_live_create/cag_live_join, which the packed stub does when the container
 *   carries both bit 5 and this flag), the redirected bytes live in one named
 *   shared section the whole environment maps, so a write by any participant is
 *   visible to all of them. Precedence is unchanged with the layer inserted
 *   between the other two: a tombstone, then the store (a container entry beats
 *   a shared write), then the shared layer, then the real disk. See
 *   include/cagent/live.h.
 *
 * Virtual delete (cag_vfs_add_deleted_path):
 *   Paths added here do not exist for the payload. Opening one -- through
 *   CreateFile, fopen, GetFileAttributes, LoadLibrary or a directory scan --
 *   fails with STATUS_OBJECT_NAME_NOT_FOUND (ERROR_FILE_NOT_FOUND), or
 *   STATUS_OBJECT_PATH_NOT_FOUND (ERROR_PATH_NOT_FOUND) when an ancestor
 *   directory is the deleted one. A deleted directory hides its whole subtree
 *   and disappears from its parent's enumeration. Case-insensitivity and path
 *   normalization are the store's: an entry is canonicalized exactly like any
 *   other path.
 *
 *   Precedence: an entry the container itself carries -- an embedded file at
 *   exactly that path -- wins over a deletion of the same path, because the
 *   embedded copy is a replacement. A path below a deleted directory stays
 *   hidden even if it is embedded.
 */

typedef struct cag_vfs cag_vfs;

/* Flags for cag_vfs_add_root_ex(). */
#define CAG_VFS_ROOT_VIRTUAL_ONLY 0x00000000u
#define CAG_VFS_ROOT_OVERLAY      0x00000001u

cag_vfs *cag_vfs_create(void);
void cag_vfs_destroy(cag_vfs *vfs);

/*
 * Registers a drive letter namespace ("Z", "Z:", "Z:\\") with
 * CAG_VFS_ROOT_VIRTUAL_ONLY semantics. cag_vfs_create() already registers Z:
 * because that letter is not a mounted drive on the target machines. Roots
 * must be registered before cag_engine_install().
 */
cag_result cag_vfs_add_root(cag_vfs *vfs, const wchar_t *root);

/*
 * Registers (or re-registers) a drive letter with explicit flags. Overlay is
 * sticky: asking for CAG_VFS_ROOT_OVERLAY on a root that already exists keeps
 * it an overlay.
 */
cag_result cag_vfs_add_root_ex(cag_vfs *vfs, const wchar_t *root, uint32_t flags);

/* Copies the payload bytes. */
cag_result cag_vfs_add_file(cag_vfs *vfs, const wchar_t *path,
                            const void *data, size_t size, DWORD attrs);

/*
 * Adds a file whose bytes already live in a read-only mapped file view, e.g.
 * an entry of a packed image (the stub maps its own file instead of reading
 * it). Nothing is copied at registration and nothing is copied per lookup: the
 * node reads straight out of `view`, so adding a 300 MiB entry costs a few
 * hundred bytes of node metadata, not 300 MiB of heap.
 *
 * `view` must point at byte 0 of a contiguous mapping of at least `size`
 * bytes. The store never copies, never writes and never frees it: the caller
 * owns the mapping and must keep it mapped until the store is destroyed (and
 * if other code holds a pointer from cag_vfs_lookup_file(), until it is done
 * with that pointer too). A zero-size file is allowed; `view` may then be any
 * non-NULL pointer.
 *
 * The node is read-only in the sense that the view is: the first write or
 * size change promotes a private heap copy (copy on write) and every later
 * access uses that copy. Reads before and after the promotion return the same
 * bytes.
 */
cag_result cag_vfs_add_file_view(cag_vfs *vfs, const wchar_t *path,
                                 const void *view, size_t size, DWORD attrs);

/* Takes ownership of a heap buffer (freed by the store). */
cag_result cag_vfs_add_file_owned(cag_vfs *vfs, const wchar_t *path,
                                  void *data, size_t size, DWORD attrs);

/*
 * Adds a file whose bytes arrive compressed: `blob` is a zlib stream that
 * expands to exactly `size` bytes, and the store keeps the stream instead of a
 * copy of the payload. The first access that needs the bytes -- a read, a
 * lookup, a memory mapping, a DLL load -- inflates it once and replaces the
 * stream with the plain bytes, so every later access sees ordinary memory and
 * a payload is never inflated twice. A read before that point simply blocks
 * until the one inflation is done; the store lock serialises it.
 *
 * The blob is copied (the caller keeps its buffer). Returns CAG_ERR_INVALID_ARG
 * for an empty file or a blob too short to be a zlib stream; a stream that
 * fails to inflate is not detected here but on the first access, which then
 * fails like a read error instead of returning wrong bytes.
 */
cag_result cag_vfs_add_file_sealed(cag_vfs *vfs, const wchar_t *path,
                                   const void *blob, size_t blob_size,
                                   size_t size, DWORD attrs);

cag_result cag_vfs_add_directory(cag_vfs *vfs, const wchar_t *path, DWORD attrs);
cag_result cag_vfs_remove(cag_vfs *vfs, const wchar_t *path);

/*
 * Turns write redirection on or off. Call before cag_engine_install(): the
 * container's CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES decides it in a packed
 * stub. Off by default, which keeps the historical behaviour -- writes to a
 * real path reach the real disk -- bit for bit.
 *
 * Requires the hook layer's real-file callbacks (installed with the engine);
 * enabling before the engine is ready is remembered and takes effect when the
 * hooks go in.
 */
cag_result cag_vfs_enable_write_virtualization(cag_vfs *vfs, BOOL enable);
BOOL cag_vfs_write_virtualization_enabled(cag_vfs *vfs);

/*
 * Hides `path` (and, when it is a directory, its whole subtree) from the
 * payload. `real_path` is optional and names the same file by its real path --
 * the "<vpath>=<realpath>" form of the packer's --vdelete -- and is hidden as
 * well. Both paths must be under a registered root; anything else returns
 * CAG_ERR_INVALID_ARG (a path outside the virtual namespace can never be
 * intercepted). Calling with the same path twice is harmless.
 *
 * Use this before the payload runs; adding an entry while the detours are
 * live is allowed but only affects opens that happen afterwards.
 */
cag_result cag_vfs_add_deleted_path(cag_vfs *vfs, const wchar_t *path,
                                    const wchar_t *real_path);

/*
 * The status an open of `path` must fail with because of a virtual delete:
 * STATUS_SUCCESS when it is visible, STATUS_OBJECT_NAME_NOT_FOUND or
 * STATUS_OBJECT_PATH_NOT_FOUND when it is not.
 */
NTSTATUS cag_vfs_deleted_status(cag_vfs *vfs, const wchar_t *path);

/*
 * Removes an exact tombstone, the way re-creating a deleted name does. Returns
 * TRUE when an entry was removed. Ancestor tombstones are untouched: a directory
 * that does not exist still cannot contain anything.
 */
BOOL cag_vfs_clear_deleted(cag_vfs *vfs, const wchar_t *path);

BOOL cag_vfs_path_is_virtual(cag_vfs *vfs, const wchar_t *path);

/*
 * Returns the provider buffer for an exact virtual file path.
 *
 * For a node added with cag_vfs_add_file_view() the returned pointer is into
 * the caller's mapped view (no copy). It is valid while that view stays mapped;
 * the store itself never unmaps it.
 */
BOOL cag_vfs_lookup_file(cag_vfs *vfs, const wchar_t *path,
                         const void **data, size_t *size);
BOOL cag_vfs_lookup_dir(cag_vfs *vfs, const wchar_t *path);

typedef void (*cag_vfs_enum_cb)(void *user, const wchar_t *name,
                                DWORD attrs, size_t size, BOOL is_dir);

cag_result cag_vfs_enumerate_dir(cag_vfs *vfs, const wchar_t *dir_path,
                                 cag_vfs_enum_cb cb, void *user);

/*
 * Uncompressed-entry cache (container header bit 3).
 *
 * A compressed entry is normally inflated on first use and kept in memory for
 * the rest of the run. With the cache on, the inflated bytes are also written
 * to a per-user file, and a later run reads that file instead of inflating the
 * zlib stream again. The payload's view is unchanged: reads, handles and the
 * SEC_IMAGE path still see the same bytes through the same node.
 *
 * `directory` is the cache directory. NULL or L"" means the default,
 * %LOCALAPPDATA%\OpenAppPacker\cache. A non-empty directory is validated
 * first: it must be an absolute drive path (C:\dir), must not be a device or
 * UNC path, must not contain a ".." component, must be at most
 * CAG_CACHE_DIR_CHARS - 1 characters, and must be creatable and writable (the
 * check creates and removes one zero-byte probe file). When any of that fails
 * the default is used instead and the debug log says why; the function still
 * returns CAG_OK. `cap_bytes` is the LRU cap (0 means 256 MiB). Call before the
 * payload runs, with or without the detours installed. Any failure to create,
 * read, validate or write the cache degrades silently to the in-memory path;
 * it never fails the launch.
 */

/*
 * Longest cache directory the stub holds, in characters including the
 * terminating NUL. A packed image may carry a longer kind 9 string (the
 * container's path field allows 32766 characters), but the stub cannot use it:
 * the directory is copied into a buffer of this size, and a longer one falls
 * back to the default with a log line. The packer refuses one at pack time so
 * the fallback never happens for a pack this tree produced.
 */
#define CAG_CACHE_DIR_CHARS 520

typedef struct cag_vfs_cache_stats {
    uint64_t hits;       /* validated cache files served */
    uint64_t misses;     /* no usable cache file: inflated from the stream */
    uint64_t inflations; /* zlib streams inflated this run */
    uint64_t stores;     /* plaintext copies written to the cache */
    uint64_t corrupt;    /* cache files rejected by the size/hash check */
    uint64_t evicted;    /* files removed by the LRU cap */
} cag_vfs_cache_stats;

cag_result cag_vfs_enable_uncompressed_cache(cag_vfs *vfs, const wchar_t *directory,
                                             uint64_t cap_bytes);
void cag_vfs_cache_get_stats(cag_vfs *vfs, cag_vfs_cache_stats *out);

/*
 * Copies the directory the cache actually writes to -- the container's, or the
 * default when none was given or the one given was refused -- into `out`.
 * Returns FALSE when the cache is off or the buffer is too small; `out` is then
 * an empty string. This is what the stub prints and logs at startup, so the
 * fallback is visible rather than inferred.
 */
BOOL cag_vfs_cache_directory(cag_vfs *vfs, wchar_t *out, size_t chars);

/*
 * File-dialog scope (container header bit 2).
 *
 * The stub detours the standard dialog entry points and brackets their work
 * with this scope. While a scope is active on the current thread, directory
 * listings omit names that exist only in the virtual store, because an
 * embedded file is not on disk and a file dialog must not offer it. The
 * payload's own listings, outside a dialog, are unchanged.
 *
 * These calls are the mechanism the detours use; they are public so a test can
 * measure exactly what a dialog's enumeration sees.
 */
void cag_vfs_dialog_scope_begin(void);
void cag_vfs_dialog_scope_end(void);
BOOL cag_vfs_dialog_scope_active(void);

/* Turns the filter on/off. The container flag does this before the payload
 * runs; public so a harness can measure the same directory in both states. */
void cag_vfs_set_file_dialog_filter(BOOL enabled);
BOOL cag_vfs_file_dialog_filter_enabled(void);

/* Diagnostics: how many standard-dialog entry points are detoured, and whether
 * an IFileDialog instance's Show goes through the scope thunk. */
int cag_vfs_dialog_hook_count(void);
BOOL cag_vfs_dialog_object_wrapped(const void *object);

#endif /* CAG_VFS_H */
