#ifndef CAG_VFS_INTERNAL_H
#define CAG_VFS_INTERNAL_H

/*
 * Internal interfaces of the in-process virtual file system.
 *
 * Nothing here is part of the public API. The public surface lives in
 * include/cagent/vfs.h and include/cagent/engine.h.
 *
 * Locking model: a single CRITICAL_SECTION per store (cag_vfs::lock) protects
 * the node tree, the handle table and every open file object. Helpers whose
 * name ends in _locked must be called with that lock held. No helper ever
 * calls a Win32/NT API that could re-enter one of our detours while the lock
 * is held; kernel objects (event tokens) are created/destroyed outside it.
 */

#include <windows.h>
#include <winternl.h>

#include "cagent/cag.h"
#include "cagent/live.h"
#include "cagent/vfs.h"
#include "cagent/engine.h"

/* ------------------------------------------------------------------ */
/* NTSTATUS values (the user-mode SDK headers do not define these)     */
/* ------------------------------------------------------------------ */

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_INFO_CLASS
#define STATUS_INVALID_INFO_CLASS ((NTSTATUS)0xC0000003L)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_NO_SUCH_FILE
#define STATUS_NO_SUCH_FILE ((NTSTATUS)0xC000000FL)
#endif
#ifndef STATUS_INVALID_DEVICE_REQUEST
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#endif
#ifndef STATUS_NOT_IMPLEMENTED
#define STATUS_NOT_IMPLEMENTED ((NTSTATUS)0xC0000002L)
#endif
#ifndef STATUS_END_OF_FILE
#define STATUS_END_OF_FILE ((NTSTATUS)0xC0000011L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_NAME_INVALID
#define STATUS_OBJECT_NAME_INVALID ((NTSTATUS)0xC0000033L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#endif
#ifndef STATUS_OBJECT_PATH_NOT_FOUND
#define STATUS_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xC000003AL)
#endif
#ifndef STATUS_OBJECT_PATH_SYNTAX_BAD
#define STATUS_OBJECT_PATH_SYNTAX_BAD ((NTSTATUS)0xC000003BL)
#endif
#ifndef STATUS_IO_DEVICE_ERROR
#define STATUS_IO_DEVICE_ERROR ((NTSTATUS)0xC0000185L)
#endif
#ifndef STATUS_INSUFFICIENT_RESOURCES
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#endif
#ifndef STATUS_FILE_IS_A_DIRECTORY
#define STATUS_FILE_IS_A_DIRECTORY ((NTSTATUS)0xC00000BAL)
#endif
#ifndef STATUS_NOT_A_DIRECTORY
#define STATUS_NOT_A_DIRECTORY ((NTSTATUS)0xC0000103L)
#endif
#ifndef STATUS_DIRECTORY_NOT_EMPTY
#define STATUS_DIRECTORY_NOT_EMPTY ((NTSTATUS)0xC0000101L)
#endif
#ifndef STATUS_DISK_FULL
#define STATUS_DISK_FULL ((NTSTATUS)0xC000007FL)
#endif
#ifndef STATUS_NO_MORE_FILES
#define STATUS_NO_MORE_FILES ((NTSTATUS)0x80000006L)
#endif
#ifndef STATUS_BUFFER_OVERFLOW
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS)0x80000005L)
#endif
#ifndef STATUS_DELETE_PENDING
#define STATUS_DELETE_PENDING ((NTSTATUS)0xC0000056L)
#endif
#ifndef STATUS_INVALID_IMAGE_FORMAT
#define STATUS_INVALID_IMAGE_FORMAT ((NTSTATUS)0xC000007BL)
#endif
#ifndef STATUS_CONFLICTING_ADDRESSES
#define STATUS_CONFLICTING_ADDRESSES ((NTSTATUS)0xC0000018L)
#endif

#define CAG_NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)

/* ------------------------------------------------------------------ */
/* Create options / dispositions we care about                         */
/* ------------------------------------------------------------------ */

#ifndef FILE_SYNCHRONOUS_IO_ALERT
#define FILE_SYNCHRONOUS_IO_ALERT 0x00000010
#endif
#ifndef FILE_OPEN_REPARSE_POINT
#define FILE_OPEN_REPARSE_POINT 0x00200000
#endif

#ifndef FILE_DEVICE_DISK
#define FILE_DEVICE_DISK 0x00000007
#endif
#ifndef FILE_DEVICE_IS_MOUNTED
#define FILE_DEVICE_IS_MOUNTED 0x00000020
#endif

/* FILE_INFORMATION_CLASS values (only one is declared by winternl.h). */
#define CAG_FileDirectoryInformation 1
#define CAG_FileFullDirectoryInformation 2
#define CAG_FileBothDirectoryInformation 3
#define CAG_FileBasicInformation 4
#define CAG_FileStandardInformation 5
#define CAG_FileInternalInformation 6
#define CAG_FileEaInformation 7
#define CAG_FileAccessInformation 8
#define CAG_FileNameInformation 9
#define CAG_FileRenameInformation 10
#define CAG_FileNamesInformation 12
#define CAG_FileDispositionInformation 13
#define CAG_FilePositionInformation 14
#define CAG_FileModeInformation 16
#define CAG_FileAlignmentInformation 17
#define CAG_FileAllInformation 18
#define CAG_FileAllocationInformation 19
#define CAG_FileEndOfFileInformation 20
#define CAG_FileNetworkOpenInformation 34
#define CAG_FileAttributeTagInformation 35
#define CAG_FileIdBothDirectoryInformation 37
#define CAG_FileIdFullDirectoryInformation 38
#define CAG_FileValidDataLengthInformation 39
#define CAG_FileNormalizedNameInformation 48
#define CAG_FileDispositionInformationEx 64
#define CAG_FileRenameInformationEx 65

/* FS_INFORMATION_CLASS values. */
#define CAG_FileFsVolumeInformation 1
#define CAG_FileFsSizeInformation 3
#define CAG_FileFsDeviceInformation 4
#define CAG_FileFsAttributeInformation 5
#define CAG_FileFsFullSizeInformation 7

/* FILE_DISPOSITION_INFORMATION_EX flags. */
#define CAG_FILE_DISPOSITION_DELETE 0x00000001
#define CAG_FILE_DISPOSITION_POSIX_SEMANTICS 0x00000002
#define CAG_FILE_DISPOSITION_ON_CLOSE 0x00000008
#define CAG_FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE 0x00000010

/* ------------------------------------------------------------------ */
/* Structures not declared by the user-mode SDK                        */
/* ------------------------------------------------------------------ */

typedef struct cag_file_basic_information {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    ULONG FileAttributes;
    ULONG Reserved;
} cag_file_basic_information; /* 40 bytes */

typedef struct cag_file_standard_information {
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG NumberOfLinks;
    BOOLEAN DeletePending;
    BOOLEAN Directory;
    USHORT Reserved;
} cag_file_standard_information; /* 24 bytes */

typedef struct cag_file_network_open_information {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG FileAttributes;
    ULONG Reserved;
} cag_file_network_open_information; /* 56 bytes */

typedef struct cag_file_name_information {
    ULONG FileNameLength;
    WCHAR FileName[1];
} cag_file_name_information;

typedef struct cag_file_position_information {
    LARGE_INTEGER CurrentByteOffset;
} cag_file_position_information;

typedef struct cag_file_internal_information {
    LARGE_INTEGER IndexNumber;
} cag_file_internal_information;

typedef struct cag_file_attribute_tag_information {
    ULONG FileAttributes;
    ULONG ReparseTag;
} cag_file_attribute_tag_information;

typedef struct cag_file_end_of_file_information {
    LARGE_INTEGER EndOfFile;
} cag_file_end_of_file_information;

typedef struct cag_file_disposition_information {
    BOOLEAN DeleteFile;
    UCHAR Reserved[3];
} cag_file_disposition_information;

typedef struct cag_file_disposition_information_ex {
    ULONG Flags;
} cag_file_disposition_information_ex;

/*
 * FILE_RENAME_INFORMATION (class 10) and FILE_RENAME_INFORMATION_EX (class 65).
 * The explicit padding is left to the compiler so the offsets match NT on both
 * architectures (HANDLE is 4 bytes on x86 and 8 on x64).
 */
typedef struct cag_file_rename_information {
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
} cag_file_rename_information;

typedef struct cag_file_rename_information_ex {
    ULONG Flags;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
} cag_file_rename_information_ex;

#define CAG_FILE_RENAME_REPLACE_IF_EXISTS 0x00000001u
#define CAG_FILE_RENAME_POSIX_SEMANTICS   0x00000002u

typedef struct cag_file_access_information {
    ACCESS_MASK AccessFlags;
} cag_file_access_information;

typedef struct cag_file_mode_information {
    ULONG Mode;
} cag_file_mode_information;

typedef struct cag_file_alignment_information {
    ULONG AlignmentRequirement;
} cag_file_alignment_information;

typedef struct cag_file_ea_information {
    ULONG EaSize;
} cag_file_ea_information;

typedef struct cag_file_all_information {
    cag_file_basic_information BasicInformation;
    cag_file_standard_information StandardInformation;
    cag_file_internal_information InternalInformation;
    cag_file_ea_information EaInformation;
    cag_file_access_information AccessInformation;
    cag_file_position_information PositionInformation;
    cag_file_mode_information ModeInformation;
    cag_file_alignment_information AlignmentInformation;
    cag_file_name_information NameInformation;
} cag_file_all_information;

/* Directory enumeration records. Field order and packing mirror NT. */
typedef struct cag_file_directory_information {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    WCHAR FileName[1];
} cag_file_directory_information;

typedef struct cag_file_full_directory_information {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    WCHAR FileName[1];
} cag_file_full_directory_information;

typedef struct cag_file_both_directory_information {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    CCHAR ShortNameLength;
    WCHAR ShortName[12];
    WCHAR FileName[1];
} cag_file_both_directory_information;

typedef struct cag_file_id_both_directory_information {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    CCHAR ShortNameLength;
    WCHAR ShortName[12];
    LARGE_INTEGER FileId;
    WCHAR FileName[1];
} cag_file_id_both_directory_information;

typedef struct cag_file_id_full_directory_information {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    LARGE_INTEGER FileId;
    WCHAR FileName[1];
} cag_file_id_full_directory_information;

typedef struct cag_file_fs_volume_information {
    LARGE_INTEGER VolumeCreationTime;
    ULONG VolumeSerialNumber;
    ULONG VolumeLabelLength;
    BOOLEAN SupportsObjects;
    UCHAR Reserved;
    WCHAR VolumeLabel[1];
} cag_file_fs_volume_information;

typedef struct cag_file_fs_size_information {
    LARGE_INTEGER TotalAllocationUnits;
    LARGE_INTEGER AvailableAllocationUnits;
    ULONG SectorsPerAllocationUnit;
    ULONG BytesPerSector;
} cag_file_fs_size_information;

typedef struct cag_file_fs_full_size_information {
    LARGE_INTEGER TotalAllocationUnits;
    LARGE_INTEGER CallerAvailableAllocationUnits;
    LARGE_INTEGER ActualAvailableAllocationUnits;
    ULONG SectorsPerAllocationUnit;
    ULONG BytesPerSector;
} cag_file_fs_full_size_information;

typedef struct cag_file_fs_attribute_information {
    ULONG FileSystemAttributes;
    ULONG MaximumComponentNameLength;
    ULONG FileSystemNameLength;
    WCHAR FileSystemName[1];
} cag_file_fs_attribute_information;

typedef struct cag_file_fs_device_information {
    ULONG DeviceType;
    ULONG Characteristics;
} cag_file_fs_device_information;

/* ------------------------------------------------------------------ */
/* Store objects                                                       */
/* ------------------------------------------------------------------ */

typedef struct cag_provider cag_provider;
typedef struct cag_node cag_node;
typedef struct cag_vfile cag_vfile;
typedef struct cag_vdelete cag_vdelete;

typedef struct cag_provider_ops {
    uint64_t (*get_size)(cag_provider *p);
    BOOL (*read)(cag_provider *p, uint64_t offset, void *buf, ULONG len, ULONG *done);
    BOOL (*write)(cag_provider *p, uint64_t offset, const void *buf, ULONG len, ULONG *done);
    BOOL (*set_size)(cag_provider *p, uint64_t size);
} cag_provider_ops;

struct cag_provider {
    const cag_provider_ops *ops;
    void *ctx;
};

struct cag_node {
    cag_node *parent;
    cag_node *first_child;
    cag_node *next_sibling;
    cag_vfs *owner;         /* store that owns the node (cache configuration) */
    wchar_t *name;          /* single path component, case preserved */
    uint32_t attrs;
    BOOL is_dir;
    BOOL deleted;           /* unlinked from the tree, kept alive by opens */
    BOOL real_backed;       /* created as the shadow of an entry that existed
                             * (or may exist) on the real disk; a delete or a
                             * rename away must hide the real path too */
    LONG refs;              /* tree membership + open handles */
    uint64_t file_id;
    BYTE *data;         /* memory provider: heap bytes owned by the node */
    const BYTE *view;   /* view provider: byte 0 of a read-only mapped file view
                         * owned by the caller (vfs_store.c). NULL for a memory
                         * node. data is NULL while a node is view-backed; the
                         * first write promotes a private copy. */
    size_t size;        /* logical size: what reads and lookups report */
    size_t capacity;
    size_t sealed_size; /* >0: data is a zlib stream of `size` bytes, not the
                         * bytes themselves; see node_materialize() */
    /* Live writable layer (container bits 5 + 4): when
     * data_shared is set, `data` points into the environment's shared arena and
     * is never freed here. live_index/live_gen identify the arena entry; a
     * generation change means the block moved, and the pointer is re-anchored
     * on the next store operation. */
    BOOL data_shared;
    uint32_t live_index;
    uint32_t live_gen;
    FILETIME creation_time;
    FILETIME access_time;
    FILETIME write_time;
    FILETIME change_time;
    cag_provider provider;  /* memory provider, or the view provider for a node
                             * whose bytes live in a mapped file (vfs_store.c) */
};

typedef struct cag_dir_entry {
    wchar_t *name;
    uint32_t attrs;
    uint64_t size;
    uint64_t file_id;
    BOOL is_dir;
    BOOL real;              /* came from the real directory (overlay merge) */
    FILETIME creation_time;
    FILETIME access_time;
    FILETIME write_time;
    FILETIME change_time;
} cag_dir_entry;

struct cag_vfile {
    cag_vfile *next;        /* handle-table chain */
    HANDLE token;           /* real event handle handed to the caller */
    LONG refs;
    cag_node *node;         /* holds one reference on the node */
    ACCESS_MASK access;
    ULONG share;
    LARGE_INTEGER position;
    BOOL delete_on_close;
    BOOL closed;
    BOOL overlay_dir;       /* directory inside an overlay root: merge the real listing */
    BOOL scan_active;       /* directory enumeration state is valid */
    cag_dir_entry *entries;
    ULONG entry_count;
    ULONG entry_index;
    wchar_t *pattern;
};

#define CAG_HANDLE_BUCKETS 64

/*
 * Lists the real directory behind an overlay root. Implemented by the hook
 * layer (it needs the untampered NtCreateFile/NtQueryDirectoryFile
 * trampolines) and installed by cag_hooks_install_all(). The returned entries
 * are owned by the caller; names are heap copies.
 *
 * Called with the store lock held and must not re-enter the store.
 */
typedef BOOL (*cag_overlay_enum_fn)(void *user, const wchar_t *canonical_dir,
                                    const wchar_t *pattern,
                                    cag_dir_entry **entries, ULONG *count);

/*
 * What the real filesystem says about one canonical path. Filled by the hook
 * layer through the untampered trampolines, so it never consults the store.
 */
typedef struct cag_real_stat {
    BOOL exists;
    BOOL is_dir;
    DWORD attrs;
    uint64_t size;
    FILETIME creation_time;
    FILETIME access_time;
    FILETIME write_time;
    FILETIME change_time;
} cag_real_stat;

/*
 * Reads the real metadata of `canonical`. Returns FALSE when the query itself
 * failed (a path the kernel cannot even look at); *out->exists distinguishes
 * "not there" from "there". Implemented by the hook layer.
 *
 * Called with the store lock held and must not re-enter the store.
 */
typedef BOOL (*cag_real_query_fn)(void *user, const wchar_t *canonical,
                                  cag_real_stat *out);

/*
 * Loads the whole real file into a freshly malloc'd buffer (ownership passes
 * to the store). Directories and absent names are refused. *stat is filled
 * with the metadata observed while loading. Implemented by the hook layer,
 * called with the store lock held, must not re-enter the store.
 */
typedef BOOL (*cag_real_load_fn)(void *user, const wchar_t *canonical, BYTE **data,
                                 size_t *size, cag_real_stat *stat);

/* ------------------------------------------------------------------ */
/* Uncompressed-entry cache (vfs_cache.c)                              */
/* ------------------------------------------------------------------ */

#define CAG_CACHE_PATH_CHARS CAG_CACHE_DIR_CHARS

/*
 * Per-store cache state. The directory is decided once, when the container
 * asks for the cache (or a test passes one explicitly); the counters are what
 * cag_vfs_cache_stats() reports. |total| is the size of every cache file this
 * process knows about, kept in step by store/evict; |scanned| says whether the
 * directory was measured at least once.
 */
typedef struct cag_cache_state {
    BOOL enabled;
    wchar_t dir[CAG_CACHE_PATH_CHARS];
    uint64_t cap;
    uint64_t total;
    BOOL scanned;
    BOOL write_failed; /* one failed store is enough: stop retrying this run */
    uint64_t hits;
    uint64_t misses;
    uint64_t inflations;
    uint64_t stores;
    uint64_t corrupt;
    uint64_t evicted;
} cag_cache_state;

struct cag_vfs {
    CRITICAL_SECTION lock;
    cag_node *roots[26];
    uint32_t root_flags[26]; /* CAG_VFS_ROOT_* per drive */
    uint64_t next_file_id;
    ULONG serial;
    wchar_t label[32];
    cag_vfile *handle_table[CAG_HANDLE_BUCKETS];
    ULONG handle_count;
    cag_overlay_enum_fn overlay_enum;
    void *overlay_enum_user;
    /* --virtualize-writes: opens with write
     * intent are answered from the store, copying the real bytes on first
     * touch. Off unless the container asked for it. */
    BOOL write_virtual;
    cag_real_query_fn real_query;
    cag_real_load_fn real_load;
    void *real_user;
    /* --vdelete entries (vfs_delete.c): paths that must not exist for the
     * payload. Filled before the detours are installed. */
    cag_vdelete *deletes;
    size_t delete_count;
    size_t delete_cap;
    /* Compressed-entry cache. Off unless the
     * container asks for it or a caller enables it explicitly. */
    cag_cache_state cache;
    /* The live writable layer, or NULL. Set by
     * cag_live_create()/cag_live_join() before the payload runs; every store
     * path treats it as the level between the store and the real disk. */
    struct cag_live *live;
};

/* ------------------------------------------------------------------ */
/* Path module (vfs_path.c)                                            */
/* ------------------------------------------------------------------ */

typedef enum cag_path_kind {
    CAG_PATH_NOT_VIRTUAL = 0,
    CAG_PATH_VIRTUAL = 1,
    CAG_PATH_INVALID = 2
} cag_path_kind;

cag_path_kind cag_path_canonicalize(cag_vfs *vfs, const wchar_t *path, wchar_t **out);
cag_path_kind cag_path_canonicalize_len(cag_vfs *vfs, const wchar_t *path, size_t len,
                                        wchar_t **out);
BOOL cag_path_is_root(const wchar_t *canonical);
const wchar_t *cag_path_leaf(const wchar_t *canonical);
/* Parent of a canonical path ("Z:\a\b" -> "Z:\a"), NULL for a volume root or
 * on allocation failure. The caller frees the result. */
wchar_t *cag_path_parent(const wchar_t *canonical);
BOOL cag_wildcard_match(const wchar_t *pattern, const wchar_t *name);
BOOL cag_wcs_ieq(const wchar_t *a, const wchar_t *b);
BOOL cag_wcs_ieq_n(const wchar_t *a, const wchar_t *b, size_t blen);
wchar_t cag_wcs_upper(wchar_t c);

/* TRUE when canonical's drive is registered with CAG_VFS_ROOT_OVERLAY. */
BOOL cag_path_is_overlay(cag_vfs *vfs, const wchar_t *canonical);

/* ------------------------------------------------------------------ */
/* Virtual delete (vfs_delete.c)                                       */
/* ------------------------------------------------------------------ */

/*
 * The tombstone list, by index: the entry type is private to vfs_delete.c, so a
 * reader (the store snapshot) asks for the canonical path instead of walking
 * the array. Both calls take the store lock themselves.
 */
size_t cag_vfs_deleted_count(cag_vfs *vfs);
const wchar_t *cag_vfs_deleted_at(cag_vfs *vfs, size_t index, wchar_t *out,
                                  size_t out_cch);

/*
 * The status an open of `canonical` must fail with because a --vdelete entry
 * covers it: STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, or
 * STATUS_SUCCESS when the path is visible. See vfs_delete.c for the rules.
 */
NTSTATUS cag_vfs_deleted_status_canonical(cag_vfs *vfs, const wchar_t *canonical);

/* Same for a child `name` of the (canonical) directory `dir_canonical`. */
BOOL cag_vfs_child_is_deleted(cag_vfs *vfs, const wchar_t *dir_canonical, const wchar_t *name);

/*
 * Hides an already-canonical path, for a delete the payload performs at run
 * time (write redirection): the tombstone hides the name from later opens and
 * listings and the parent directory is anchored in the store so the name is
 * filtered out of its merged enumeration. May be called with the store lock
 * held (the lock is recursive). Returns CAG_ERR_INVALID_ARG for a volume root.
 */
cag_result cag_vfs_hide_canonical(cag_vfs *vfs, const wchar_t *canonical);

/*
 * Removes an exact tombstone, the way re-creating a deleted name clears it.
 * Returns TRUE when an entry was removed. Ancestor tombstones are untouched:
 * a directory that does not exist still cannot contain anything.
 */
BOOL cag_vfs_clear_deleted_canonical(cag_vfs *vfs, const wchar_t *canonical);

void cag_delete_free_all(cag_vfs *vfs);

/* ------------------------------------------------------------------ */
/* Store module (vfs_store.c)                                          */
/* ------------------------------------------------------------------ */

void cag_vfs_lock(cag_vfs *vfs);
void cag_vfs_unlock(cag_vfs *vfs);

cag_node *cag_store_lookup_locked(cag_vfs *vfs, const wchar_t *canonical);
cag_node *cag_store_create_locked(cag_vfs *vfs, const wchar_t *canonical, BOOL is_dir,
                                  DWORD attrs, NTSTATUS *status);
NTSTATUS cag_store_missing_status_locked(cag_vfs *vfs, const wchar_t *canonical);
BOOL cag_store_unlink_locked(cag_vfs *vfs, cag_node *node);
void cag_store_node_ref(cag_node *node);
void cag_store_node_unref_locked(cag_vfs *vfs, cag_node *node);
wchar_t *cag_node_path(cag_node *node);
uint64_t cag_node_size(cag_node *node);
uint64_t cag_node_allocation_size(cag_node *node);
void cag_store_touch_write(cag_node *node);
void cag_store_touch_access(cag_node *node);
void cag_vfs_now(FILETIME *ft);

/*
 * Reads `len` bytes at `offset` through the node's provider (memory, sealed or
 * view-backed) into `buf`. Returns TRUE only when exactly `len` bytes were
 * produced. Used by consumers that must work on a view-backed node without
 * touching a heap buffer (the spawn snapshot). Caller holds the store lock.
 */
BOOL cag_node_read_bytes(cag_node *node, uint64_t offset, void *buf, size_t len);

/* ------------------------------------------------------------------ */
/* Write redirection (vfs_store.c + vfs_info.c)                        */
/* ------------------------------------------------------------------ */

/*
 * Missing-status variant that also consults the real filesystem: a name whose
 * parent directory exists on disk is STATUS_OBJECT_NAME_NOT_FOUND even when
 * the store has never seen the parent. Only the "path not found" answer can be
 * refined; the store's answer always wins otherwise.
 */
NTSTATUS cag_store_missing_status_any_locked(cag_vfs *vfs, const wchar_t *canonical);

/*
 * Makes sure every component of `canonical`'s parent exists as a store
 * directory, materializing the ones that exist as real directories (attrs and
 * timestamps copied). Fails with STATUS_OBJECT_PATH_NOT_FOUND when a component
 * is neither in the store nor on disk. Lock held.
 */
BOOL cag_store_prepare_parent_locked(cag_vfs *vfs, const wchar_t *canonical,
                                     NTSTATUS *status);

/*
 * Returns the store node for `canonical`, creating it as the shadow of the
 * real entry first when the name exists on disk and no node does yet. A file's
 * bytes are loaded into the store (copy on write); a directory is created with
 * the real attributes and timestamps. *existed reports whether the name was
 * already present in the store or on disk. On failure NULL is returned and
 * *status carries why -- callers must never fall back to the real disk after
 * this, a write would reach it.
 */
cag_node *cag_store_mirror_real_locked(cag_vfs *vfs, const wchar_t *canonical,
                                       BOOL *existed, NTSTATUS *status);

/* TRUE when the directory has no store child and no real child. Lock held. */
BOOL cag_store_dir_is_empty_locked(cag_vfs *vfs, cag_node *node);

/*
 * Deletes a store node the way the payload asked: unlinking it (handles that
 * are still open keep the bytes) and, with write redirection on, hiding the
 * real path behind a --vdelete tombstone so the payload can never fall through
 * to the file that is still on disk. require_empty mirrors the directory rule.
 */
NTSTATUS cag_store_delete_locked(cag_vfs *vfs, cag_node *node, BOOL require_empty);

/*
 * Moves `node` to the canonical path `target` inside the store. A name already
 * at the target is replaced when `replace` is set, refused otherwise. The real
 * file behind the old path (when there is one) is hidden with a tombstone; the
 * disk itself is never touched, even when the target is a real path.
 */
NTSTATUS cag_store_rename_locked(cag_vfs *vfs, cag_node *node, const wchar_t *target,
                                 BOOL replace);

/*
 * Live writable layer glue (live_arena.c + vfs_store.c).
 *
 * The live layer holds the bytes of every file a redirected write created or
 * changed, in the environment's shared section. These helpers are the only
 * bridge between the node tree and that layer; all of them take the store lock
 * themselves except the _locked ones.
 */

/* Registers `node` (already linked into the tree) in the live layer, copying
 * its current bytes in and pointing the node at the arena copy. A container
 * entry is never promoted: only nodes a redirected write created or mirrored
 * are. Returns CAG_ERR_NOT_IMPLEMENTED when the arena or the name table is at
 * its cap -- the caller must fail the open, never fall back to the disk. */
cag_result cag_store_live_attach_locked(cag_vfs *vfs, cag_node *node);

/* Creates the node for a live-layer entry the store does not have yet, so a
 * name another process wrote becomes visible here. Returns NULL when the name is
 * not in the layer; *status carries why a hit could not be materialized. */
cag_node *cag_store_mirror_live_locked(cag_vfs *vfs, const wchar_t *canonical,
                                       NTSTATUS *status);

/* TRUE when the live layer holds `canonical` (a file or a directory). */
BOOL cag_store_live_has(cag_vfs *vfs, const wchar_t *canonical);

/* TRUE when the live layer holds a directory `canonical` with no children. */
BOOL cag_store_live_dir_is_empty(cag_vfs *vfs, const wchar_t *canonical);

/* Removes a node's arena entry (delete/rename/teardown paths). */
void cag_store_live_detach_locked(cag_vfs *vfs, cag_node *node);

/* Copies the arena entry's current size/bytes pointer onto the node. Lock held
 * by the caller *and* the live layer is entered per call. */
void cag_store_live_sync_locked(cag_vfs *vfs, cag_node *node);

/*
 * Lists the live layer's children of `dir_canonical` whose names match
 * `pattern`. The caller owns the returned list and every name in it. Used by
 * the directory merges so a file another process created shows up in a scan.
 */
BOOL cag_store_live_enum(cag_vfs *vfs, const wchar_t *dir_canonical, const wchar_t *pattern,
                         cag_dir_entry **entries, ULONG *count);

/* TRUE when `vfs` has a live layer (a shortcut for the hot paths). */
BOOL cag_store_live_active(cag_vfs *vfs);

/* ------------------------------------------------------------------ */
/* Handles module (vfs_handles.c)                                      */
/* ------------------------------------------------------------------ */

cag_vfile *cag_handle_lookup_locked(cag_vfs *vfs, HANDLE token);
cag_vfile *cag_handle_create_locked(cag_vfs *vfs, cag_node *node, ACCESS_MASK access,
                                    ULONG share, HANDLE token);
void cag_handle_remove_locked(cag_vfs *vfs, cag_vfile *vf);
void cag_handle_free_locked(cag_vfs *vfs, cag_vfile *vf);
void cag_handles_close_all(cag_vfs *vfs);
void cag_vfile_clear_scan(cag_vfile *vf);
BOOL cag_access_allows_read(ACCESS_MASK access);
BOOL cag_access_allows_write(ACCESS_MASK access);

/* ------------------------------------------------------------------ */
/* Information-class serialization (vfs_info.c)                        */
/* ------------------------------------------------------------------ */

NTSTATUS cag_info_query_file(cag_vfs *vfs, cag_vfile *vf, PVOID buf, ULONG len,
                             ULONG info_class, ULONG *written);
NTSTATUS cag_info_set_file(cag_vfs *vfs, cag_vfile *vf, PVOID buf, ULONG len,
                           ULONG info_class);
NTSTATUS cag_info_query_basic(cag_vfs *vfs, cag_node *node, BOOL network, PVOID buf,
                              ULONG len);
/* For a directory inside an overlay root the scan merges the real listing
 * (through cag_vfs::overlay_enum) with the virtual children, de-duplicated
 * case-insensitively with the virtual entry winning. */
NTSTATUS cag_info_query_directory(cag_vfs *vfs, cag_vfile *vf, PVOID buf, ULONG len,
                                  ULONG info_class, BOOLEAN single_entry,
                                  const wchar_t *pattern, BOOLEAN restart_scan,
                                  ULONG *written);
NTSTATUS cag_info_query_volume(cag_vfs *vfs, cag_vfile *vf, PVOID buf, ULONG len,
                               ULONG fs_class, ULONG *written);

/* ------------------------------------------------------------------ */
/* Section substitution (vfs_section.c)                                */
/* ------------------------------------------------------------------ */

/* SECTION_INFORMATION_CLASS values answered from the PE headers. */
#define CAG_SectionBasicInformation 0
#define CAG_SectionImageInformation 1

typedef struct cag_section_basic_information {
    PVOID BaseAddress;
    ULONG Attributes;
    LARGE_INTEGER Size;
} cag_section_basic_information;

/* Matches the kernel's SECTION_IMAGE_INFORMATION layout (0x40 on x64). */
typedef struct cag_section_image_information {
    PVOID TransferAddress;
    ULONG ZeroBits;
    SIZE_T MaximumStackSize;
    SIZE_T CommittedStackSize;
    ULONG SubSystemType;
    USHORT SubSystemMinorVersion;
    USHORT SubSystemMajorVersion;
    ULONG GpValue;
    USHORT ImageCharacteristics;
    USHORT DllCharacteristics;
    USHORT Machine;
    BOOLEAN ImageContainsCode;
    UCHAR ImageFlags;
    ULONG LoaderFlags;
    ULONG ImageFileSize;
    ULONG CheckSum;
} cag_section_image_information;

typedef struct cag_section_ntapi {
    NTSTATUS(NTAPI *create)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER,
                            ULONG, ULONG, HANDLE);
    NTSTATUS(NTAPI *map)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER,
                         PSIZE_T, ULONG, ULONG, ULONG);
    NTSTATUS(NTAPI *unmap)(HANDLE, PVOID);
    NTSTATUS(NTAPI *query)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
} cag_section_ntapi;

/* The real ntdll entry points (the MinHook trampolines while hooked). */
void cag_section_set_ntapi(const cag_section_ntapi *api);

/* Build an anonymous section holding the virtual file behind `token`.
 * With image=TRUE the PE is parsed and a SizeOfImage data section is built
 * that is expanded into image layout when mapped; IL-only images and
 * non-images are refused with STATUS_INVALID_IMAGE_FORMAT so callers keep
 * the flat fallback. */
NTSTATUS cag_section_create_for_token(cag_vfs *vfs, HANDLE token, BOOL image,
                                      ULONG64 maximum_size, ULONG page_protection,
                                      ACCESS_MASK desired_access, HANDLE *out);

/* TRUE when `section` is a substituted image section; maps and expands it. */
BOOL cag_section_map_view(HANDLE section, HANDLE process, PVOID *base, ULONG_PTR zero_bits,
                          SIZE_T commit_size, PLARGE_INTEGER offset, PSIZE_T view_size,
                          ULONG inherit, ULONG allocation_type, ULONG protect,
                          NTSTATUS *status);

/* TRUE when `section` is ours and the information class was answered. */
BOOL cag_section_query(HANDLE section, ULONG info_class, PVOID info, SIZE_T length,
                       PSIZE_T returned, NTSTATUS *status);

void cag_section_unmap_view(HANDLE process, PVOID base);

BOOL cag_section_close(HANDLE section);
void cag_section_forget_vfs(cag_vfs *vfs);

/* ------------------------------------------------------------------ */
/* Engine / hook glue                                                  */
/* ------------------------------------------------------------------ */

cag_vfs *cag_engine_vfs_internal(void);
cag_virtual_dll_loader_fn cag_engine_loader_internal(void **user_out);
cag_result cag_hooks_install_all(void);
void cag_hooks_uninstall_all(void);

/* CAG_DISABLE_LOADLIB_HOOK=1: install everything except the LoadLibraryW/ExW
 * detours, so virtual paths reach the real loader. */
void cag_hooks_set_loadlib_hook(BOOL enable);

/* ------------------------------------------------------------------ */
/* File-dialog filter (vfs_dialog.c)                                   */
/* ------------------------------------------------------------------ */

/*
 * TRUE when the hide-virtual-files flag (container bit 2) is on. Set before
 * cag_engine_install(); the detours always install, the flag decides whether
 * an active dialog scope filters anything.
 */
void cag_dialog_filter_set_enabled(BOOL enabled);
BOOL cag_dialog_filter_enabled(void);

/* Installs the comdlg32 + ole32 detours; called by cag_hooks_install_all().
 * Never fatal: a missing module just means fewer covered entry points. */
void cag_dialog_hooks_install(void);
void cag_dialog_hooks_uninstall(void);

/* Called from the LoadLibrary detours for every module that finishes loading:
 * installs the dialog detours the first time comdlg32/ole32 appears. */
void cag_dialog_on_module_loaded(HMODULE module);

/*
 * TRUE when the store name `dir_path`\`name` must be omitted from the listing
 * a file dialog is building: the flag is on, a dialog scope is active on this
 * thread, and the name has no counterpart on the real disk. Called with the
 * store lock held; uses only vfs->real_query, never the store.
 */
BOOL cag_dialog_hides_name(cag_vfs *vfs, const wchar_t *dir_path, const wchar_t *name);

/* ------------------------------------------------------------------ */
/* Uncompressed-entry cache (vfs_cache.c)                              */
/* ------------------------------------------------------------------ */

/* Byte count of the process-wide default cap (256 MiB). */
#define CAG_CACHE_DEFAULT_CAP (256ull * 1024ull * 1024ull)

/*
 * Looks for a validated plaintext copy of `blob` (a zlib stream of
 * `logical_size` bytes) in the cache. On success *out is a malloc'd buffer of
 * exactly logical_size bytes; the caller owns it and may free the stream.
 * Never fails a caller: any problem reports FALSE and leaves *out NULL.
 */
BOOL cag_cache_try_load(cag_vfs *vfs, const void *blob, size_t blob_size,
                        size_t logical_size, BYTE **out);

/* Best-effort: writes `plain` to the cache under the blob's content digest and
 * evicts least-recently-used entries until the cache is under its cap. */
void cag_cache_store(cag_vfs *vfs, const void *blob, size_t blob_size,
                     const BYTE *plain, size_t logical_size);

/*
 * The native file API the cache uses. It must not go through the detours: the
 * cache lives under %LOCALAPPDATA% on the overlay drive, so an ordinary
 * CreateFileW(GENERIC_WRITE) would be redirected into the store and the cache
 * would never reach the disk. The hook layer installs its trampolines here;
 * NULL restores the plain ntdll entry points (before hooks / after teardown).
 */
typedef struct cag_cache_ntapi {
    NTSTATUS(NTAPI *create_file)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                 PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG,
                                 ULONG, PVOID, ULONG);
    NTSTATUS(NTAPI *read_file)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID,
                               ULONG, PLARGE_INTEGER, PULONG);
    NTSTATUS(NTAPI *write_file)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
                                PVOID, ULONG, PLARGE_INTEGER, PULONG);
    NTSTATUS(NTAPI *set_information_file)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                          FILE_INFORMATION_CLASS);
    NTSTATUS(NTAPI *query_directory_file)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                          PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS,
                                          BOOLEAN, PUNICODE_STRING, BOOLEAN);
} cag_cache_ntapi;

void cag_cache_set_ntapi(const cag_cache_ntapi *api);

#endif /* CAG_VFS_INTERNAL_H */
