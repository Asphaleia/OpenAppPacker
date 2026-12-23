/* CAgent virtual registry - internal shared definitions.
 *
 * Not part of the public API; included by src/reg_*.c only.
 *
 * Layout of the virtual store:
 *   cag_reg
 *     root[0]  -> tree for the 64-bit (default) view
 *     root[1]  -> tree for the 32-bit (KEY_WOW64_32KEY) view
 *     buckets  -> token table: real kernel event handle -> cag_open
 *
 * The tree root stands for "\Registry"; its children are "Machine", "User",
 * ... A node's full NT path is rebuilt on demand by walking to the root, so
 * renaming never invalidates cached strings.
 */
#ifndef CAG_REG_INTERNAL_H
#define CAG_REG_INTERNAL_H

#include <windows.h>
#include <winternl.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/reg.h"

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif

/* ---------------------------------------------------------------- statuses */
#define CAG_ST_SUCCESS                    ((NTSTATUS)0x00000000L)
#define CAG_ST_NOT_IMPLEMENTED            ((NTSTATUS)0xC0000002L)
#define CAG_ST_INVALID_INFO_CLASS         ((NTSTATUS)0xC0000003L)
#define CAG_ST_INVALID_HANDLE             ((NTSTATUS)0xC0000008L)
#define CAG_ST_INVALID_PARAMETER          ((NTSTATUS)0xC000000DL)
#define CAG_ST_NO_MEMORY                  ((NTSTATUS)0xC0000017L)
#define CAG_ST_INSUFFICIENT_RESOURCES     ((NTSTATUS)0xC000009AL)
#define CAG_ST_ACCESS_DENIED              ((NTSTATUS)0xC0000022L)
#define CAG_ST_BUFFER_TOO_SMALL           ((NTSTATUS)0xC0000023L)
#define CAG_ST_OBJECT_NAME_NOT_FOUND      ((NTSTATUS)0xC0000034L)
#define CAG_ST_OBJECT_NAME_COLLISION      ((NTSTATUS)0xC0000035L)
#define CAG_ST_OBJECT_PATH_NOT_FOUND      ((NTSTATUS)0xC000003AL)
#define CAG_ST_CANNOT_DELETE              ((NTSTATUS)0xC0000121L)
#define CAG_ST_BUFFER_OVERFLOW            ((NTSTATUS)0x80000005L)
#define CAG_ST_NO_MORE_ENTRIES            ((NTSTATUS)0x8000001AL)

/* Filter bits NtNotifyChangeKey accepts. The two the store can ever fire are
 * NAME (a subkey appeared or went away) and LAST_SET (a value changed), the
 * same pair the native key manager reports for those events. */
#ifndef REG_NOTIFY_THREAD_AGNOSTIC
#define REG_NOTIFY_THREAD_AGNOSTIC 0x10000000L
#endif
#define CAG_NOTIFY_KNOWN_FILTERS                                                \
    (REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_ATTRIBUTES |                    \
     REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_SECURITY |                  \
     REG_NOTIFY_THREAD_AGNOSTIC)
#define CAG_NOTIFY_STORE_FILTERS (REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET)

/* ------------------------------------------------------ information classes */
#define CAG_KEY_BASIC_INFORMATION         0
#define CAG_KEY_NODE_INFORMATION          1
#define CAG_KEY_FULL_INFORMATION          2
#define CAG_KEY_NAME_INFORMATION          3
#define CAG_KEY_CACHED_INFORMATION        4
#define CAG_KEY_FLAGS_INFORMATION         5
#define CAG_KEY_VIRTUALIZATION_INFORMATION 6
#define CAG_KEY_HANDLE_TAGS_INFORMATION   7

#define CAG_KEY_VALUE_BASIC_INFORMATION   0
#define CAG_KEY_VALUE_FULL_INFORMATION    1
#define CAG_KEY_VALUE_PARTIAL_INFORMATION 2
#define CAG_KEY_VALUE_FULL_INFORMATION_ALIGN64    3
#define CAG_KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 4

#define CAG_REG_MAX_PATH        1024
#define CAG_REG_MAX_COMPONENTS  96
#define CAG_REG_TOKEN_BUCKETS   256

/* ------------------------------------------------------------ info structs */
/* Kernel layouts (x64); deliberately re-declared so we do not depend on which
 * of these the SDK happens to expose through winternl.h. */
typedef struct cag_key_basic_info {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG NameLength;
    WCHAR Name[1];
} cag_key_basic_info;

typedef struct cag_key_node_info {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG NameLength;
    ULONG ClassOffset;
    ULONG ClassLength;
    WCHAR Name[1];
} cag_key_node_info;

typedef struct cag_key_full_info {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG ClassOffset;
    ULONG ClassLength;
    ULONG SubKeys;
    ULONG MaxNameLen;
    ULONG MaxClassLen;
    ULONG Values;
    ULONG MaxValueNameLen;
    ULONG MaxValueDataLen;
    WCHAR Class[1];
} cag_key_full_info;

typedef struct cag_key_name_info {
    ULONG NameLength;
    WCHAR Name[1];
} cag_key_name_info;

typedef struct cag_key_cached_info {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG SubKeys;
    ULONG MaxNameLen;
    ULONG Values;
    ULONG MaxValueNameLen;
    ULONG MaxValueDataLen;
    ULONG NameLength;
} cag_key_cached_info;

typedef struct cag_key_flags_info {
    ULONG Wow64Flags;
    ULONG KeyFlags;
    ULONG ControlFlags;
} cag_key_flags_info;

typedef struct cag_key_virt_info {
    ULONG Flags;
    ULONG ProcessNameLength;
    WCHAR ProcessName[1];
} cag_key_virt_info;

typedef struct cag_key_handle_tags_info {
    ULONG HandleTags;
} cag_key_handle_tags_info;

typedef struct cag_kv_basic_info {
    ULONG TitleIndex;
    ULONG Type;
    ULONG NameLength;
    WCHAR Name[1];
} cag_kv_basic_info;

typedef struct cag_kv_full_info {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
    WCHAR Name[1];
} cag_kv_full_info;

typedef struct cag_kv_partial_info {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} cag_kv_partial_info;

typedef struct cag_kv_partial_align64_info {
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} cag_kv_partial_align64_info;

typedef struct cag_kv_full_align64_info {
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
    WCHAR Name[1];
} cag_kv_full_align64_info;

typedef struct cag_key_value_entry {
    UNICODE_STRING ValueName;
    ULONG DataLength;
    ULONG DataOffset;
    ULONG Type;
} cag_key_value_entry;

/* -------------------------------------------------------------- store types */
typedef struct cag_value {
    struct cag_value *next;
    wchar_t *name;      /* never NULL; L"" is the default value */
    DWORD type;
    DWORD size;
    BYTE *data;
    DWORD flags;
} cag_value;

#define CAG_VAL_DELETED 0x00000001u   /* tombstone: hides a real value */

/* One pending change notification over the store. The event is a duplicate the
 * store owns, so the caller may close its own handle the instant the call
 * returns; firing is one-shot, so the watch is unlinked and its duplicate
 * closed by the first mutation that matches `filter`. */
typedef struct cag_watch {
    struct cag_watch *next;
    HANDLE event;                   /* duplicated when armed; owned here */
    DWORD filter;                   /* REG_NOTIFY_CHANGE_* the caller asked for */
    BOOL subtree;                   /* bWatchSubtree */
} cag_watch;

typedef struct cag_key {
    struct cag_key *parent;
    struct cag_key *first_child;
    struct cag_key *next_sibling;
    wchar_t *name;                  /* component; NULL on the tree root */
    wchar_t *klass;                 /* optional class string */
    USHORT klass_len;               /* bytes, without terminator */
    cag_value *values;
    cag_watch *watches;             /* pending change notifications */
    DWORD flags;
    DWORD view;                     /* 0 = 64/default, 1 = 32 */
    LARGE_INTEGER last_write;
} cag_key;

#define CAG_KEY_DELETED 0x00000001u   /* tombstone: hides a real key */
#define CAG_KEY_MIRRORED 0x00000002u  /* real values already copied in (COW) */

typedef struct cag_open {
    struct cag_open *next;
    HANDLE token;                   /* real event handle handed out as HKEY */
    ACCESS_MASK access;             /* granted mask */
    cag_key *key;
    DWORD view;
    ULONG enum_index;               /* last index served (informational) */
    ULONG tags;                     /* KeySetHandleTagsInformation bits */
    LONG refs;
} cag_open;

struct cag_reg {
    CRITICAL_SECTION cs;
    cag_key *root[2];
    cag_open **buckets;
    ULONG bucket_count;
    ULONG open_count;
    LONG node_count;
    wchar_t *sid;
    wchar_t *user_root;             /* "\Registry\User\<SID>" */
    BOOL installed;
    BOOL write_virtual;             /* registry write redirection is on */
    LARGE_INTEGER boot_time;
};

/* ------------------------------------------------------------ NT API table */
typedef struct cag_ntapi {
    NTSTATUS (NTAPI *NtOpenKey)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    NTSTATUS (NTAPI *NtOpenKeyEx)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG);
    NTSTATUS (NTAPI *NtCreateKey)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG,
                                  PUNICODE_STRING, ULONG, PULONG);
    NTSTATUS (NTAPI *NtQueryKey)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    NTSTATUS (NTAPI *NtEnumerateKey)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
    NTSTATUS (NTAPI *NtEnumerateValueKey)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
    NTSTATUS (NTAPI *NtQueryValueKey)(HANDLE, PUNICODE_STRING, ULONG, PVOID, ULONG, PULONG);
    NTSTATUS (NTAPI *NtSetValueKey)(HANDLE, PUNICODE_STRING, ULONG, ULONG, PVOID, ULONG);
    NTSTATUS (NTAPI *NtDeleteKey)(HANDLE);
    NTSTATUS (NTAPI *NtDeleteValueKey)(HANDLE, PUNICODE_STRING);
    NTSTATUS (NTAPI *NtRenameKey)(HANDLE, PUNICODE_STRING);
    NTSTATUS (NTAPI *NtQueryMultipleValueKey)(HANDLE, cag_key_value_entry *, ULONG,
                                              PVOID, PULONG, PULONG);
    NTSTATUS (NTAPI *NtFlushKey)(HANDLE);
    NTSTATUS (NTAPI *NtNotifyChangeKey)(HANDLE, HANDLE, PVOID, PVOID, PVOID, ULONG,
                                        BOOLEAN, PVOID, ULONG, BOOLEAN);
    NTSTATUS (NTAPI *NtSetInformationKey)(HANDLE, ULONG, PVOID, ULONG);
    BOOL resolved;
} cag_ntapi;

extern cag_ntapi g_cag_nt;

void cag_ntapi_resolve(void);

/* --------------------------------------------------------------- path model */
typedef struct cag_path {
    wchar_t buf[CAG_REG_MAX_PATH];
    wchar_t *comp[CAG_REG_MAX_COMPONENTS];
    int count;
    BOOL is_registry;
} cag_path;

BOOL cag_path_parse(const wchar_t *nt_path, cag_path *p);
/* FALSE (and an empty out) when the joined path does not fit: never a prefix. */
BOOL cag_path_join(const cag_path *p, int upto, wchar_t *out, size_t cch);
BOOL cag_combine_paths(const wchar_t *base, const wchar_t *rel, wchar_t *out, size_t cch);

/* DOS (HKLM\...) or NT (\Registry\...) form -> canonical NT path. */
BOOL cag_reg_canonicalize(cag_reg *reg, const wchar_t *in, wchar_t *out, size_t cch);

DWORD cag_view_from_access(ACCESS_MASK access);
DWORD cag_view_from_selector(DWORD selector, BOOL *ok);

/* ------------------------------------------------------------- store (lock held) */
void cag_store_init(cag_reg *reg);
void cag_store_free(cag_reg *reg);

cag_key *cag_key_find(cag_reg *reg, DWORD view, const cag_path *p);
cag_key *cag_key_find_path(cag_reg *reg, DWORD view, const wchar_t *nt_path);
/* Like cag_key_find but reports a tombstone anywhere along the path. */
cag_key *cag_key_find_checked(cag_reg *reg, DWORD view, const cag_path *p, BOOL *tombstoned);
cag_key *cag_key_ensure(cag_reg *reg, DWORD view, const cag_path *p);
/* Like cag_key_ensure but never revives a tombstone along the way: used by the
 * virtual-delete seeding, where a key hidden by one entry must stay hidden
 * when another entry below it is recorded. */
cag_key *cag_key_ensure_raw(cag_reg *reg, DWORD view, const cag_path *p);
/* FALSE (and an empty out) when the full path does not fit CAG_REG_MAX_PATH. */
BOOL cag_key_build_full_path(const cag_key *k, wchar_t *out, size_t cch);
void cag_key_set_class(cag_key *k, const wchar_t *klass, USHORT byte_len);

cag_value *cag_value_find(const cag_key *k, const wchar_t *name);
cag_value *cag_value_set(cag_key *k, const wchar_t *name, DWORD type,
                         const void *data, DWORD size);
BOOL cag_value_remove(const cag_key *k, const wchar_t *name);
BOOL cag_value_tombstone(cag_key *k, const wchar_t *name);
void cag_key_clear_values(cag_key *k);

/* Copy-on-write: snapshots the key's real values (and class) into the store,
 * read through the untampered ntdll routines. Idempotent; a key with no real
 * counterpart is simply marked as mirrored. FALSE means the real key could not
 * be read, and the caller must fail the write rather than touch the hive. */
BOOL cag_key_materialize(cag_reg *reg, cag_key *k);
/* Records a tombstone for a path (hiding a real key and its subtree). */
BOOL cag_key_hide(cag_reg *reg, DWORD view, const cag_path *p);

/* ----------------------------------------------------- change notification */
/*
 * Watches are one-shot, per key, and hold a duplicate of the caller's event.
 * Everything here assumes reg->cs is held, except cag_notify_drop_all, which
 * takes it itself. Firing never blocks: it is SetEvent plus CloseHandle on the
 * duplicate, run by the thread that made the mutation.
 */
NTSTATUS cag_notify_arm(cag_key *k, DWORD filter, HANDLE event, BOOL subtree);
/* Fires k's own watches and its ancestors' subtree watches that match filter. */
void cag_notify_fire(cag_key *k, DWORD filter);
/* A deleted key takes its whole subtree with it: every watch at or below k
 * fires, and its parent (and the subtree watches above it) sees NAME. */
void cag_notify_key_deleted(cag_key *k);
void cag_notify_close_key(cag_key *k);
/* Drops every pending watch in the store without signalling. Takes reg->cs. */
void cag_notify_drop_all(cag_reg *reg);

/* ------------------------------------------------------------ token table */
HANDLE cag_untag(HANDLE h);
cag_open *cag_token_find(cag_reg *reg, HANDLE token);
cag_open *cag_token_create(cag_reg *reg, cag_key *key, ACCESS_MASK access, DWORD view);
BOOL cag_token_release(cag_reg *reg, HANDLE token);
void cag_token_free_all(cag_reg *reg);

/* --------------------------------------------------------- merged views */
typedef struct cag_ventry {
    wchar_t *name;
    BOOL is_virtual;
    BOOL hidden;
    cag_value *value;
    ULONG real_index;
} cag_ventry;

typedef struct cag_vlist {
    cag_ventry *items;
    ULONG count;
    ULONG cap;
} cag_vlist;

typedef struct cag_sentry {
    wchar_t *name;
    BOOL is_virtual;
    BOOL hidden;
    cag_key *node;
    ULONG real_index;
} cag_sentry;

typedef struct cag_slist {
    cag_sentry *items;
    ULONG count;
    ULONG cap;
} cag_slist;

BOOL cag_enum_values(cag_reg *reg, cag_key *k, cag_vlist *out);
BOOL cag_enum_subkeys(cag_reg *reg, cag_key *k, cag_slist *out);
void cag_vlist_free(cag_vlist *l);
void cag_slist_free(cag_slist *l);

/* ------------------------------------------------------ real registry access */
HANDLE cag_real_open(const wchar_t *nt_path, ACCESS_MASK access, DWORD view);
void cag_real_close(HANDLE h);
BOOL cag_real_key_exists(const wchar_t *nt_path, DWORD view);
BOOL cag_real_value_exists(cag_key *k, const wchar_t *name);
BOOL cag_real_get_value(cag_key *k, const wchar_t *name, DWORD *type, BYTE **data, DWORD *size);
BOOL cag_real_key_name(HANDLE h, wchar_t *out, size_t cch);
/* Number of real subkeys directly under a path (0 when it cannot be read). */
ULONG cag_real_subkey_count(const wchar_t *nt_path, DWORD view);

/* merged value lookup: virtual first, then real. Caller frees *data. */
BOOL cag_value_get(cag_reg *reg, cag_key *k, const wchar_t *name, DWORD *type,
                   BYTE **data, DWORD *size);

void cag_trace(const char *fmt, ...);

/* -------------------------------------------------------------- hook layer */
cag_result cag_hooks_install(void);
void cag_hooks_uninstall(void);
BOOL cag_hooks_installed(void);

#endif /* CAG_REG_INTERNAL_H */
