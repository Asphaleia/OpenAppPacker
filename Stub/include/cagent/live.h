#ifndef CAG_LIVE_H
#define CAG_LIVE_H

/*
 * The live writable layer: one named shared-memory section per environment,
 * with an offset-based arena inside it, so a file a parent writes after a child
 * started is visible to that child and a child's write is visible to the
 * parent. Nothing here ever touches the disk.
 *
 * Why memory and not a directory
 * ------------------------------
 * A directory-backed writable layer would marshal a real NTFS directory path
 * into the shared environment. We deliberately avoid that: payload data must
 * not reach the disk, not even a per-user cache directory. Instead we use
 * named sections that every attached process maps by name, with 64-bit
 * {chunk, offset} handles and no process-local pointers, because that gives
 * parent-write -> child-visible behaviour with no filesystem object at all.
 *
 * Shape
 * -----
 *   Local\cagent-live-<id_hi:08x>-<id_lo:08x>         the arena
 *   Local\cagent-live-<id_hi:08x>-<id_lo:08x>-mutex   its allocator lock
 *
 * Every process maps the whole section read/write, so a byte one process writes
 * is the byte another process reads; there is no copying and no second IPC
 * channel. Inside the mapping:
 *
 *   +0x00000  cag_live_header          magic, version, env id, caps, free lists
 *   +0x00100  cag_live_entry[2048]     {hash, name_off, name_len, data_off,
 *                                       data_cap, size, flags, gen}
 *   +0x20000  arena                    size-class blocks, names and file bytes
 *
 * Every cross-process reference is a u32 byte offset from the mapping base
 * ({name_off, data_off} in an entry, {next} in a free block). A process-local
 * pointer is never stored in the mapping, which is what makes the same bytes
 * valid in a parent at one base address and a child at another.
 *
 * Caps
 * ----
 * The section is a fixed size (default 32 MiB, CAG_LIVE_DEFAULT_BYTES) and the
 * arena is a size-class allocator over it: 20 classes from 64 bytes to 32 MiB,
 * so one file may not exceed CAG_LIVE_MAX_FILE. When the arena cannot satisfy a
 * request the operation fails closed with CAG_ERR_NOT_IMPLEMENTED (the payload
 * sees STATUS_DISK_FULL) and a log line naming the cap; the store never falls
 * back to writing the disk. The cap can be lowered for a run with the
 * CAG_SHARE_ARENA_MB environment variable (whole MiB, clamped to
 * CAG_LIVE_MIN_BYTES .. CAG_LIVE_MAX_BYTES); that is also how the test suite
 * exercises exhaustion.
 *
 * Lifetime and crash safety
 * -------------------------
 * A section is a kernel object: it lives while at least one process holds a
 * handle or a view, and the last handle closing destroys it. A crashed process
 * therefore leaves nothing behind -- no file, no named object, no state a later
 * run could inherit. On top of that the header carries an environment id, a
 * header/version stamp, a state word and an owner pid: a joiner validates all of
 * them before it trusts a single byte, so a half-created section (the creator
 * died between CreateFileMapping and its header write) is refused instead of
 * inherited.
 *
 * Precedence
 * ----------
 * Readings of a path, in order:
 *   1. a virtual-delete tombstone -> the name does not exist,
 *   2. the store (container entries and this process's own virtual nodes),
 *   3. this live layer,
 *   4. the real disk.
 * The live layer is inserted between the two levels write redirection already
 * has, so a container entry still beats a shared write (the container is the
 * read-only layer, exactly as before) and a shared write beats the disk.
 *
 * The registry is not affected: it stays a per-process snapshot at spawn time.
 */

#include "cag.h"
#include "vfs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Section size when the container does not lower it. */
#define CAG_LIVE_DEFAULT_BYTES (32u * 1024u * 1024u)
/* Smallest section the layer accepts: header + 64 KiB of arena. */
#define CAG_LIVE_MIN_BYTES (256u * 1024u)
/* Largest section: the offsets are u32 from a single view. */
#define CAG_LIVE_MAX_BYTES (256u * 1024u * 1024u)
/* Largest single file the size classes can carry. */
#define CAG_LIVE_MAX_FILE (32u * 1024u * 1024u)
/* Hard cap on distinct names in one environment (header + the entry table). */
#define CAG_LIVE_ENTRY_MAX 2048u
/* Room for a section name ("Local\cagent-live-<hi>-<lo>" plus "-mutex"). */
#define CAG_LIVE_NAME_CHARS 512
/*
 * A spawner that has no live layer says so instead of passing 0. Zero already
 * means "this process is a root; create one", and a child of a spawner that
 * could not create an arena must not invent one of its own: the two processes
 * would then disagree about where a write lives.
 */
#define CAG_LIVE_ID_NONE (~(uint64_t)0)

/* What a caller learns about one name in the live layer. */
typedef struct cag_live cag_live;

typedef struct cag_live_ref {
    uint32_t index;    /* entry slot, 0 .. CAG_LIVE_ENTRY_MAX-1 */
    uint32_t gen;      /* generation: changes whenever the slot is reused */
    void *data;        /* the file's bytes inside the mapping (NULL: a dir) */
    size_t capacity;   /* bytes usable at `data` before the block must grow */
    size_t size;       /* the logical size another process sees */
    uint32_t attrs;    /* FILE_ATTRIBUTE_DIRECTORY for a directory */
} cag_live_ref;

/*
 * 64 random bits for a new environment. Two runs of the same packed exe get
 * different ids, so one can never inherit another's section.
 */
uint64_t cag_live_new_id(void);

/* "Local\cagent-live-<hi>-<lo>" for `id`; returns `out`. */
const wchar_t *cag_live_section_name(uint64_t id, wchar_t *out, size_t cch);

/* The size a run wants: CAG_SHARE_ARENA_MB clamped, else the default. */
uint64_t cag_live_default_size(void);

/*
 * Creates the section for `id` (fail-closed: CAG_ERR_ALREADY_EXISTS when that
 * id already names a section, CAG_ERR_OUT_OF_MEMORY when the mapping cannot be
 * created). The creating process is the owner: it initialises the header and
 * that is the state a joiner validates.
 */
cag_result cag_live_create(cag_vfs *vfs, uint64_t id, uint64_t bytes);

/*
 * Maps the existing section named by `id` (a child). Refuses -- CAG_ERR_NOT_FOUND
 * when no such section exists, CAG_ERR_IO when one exists but its magic,
 * version, header size, environment id, state or total size is not what this
 * build writes.
 */
cag_result cag_live_join(cag_vfs *vfs, uint64_t id);

/* Detaches: unmaps, drops this participant's handle. The last one destroys the
 * section; nothing is left for a later run. Safe to call when not attached. */
void cag_live_close(cag_vfs *vfs);

BOOL cag_live_active(cag_vfs *vfs);
uint64_t cag_live_id(cag_vfs *vfs);

/* Diagnostics: entries in use, arena bytes used, arena cap. Any may be NULL. */
void cag_live_stats(cag_vfs *vfs, uint32_t *entries, uint64_t *used, uint64_t *cap);

/*
 * TRUE when `canonical` is a name the live layer may hold: the canonical DOS
 * form "X:\comp\comp..." with no "." or ".." component, no embedded separator,
 * colon, wildcard or control character, and an upper- or lower-case drive
 * letter. This is the containment rule: an entry can only ever name a slot in
 * the arena, and a name that tries to walk out of its namespace ("..\..\x",
 * "\server\share", a bare relative name) is refused before it reaches the
 * table.
 */
BOOL cag_live_name_ok(const wchar_t *canonical);

/*
 * Finds a name. Returns TRUE with *ref filled when the live layer holds it
 * (a directory comes back with data NULL and FILE_ATTRIBUTE_DIRECTORY).
 */
BOOL cag_live_lookup(cag_vfs *vfs, const wchar_t *canonical, cag_live_ref *ref);

/*
 * Adds or replaces `canonical`. The bytes are copied into the arena, so the
 * caller keeps its buffer. For a directory pass is_dir = TRUE and data NULL.
 * CAG_ERR_NOT_IMPLEMENTED means the arena or the name table is at its cap.
 */
cag_result cag_live_put(cag_vfs *vfs, const wchar_t *canonical, const void *data,
                        size_t size, BOOL is_dir, cag_live_ref *ref);

/* Removes a name. The slot is marked deleted; its bytes are returned to the
 * class free list. Returns CAG_ERR_NOT_FOUND when it is not there. */
cag_result cag_live_remove(cag_vfs *vfs, const wchar_t *canonical);

/* Moves a name (`from` must exist, `to` must not). The bytes do not move. */
cag_result cag_live_rename(cag_vfs *vfs, const wchar_t *from, const wchar_t *to);

/*
 * Visits every live name, in table order, with its canonical path. The callback
 * runs under the arena lock, so it must not call back into the layer or take
 * the store lock; returning FALSE stops the walk. Used by the directory merges.
 */
typedef BOOL (*cag_live_enum_fn)(void *user, const wchar_t *canonical,
                                 const cag_live_ref *ref);
void cag_live_enumerate(cag_vfs *vfs, cag_live_enum_fn cb, void *user);

/*
 * The three data operations the store's memory provider needs. Each takes the
 * arena lock and re-anchors the caller's view when another process moved the
 * block, so a node that was materialised earlier keeps working across a grow.
 *
 *   anchor   the current ref for an entry (no data is copied)
 *   read     may return fewer bytes than asked at end of file (*done)
 *   write    grows the block (and may move it) when `offset + len` exceeds it
 *   resize   truncates or zero-extends
 */
BOOL cag_live_anchor(cag_vfs *vfs, uint32_t index, uint32_t gen, cag_live_ref *out);
BOOL cag_live_read(cag_vfs *vfs, uint32_t index, uint32_t gen, uint64_t offset,
                   void *buf, size_t len, size_t *done, cag_live_ref *out);
BOOL cag_live_write(cag_vfs *vfs, uint32_t index, uint32_t gen, uint64_t offset,
                    const void *buf, size_t len, size_t *done, cag_live_ref *out);
BOOL cag_live_resize(cag_vfs *vfs, uint32_t index, uint32_t gen, uint64_t size,
                     cag_live_ref *out);

#ifdef __cplusplus
}
#endif

#endif /* CAG_LIVE_H */
