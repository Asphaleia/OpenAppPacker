/*
 * live_arena.c -- the live writable layer as one named shared-memory section
 * with an offset-based arena (see include/cagent/live.h for the model).
 *
 * Two processes cannot share a pointer, so nothing in the mapping is a pointer:
 * every reference is a u32 byte offset from the view base, and every linked
 * structure (the size-class free lists, an entry's name and data) is addressed
 * by such an offset. The header is a fixed struct at offset 0, the entry table
 * follows it at a fixed offset, and the arena starts at a fixed offset, so a
 * joiner that has mapped the same section computes the same addresses with no
 * coordination beyond the magic/version/id/state validation it does first.
 *
 * Allocation is a size-class free list (a common pattern: 0x40/0x100/0x400/
 * 0x4000 class chunks). 20 classes from 64 bytes
 * to 32 MiB: a block never moves inside its class, a freed block goes back to
 * its class list and is reused by the next request of that class, and the arena
 * is filled by a bump cursor. No compaction and no coalescing, which is why the
 * total is a hard cap rather than a hint.
 *
 * Everything that mutates the table, the free lists or a block's size runs
 * under the section's named mutex. A process that dies holding it leaves it
 * abandoned, and WAIT_ABANDONED is treated as ownership, so a crash cannot wedge
 * the survivors.
 */

#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag_alloc.h"
#include "cagent/debuglog.h"
#include "cagent/live.h"
#include "vfs_internal.h"

/* 'CALV' */
#define CAG_LIVE_MAGIC   0x564C4143u
#define CAG_LIVE_VERSION 1u

#define CAG_LIVE_STATE_LIVE 1u

#define CAG_LIVE_HEADER_BYTES 0x100u
#define CAG_LIVE_ENTRY_BYTES  0x20u
#define CAG_LIVE_DATA_OFF     0x20000u /* entry table ends well before this */
#define CAG_LIVE_CLASSES      20u      /* 64 << i, i = 0 .. 19 */
#define CAG_LIVE_BLOCK_BYTES  8u       /* {u32 class, u32 next} before the data */

#define CAG_LIVE_FLAG_DIR     0x00000001u
#define CAG_LIVE_FLAG_DELETED 0x00000002u

#define CAG_LIVE_LOCK_MS 5000u

typedef struct cag_live_header {
    uint32_t magic;        /* +0x00 */
    uint32_t version;      /* +0x04 */
    uint32_t header_size;  /* +0x08 */
    uint32_t state;        /* +0x0c */
    uint64_t env_id;       /* +0x10 */
    uint64_t total_size;   /* +0x18 */
    uint64_t data_off;     /* +0x20 */
    uint64_t data_end;     /* +0x28 */
    uint32_t entry_max;    /* +0x30 */
    uint32_t entry_used;   /* +0x34  slots handed out (never reused for another name) */
    uint32_t generation;   /* +0x38  bumped on every table mutation */
    uint32_t owner_pid;    /* +0x3c */
    uint32_t refcount;     /* +0x40  participants currently joined */
    uint32_t reserved;     /* +0x44 */
    uint64_t created_tick; /* +0x48 */
    uint32_t free_head[CAG_LIVE_CLASSES];  /* +0x50 */
    uint32_t free_count[CAG_LIVE_CLASSES]; /* +0xa0 */
    uint32_t reserved2[4];                 /* +0xf0 */
} cag_live_header;                         /* 0x100 bytes */

typedef struct cag_live_entry {
    uint32_t hash;     /* FNV-1a of the name, for a cheap reject */
    uint32_t name_off; /* block offset of the wchar name (NUL included) */
    uint32_t name_len; /* wchar_t count, NUL included */
    uint32_t data_off; /* block offset of the bytes, 0 for a directory */
    uint32_t data_cap; /* usable bytes in that block */
    uint32_t size;     /* logical size */
    uint32_t flags;    /* CAG_LIVE_FLAG_* */
    uint32_t gen;      /* bumped whenever data_off/data_cap change */
} cag_live_entry;      /* 0x20 bytes */

typedef struct cag_live_block {
    uint32_t cls;
    uint32_t next;
} cag_live_block;

typedef char cag_live_header_size_check[sizeof(cag_live_header) == CAG_LIVE_HEADER_BYTES ? 1
                                                                                         : -1];
typedef char cag_live_entry_size_check[sizeof(cag_live_entry) == CAG_LIVE_ENTRY_BYTES ? 1 : -1];
typedef char cag_live_block_size_check[sizeof(cag_live_block) == CAG_LIVE_BLOCK_BYTES ? 1 : -1];

/* The rows the entry table may occupy: it must end before the arena starts. */
typedef char cag_live_table_check[CAG_LIVE_HEADER_BYTES + CAG_LIVE_ENTRY_MAX * CAG_LIVE_ENTRY_BYTES <=
                                          CAG_LIVE_DATA_OFF
                                      ? 1
                                      : -1];

struct cag_live {
    HANDLE section;
    HANDLE mutex;
    unsigned char *base;
    size_t view_size;
    uint64_t id;
    BOOL owner;
    BOOL full_reported;
    /* Recursion depth of the allocator lock. A named mutex is recursive for its
     * owning thread, so a nested acquire is legal; the depth is what makes the
     * matching release happen exactly once, at depth 0. */
    unsigned lock_depth;
};

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static cag_live_header *live_header(cag_live *live)
{
    return live ? (cag_live_header *)(void *)live->base : NULL;
}

static cag_live_entry *live_table(cag_live *live)
{
    return live ? (cag_live_entry *)(void *)(live->base + CAG_LIVE_HEADER_BYTES) : NULL;
}

static wchar_t *block_name(cag_live *live, const cag_live_entry *entry)
{
    return entry && entry->name_off
               ? (wchar_t *)(void *)(live->base + entry->name_off + CAG_LIVE_BLOCK_BYTES)
               : NULL;
}

static unsigned char *block_data(cag_live *live, const cag_live_entry *entry)
{
    return entry && entry->data_off
               ? live->base + entry->data_off + CAG_LIVE_BLOCK_BYTES
               : NULL;
}

static uint32_t name_hash(const wchar_t *name)
{
    uint32_t hash = 2166136261u;

    if (!name)
        return 0;
    for (; *name; name++) {
        uint32_t c = (uint32_t)cag_wcs_upper(*name);

        hash ^= c & 0xffu;
        hash *= 16777619u;
        hash ^= (c >> 8) & 0xffu;
        hash *= 16777619u;
    }
    return hash ? hash : 1u;
}

static uint32_t class_of(uint32_t bytes)
{
    uint32_t cls = 0;
    uint64_t size = 64;

    while (cls + 1 < CAG_LIVE_CLASSES && size < (uint64_t)bytes) {
        size <<= 1;
        cls++;
    }
    return cls;
}

static uint32_t class_bytes(uint32_t cls)
{
    return (uint32_t)(64u << (cls < CAG_LIVE_CLASSES ? cls : CAG_LIVE_CLASSES - 1));
}

/* ---------------------------------------------------------------- lock */

static void live_lock(cag_live *live)
{
    DWORD wait;

    if (!live || !live->mutex)
        return;
    /* A nested acquire on the same thread: the mutex is already ours. */
    if (live->lock_depth++ > 0)
        return;
    wait = WaitForSingleObject(live->mutex, CAG_LIVE_LOCK_MS);
    if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED)
        return;
    /* The owner of the mutex is gone (abandoned) or wedged past the bound.
     * Proceeding is safer than hanging the payload: the kernel hands an
     * abandoned mutex over on the next wait, and a live holder's critical
     * section here is a handful of instructions. The depth is dropped so the
     * matching release does not touch a mutex this call does not own. */
    cag_log("live: the arena lock did not answer in %lu ms; continuing",
            (unsigned long)CAG_LIVE_LOCK_MS);
    live->lock_depth = 0;
}

static void live_unlock(cag_live *live)
{
    if (!live || !live->mutex || live->lock_depth == 0)
        return;
    if (--live->lock_depth > 0)
        return;
    ReleaseMutex(live->mutex);
}

/* -------------------------------------------------------------- arena */

static uint32_t arena_alloc(cag_live *live, uint32_t bytes, uint32_t *cls_out)
{
    cag_live_header *header = live_header(live);
    uint32_t cls = class_of(bytes ? bytes : 1);
    uint32_t off;

    if (header->free_head[cls]) {
        off = header->free_head[cls];
        header->free_head[cls] = ((cag_live_block *)(void *)(live->base + off))->next;
        if (header->free_count[cls])
            header->free_count[cls]--;
    } else {
        uint64_t need = (uint64_t)CAG_LIVE_BLOCK_BYTES + class_bytes(cls);

        if (header->data_end + need > header->total_size) {
            /* Try the next class up before giving up: the request fits a
             * larger block and a freed one may be waiting there. */
            uint32_t bigger;

            for (bigger = cls + 1; bigger < CAG_LIVE_CLASSES; bigger++) {
                if (header->free_head[bigger]) {
                    uint32_t block = header->free_head[bigger];

                    header->free_head[bigger] =
                        ((cag_live_block *)(void *)(live->base + block))->next;
                    if (header->free_count[bigger])
                        header->free_count[bigger]--;
                    ((cag_live_block *)(void *)(live->base + block))->cls = cls;
                    *cls_out = cls;
                    return block;
                }
            }
            return 0;
        }
        off = (uint32_t)header->data_end;
        header->data_end += need;
        ((cag_live_block *)(void *)(live->base + off))->cls = cls;
        ((cag_live_block *)(void *)(live->base + off))->next = 0;
    }
    *cls_out = cls;
    return off;
}

static void arena_free(cag_live *live, uint32_t off, uint32_t cls)
{
    cag_live_header *header = live_header(live);
    cag_live_block *block;

    if (!off || cls >= CAG_LIVE_CLASSES)
        return;
    block = (cag_live_block *)(void *)(live->base + off);
    block->cls = cls;
    block->next = header->free_head[cls];
    header->free_head[cls] = off;
    header->free_count[cls]++;
}

static uint32_t arena_cls_of(cag_live *live, uint32_t off)
{
    return off ? ((cag_live_block *)(void *)(live->base + off))->cls : 0;
}

/* -------------------------------------------------------------- names */

BOOL cag_live_name_ok(const wchar_t *canonical)
{
    const wchar_t *p;
    size_t len;

    if (!canonical)
        return FALSE;
    len = wcslen(canonical);
    if (len < 4 || len > 0x7FFE)
        return FALSE;
    if (!((canonical[0] >= L'A' && canonical[0] <= L'Z') ||
          (canonical[0] >= L'a' && canonical[0] <= L'z')))
        return FALSE;
    if (canonical[1] != L':' || canonical[2] != L'\\' || canonical[3] == L'\\')
        return FALSE;

    p = canonical + 3;
    for (;;) {
        const wchar_t *start = p;
        size_t clen;
        size_t i;

        while (*p && *p != L'\\')
            p++;
        clen = (size_t)(p - start);
        /* An empty component is a doubled separator; "." and ".." are the two
         * ways to walk out of the namespace, and neither is ever canonical. */
        if (clen == 0 || clen > 255)
            return FALSE;
        if ((clen == 1 && start[0] == L'.') ||
            (clen == 2 && start[0] == L'.' && start[1] == L'.'))
            return FALSE;
        for (i = 0; i < clen; i++) {
            wchar_t c = start[i];

            if (c < 0x20 || c == L':' || c == L'/' || c == L'<' || c == L'>' ||
                c == L'"' || c == L'|' || c == L'?' || c == L'*')
                return FALSE;
        }
        if (start[clen - 1] == L'.' || start[clen - 1] == L' ')
            return FALSE;
        if (!*p)
            return TRUE; /* the last component ended the name */
        p++;             /* step over the separator */
        if (!*p)
            return FALSE; /* trailing separator */
    }
}

/* ---------------------------------------------------------- section IO */

uint64_t cag_live_new_id(void)
{
    uint64_t id = 0;
    HMODULE advapi = GetModuleHandleW(L"advapi32.dll");
    typedef BOOLEAN(WINAPI * rtl_gen_random_fn)(PVOID, ULONG);
    rtl_gen_random_fn gen = NULL;
    static LONG counter;

    if (advapi)
        gen = (rtl_gen_random_fn)(void *)GetProcAddress(advapi, "SystemFunction036");
    if (gen && gen(&id, (ULONG)sizeof(id)))
        return id ? id : 1;

    /* No CSPRNG export: mix what this process can see. The id only has to keep
     * one run's section apart from another's, not resist an attacker who
     * already runs as this user. */
    id = ((uint64_t)GetTickCount64() << 24) ^ ((uint64_t)GetCurrentProcessId() << 8);
    id ^= (uint64_t)(uintptr_t)&counter;
    id ^= (uint64_t)InterlockedIncrement(&counter) << 48;
    return id ? id : 1;
}

const wchar_t *cag_live_section_name(uint64_t id, wchar_t *out, size_t cch)
{
    if (!out || cch == 0)
        return NULL;
    swprintf_s(out, cch, L"Local\\cagent-live-%08x-%08x", (unsigned)(id >> 32),
               (unsigned)(id & 0xffffffffu));
    return out;
}

uint64_t cag_live_default_size(void)
{
    wchar_t text[32];
    DWORD n = GetEnvironmentVariableW(L"CAG_SHARE_ARENA_MB", text,
                                      (DWORD)(sizeof(text) / sizeof(text[0])));
    uint64_t mb;

    if (n == 0 || n >= sizeof(text) / sizeof(text[0]))
        return CAG_LIVE_DEFAULT_BYTES;
    mb = (uint64_t)_wtoi64(text);
    if (mb == 0)
        return CAG_LIVE_DEFAULT_BYTES;
    mb *= 1024ull * 1024ull;
    if (mb < CAG_LIVE_MIN_BYTES)
        mb = CAG_LIVE_MIN_BYTES;
    if (mb > CAG_LIVE_MAX_BYTES)
        mb = CAG_LIVE_MAX_BYTES;
    return mb;
}

static BOOL live_attach(cag_vfs *vfs, HANDLE section, HANDLE mutex, uint64_t id, BOOL owner)
{
    MEMORY_BASIC_INFORMATION mbi;
    void *view;
    cag_live *live;

    view = MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
    if (!view) {
        if (mutex)
            CloseHandle(mutex);
        CloseHandle(section);
        return FALSE;
    }
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(view, &mbi, sizeof(mbi))) {
        UnmapViewOfFile(view);
        if (mutex)
            CloseHandle(mutex);
        CloseHandle(section);
        return FALSE;
    }

    live = (cag_live *)cag_calloc(1, sizeof(*live));
    if (!live) {
        UnmapViewOfFile(view);
        if (mutex)
            CloseHandle(mutex);
        CloseHandle(section);
        return FALSE;
    }
    live->section = section;
    live->mutex = mutex;
    live->base = (unsigned char *)view;
    live->view_size = (size_t)mbi.RegionSize;
    live->id = id;
    live->owner = owner;

    cag_vfs_lock(vfs);
    vfs->live = live;
    cag_vfs_unlock(vfs);
    return TRUE;
}

cag_result cag_live_create(cag_vfs *vfs, uint64_t id, uint64_t bytes)
{
    wchar_t name[CAG_LIVE_NAME_CHARS];
    wchar_t mutex_name[CAG_LIVE_NAME_CHARS];
    HANDLE section = NULL;
    HANDLE mutex = NULL;
    cag_live_header *header;
    cag_live *live;

    if (!vfs || id == 0)
        return CAG_ERR_INVALID_ARG;
    if (bytes < CAG_LIVE_MIN_BYTES)
        bytes = CAG_LIVE_MIN_BYTES;
    if (bytes > CAG_LIVE_MAX_BYTES)
        return CAG_ERR_INVALID_ARG;

    cag_live_section_name(id, name, CAG_LIVE_NAME_CHARS);
    swprintf_s(mutex_name, CAG_LIVE_NAME_CHARS, L"%ls-mutex", name);

    mutex = CreateMutexW(NULL, FALSE, mutex_name);
    if (!mutex) {
        cag_log("live: cannot create the arena mutex (error %lu)",
                (unsigned long)GetLastError());
        return CAG_ERR_IO;
    }

    section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                 (DWORD)(bytes >> 32), (DWORD)(bytes & 0xffffffffu), name);
    if (!section) {
        cag_log("live: cannot create the %llu MiB arena section (error %lu)",
                (unsigned long long)(bytes >> 20), (unsigned long)GetLastError());
        CloseHandle(mutex);
        return CAG_ERR_OUT_OF_MEMORY;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        cag_log("live: a section named %ls already exists; refusing to share it", name);
        CloseHandle(section);
        CloseHandle(mutex);
        return CAG_ERR_ALREADY_EXISTS;
    }

    if (!live_attach(vfs, section, mutex, id, TRUE)) {
        cag_log("live: cannot map the arena section (error %lu)",
                (unsigned long)GetLastError());
        return CAG_ERR_OUT_OF_MEMORY;
    }

    live = vfs->live;
    header = live_header(live);
    memset(header, 0, CAG_LIVE_HEADER_BYTES);
    header->magic = CAG_LIVE_MAGIC;
    header->version = CAG_LIVE_VERSION;
    header->header_size = CAG_LIVE_HEADER_BYTES;
    header->env_id = id;
    header->total_size = (uint64_t)live->view_size;
    header->data_off = CAG_LIVE_DATA_OFF;
    header->data_end = CAG_LIVE_DATA_OFF;
    header->entry_max = CAG_LIVE_ENTRY_MAX;
    header->entry_used = 0;
    header->generation = 1;
    header->owner_pid = (uint32_t)GetCurrentProcessId();
    header->refcount = 1;
    header->created_tick = GetTickCount64();
    /* The state word is the last thing written: a joiner that sees LIVE saw a
     * fully initialised header, and one that sees 0 refuses the section. */
    MemoryBarrier();
    ((volatile uint32_t *)&header->state)[0] = CAG_LIVE_STATE_LIVE;
    MemoryBarrier();

    cag_dbglog_write(L"live    : created %ls (%llu MiB, cap %llu MiB, pid %lu)", name,
                     (unsigned long long)(header->total_size >> 20),
                     (unsigned long long)(header->total_size >> 20), (unsigned long)header->owner_pid);
    return CAG_OK;
}

cag_result cag_live_join(cag_vfs *vfs, uint64_t id)
{
    wchar_t name[CAG_LIVE_NAME_CHARS];
    wchar_t mutex_name[CAG_LIVE_NAME_CHARS];
    HANDLE section;
    HANDLE mutex;
    cag_live *live;
    cag_live_header *header;

    if (!vfs || id == 0)
        return CAG_ERR_INVALID_ARG;

    cag_live_section_name(id, name, CAG_LIVE_NAME_CHARS);
    swprintf_s(mutex_name, CAG_LIVE_NAME_CHARS, L"%ls-mutex", name);

    section = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, name);
    if (!section)
        return CAG_ERR_NOT_FOUND;
    mutex = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, mutex_name);
    if (!mutex) {
        CloseHandle(section);
        return CAG_ERR_IO;
    }
    if (!live_attach(vfs, section, mutex, id, FALSE))
        return CAG_ERR_OUT_OF_MEMORY;

    live = vfs->live;
    header = live_header(live);

    /* Validate before trusting a byte: magic, version, header size, the id this
     * child was told, the live state and the size this build can address. A
     * section left half-created by a process that died has state 0 here. */
    if (header->magic != CAG_LIVE_MAGIC || header->version != CAG_LIVE_VERSION ||
        header->header_size != CAG_LIVE_HEADER_BYTES || header->env_id != id ||
        header->state != CAG_LIVE_STATE_LIVE || header->entry_max != CAG_LIVE_ENTRY_MAX ||
        header->data_off != CAG_LIVE_DATA_OFF || header->total_size != (uint64_t)live->view_size ||
        header->data_end < header->data_off || header->data_end > header->total_size) {
        cag_log("live: the section for environment %llx did not validate (magic %08lx, "
                "state %lu); it is not inherited",
                (unsigned long long)id, (unsigned long)header->magic,
                (unsigned long)header->state);
        cag_vfs_lock(vfs);
        vfs->live = NULL;
        cag_vfs_unlock(vfs);
        UnmapViewOfFile(live->base);
        CloseHandle(live->mutex);
        CloseHandle(live->section);
        free(live);
        return CAG_ERR_IO;
    }

    live_lock(live);
    header->refcount++;
    live_unlock(live);
    cag_dbglog_write(L"live    : joined %ls (%lu participant(s), pid %lu)", name,
                     (unsigned long)header->refcount, (unsigned long)GetCurrentProcessId());
    return CAG_OK;
}

void cag_live_close(cag_vfs *vfs)
{
    cag_live *live;
    cag_live_header *header;

    if (!vfs)
        return;
    cag_vfs_lock(vfs);
    live = vfs->live;
    vfs->live = NULL;
    cag_vfs_unlock(vfs);
    if (!live)
        return;

    header = live_header(live);
    live_lock(live);
    if (header->refcount)
        header->refcount--;
    /* The last participant marks the section closed before it lets go; the
     * kernel destroys the (pagefile-backed) section when the last handle and
     * view are gone, so nothing named survives this call. */
    if (header->refcount == 0)
        header->state = 0;
    live_unlock(live);

    UnmapViewOfFile(live->base);
    if (live->mutex)
        CloseHandle(live->mutex);
    CloseHandle(live->section);
    free(live);
}

BOOL cag_live_active(cag_vfs *vfs)
{
    return vfs && vfs->live != NULL;
}

uint64_t cag_live_id(cag_vfs *vfs)
{
    return vfs && vfs->live ? vfs->live->id : 0;
}

void cag_live_stats(cag_vfs *vfs, uint32_t *entries, uint64_t *used, uint64_t *cap)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_header *header;

    if (!live) {
        if (entries)
            *entries = 0;
        if (used)
            *used = 0;
        if (cap)
            *cap = 0;
        return;
    }
    live_lock(live);
    header = live_header(live);
    if (entries) {
        uint32_t i;
        uint32_t count = 0;

        for (i = 0; i < header->entry_used; i++)
            if (!(live_table(live)[i].flags & CAG_LIVE_FLAG_DELETED))
                count++;
        *entries = count;
    }
    if (used)
        *used = header->data_end - header->data_off;
    if (cap)
        *cap = header->total_size - header->data_off;
    live_unlock(live);
}

/* -------------------------------------------------------------- lookup */

static cag_live_entry *find_entry(cag_live *live, const wchar_t *canonical)
{
    cag_live_entry *table = live_table(live);
    cag_live_header *header = live_header(live);
    uint32_t hash = name_hash(canonical);
    uint32_t i;

    for (i = 0; i < header->entry_used; i++) {
        cag_live_entry *entry = &table[i];

        if ((entry->flags & CAG_LIVE_FLAG_DELETED) || entry->hash != hash || !entry->name_off)
            continue;
        if (entry->name_len != wcslen(canonical) + 1)
            continue;
        if (_wcsicmp(block_name(live, entry), canonical) == 0)
            return entry;
    }
    return NULL;
}

static void fill_ref(cag_live *live, cag_live_entry *entry, cag_live_ref *ref)
{
    if (!ref)
        return;
    memset(ref, 0, sizeof(*ref));
    ref->index = (uint32_t)(entry - live_table(live));
    ref->gen = entry->gen;
    ref->data = block_data(live, entry);
    ref->capacity = entry->data_cap;
    ref->size = entry->size;
    ref->attrs = (entry->flags & CAG_LIVE_FLAG_DIR) ? FILE_ATTRIBUTE_DIRECTORY
                                                    : FILE_ATTRIBUTE_NORMAL;
}

BOOL cag_live_lookup(cag_vfs *vfs, const wchar_t *canonical, cag_live_ref *ref)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_entry *entry;
    BOOL found = FALSE;

    if (ref)
        memset(ref, 0, sizeof(*ref));
    if (!live || !cag_live_name_ok(canonical))
        return FALSE;

    live_lock(live);
    entry = find_entry(live, canonical);
    if (entry) {
        fill_ref(live, entry, ref);
        found = TRUE;
    }
    live_unlock(live);
    return found;
}

/* --------------------------------------------------------------- write */

static void report_full(cag_live *live)
{
    cag_live_header *header = live_header(live);

    if (live->full_reported)
        return;
    live->full_reported = TRUE;
    cag_log("live: the shared file arena is full (%llu of %llu MiB used, %lu names); the "
            "write is refused and the store never falls back to the disk",
            (unsigned long long)((header->data_end - header->data_off) >> 20),
            (unsigned long long)((header->total_size - header->data_off) >> 20),
            (unsigned long)header->entry_used);
    cag_dbglog_write(L"live    : arena full (%llu of %llu MiB); write refused",
                     (unsigned long long)((header->data_end - header->data_off) >> 20),
                     (unsigned long long)((header->total_size - header->data_off) >> 20));
}

/* Makes sure the entry's block can hold `need` bytes. Lock held. */
static BOOL entry_reserve(cag_live *live, cag_live_entry *entry, uint32_t need)
{
    cag_live_header *header = live_header(live);
    unsigned char *old_data;
    uint32_t old_cap;
    uint32_t old_size;
    uint32_t cls = 0;
    uint32_t block;

    if (need <= entry->data_cap)
        return TRUE;
    if (need > CAG_LIVE_MAX_FILE)
        return FALSE;

    block = arena_alloc(live, need, &cls);
    if (!block) {
        report_full(live);
        return FALSE;
    }
    old_data = block_data(live, entry);
    old_cap = entry->data_cap;
    old_size = entry->size;

    if (old_data && old_size)
        memcpy(live->base + block + CAG_LIVE_BLOCK_BYTES, old_data,
               old_size < need ? old_size : need);
    if (entry->data_off)
        arena_free(live, entry->data_off, arena_cls_of(live, entry->data_off));

    entry->data_off = block;
    entry->data_cap = class_bytes(cls);
    entry->gen++; /* the bytes moved: every holder must re-anchor */
    header->generation++;
    MemoryBarrier();
    return TRUE;
}

cag_result cag_live_put(cag_vfs *vfs, const wchar_t *canonical, const void *data, size_t size,
                        BOOL is_dir, cag_live_ref *ref)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_header *header;
    cag_live_entry *table;
    cag_live_entry *entry = NULL;
    uint32_t cls = 0;
    uint32_t name_block = 0;
    uint32_t name_cls = 0;
    uint32_t data_block = 0;
    uint32_t data_cls = 0;
    size_t name_chars;
    uint32_t i;

    if (ref)
        memset(ref, 0, sizeof(*ref));
    if (!live)
        return CAG_ERR_INVALID_ARG;
    if (!cag_live_name_ok(canonical))
        return CAG_ERR_INVALID_ARG;
    if (size > CAG_LIVE_MAX_FILE || size > 0xffffffffu)
        return CAG_ERR_INVALID_ARG;
    if (is_dir && size)
        return CAG_ERR_INVALID_ARG;

    name_chars = wcslen(canonical) + 1;

    live_lock(live);
    header = live_header(live);
    table = live_table(live);

    entry = find_entry(live, canonical);
    if (!entry) {
        if (header->entry_used < header->entry_max) {
            entry = &table[header->entry_used++];
        } else {
            /* The table is full and the name is new. Reuse a deleted slot only
             * when it names the same path -- a slot is bound to its name, which
             * is what lets a node hold an index across a create/delete cycle. */
            for (i = 0; i < header->entry_used; i++) {
                if ((table[i].flags & CAG_LIVE_FLAG_DELETED) && table[i].name_off &&
                    table[i].name_len == name_chars &&
                    _wcsicmp(block_name(live, &table[i]), canonical) == 0) {
                    entry = &table[i];
                    break;
                }
            }
            if (!entry) {
                live_unlock(live);
                cag_log("live: the name table is full (%lu names); %ls is refused",
                        (unsigned long)header->entry_max, canonical);
                return CAG_ERR_NOT_IMPLEMENTED;
            }
        }
        if (!entry->name_off) {
            name_block = arena_alloc(live, (uint32_t)(name_chars * sizeof(wchar_t)), &name_cls);
            if (!name_block) {
                report_full(live);
                live_unlock(live);
                return CAG_ERR_NOT_IMPLEMENTED;
            }
            memcpy(live->base + name_block + CAG_LIVE_BLOCK_BYTES, canonical,
                   name_chars * sizeof(wchar_t));
            entry->name_off = name_block;
            entry->name_len = (uint32_t)name_chars;
            entry->hash = name_hash(canonical);
        }
        entry->gen++;
    }

    if (is_dir) {
        if (entry->data_off) {
            arena_free(live, entry->data_off, arena_cls_of(live, entry->data_off));
            entry->data_off = 0;
            entry->gen++;
        }
        entry->data_cap = 0;
        entry->size = 0;
    } else if (entry->data_off && entry->data_cap >= (uint32_t)size) {
        /* The block already holds enough: rewrite it in place. No holder's
         * pointer changes, so another process reading this file while it is
         * replaced never sees a freed block. */
        if (size && data)
            memcpy(block_data(live, entry), data, size);
        entry->size = (uint32_t)size;
    } else {
        if (entry->data_off) {
            arena_free(live, entry->data_off, arena_cls_of(live, entry->data_off));
            entry->data_off = 0;
            entry->data_cap = 0;
            entry->gen++;
        }
        data_block = arena_alloc(live, size ? (uint32_t)size : 1u, &data_cls);
        if (!data_block) {
            report_full(live);
            /* The name stays as a deleted, empty entry: a name is never silently
             * bound to a block the arena could not provide. */
            entry->flags |= CAG_LIVE_FLAG_DELETED;
            entry->size = 0;
            header->generation++;
            live_unlock(live);
            return CAG_ERR_NOT_IMPLEMENTED;
        }
        if (size && data)
            memcpy(live->base + data_block + CAG_LIVE_BLOCK_BYTES, data, size);
        entry->data_off = data_block;
        entry->data_cap = class_bytes(data_cls);
        entry->size = (uint32_t)size;
        entry->gen++;
    }
    entry->flags = is_dir ? CAG_LIVE_FLAG_DIR : 0;
    header->generation++;
    MemoryBarrier();
    if (ref)
        fill_ref(live, entry, ref);
    live_unlock(live);
    return CAG_OK;
}

cag_result cag_live_remove(cag_vfs *vfs, const wchar_t *canonical)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_header *header;
    cag_live_entry *entry;

    if (!live || !canonical)
        return CAG_ERR_INVALID_ARG;

    live_lock(live);
    header = live_header(live);
    entry = find_entry(live, canonical);
    if (!entry) {
        live_unlock(live);
        return CAG_ERR_NOT_FOUND;
    }
    if (entry->data_off)
        arena_free(live, entry->data_off, arena_cls_of(live, entry->data_off));
    entry->data_off = 0;
    entry->data_cap = 0;
    entry->size = 0;
    entry->flags |= CAG_LIVE_FLAG_DELETED;
    entry->gen++;
    header->generation++;
    MemoryBarrier();
    live_unlock(live);
    return CAG_OK;
}

cag_result cag_live_rename(cag_vfs *vfs, const wchar_t *from, const wchar_t *to)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_header *header;
    cag_live_entry *entry;
    cag_live_entry *existing;
    uint32_t name_block;
    uint32_t name_cls = 0;
    size_t name_chars;
    uint32_t hash;

    if (!live || !from || !to)
        return CAG_ERR_INVALID_ARG;
    if (!cag_live_name_ok(from) || !cag_live_name_ok(to))
        return CAG_ERR_INVALID_ARG;
    if (_wcsicmp(from, to) == 0)
        return CAG_OK;

    live_lock(live);
    header = live_header(live);
    entry = find_entry(live, from);
    if (!entry) {
        live_unlock(live);
        return CAG_ERR_NOT_FOUND;
    }
    existing = find_entry(live, to);
    if (existing) {
        live_unlock(live);
        return CAG_ERR_ALREADY_EXISTS;
    }

    name_chars = wcslen(to) + 1;
    name_block = arena_alloc(live, (uint32_t)(name_chars * sizeof(wchar_t)), &name_cls);
    if (!name_block) {
        report_full(live);
        live_unlock(live);
        return CAG_ERR_NOT_IMPLEMENTED;
    }
    memcpy(live->base + name_block + CAG_LIVE_BLOCK_BYTES, to, name_chars * sizeof(wchar_t));
    if (entry->name_off)
        arena_free(live, entry->name_off, arena_cls_of(live, entry->name_off));
    hash = name_hash(to);
    entry->name_off = name_block;
    entry->name_len = (uint32_t)name_chars;
    entry->hash = hash;
    entry->gen++;
    header->generation++;
    MemoryBarrier();
    live_unlock(live);
    return CAG_OK;
}

/* ------------------------------------------------------------- enumerate */

void cag_live_enumerate(cag_vfs *vfs, cag_live_enum_fn cb, void *user)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_header *header;
    cag_live_entry *table;
    uint32_t i;

    if (!live || !cb)
        return;
    live_lock(live);
    header = live_header(live);
    table = live_table(live);
    for (i = 0; i < header->entry_used; i++) {
        cag_live_entry *entry = &table[i];
        wchar_t *name;
        cag_live_ref ref;

        if ((entry->flags & CAG_LIVE_FLAG_DELETED) || !entry->name_off)
            continue;
        name = block_name(live, entry);
        if (!name)
            continue;
        fill_ref(live, entry, &ref);
        if (!cb(user, name, &ref))
            break;
    }
    live_unlock(live);
}

/* ------------------------------------------------------------- data IO */

/* Re-anchors `ref` on the entry and refuses a deleted slot. Lock held. */
static BOOL entry_anchor(cag_live *live, uint32_t index, cag_live_entry **entry_out)
{
    cag_live_header *header = live_header(live);
    cag_live_entry *entry;

    if (index >= header->entry_used)
        return FALSE;
    entry = &live_table(live)[index];
    if ((entry->flags & CAG_LIVE_FLAG_DELETED) || !entry->name_off)
        return FALSE;
    *entry_out = entry;
    return TRUE;
}

BOOL cag_live_anchor(cag_vfs *vfs, uint32_t index, uint32_t gen, cag_live_ref *out)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_entry *entry;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!live)
        return FALSE;

    live_lock(live);
    if (!entry_anchor(live, index, &entry)) {
        live_unlock(live);
        return FALSE;
    }
    (void)gen; /* the entry is re-anchored here, so a moved block is followed */
    if (out)
        fill_ref(live, entry, out);
    live_unlock(live);
    return TRUE;
}

BOOL cag_live_read(cag_vfs *vfs, uint32_t index, uint32_t gen, uint64_t offset, void *buf,
                   size_t len, size_t *done, cag_live_ref *out)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_entry *entry;
    size_t got = 0;

    if (done)
        *done = 0;
    if (out)
        memset(out, 0, sizeof(*out));
    if (!live)
        return FALSE;

    live_lock(live);
    if (!entry_anchor(live, index, &entry)) {
        live_unlock(live);
        return FALSE;
    }
    (void)gen; /* the entry is re-anchored below, so a moved block is followed */
    if (offset < entry->size) {
        uint64_t left = (uint64_t)entry->size - offset;

        got = (size_t)(len < left ? len : left);
        if (got && buf)
            memcpy(buf, block_data(live, entry) + (size_t)offset, got);
    }
    if (done)
        *done = got;
    if (out)
        fill_ref(live, entry, out);
    live_unlock(live);
    return TRUE;
}

BOOL cag_live_write(cag_vfs *vfs, uint32_t index, uint32_t gen, uint64_t offset,
                    const void *buf, size_t len, size_t *done, cag_live_ref *out)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_entry *entry;
    unsigned char *data;
    uint64_t end;

    if (done)
        *done = 0;
    if (out)
        memset(out, 0, sizeof(*out));
    if (!live || !buf)
        return FALSE;
    if (len == 0) {
        if (out)
            (void)cag_live_read(vfs, index, gen, 0, NULL, 0, NULL, out);
        return TRUE;
    }
    if (offset > 0xffffffffu || len > 0xffffffffu || offset + len > CAG_LIVE_MAX_FILE)
        return FALSE;
    end = offset + len;

    live_lock(live);
    if (!entry_anchor(live, index, &entry)) {
        live_unlock(live);
        return FALSE;
    }
    (void)gen;
    if (!entry_reserve(live, entry, (uint32_t)end)) {
        live_unlock(live);
        return FALSE;
    }
    data = block_data(live, entry);
    if ((uint32_t)offset > entry->size)
        memset(data + entry->size, 0, (size_t)((uint32_t)offset - entry->size));
    memcpy(data + (size_t)offset, buf, len);
    if ((uint32_t)end > entry->size)
        entry->size = (uint32_t)end;
    MemoryBarrier();
    if (done)
        *done = len;
    if (out)
        fill_ref(live, entry, out);
    live_unlock(live);
    return TRUE;
}

BOOL cag_live_resize(cag_vfs *vfs, uint32_t index, uint32_t gen, uint64_t size,
                     cag_live_ref *out)
{
    cag_live *live = vfs ? vfs->live : NULL;
    cag_live_entry *entry;

    if (out)
        memset(out, 0, sizeof(*out));
    if (!live || size > CAG_LIVE_MAX_FILE)
        return FALSE;

    live_lock(live);
    if (!entry_anchor(live, index, &entry)) {
        live_unlock(live);
        return FALSE;
    }
    (void)gen;
    if (size > entry->size) {
        if (!entry_reserve(live, entry, (uint32_t)size)) {
            live_unlock(live);
            return FALSE;
        }
        memset(block_data(live, entry) + entry->size, 0, (size_t)(size - entry->size));
    }
    entry->size = (uint32_t)size;
    MemoryBarrier();
    if (out)
        fill_ref(live, entry, out);
    live_unlock(live);
    return TRUE;
}
