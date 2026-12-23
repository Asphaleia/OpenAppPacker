/*
 * proc_host.c -- the launcher / child halves of the self re-exec.
 *
 * One hand-off, two container flags:
 *
 *   bit 4 (RUN_AS_VIRTUAL_EXE) -- the packed exe the OS started is a launcher.
 *     It builds one pagefile-backed section that carries the whole packed image
 *     (the PE prefix plus the container, because cag_container_scan() expects
 *     both), the payload command line it already expanded and the header
 *     flags. It then creates a suspended copy of itself with the section name
 *     in the child's environment and waits for it, so the shell still sees one
 *     process and one exit code.
 *
 *   bit 5 (SHARE_ENVIRONMENT, stage 1) -- a payload that spawns one of the
 *     container's own EXE entries gets the same section, with mode = SPAWN, the
 *     path to run and a snapshot of the store appended. See prochooks.c for
 *     the decision and the detour; this file builds the blob, waits for the
 *     child's ack and returns the child to the caller.
 *
 * The child -- this same code, re-entered through main() -- copies the image
 * (and the snapshot) out of the section, deletes the marker from its own
 * environment, runs the same fail-closed cag_container_scan() and then the
 * ordinary run_packed(). It therefore builds its own VFS and registry,
 * installs the same detours and maps the payload with tlsmap in its *own*
 * address space. The payload becomes the process image the payload observes
 * (Ldr main entry, PEB, GetModuleFileName, GetCommandLine), while the kernel
 * identity stays the stub's -- a user-mode limit of this design.
 *
 * No injection, no remote thread, no shared-memory protocol: the child is our
 * own stub, already running our code, and the only shared object is a one-shot
 * launch blob.
 *
 * Two contracts the child half has to keep, and how this file keeps them:
 *
 *   CREATE_SUSPENDED. A caller that asks for a suspended child wants to
 *   configure it before it runs. The child is created suspended and -- when the
 *   caller asked -- is *left* suspended with a live thread handle whose suspend
 *   count is 1; only the caller's ResumeThread starts it. A suspended process
 *   runs no code, so it cannot acknowledge the hand-off before that point: the
 *   spawn cannot verify the hand-off in one pass and says so, watching the
 *   acknowledgement from a thread afterwards instead of resuming the child
 *   behind the caller's back.
 *
 *   The acknowledgement. The child writes a status word into the launch object
 *   before it signals the ack, on every path, so a parent whose ack never
 *   arrives can name the reason (a section it could not open, an object it
 *   could not read, an image it cannot run) instead of running a different
 *   program in silence. When the status says the child did not take the object,
 *   the child is terminated and the caller's own CreateProcess runs.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/cmdline.h"
#include "cagent/container_read.h"
#include "cagent/debuglog.h"
#include "cagent/proc_host.h"
#include "store_snapshot.h"
#include "vfs_internal.h"

#define CAG_VPROC_MAGIC          0x50565843u /* 'CXVP' */
#define CAG_VPROC_VERSION        3u          /* + the live-layer environment id */
#define CAG_VPROC_VERSION_ENV    2u          /* stage 1: mode + snapshot + path */
#define CAG_VPROC_VERSION_LEGACY 1u          /* bit 4 before stage 1 */
#define CAG_VPROC_HEADER_V1      0x38u       /* sizeof the version 1 struct */
#define CAG_VPROC_HEADER_V2      0x68u       /* sizeof the version 2 struct */
#define CAG_VPROC_HEADER_V3      0x70u       /* sizeof the version 3 struct */
#define CAG_VPROC_SECTION_PREFIX L"Local\\cagent-vproc-"
#define CAG_VPROC_SECTION_FMT    CAG_VPROC_SECTION_PREFIX L"%lu-%llx-%lx"
#define CAG_VPROC_ACK_SUFFIX     L"-ack"

/* A launch object larger than this is refused before it is built: a package
 * that big cannot be mapped without a second copy of it in the pagefile. */
#define CAG_VPROC_MAX_TOTAL (1024ull * 1024ull * 1024ull)

/*
 * The launch blob. Fixed-width fields only: it is read by another process at a
 * different address, so it may not contain a pointer. Offsets are from the
 * start of the section.
 *
 * Append-only: version 1 ends at `depth` (0x38). This build writes version 2
 * (0x68) and still reads a version 1 blob, whose missing tail means
 * mode = ROOT, image_kind = PAYLOAD, no snapshot, no path -- exactly the
 * behaviour it was written for.
 */
typedef struct cag_child_config {
    uint32_t magic;           /* +0x00  'CXVP' */
    uint32_t version;         /* +0x04  1 or 2 */
    uint32_t header_size;     /* +0x08  sizeof(cag_child_config) */
    uint32_t flags;           /* +0x0c  the container header flags */
    uint64_t image_offset;    /* +0x10  packed image bytes */
    uint64_t image_size;      /* +0x18 */
    uint64_t command_offset;  /* +0x20  0 when the pack carries no kind 8 entry */
    uint64_t command_chars;   /* +0x28  wchar_t count incl. NUL; 0 when absent */
    uint32_t launcher_pid;    /* +0x30 */
    uint32_t depth;           /* +0x34  generation; version 1 wrote 0 here */
    uint32_t mode;            /* +0x38  CAG_CHILD_MODE_* */
    uint32_t image_kind;      /* +0x3c  CAG_CHILD_IMAGE_* */
    uint64_t status;          /* +0x40  child status word (see CAG_CHILD_STATUS_*) */
    uint64_t snapshot_offset; /* +0x48  0 when absent */
    uint64_t snapshot_size;   /* +0x50 */
    uint64_t path_offset;     /* +0x58  image path, virtual or real */
    uint64_t path_chars;      /* +0x60  wchar_t count incl. NUL */
    uint64_t env_id;          /* +0x68  the live layer's environment id, or 0 */
} cag_child_config;           /* sizeof == 0x70 */

typedef char cag_child_config_size_check[sizeof(cag_child_config) == CAG_VPROC_HEADER_V3 ? 1
                                                                                          : -1];

/* What a spawn needs to know about the process it runs in: set by
 * cag_prochooks_install() from stub.c, cleared by cag_prochooks_uninstall(). */
static const unsigned char *g_host_image;
static size_t g_host_image_size;
static uint32_t g_host_flags;
static cag_vfs *g_host_vfs;
static cag_reg *g_host_reg;
static uint32_t g_spawn_fault;
/* 0 means CAG_SPAWN_ACK_TIMEOUT_MS; the test seam lowers it. */
static uint32_t g_ack_timeout_ms;

/* ------------------------------------------------------------------ helpers */

static uint64_t align8(uint64_t v)
{
    return (v + 7u) & ~(uint64_t)7u;
}

/* The one place the section name is spelled. A second formatter that writes the
 * same name differently would silently create a second section. */
static void vproc_section_name(wchar_t *out, size_t cch, unsigned long pid,
                               unsigned long long tick, unsigned long attempt)
{
    swprintf_s(out, cch, CAG_VPROC_SECTION_FMT, pid, tick, attempt);
}

static void vproc_ack_name(const wchar_t *section, wchar_t *out, size_t cch)
{
    if (swprintf_s(out, cch, L"%ls%ls", section, CAG_VPROC_ACK_SUFFIX) <= 0)
        out[0] = L'\0';
}

/* The PE subsystem of an image, 0 when the headers cannot be read. */
static WORD pe_subsystem(const void *image, size_t size)
{
    const unsigned char *bytes = (const unsigned char *)image;
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS *nt;
    size_t off;

    if (!bytes || size < sizeof(IMAGE_DOS_HEADER))
        return 0;
    dos = (const IMAGE_DOS_HEADER *)bytes;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
        return 0;
    off = (size_t)dos->e_lfanew;
    if (off + sizeof(IMAGE_NT_HEADERS) > size)
        return 0;
    nt = (const IMAGE_NT_HEADERS *)(bytes + off);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;
    return nt->OptionalHeader.Subsystem;
}

/* The machine an image was built for, 0 when the headers cannot be read. The
 * spawn gate uses it to refuse an image this stub could not map -- a 32-bit
 * entry in a 64-bit stub is otherwise a load failure with no explanation. */
static WORD pe_machine_of(const void *image, size_t size)
{
    const unsigned char *bytes = (const unsigned char *)image;
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS *nt;
    size_t off;

    if (!bytes || size < sizeof(IMAGE_DOS_HEADER))
        return 0;
    dos = (const IMAGE_DOS_HEADER *)bytes;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
        return 0;
    off = (size_t)dos->e_lfanew;
    if (off + sizeof(IMAGE_NT_HEADERS) > size)
        return 0;
    nt = (const IMAGE_NT_HEADERS *)(bytes + off);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;
    return nt->FileHeader.Machine;
}

static const wchar_t *machine_text(WORD machine)
{
    switch (machine) {
    case IMAGE_FILE_MACHINE_I386:  return L"32-bit x86";
    case IMAGE_FILE_MACHINE_AMD64: return L"64-bit x64";
    case IMAGE_FILE_MACHINE_ARMNT: return L"32-bit ARM";
    case IMAGE_FILE_MACHINE_ARM64: return L"64-bit ARM";
    default:                       return L"an unknown machine";
    }
}

/* ------------------------------------------------------------ child status */

/*
 * The child reports through the launch object's `status` field (+0x40, inside
 * every version 2 header): (code << 32) | detail. The parent has the same
 * object mapped writable, so the word is visible without any other channel --
 * which matters, because the ack event is exactly the channel that can fail.
 */
#define CAG_CHILD_STATUS_OF(word) ((uint32_t)((word) >> 32))
#define CAG_CHILD_DETAIL_OF(word) ((uint32_t)(word))
#define CAG_CHILD_STATUS_WORD(code, detail) \
    (((uint64_t)(uint32_t)(code) << 32) | (uint64_t)(uint32_t)(detail))

/* Why a version 2 object can fail config_validate(), in check order. The child
 * reports the number; the parent turns it back into words. */
#define CAG_OBJ_SHORT        1u
#define CAG_OBJ_MAGIC        2u
#define CAG_OBJ_VERSION      3u
#define CAG_OBJ_HEADER_SIZE  4u
#define CAG_OBJ_V1_HEADER    5u
#define CAG_OBJ_IMAGE        6u
#define CAG_OBJ_COMMAND      7u
#define CAG_OBJ_COMMAND_NUL  8u
#define CAG_OBJ_SNAPSHOT     9u
#define CAG_OBJ_PATH        10u
#define CAG_OBJ_PATH_NUL    11u
#define CAG_OBJ_MODE        12u
#define CAG_OBJ_SPAWN_IMAGE 13u

static const wchar_t *object_reason(uint32_t code)
{
    switch (code) {
    case CAG_OBJ_SHORT:       return L"it is shorter than its header";
    case CAG_OBJ_MAGIC:       return L"it carries no CXVP magic";
    case CAG_OBJ_VERSION:     return L"its version is not one this stub reads";
    case CAG_OBJ_HEADER_SIZE: return L"its header_size is out of range";
    case CAG_OBJ_V1_HEADER:   return L"its version 1 header_size is not 0x38";
    case CAG_OBJ_IMAGE:       return L"its image is out of range";
    case CAG_OBJ_COMMAND:     return L"its command line is out of range";
    case CAG_OBJ_COMMAND_NUL: return L"its command line is not terminated";
    case CAG_OBJ_SNAPSHOT:    return L"its snapshot is out of range";
    case CAG_OBJ_PATH:        return L"its image path is out of range";
    case CAG_OBJ_PATH_NUL:    return L"its image path is not terminated";
    case CAG_OBJ_MODE:        return L"its mode is not one this stub knows";
    case CAG_OBJ_SPAWN_IMAGE: return L"it does not name a store image";
    default:                  return L"an unlisted reason";
    }
}

/* The field the child writes its report into, or NULL when the object is not
 * this build's version 2 blob or the section could only be opened read-only. */
static uint64_t *child_status_slot(void *view, size_t view_size, BOOL writable)
{
    const cag_child_config *config = (const cag_child_config *)view;

    if (!view || !writable || view_size < CAG_VPROC_HEADER_V2)
        return NULL;
    if (config->magic != CAG_VPROC_MAGIC || config->version != CAG_VPROC_VERSION)
        return NULL;
    if (config->header_size < CAG_VPROC_HEADER_V2 || config->header_size > view_size)
        return NULL;
    return (uint64_t *)(void *)&((cag_child_config *)view)->status;
}

static void child_report(uint64_t *slot, uint32_t code, uint32_t detail)
{
    if (!slot)
        return;
    *(volatile uint64_t *)slot = CAG_CHILD_STATUS_WORD(code, detail);
    MemoryBarrier();
}

WORD cag_proc_payload_subsystem(const cag_container *container)
{
    const cag_container_entry *payload;
    size_t index;

    if (!container)
        return 0;
    index = cag_container_payload_index(container);
    payload = cag_container_entry_at(container, index);
    if (!payload || payload->kind != CAG_CONTAINER_KIND_EXE)
        return 0;
    return pe_subsystem(cag_container_entry_data(container, payload), (size_t)payload->size);
}

static BOOL handle_is_inheritable(HANDLE h)
{
    DWORD flags = 0;

    if (!h || h == INVALID_HANDLE_VALUE)
        return FALSE;
    return GetHandleInformation(h, &flags) && (flags & HANDLE_FLAG_INHERIT) != 0;
}

/* TRUE when `h` is one of our virtual-file tokens: a real event handle in the
 * per-process table, which means nothing in the child. Never inherit one. */
static BOOL handle_is_virtual_token(cag_vfs *vfs, HANDLE h)
{
    BOOL found = FALSE;

    if (!vfs || !h || h == INVALID_HANDLE_VALUE)
        return FALSE;
    cag_vfs_lock(vfs);
    found = cag_handle_lookup_locked(vfs, h) != NULL;
    cag_vfs_unlock(vfs);
    return found;
}

/* ----------------------------------------------------------------- launcher */

/*
 * Copies the caller's environment block, drops any marker this process may have
 * carried (a launcher may itself be a payload's child) and appends ours. The
 * child therefore never inherits a stale section name.
 */
static wchar_t *build_child_environment(const wchar_t *name)
{
    wchar_t *block = GetEnvironmentStringsW();
    const wchar_t *p;
    size_t total = 0;
    size_t marker_len = wcslen(CAG_VPROC_ENV);
    wchar_t *out;
    wchar_t *w;

    if (!block)
        return NULL;

    for (p = block; *p; p += wcslen(p) + 1) {
        if (wcsncmp(p, CAG_VPROC_ENV, marker_len) == 0 && p[marker_len] == L'=')
            continue;
        total += wcslen(p) + 1;
    }
    total += marker_len + 1 + wcslen(name) + 1 + 1; /* VAR=value + final NUL */

    out = (wchar_t *)malloc(total * sizeof(wchar_t));
    if (!out) {
        FreeEnvironmentStringsW(block);
        return NULL;
    }
    w = out;
    for (p = block; *p; p += wcslen(p) + 1) {
        size_t len;

        if (wcsncmp(p, CAG_VPROC_ENV, marker_len) == 0 && p[marker_len] == L'=')
            continue;
        len = wcslen(p);
        memcpy(w, p, (len + 1) * sizeof(wchar_t));
        w += len + 1;
    }
    FreeEnvironmentStringsW(block);

    memcpy(w, CAG_VPROC_ENV, marker_len * sizeof(wchar_t));
    w += marker_len;
    *w++ = L'=';
    memcpy(w, name, wcslen(name) * sizeof(wchar_t));
    w += wcslen(name);
    *w++ = L'\0';
    *w = L'\0';
    return out;
}

/*
 * Validates a mapped blob. Shared by the child (before it trusts anything) and
 * by the producer (after writing, before it creates the process), so the two
 * sides can never disagree about what "valid" means.
 *
 * `why` receives a one-line reason on failure; `why_code` (optional) the same
 * reason as a number, so the child can report it to a parent that will never
 * see the text.
 */
static BOOL config_validate(const void *view, size_t view_size, wchar_t *why, size_t why_cch,
                            uint32_t *why_code)
{
    const cag_child_config *config = (const cag_child_config *)view;

    why[0] = L'\0';
    if (why_code)
        *why_code = 0;

#define CAG_OBJ_REJECT(code, ...)                                  \
    do {                                                           \
        if (why_code)                                              \
            *why_code = (code);                                     \
        swprintf_s(why, why_cch, __VA_ARGS__);                      \
        return FALSE;                                               \
    } while (0)

    if (!config || view_size < CAG_VPROC_HEADER_V1)
        CAG_OBJ_REJECT(CAG_OBJ_SHORT, L"the launch object is shorter than its header");
    if (config->magic != CAG_VPROC_MAGIC)
        CAG_OBJ_REJECT(CAG_OBJ_MAGIC, L"the launch object has no CXVP magic");
    if (config->version != CAG_VPROC_VERSION && config->version != CAG_VPROC_VERSION_ENV &&
        config->version != CAG_VPROC_VERSION_LEGACY)
        CAG_OBJ_REJECT(CAG_OBJ_VERSION, L"launch object version %lu is not one this stub reads",
                       (unsigned long)config->version);
    if (config->version == CAG_VPROC_VERSION) {
        if (config->header_size < CAG_VPROC_HEADER_V3 ||
            config->header_size > (uint32_t)view_size)
            CAG_OBJ_REJECT(CAG_OBJ_HEADER_SIZE,
                           L"launch object header_size %lu is out of range",
                           (unsigned long)config->header_size);
    } else if (config->version == CAG_VPROC_VERSION_ENV) {
        if (config->header_size < CAG_VPROC_HEADER_V2 ||
            config->header_size > (uint32_t)view_size)
            CAG_OBJ_REJECT(CAG_OBJ_HEADER_SIZE,
                           L"version 2 launch object header_size %lu is out of range",
                           (unsigned long)config->header_size);
    } else if (config->header_size != CAG_VPROC_HEADER_V1) {
        CAG_OBJ_REJECT(CAG_OBJ_V1_HEADER,
                       L"version 1 launch object header_size %lu is not 0x38",
                       (unsigned long)config->header_size);
    }
    if (config->image_size == 0 || config->image_offset < config->header_size ||
        config->image_offset > (uint64_t)view_size ||
        config->image_size > (uint64_t)view_size - config->image_offset)
        CAG_OBJ_REJECT(CAG_OBJ_IMAGE, L"the launch object's image is out of range");
    if (config->command_chars) {
        if (config->command_offset < config->header_size ||
            config->command_offset > (uint64_t)view_size ||
            config->command_chars > ((uint64_t)view_size - config->command_offset) /
                                        sizeof(wchar_t))
            CAG_OBJ_REJECT(CAG_OBJ_COMMAND,
                           L"the launch object's command line is out of range");
        if (((const wchar_t *)((const unsigned char *)view + config->command_offset))
                [config->command_chars - 1] != L'\0')
            CAG_OBJ_REJECT(CAG_OBJ_COMMAND_NUL,
                           L"the launch object's command line is not terminated");
    }
    if (config->version >= CAG_VPROC_VERSION_ENV) {
        if (config->snapshot_size) {
            if (config->snapshot_offset < config->header_size ||
                config->snapshot_offset > (uint64_t)view_size ||
                config->snapshot_size > (uint64_t)view_size - config->snapshot_offset)
                CAG_OBJ_REJECT(CAG_OBJ_SNAPSHOT,
                               L"the launch object's snapshot is out of range");
        }
        if (config->path_chars) {
            if (config->path_offset < config->header_size ||
                config->path_offset > (uint64_t)view_size ||
                config->path_chars > ((uint64_t)view_size - config->path_offset) /
                                         sizeof(wchar_t))
                CAG_OBJ_REJECT(CAG_OBJ_PATH,
                               L"the launch object's image path is out of range");
            if (((const wchar_t *)((const unsigned char *)view + config->path_offset))
                    [config->path_chars - 1] != L'\0')
                CAG_OBJ_REJECT(CAG_OBJ_PATH_NUL,
                               L"the launch object's image path is not terminated");
        }
        if (config->mode != CAG_CHILD_MODE_ROOT && config->mode != CAG_CHILD_MODE_SPAWN)
            CAG_OBJ_REJECT(CAG_OBJ_MODE, L"launch object mode %lu is not one this stub knows",
                           (unsigned long)config->mode);
        if (config->mode == CAG_CHILD_MODE_SPAWN &&
            (config->image_kind != CAG_CHILD_IMAGE_STORE || config->path_chars == 0))
            CAG_OBJ_REJECT(CAG_OBJ_SPAWN_IMAGE, L"a spawn launch object must name a store image");
    }
    return TRUE;

#undef CAG_OBJ_REJECT
}

/*
 * Writes the header and the variable parts into a fresh section, from the host
 * image this process was packed with.
 */
static cag_result build_section(const cag_child_config *config,
                                const wchar_t *command_line, size_t command_chars,
                                const wchar_t *path, size_t path_chars,
                                const void *snapshot, size_t snapshot_size,
                                HANDLE *section_out, void **view_out,
                                wchar_t *name, size_t name_cch, uint64_t *total_out)
{
    HANDLE section = NULL;
    void *view = NULL;
    uint64_t command_bytes = (uint64_t)command_chars * sizeof(wchar_t);
    uint64_t path_bytes = (uint64_t)path_chars * sizeof(wchar_t);
    uint64_t total;
    int attempt;

    total = align8(config->image_offset + config->image_size);
    total = align8(total + (uint64_t)snapshot_size);
    if (total > (uint64_t)SIZE_MAX || total > CAG_VPROC_MAX_TOTAL)
        return CAG_ERR_INVALID_ARG;

    for (attempt = 0; attempt < 8 && !section; attempt++) {
        vproc_section_name(name, name_cch, (unsigned long)GetCurrentProcessId(),
                           (unsigned long long)GetTickCount64(),
                           (unsigned long)(attempt + 1));
        section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0,
                                     (DWORD)total, name);
        if (section && GetLastError() == ERROR_ALREADY_EXISTS) {
            CloseHandle(section);
            section = NULL;
        }
    }
    if (!section) {
        name[0] = L'\0';
        return CAG_ERR_OUT_OF_MEMORY;
    }

    view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
    if (!view) {
        CloseHandle(section);
        name[0] = L'\0';
        return CAG_ERR_OUT_OF_MEMORY;
    }
    memcpy(view, config, config->header_size);
    if (command_chars)
        memcpy((unsigned char *)view + config->command_offset, command_line,
               (size_t)command_bytes);
    if (path_chars)
        memcpy((unsigned char *)view + config->path_offset, path, (size_t)path_bytes);
    memcpy((unsigned char *)view + config->image_offset, g_host_image, g_host_image_size);
    if (snapshot_size)
        memcpy((unsigned char *)view + config->snapshot_offset, snapshot, snapshot_size);

    *section_out = section;
    *view_out = view;
    *total_out = total;
    return CAG_OK;
}

cag_result cag_proc_launch(const void *image, size_t image_size,
                           const cag_container *container,
                           const wchar_t *command_line, int *child_code)
{
    cag_child_config config;
    HANDLE section = NULL;
    void *view = NULL;
    wchar_t name[CAG_VPROC_NAME_CHARS];
    wchar_t why[256];
    wchar_t *environment = NULL;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    /* The environment block is Unicode: without this flag CreateProcessW
     * reads it as ANSI, splits it at the NUL byte of every wide character and
     * fails with ERROR_INVALID_PARAMETER. */
    DWORD create_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    DWORD wait_status;
    DWORD exit_status = (DWORD)-1;
    WORD subsystem;
    size_t command_chars = 0;
    uint64_t command_bytes = 0;
    uint64_t total = 0;
    cag_result result = CAG_ERR_LOAD;

    if (child_code)
        *child_code = -1;
    if (!image || image_size == 0 || !container)
        return CAG_ERR_INVALID_ARG;

    if (command_line && command_line[0])
        command_chars = wcslen(command_line) + 1;
    command_bytes = (uint64_t)command_chars * sizeof(wchar_t);

    memset(&config, 0, sizeof(config));
    config.magic = CAG_VPROC_MAGIC;
    config.version = CAG_VPROC_VERSION;
    config.header_size = (uint32_t)sizeof(config);
    config.flags = cag_container_flags(container);
    config.command_offset = command_chars ? (uint64_t)sizeof(config) : 0;
    config.command_chars = (uint64_t)command_chars;
    config.image_offset = align8((uint64_t)sizeof(config) + command_bytes);
    config.image_size = (uint64_t)image_size;
    config.launcher_pid = (uint32_t)GetCurrentProcessId();
    config.depth = 0;
    config.mode = CAG_CHILD_MODE_ROOT;
    config.image_kind = CAG_CHILD_IMAGE_PAYLOAD;
    total = align8(config.image_offset + (uint64_t)image_size);

    if (total > (uint64_t)SIZE_MAX || total > CAG_VPROC_MAX_TOTAL)
        return CAG_ERR_INVALID_ARG;

    {
        int attempt;

        for (attempt = 0; attempt < 8 && !section; attempt++) {
            vproc_section_name(name, CAG_VPROC_NAME_CHARS,
                               (unsigned long)GetCurrentProcessId(),
                               (unsigned long long)GetTickCount64(),
                               (unsigned long)(attempt + 1));
            section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0,
                                         (DWORD)total, name);
            if (section && GetLastError() == ERROR_ALREADY_EXISTS) {
                CloseHandle(section);
                section = NULL;
            }
        }
    }
    if (!section) {
        printf("error: virtual mode: cannot create the launch section (error %lu)\n",
               (unsigned long)GetLastError());
        return CAG_ERR_OUT_OF_MEMORY;
    }

    view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
    if (!view) {
        printf("error: virtual mode: cannot map the launch section (error %lu)\n",
               (unsigned long)GetLastError());
        CloseHandle(section);
        return CAG_ERR_OUT_OF_MEMORY;
    }
    memcpy(view, &config, sizeof(config));
    if (command_chars)
        memcpy((unsigned char *)view + config.command_offset, command_line,
               (size_t)command_bytes);
    memcpy((unsigned char *)view + config.image_offset, image, image_size);

    if (!config_validate(view, (size_t)total, why, 256, NULL)) {
        printf("error: virtual mode: the launch object is invalid: %ls\n", why);
        UnmapViewOfFile(view);
        CloseHandle(section);
        return CAG_ERR_IO;
    }

    environment = build_child_environment(name);
    if (!environment) {
        printf("error: virtual mode: out of memory for the child environment\n");
        UnmapViewOfFile(view);
        CloseHandle(section);
        return CAG_ERR_OUT_OF_MEMORY;
    }

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    {
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        HANDLE err = GetStdHandle(STD_ERROR_HANDLE);

        /*
         * Hand the child our stdio only when all three handles are inheritable
         * (a redirected launch). Otherwise leave the startup info alone: a
         * console-subsystem child of a console-subsystem parent attaches to the
         * same console by itself, which is what an interactive double-click
         * depends on.
         */
        if (handle_is_inheritable(in) && handle_is_inheritable(out) &&
            handle_is_inheritable(err)) {
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = in;
            si.hStdOutput = out;
            si.hStdError = err;
        }
    }

    /*
     * A GUI payload must not flash the host's console. The host image is a
     * console binary (the subsystem is fixed in the PE header the kernel
     * mapped), so the best a user-mode launch can do is create the child
     * without a console window; a true GUI subsystem needs the packer to patch
     * the host image, which is outside this tree.
     */
    subsystem = cag_proc_payload_subsystem(container);
    if (subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI)
        create_flags |= CREATE_NO_WINDOW;

    if (wcslen(cag_cmdline_original()) >= 32768 ||
        wcslen(cag_cmdline_exe_path()) >= 32768) {
        printf("error: virtual mode: the launch command line is too long\n");
        goto done;
    }

    memset(&pi, 0, sizeof(pi));
    printf("virtual : re-exec %ls with the packed image in a launch section\n",
           cag_cmdline_exe_path());
    fflush(stdout);

    if (!CreateProcessW(cag_cmdline_exe_path(), (LPWSTR)cag_cmdline_original(), NULL, NULL,
                        si.dwFlags == STARTF_USESTDHANDLES, create_flags,
                        environment, NULL, &si, &pi)) {
        printf("error: virtual mode: cannot start the child process (error %lu)\n",
               (unsigned long)GetLastError());
        goto done;
    }

    printf("virtual : child pid %lu\n", (unsigned long)pi.dwProcessId);
    fflush(stdout);

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    /*
     * Wait: the packed exe stays the process the shell sees, so its console
     * lifetime and its exit code are the payload's. It also keeps the launch
     * section (and therefore the child's copy of the image) alive for as long
     * as the child may need it.
     */
    wait_status = WaitForSingleObject(pi.hProcess, INFINITE);
    if (wait_status == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &exit_status)) {
        result = CAG_OK;
    } else {
        printf("error: virtual mode: waiting for the child failed (wait %lu, error %lu)\n",
               (unsigned long)wait_status, (unsigned long)GetLastError());
        exit_status = (DWORD)-1;
    }
    CloseHandle(pi.hProcess);

done:
    if (view)
        UnmapViewOfFile(view);
    if (section)
        CloseHandle(section);
    free(environment);
    if (child_code)
        *child_code = (int)exit_status;
    return result;
}

/* ------------------------------------------------------------------- spawn */

void cag_proc_spawn_set_host(const void *image, size_t image_size, uint32_t flags,
                             cag_vfs *vfs, cag_reg *reg)
{
    g_host_image = (const unsigned char *)image;
    g_host_image_size = image_size;
    g_host_flags = flags;
    g_host_vfs = vfs;
    g_host_reg = reg;
}

void cag_proc_spawn_fault_for_test(uint32_t what)
{
    g_spawn_fault = what;
}

void cag_proc_spawn_ack_timeout_for_test(uint32_t ms)
{
    g_ack_timeout_ms = ms;
}

static uint32_t spawn_ack_timeout(void)
{
    return g_ack_timeout_ms ? g_ack_timeout_ms : CAG_SPAWN_ACK_TIMEOUT_MS;
}

/*
 * Creation flags the re-exec cannot carry. Each of these gives the caller a
 * relationship with the process it created -- a debugger it will never hear
 * from, a protection level our unsigned stub cannot have -- and launching
 * without them would be a silently weaker process. The spawn refuses and the
 * original CreateProcess runs, which is the only honest answer.
 */
#define CAG_SPAWN_FLAGS_REFUSED \
    (DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS | CREATE_PROTECTED_PROCESS | CREATE_SECURE_PROCESS)

/*
 * The caller's creation flags, filtered to what a re-exec can carry.
 *
 * CREATE_SUSPENDED is always set: the child is created suspended so that this
 * code -- not the kernel -- decides whether it resumes. The caller's own
 * CREATE_SUSPENDED is honoured by *not* resuming, never by dropping the flag.
 */
static DWORD child_create_flags(DWORD caller, BOOL extended)
{
    DWORD allowed = CREATE_NEW_CONSOLE | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP |
                    DETACHED_PROCESS | CREATE_DEFAULT_ERROR_MODE | CREATE_UNICODE_ENVIRONMENT |
                    CREATE_BREAKAWAY_FROM_JOB | CREATE_PRESERVE_CODE_AUTHZ_LEVEL;
    DWORD flags = (caller & allowed) | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;

    if (extended)
        flags |= EXTENDED_STARTUPINFO_PRESENT;
    return flags;
}

/*
 * The caller's STARTUPINFO, made safe for a child that is our own stub.
 *
 * Every field the caller set is copied -- lpDesktop, lpTitle, the show state,
 * the console geometry, the stdio handles -- because each of them is part of
 * what the caller asked for and dropping one can change how the child starts.
 *
 * A PROC_THREAD_ATTRIBUTE list is passed through unchanged. Windows has no API
 * that enumerates a list, so rebuilding it is impossible and filtering it would
 * only guess; the caller's buffer is the one thing that carries every attribute
 * with exactly the meaning it had for the caller. `inherit` is then the
 * caller's own bInheritHandles: a handle list requires TRUE and its owner is
 * the one who set it.
 */
static void child_startup(const cag_spawn_params *params, STARTUPINFOEXW *si, BOOL *inherit)
{
    memset(si, 0, sizeof(*si));
    si->StartupInfo.cb = sizeof(STARTUPINFOW);
    *inherit = params->inherit_handles;

    if (params->attribute_list) {
        si->StartupInfo.cb = sizeof(STARTUPINFOEXW);
        si->lpAttributeList = params->attribute_list;
    }
    if (!params->si)
        return;

    si->StartupInfo = *params->si;
    si->StartupInfo.cb = params->attribute_list ? sizeof(STARTUPINFOEXW) : sizeof(STARTUPINFOW);
    si->lpAttributeList = params->attribute_list;

    if (!(si->StartupInfo.dwFlags & STARTF_USESTDHANDLES))
        return;

    /* A virtual file token is an event handle in this process: in the child it
     * would name nothing. Never hand one over; the child falls back to the
     * console, which is the degraded-but-working answer. */
    if (handle_is_virtual_token(g_host_vfs, si->StartupInfo.hStdInput) ||
        handle_is_virtual_token(g_host_vfs, si->StartupInfo.hStdOutput) ||
        handle_is_virtual_token(g_host_vfs, si->StartupInfo.hStdError)) {
        cag_log("spawn: a virtual-file handle was passed as stdio; the child gets the "
                "console");
        si->StartupInfo.dwFlags &= ~STARTF_USESTDHANDLES;
        si->StartupInfo.hStdInput = NULL;
        si->StartupInfo.hStdOutput = NULL;
        si->StartupInfo.hStdError = NULL;
        return;
    }
    if (!handle_is_inheritable(si->StartupInfo.hStdOutput) ||
        !handle_is_inheritable(si->StartupInfo.hStdError)) {
        si->StartupInfo.dwFlags &= ~STARTF_USESTDHANDLES;
        si->StartupInfo.hStdInput = NULL;
        si->StartupInfo.hStdOutput = NULL;
        si->StartupInfo.hStdError = NULL;
        return;
    }
    /* A redirected stdio has to cross, so the child has to inherit. With an
     * attribute list the caller's own bInheritHandles stands: the list, not
     * this code, is the authority on what the child inherits. */
    if (!params->attribute_list)
        *inherit = TRUE;
}

/* One phrase for a status word: what the child did, or why it stopped. */
static const wchar_t *status_text(uint64_t status, wchar_t *buf, size_t cch)
{
    uint32_t code = CAG_CHILD_STATUS_OF(status);
    uint32_t detail = CAG_CHILD_DETAIL_OF(status);
    WORD own = pe_machine_of(g_host_image, g_host_image_size);

    switch (code) {
    case CAG_CHILD_STATUS_ADOPTED:
        return L"adopted the hand-off";
    case CAG_CHILD_STATUS_MAPPING:
        return L"mapped the hand-off and stopped while validating it";
    case CAG_CHILD_STATUS_OBJECT:
        swprintf_s(buf, cch, L"rejected the hand-off object (%ls)", object_reason(detail));
        return buf;
    case CAG_CHILD_STATUS_NO_MEMORY:
        return L"ran out of memory copying the hand-off";
    case CAG_CHILD_STATUS_CONTAINER:
        return L"could not scan the image it was handed";
    case CAG_CHILD_STATUS_BITNESS:
        swprintf_s(buf, cch,
                   L"cannot run the image: it is %ls (0x%04x) and this stub is %ls (0x%04x)",
                   machine_text((WORD)detail), (unsigned)detail, machine_text(own),
                   (unsigned)own);
        return buf;
    default:
        return L"never mapped the hand-off object";
    }
}

/* ----------------------------------------------------------------- watcher */

/*
 * A suspended child cannot acknowledge anything before the caller resumes it,
 * and the caller may hold it suspended for as long as it likes. One thread
 * waits until the acknowledgement arrives or the child exits, keeping the
 * section, the event and its own process handle alive the whole time: a fixed
 * timeout must never pull the hand-off out from under a child that is still
 * alive, or resuming it later would find no objects to adopt and the child
 * would not run the requested image. It never touches the child: by the time
 * it runs, the caller owns that process.
 *
 * The parent's mapping is handed over, because the child's status word is read
 * from it. If no thread can be started, every object is
 * deliberately left open -- a leak of one section for the life of the process
 * is the only way the child can still boot, and a dead hand-off would be worse.
 */
typedef struct suspended_watch {
    HANDLE section;
    HANDLE ack;
    HANDLE process;
    void *view;
    wchar_t path[CAG_SPAWN_PATH_CHARS];
    DWORD pid;
    DWORD timeout_ms;
} suspended_watch;

static DWORD WINAPI suspended_watch_thread(LPVOID param)
{
    suspended_watch *w = (suspended_watch *)param;
    HANDLE waits[2];
    DWORD wait;
    uint64_t status = 0;
    wchar_t reason[256];

    waits[0] = w->ack;
    waits[1] = w->process;
    for (;;) {
        wait = WaitForMultipleObjects(2, waits, FALSE, w->timeout_ms);
        if (wait != WAIT_TIMEOUT)
            break;
        /* Still suspended: the caller decides when to resume. Keep the
         * hand-off objects alive and wait on. */
        cag_dbglog_write(L"spawn   : suspended child %lu still held by its caller after %lu ms",
                         (unsigned long)w->pid, (unsigned long)w->timeout_ms);
    }
    if (w->view) {
        MemoryBarrier();
        status = ((const cag_child_config *)w->view)->status;
    }

    if (CAG_CHILD_STATUS_OF(status) == CAG_CHILD_STATUS_ADOPTED) {
        cag_dbglog_write(L"spawn   : suspended child %lu acknowledged the hand-off after the "
                         L"caller resumed it", (unsigned long)w->pid);
    } else if (wait == WAIT_OBJECT_0 + 1) {
        cag_log("spawn: suspended child %ls (pid %lu) exited before it %ls; the caller holds "
                "the process, so it was left alone", w->path, (unsigned long)w->pid,
                status_text(status, reason, 256));
        cag_dbglog_write(L"spawn   : suspended child %lu exited unadopted (%ls); left alone",
                         (unsigned long)w->pid, status_text(status, reason, 256));
    } else {
        cag_log("spawn: suspended child %ls (pid %lu) acknowledged the hand-off without "
                "adopting it (%ls); the caller holds the process, so it was left alone",
                w->path, (unsigned long)w->pid, status_text(status, reason, 256));
        cag_dbglog_write(L"spawn   : suspended child %lu unadopted acknowledgement (%ls); left alone",
                         (unsigned long)w->pid, status_text(status, reason, 256));
    }

    if (w->view)
        UnmapViewOfFile(w->view);
    CloseHandle(w->section);
    CloseHandle(w->ack);
    CloseHandle(w->process);
    free(w);
    return 0;
}

/* TRUE when the thread owns the section, the event and the mapping from here on. */
static BOOL watch_suspended_child(const PROCESS_INFORMATION *pi, HANDLE section, HANDLE ack,
                                  void *view, const wchar_t *path)
{
    suspended_watch *w;
    HANDLE thread;

    w = (suspended_watch *)calloc(1, sizeof(*w));
    if (!w)
        return FALSE;
    /* Its own process handle: the caller may close the one it was handed at
     * any time and the watch has to outlive that. */
    if (!DuplicateHandle(GetCurrentProcess(), pi->hProcess, GetCurrentProcess(), &w->process,
                         SYNCHRONIZE, FALSE, 0)) {
        free(w);
        return FALSE;
    }
    w->section = section;
    w->ack = ack;
    w->view = view;
    w->pid = pi->dwProcessId;
    w->timeout_ms = spawn_ack_timeout();
    wcsncpy_s(w->path, CAG_SPAWN_PATH_CHARS, path, _TRUNCATE);

    thread = CreateThread(NULL, 0, suspended_watch_thread, w, 0, NULL);
    if (!thread) {
        CloseHandle(w->process);
        free(w);
        return FALSE;
    }
    CloseHandle(thread);
    return TRUE;
}

cag_result cag_proc_spawn_attached(const cag_spawn_params *params,
                                   PROCESS_INFORMATION *pi_out)
{
    cag_child_config config;
    HANDLE section = NULL;
    void *view = NULL;
    HANDLE ack = NULL;
    wchar_t name[CAG_VPROC_NAME_CHARS];
    wchar_t ack_name[CAG_VPROC_NAME_CHARS];
    wchar_t why[256];
    uint32_t why_code = 0;
    wchar_t *environment = NULL;
    STARTUPINFOEXW si;
    PROCESS_INFORMATION pi;
    DWORD create_flags;
    BOOL inherit = FALSE;
    BOOL extended = FALSE;
    BOOL suspended;
    void *snapshot = NULL;
    size_t snapshot_size = 0;
    size_t path_chars;
    size_t command_chars;
    uint64_t command_bytes;
    uint64_t total = 0;
    cag_result rc;

    if (pi_out)
        memset(pi_out, 0, sizeof(*pi_out));
    if (!params || !params->image_path || !params->image_path[0] ||
        !params->command_line || !params->command_line[0])
        return CAG_ERR_INVALID_ARG;
    if (!g_host_image || g_host_image_size == 0)
        return CAG_ERR_INVALID_ARG;
    if (params->depth >= CAG_SPAWN_MAX_DEPTH)
        return CAG_ERR_NOT_IMPLEMENTED;
    if (wcslen(cag_cmdline_exe_path()) == 0)
        return CAG_ERR_INVALID_ARG;

    if (params->create_flags & CAG_SPAWN_FLAGS_REFUSED) {
        cag_log("spawn: %ls asked for creation flags 0x%08lx, which a re-exec cannot carry "
                "(debugging or a protection level belongs to the process the caller created); "
                "the original CreateProcess runs", params->image_path,
                (unsigned long)(params->create_flags & CAG_SPAWN_FLAGS_REFUSED));
        cag_dbglog_write(L"spawn   : %ls refused (creation flags 0x%lx); falling back",
                         params->image_path,
                         (unsigned long)(params->create_flags & CAG_SPAWN_FLAGS_REFUSED));
        return CAG_ERR_NOT_IMPLEMENTED;
    }

    path_chars = wcslen(params->image_path) + 1;
    command_chars = wcslen(params->command_line) + 1;
    command_bytes = (uint64_t)command_chars * sizeof(wchar_t);

    /* Stage 1b: the store as the parent has it right now. A capture that does
     * not fit (or fails) degrades to the container-only view -- the child still
     * sees every embedded entry, so the spawn is never failed by it. */
    rc = cag_store_snapshot_capture(g_host_vfs, g_host_reg, &snapshot, &snapshot_size);
    if (rc != CAG_OK) {
        if (rc == CAG_ERR_NOT_IMPLEMENTED)
            cag_log("spawn: the store snapshot exceeds its cap; the child gets the "
                    "container view only");
        else
            cag_log("spawn: the store snapshot could not be taken (%d); the child gets "
                    "the container view only", (int)rc);
        snapshot = NULL;
        snapshot_size = 0;
    }

    memset(&config, 0, sizeof(config));
    config.magic = CAG_VPROC_MAGIC;
    config.version = CAG_VPROC_VERSION;
    config.header_size = (uint32_t)sizeof(config);
    config.flags = g_host_flags;
    config.command_offset = (uint64_t)sizeof(config);
    config.command_chars = (uint64_t)command_chars;
    config.path_offset = align8(config.command_offset + command_bytes);
    config.path_chars = (uint64_t)path_chars;
    config.image_offset = align8(config.path_offset + (uint64_t)path_chars * sizeof(wchar_t));
    config.image_size = (uint64_t)g_host_image_size;
    config.snapshot_offset = snapshot_size ? align8(config.image_offset + config.image_size) : 0;
    config.snapshot_size = (uint64_t)snapshot_size;
    config.launcher_pid = (uint32_t)GetCurrentProcessId();
    config.depth = params->depth + 1;
    config.mode = CAG_CHILD_MODE_SPAWN;
    config.image_kind = CAG_CHILD_IMAGE_STORE;
    /* The live layer's id travels with the hand-off: the child joins the same
     * shared arena. CAG_LIVE_ID_NONE means this process
     * has none, and the child must not create one either -- the two processes
     * would disagree about where a write lives. */
    config.env_id = g_host_vfs && g_host_vfs->live ? cag_live_id(g_host_vfs) : CAG_LIVE_ID_NONE;

    rc = build_section(&config, params->command_line, command_chars,
                       params->image_path, path_chars, snapshot, snapshot_size,
                       &section, &view, name, CAG_VPROC_NAME_CHARS, &total);
    if (rc != CAG_OK) {
        cag_log("spawn: cannot build the hand-off section (%d)", (int)rc);
        free(snapshot);
        return rc;
    }

    /* Verify what was written, with the same validator the child runs. This is
     * the fail-open gate: a blob that does not read back as one of ours never
     * becomes a process, and the caller's original CreateProcess runs. The
     * mapping is kept: it is where the child will leave its status word. */
    if (g_spawn_fault == CAG_SPAWN_FAULT_HEADER_SIZE) {
        ((cag_child_config *)view)->header_size = 0x20;
    } else if (g_spawn_fault == CAG_SPAWN_FAULT_VERSION) {
        ((cag_child_config *)view)->version = 0x7fffffffu;
    }
    if (!config_validate(view, (size_t)total, why, 256, &why_code)) {
        cag_log("spawn: the hand-off object did not verify (%ls); falling back", why);
        cag_dbglog_write(L"spawn   : verify failed (%ls); falling back", why);
        UnmapViewOfFile(view);
        CloseHandle(section);
        free(snapshot);
        return CAG_ERR_IO;
    }

    vproc_ack_name(name, ack_name, CAG_VPROC_NAME_CHARS);
    if (g_spawn_fault == CAG_SPAWN_FAULT_NOACK) {
        /* The child derives its event name from the marker it is given; a name
         * it will not derive is exactly "the acknowledgement never arrives". */
        wcscat_s(ack_name, CAG_VPROC_NAME_CHARS, L"-fault");
    }
    ack = CreateEventW(NULL, TRUE, FALSE, ack_name);
    if (!ack) {
        cag_log("spawn: cannot create the hand-off ack event (error %lu)",
                (unsigned long)GetLastError());
        UnmapViewOfFile(view);
        CloseHandle(section);
        free(snapshot);
        return CAG_ERR_OUT_OF_MEMORY;
    }

    environment = build_child_environment(name);
    if (!environment) {
        CloseHandle(ack);
        UnmapViewOfFile(view);
        CloseHandle(section);
        free(snapshot);
        return CAG_ERR_OUT_OF_MEMORY;
    }

    child_startup(params, &si, &inherit);
    extended = params->attribute_list != NULL;
    create_flags = child_create_flags(params->create_flags, extended);

    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(cag_cmdline_exe_path(), (LPWSTR)cag_cmdline_original(),
                        NULL, NULL, inherit, create_flags, environment,
                        params->cwd, (LPSTARTUPINFOW)&si, &pi)) {
        DWORD error = GetLastError();

        /* The caller's attributes reach this call unchanged, so a rejection
         * here is the OS refusing the caller's own request. Say which one. */
        cag_log("spawn: cannot start the child stub (error %lu)%ls; falling back to the "
                "original CreateProcess", (unsigned long)error,
                extended ? L" with the caller's attribute list" : L"");
        cag_dbglog_write(L"spawn   : child create failed (error %lu)%ls; falling back",
                         (unsigned long)error,
                         extended ? L" with the caller's attribute list" : L"");
        CloseHandle(ack);
        UnmapViewOfFile(view);
        CloseHandle(section);
        free(environment);
        free(snapshot);
        return CAG_ERR_IO;
    }

    suspended = (params->create_flags & CREATE_SUSPENDED) != 0;
    if (suspended && !pi_out) {
        /* No handle to hand back: nobody could ever resume it. */
        suspended = FALSE;
    }

    if (g_spawn_fault == CAG_SPAWN_FAULT_KILL_CHILD) {
        /* Simulates a child that dies before it can map the object. */
        TerminateProcess(pi.hProcess, 0xC0DEu);
    }

    if (suspended) {
        if (!watch_suspended_child(&pi, section, ack, view, params->image_path)) {
            cag_log("spawn: cannot watch suspended child %lu; its hand-off objects stay open "
                    "so the child can still boot", (unsigned long)pi.dwProcessId);
            cag_dbglog_write(L"spawn   : suspended child %lu has no watcher; leaking its "
                             L"hand-off", (unsigned long)pi.dwProcessId);
        }
        free(environment);
        free(snapshot);
        cag_log("spawn: attached %ls (pid %lu, depth %lu), left suspended: the caller's "
                "ResumeThread starts it", params->image_path,
                (unsigned long)pi.dwProcessId, (unsigned long)config.depth);
        cag_dbglog_write(L"spawn   : attach %ls (pid %lu) left suspended (caller asked)",
                         params->image_path, (unsigned long)pi.dwProcessId);

        *pi_out = pi; /* both handles live; suspend count is 1 */
        return CAG_OK;
    }

    ResumeThread(pi.hThread);

    /*
     * Wait for the child's word. There are four outcomes and each has one
     * deliberate answer:
     *
     *   ADOPTED          it copied the object out and is running the requested
     *                    image (a missing event is only a channel failure).
     *   anything else    it is not running the requested image: a child that
     *                    could not open the object runs the packed exe's own
     *                    container instead, which is a different program. It is
     *                    terminated and the caller's own CreateProcess runs --
     *                    fail open, loudly, rather than run a different semantic.
     */
    {
        HANDLE waits[2];
        DWORD wait;
        uint64_t status;
        wchar_t text[256];
        wchar_t detail[384];

        waits[0] = ack;
        waits[1] = pi.hProcess;
        wait = WaitForMultipleObjects(2, waits, FALSE, spawn_ack_timeout());
        MemoryBarrier();
        status = view ? ((const cag_child_config *)view)->status : 0;

        if (CAG_CHILD_STATUS_OF(status) == CAG_CHILD_STATUS_ADOPTED) {
            if (wait != WAIT_OBJECT_0) {
                /* The child took the object and is running the requested
                 * image; only the event never arrived. Nothing to undo -- but a
                 * silent channel failure is how a real hand-off bug hides. */
                if (wait == WAIT_OBJECT_0 + 1) {
                    DWORD code = 0;

                    GetExitCodeProcess(pi.hProcess, &code);
                    cag_log("spawn: child %ls (pid %lu) adopted the hand-off and exited "
                            "(code %lu) before the acknowledgement reached us; it ran the "
                            "requested image and is kept", params->image_path,
                            (unsigned long)pi.dwProcessId, (unsigned long)code);
                } else {
                    cag_log("spawn: child %ls (pid %lu) adopted the hand-off but did not "
                            "acknowledge it within %lu ms; it is running the requested image "
                            "and is kept", params->image_path, (unsigned long)pi.dwProcessId,
                            (unsigned long)spawn_ack_timeout());
                }
                cag_dbglog_write(L"spawn   : child %lu adopted the hand-off but never "
                                 L"acknowledged it; kept", (unsigned long)pi.dwProcessId);
            } else {
                cag_dbglog_write(L"spawn   : child %lu adopted the hand-off",
                                 (unsigned long)pi.dwProcessId);
            }
        } else {
            const wchar_t *what = status_text(status, text, 256);

            if (wait == WAIT_TIMEOUT) {
                swprintf_s(detail, 384, L"%ls (no acknowledgement within %lu ms)", what,
                           (unsigned long)spawn_ack_timeout());
            } else if (wait == WAIT_OBJECT_0 + 1) {
                DWORD code = 0;

                GetExitCodeProcess(pi.hProcess, &code);
                swprintf_s(detail, 384, L"%ls (it exited with code %lu)", what,
                           (unsigned long)code);
            } else {
                swprintf_s(detail, 384, L"%ls", what);
            }
            cag_log("spawn: child %ls (pid %lu) %ls; the child was terminated and the original "
                    "CreateProcess runs", params->image_path,
                    (unsigned long)pi.dwProcessId, detail);
            cag_dbglog_write(L"spawn   : child %lu %ls; terminated, falling back",
                             (unsigned long)pi.dwProcessId, detail);

            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            UnmapViewOfFile(view);
            CloseHandle(section);
            CloseHandle(ack);
            free(environment);
            free(snapshot);
            return CAG_ERR_IO;
        }
    }

    UnmapViewOfFile(view);
    CloseHandle(section);
    CloseHandle(ack);
    free(environment);
    free(snapshot);

    cag_log("spawn: attached %ls (pid %lu, depth %lu)", params->image_path,
            (unsigned long)pi.dwProcessId, (unsigned long)config.depth);

    if (pi_out) {
        *pi_out = pi;
    } else {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    return CAG_OK;
}

/* -------------------------------------------------------------------- child */

static cag_result read_marker_name(wchar_t *out, size_t cch)
{
    DWORD len;

    if (cch == 0)
        return CAG_ERR_INVALID_ARG;
    out[0] = L'\0';
    len = GetEnvironmentVariableW(CAG_VPROC_ENV, out, (DWORD)cch);
    if (len == 0 || len >= cch)
        return CAG_ERR_NOT_FOUND;
    return CAG_OK;
}

void cag_proc_child_boot_free(cag_child_boot *boot)
{
    if (!boot)
        return;
    if (boot->container)
        cag_container_close(boot->container);
    free(boot->command);
    free(boot->path);
    free(boot->snapshot);
    free(boot->image);
    memset(boot, 0, sizeof(*boot));
}

/* Best effort: signalling is what tells the parent it can stop waiting, so a
 * child that fails must still signal if it can. A child whose parent is gone is
 * not an error. */
static void child_ack(const wchar_t *section)
{
    wchar_t ack_name[CAG_VPROC_NAME_CHARS];
    HANDLE ack;

    vproc_ack_name(section, ack_name, CAG_VPROC_NAME_CHARS);
    ack = OpenEventW(EVENT_MODIFY_STATE, FALSE, ack_name);
    if (ack) {
        SetEvent(ack);
        CloseHandle(ack);
    }
}

/* The image a booted child must run: the container payload in ROOT mode, the
 * entry its spawner named in SPAWN mode. NULL when the container does not carry
 * it -- a corruption case, because the parent decides what attaches. */
static const cag_container_entry *child_target_entry(const cag_container *container,
                                                     const wchar_t *path)
{
    size_t count;
    size_t i;

    if (path && path[0]) {
        count = cag_container_entry_count(container);
        for (i = 0; i < count; i++) {
            const cag_container_entry *entry = cag_container_entry_at(container, i);

            if (entry->kind == CAG_CONTAINER_KIND_EXE && entry->path &&
                _wcsicmp(entry->path, path) == 0)
                return entry;
        }
        return NULL;
    }
    return cag_container_entry_at(container, cag_container_payload_index(container));
}

cag_result cag_proc_child_boot(cag_child_boot *boot)
{
    wchar_t name[CAG_VPROC_NAME_CHARS];
    wchar_t why[256];
    HANDLE section;
    void *view;
    MEMORY_BASIC_INFORMATION mbi;
    const cag_child_config *config;
    size_t view_size;
    uint64_t image_size;
    unsigned char *image = NULL;
    wchar_t *command = NULL;
    wchar_t *path = NULL;
    unsigned char *snapshot = NULL;
    cag_container *container = NULL;
    BOOL writable = FALSE;
    uint64_t *status = NULL;
    uint32_t why_code = 0;
    cag_result rc;

    if (!boot)
        return CAG_ERR_INVALID_ARG;
    memset(boot, 0, sizeof(*boot));

    rc = read_marker_name(name, CAG_VPROC_NAME_CHARS);
    if (rc != CAG_OK)
        return rc;

    if (wcsncmp(name, CAG_VPROC_SECTION_PREFIX, wcslen(CAG_VPROC_SECTION_PREFIX)) != 0)
        return CAG_ERR_NOT_FOUND;

    /* Writable so the child can leave its status word in the object. A child
     * that is denied write access -- a lower-integrity or AppContainer token
     * inherited from the caller's attribute list -- still boots from a
     * read-only view and simply cannot report. */
    section = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, name);
    writable = section != NULL;
    if (!section)
        section = OpenFileMappingW(FILE_MAP_READ, FALSE, name);
    if (!section) {
        /* A stale marker in an inherited environment must never make a packed
         * exe unlaunchable: fall back to the ordinary path. The parent, if one
         * is waiting, sees that no status and no ack ever arrive. */
        printf("warning: %ls names no launch section (error %lu); running the "
               "ordinary path\n", CAG_VPROC_ENV, (unsigned long)GetLastError());
        return CAG_ERR_NOT_FOUND;
    }

    view = MapViewOfFile(section, writable ? (FILE_MAP_READ | FILE_MAP_WRITE) : FILE_MAP_READ,
                         0, 0, 0);
    if (!view) {
        CloseHandle(section);
        return CAG_ERR_NOT_FOUND;
    }
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(view, &mbi, sizeof(mbi))) {
        UnmapViewOfFile(view);
        CloseHandle(section);
        return CAG_ERR_NOT_FOUND;
    }
    view_size = (size_t)mbi.RegionSize;
    config = (const cag_child_config *)view;

    /* The status word is this build's own channel: only a version 2 object
     * written by this build has one, and writing into anything else would
     * corrupt a foreign object's image bytes. */
    status = child_status_slot(view, view_size, writable);
    child_report(status, CAG_CHILD_STATUS_MAPPING, 0);

    /*
     * Every header/version/bounds failure is "not ours": warn once and run the
     * ordinary path. The child is a copy of the packed exe, so its own container
     * is exactly the right fallback -- a damaged launch object must never make a
     * packed app unlaunchable. A live parent is told the reason and terminates
     * this child instead of letting it run that fallback in its place.
     */
    if (!config_validate(view, view_size, why, 256, &why_code)) {
        printf("warning: the launch object was not adopted (%ls); running the "
               "ordinary path\n", why);
        if (status) {
            child_report(status, CAG_CHILD_STATUS_OBJECT, why_code);
            child_ack(name);
        }
        UnmapViewOfFile(view);
        CloseHandle(section);
        return CAG_ERR_NOT_FOUND;
    }

    image_size = config->image_size;
    image = (unsigned char *)malloc((size_t)image_size);
    if (!image)
        goto nomem;
    memcpy(image, (const unsigned char *)view + config->image_offset, (size_t)image_size);

    if (config->command_chars) {
        size_t chars = (size_t)config->command_chars;

        command = (wchar_t *)malloc(chars * sizeof(wchar_t));
        if (!command)
            goto nomem;
        memcpy(command, (const unsigned char *)view + config->command_offset,
               chars * sizeof(wchar_t));
    }
    if (config->version >= CAG_VPROC_VERSION_ENV && config->path_chars) {
        size_t chars = (size_t)config->path_chars;

        path = (wchar_t *)malloc(chars * sizeof(wchar_t));
        if (!path)
            goto nomem;
        memcpy(path, (const unsigned char *)view + config->path_offset,
               chars * sizeof(wchar_t));
    }
    if (config->version >= CAG_VPROC_VERSION_ENV && config->snapshot_size) {
        size_t bytes = (size_t)config->snapshot_size;

        snapshot = (unsigned char *)malloc(bytes);
        if (!snapshot)
            goto nomem;
        memcpy(snapshot, (const unsigned char *)view + config->snapshot_offset, bytes);
    }

    boot->mode = config->version >= CAG_VPROC_VERSION_ENV ? config->mode : CAG_CHILD_MODE_ROOT;
    boot->image_kind = config->version >= CAG_VPROC_VERSION_ENV ? config->image_kind
                                                                : CAG_CHILD_IMAGE_PAYLOAD;
    boot->depth = config->version >= CAG_VPROC_VERSION_ENV ? config->depth : 0;
    boot->flags = config->flags;
    boot->launcher_pid = config->launcher_pid;
    boot->env_id = config->version >= CAG_VPROC_VERSION ? config->env_id : 0;
    boot->image = image;
    boot->image_size = (size_t)image_size;
    boot->command = command;
    boot->path = path;
    boot->snapshot = snapshot;
    boot->snapshot_size = config->version >= CAG_VPROC_VERSION ? (size_t)config->snapshot_size
                                                               : 0;

    /* It has been read: a payload-spawned packed exe must start as a launcher
     * again, not as a second child of a section that no longer exists. */
    SetEnvironmentVariableW(CAG_VPROC_ENV, NULL);

    /* The object stays mapped until the very end: every report below is written
     * into it, and the mapping is the channel that does not depend on the ack
     * event. */
    rc = cag_container_scan(image, (size_t)image_size, &container);
    if (rc != CAG_OK) {
        printf("error: virtual mode: the inherited image carries no valid container (%d)\n",
               (int)rc);
        child_report(status, CAG_CHILD_STATUS_CONTAINER, (uint32_t)rc);
        child_ack(name);
        rc = rc == CAG_ERR_NOT_FOUND ? CAG_ERR_IO : rc;
        goto fail;
    }
    boot->container = container;

    /*
     * A stub can only run an image of its own machine. Reporting the mismatch
     * here, where the reason is still known, is the difference between "the
     * child never acknowledged" and "this 64-bit stub was handed a 32-bit
     * image" for the parent that has to decide what to do about it.
     */
    {
        WORD own_machine = pe_machine_of(image, (size_t)image_size);
        const cag_container_entry *target = child_target_entry(container, boot->path);
        WORD target_machine = target ? pe_machine_of(cag_container_entry_data(container, target),
                                                     (size_t)target->size)
                                     : 0;

        if (own_machine && target_machine && own_machine != target_machine) {
            printf("error: %ls is %ls (0x%04x) but this stub is %ls (0x%04x); the image "
                   "cannot run in this process\n",
                   boot->path ? boot->path : L"the payload", machine_text(target_machine),
                   (unsigned)target_machine, machine_text(own_machine), (unsigned)own_machine);
            child_report(status, CAG_CHILD_STATUS_BITNESS, (uint32_t)target_machine);
            child_ack(name);
            rc = CAG_ERR_IO;
            goto fail;
        }
    }

    child_report(status, CAG_CHILD_STATUS_ADOPTED, 0);
    child_ack(name);
    UnmapViewOfFile(view);
    CloseHandle(section);
    return CAG_OK;

fail:
    cag_proc_child_boot_free(boot);
    UnmapViewOfFile(view);
    CloseHandle(section);
    return rc;

nomem:
    child_report(status, CAG_CHILD_STATUS_NO_MEMORY, 0);
    child_ack(name);
    free(command);
    free(path);
    free(snapshot);
    free(image);
    UnmapViewOfFile(view);
    CloseHandle(section);
    return CAG_ERR_OUT_OF_MEMORY;
}
