/*
 * cagent.exe -- run a payload that exists only in memory.
 *
 *   cagent.exe --exe <payload> [--dll <path>]... [--file <vpath>=<path>]...
 *              [--reg-demo]
 *
 * When the executable carries a CAgent container (see cagent/container.h, as
 * written by the packer) the command line is ignored: the embedded
 * payload, its DLLs, data files and registry seed are used instead and the
 * process exits with the payload's own exit code.
 *
 * Every source file is read into memory once, before any hook is installed, and
 * handed to the virtual file system. The packed executable itself is an
 * exception: its own image is MAPPED, not read (read_whole_file is only used
 * for --exe/--dll/--file sources), and each embedded entry is registered as a
 * read-only view over that mapping, so a multi-hundred-megabyte pack costs
 * page-cache pages on demand instead of a heap copy. Nothing is extracted to
 * disk afterwards: the payload, its DLLs, its data files and (for managed
 * payloads) the CLR bootstrap only ever exist in the mapping or in buffers.
 */

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/vfs.h"
#include "cagent/reg.h"
#include "cagent/stub.h"
#include "cagent/container.h"
#include "cagent/cmdline.h"
#include "cagent/debuglog.h"
#include "cagent/live.h"
#include "cagent/proc_host.h"
#include "store_snapshot.h"

#define CAG_CLI_MAX_FILES 64
#define CAG_CLI_PATH      1024

typedef struct cli_file {
    wchar_t vpath[CAG_CLI_PATH];
    wchar_t source[CAG_CLI_PATH];
} cli_file;

/*
 * Reads a whole file into a heap buffer. Used for the command-line sources
 * (--exe/--dll/--file), never for the packed image: that one is mapped.
 *
 * There is no policy ceiling here any more. The old 256 MiB refusal was the
 * packed-image wall leaking into every caller; a source larger than memory now
 * fails at malloc like any other allocation, and a source larger than SIZE_MAX
 * (a 32-bit build, a >4 GiB file) is refused instead of being truncated by the
 * cast. ReadFile is chunked because a single call takes a DWORD length.
 */
static unsigned char *read_whole_file(const wchar_t *path, size_t *out_size)
{
    HANDLE file;
    LARGE_INTEGER size;
    unsigned char *data;
    uint64_t total;
    uint64_t at;

    *out_size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        printf("error: cannot open %ls (error %lu)\n", path, (unsigned long)GetLastError());
        return NULL;
    }
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        (uint64_t)size.QuadPart > (uint64_t)(size_t)-1) {
        printf("error: cannot size %ls\n", path);
        CloseHandle(file);
        return NULL;
    }
    total = (uint64_t)size.QuadPart;
    data = (unsigned char *)malloc((size_t)total);
    if (!data) {
        CloseHandle(file);
        return NULL;
    }
    at = 0;
    while (at < total) {
        DWORD want = (total - at) > 0x40000000ull ? 0x40000000u : (DWORD)(total - at);
        DWORD read = 0;

        if (!ReadFile(file, data + (size_t)at, want, &read, NULL) || read != want) {
            printf("error: short read on %ls\n", path);
            free(data);
            CloseHandle(file);
            return NULL;
        }
        at += read;
    }
    CloseHandle(file);
    *out_size = (size_t)total;
    return data;
}

/* ---------------------------------------------------------- mapped image */

/*
 * The packed image is mapped, not read: one CreateFileMappingW + MapViewOfFile
 * over the whole file gives a contiguous `const unsigned char *`, which is
 * exactly what cag_container_open() and every accessor already expect. The
 * file is opened with FILE_SHARE_DELETE so the packed exe can still be renamed
 * or replaced while it runs; the mapping keeps the bytes alive either way.
 */
typedef struct mapped_file {
    HANDLE file;
    HANDLE mapping;
    const unsigned char *base;
    size_t size;
} mapped_file;

static void mapped_file_init(mapped_file *m)
{
    m->file = INVALID_HANDLE_VALUE;
    m->mapping = NULL;
    m->base = NULL;
    m->size = 0;
}

static void mapped_file_close(mapped_file *m)
{
    if (m->base) {
        UnmapViewOfFile((LPCVOID)m->base);
        m->base = NULL;
    }
    if (m->mapping) {
        CloseHandle(m->mapping);
        m->mapping = NULL;
    }
    if (m->file != INVALID_HANDLE_VALUE) {
        CloseHandle(m->file);
        m->file = INVALID_HANDLE_VALUE;
    }
    m->size = 0;
}

/* Opens and sizes a file without mapping it, so the caller can refuse an image
 * this architecture cannot map before touching the address space. */
static BOOL open_and_size(const wchar_t *path, HANDLE *out_file, size_t *out_size)
{
    HANDLE file;
    LARGE_INTEGER size;

    *out_file = INVALID_HANDLE_VALUE;
    *out_size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        printf("error: cannot open %ls (error %lu)\n", path, (unsigned long)GetLastError());
        return FALSE;
    }
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        (uint64_t)size.QuadPart > (uint64_t)(size_t)-1) {
        printf("error: cannot size %ls\n", path);
        CloseHandle(file);
        return FALSE;
    }
    *out_file = file;
    *out_size = (size_t)size.QuadPart;
    return TRUE;
}

static BOOL map_open_file(HANDLE file, size_t size, mapped_file *out)
{
    out->file = file;
    out->size = 0;
    out->mapping = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!out->mapping) {
        printf("error: cannot map the image (error %lu)\n", (unsigned long)GetLastError());
        return FALSE;
    }
    out->base = (const unsigned char *)MapViewOfFile(out->mapping, FILE_MAP_READ, 0, 0, 0);
    if (!out->base) {
        printf("error: cannot map the image (error %lu)\n", (unsigned long)GetLastError());
        CloseHandle(out->mapping);
        out->mapping = NULL;
        return FALSE;
    }
    out->size = size;
    return TRUE;
}

/*
 * Reviews the tail of a file that is too large for this architecture's mapping
 * ceiling. TRUE only when it really carries a container end marker (and the
 * recorded total places the header inside the file), so an oversized exe with
 * an unrelated overlay is not misreported as a broken pack. Reads 12 bytes and
 * never maps.
 */
static BOOL file_carries_container_tail(HANDLE file, size_t size)
{
    unsigned char tail[CAG_CONTAINER_END_SIZE];
    LARGE_INTEGER at;
    DWORD got = 0;
    uint32_t magic = 0;
    uint64_t total = 0;

    if (size < CAG_CONTAINER_END_SIZE)
        return FALSE;
    at.QuadPart = (LONGLONG)((uint64_t)size - CAG_CONTAINER_END_SIZE);
    if (!SetFilePointerEx(file, at, NULL, FILE_BEGIN))
        return FALSE;
    if (!ReadFile(file, tail, (DWORD)sizeof(tail), &got, NULL) || got != sizeof(tail))
        return FALSE;
    memcpy(&magic, tail, sizeof(magic));
    memcpy(&total, tail + 4, sizeof(total));
    return magic == CAG_CONTAINER_END_MAGIC &&
           total >= (uint64_t)CAG_CONTAINER_HEADER_SIZE + CAG_CONTAINER_END_SIZE &&
           total <= (uint64_t)size;
}

static const wchar_t *file_name(const wchar_t *path)
{
    const wchar_t *leaf = path;
    const wchar_t *p;

    for (p = path; *p; p++) {
        if ((*p == L'\\' || *p == L'/') && p[1])
            leaf = p + 1;
    }
    return leaf;
}

static BOOL build_virtual_path(wchar_t *out, size_t cch, const wchar_t *source)
{
    /* The payload is presented on the real system drive as C:\<name>, the
     * classic layout; Z:\<name> remains available for callers that ask for it
     * explicitly through --file/--dll. */
    return swprintf_s(out, cch, L"C:\\%s", file_name(source)) > 0;
}

static BOOL register_overlay_roots(cag_vfs *vfs)
{
    return vfs && cag_vfs_add_root_ex(vfs, L"C:", CAG_VFS_ROOT_OVERLAY) == CAG_OK;
}

static BOOL add_file(cag_vfs *vfs, const wchar_t *vpath, const wchar_t *source)
{
    size_t size = 0;
    unsigned char *data = read_whole_file(source, &size);
    cag_result rc;

    if (!data)
        return FALSE;
    /* read_whole_file hands over ownership; the store frees it on destroy, so
     * a --file/--dll source costs one buffer instead of two. */
    rc = cag_vfs_add_file_owned(vfs, vpath, data, size, FILE_ATTRIBUTE_NORMAL);
    if (rc != CAG_OK) {
        free(data);
        printf("error: cannot add %ls to the store (%d)\n", vpath, (int)rc);
        return FALSE;
    }
    printf("  + %-40ls <- %ls (%llu bytes)\n", vpath, source, (unsigned long long)size);
    fflush(stdout);
    return TRUE;
}

static void usage(void)
{
    printf("CAgent stub\n"
           "usage: cagent.exe --exe <payload> [--dll <path>]... [--file <vpath>=<path>]...\n"
           "                  [--reg-demo]\n"
           "\n"
           "  --exe <path>        payload EXE (native or .NET managed); runs as C:\\<name>\n"
           "  --dll <path>        DLL the payload loads; exposed as C:\\<name>, or\n"
           "      <vpath>=<path>  embed at an explicit virtual path (C:\\ or Z:\\)\n"
           "  --file <vp>=<path>  extra data file; <vp> is its virtual path\n"
           "                      (C:\\data\\x or Z:\\data\\x)\n"
           "  --reg-demo          add HKLM\\Software\\CAgentDemo, Greeting=REG_SZ hello-registry\n"
           "\n"
           "A packed executable (a container appended by the packer) ignores all\n"
           "of the above and runs the embedded payload instead.\n"
           "\n"
           "No payload file is ever written to disk: everything is read into memory\n"
           "before the hooks go in.\n");
}

/* ------------------------------------------------------- embedded container */

static const char *entry_kind_name(uint32_t kind)
{
    switch (kind) {
    case CAG_CONTAINER_KIND_EXE:          return "exe";
    case CAG_CONTAINER_KIND_DLL:          return "dll";
    case CAG_CONTAINER_KIND_DATA:         return "data";
    case CAG_CONTAINER_KIND_SPLASH:       return "splash";
    case CAG_CONTAINER_KIND_DELETE_FILE:  return "vdel";
    case CAG_CONTAINER_KIND_DELETE_KEY:   return "vdel";
    case CAG_CONTAINER_KIND_DELETE_VALUE: return "vdel";
    case CAG_CONTAINER_KIND_COMMAND_LINE: return "cmd";
    case CAG_CONTAINER_KIND_CACHE_DIR:    return "cache";
    default:                              return "?";
    }
}

/* Copies a delete entry's optional wide run into a NUL-terminated string. */
static wchar_t *delete_extra_dup(const cag_container *container,
                                 const cag_container_entry *entry)
{
    size_t chars = 0;
    const wchar_t *text = cag_container_entry_extra(container, entry, &chars);
    wchar_t *copy;

    if (!text || chars == 0)
        return NULL;
    copy = (wchar_t *)malloc((chars + 1) * sizeof(wchar_t));
    if (!copy)
        return NULL;
    memcpy(copy, text, chars * sizeof(wchar_t));
    copy[chars] = L'\0';
    return copy;
}

/*
 * Reads the overridden command line the container carries (kind 8), when it
 * carries one, and expands the <Token> forms at launch time -- the only moment
 * <OriginalCmdLine>, <ExePath>, <TempDir> and <SystemDir> describe this run
 * rather than the machine that built the pack. Returns the expanded text (the
 * caller frees it) or NULL when the pack has no override or it cannot be
 * expanded. The entry is a bare wide run with no terminator, so it is copied
 * out before expansion.
 */
static wchar_t *expand_container_command_line(const cag_container *container)
{
    size_t chars = 0;
    const wchar_t *raw = cag_container_command_line(container, &chars);
    wchar_t *text;
    wchar_t *expanded = NULL;

    if (!raw || !chars) {
        cag_dbglog_write(L"cmdline : none (payload keeps its own)");
        return NULL;
    }

    text = (wchar_t *)malloc((chars + 1) * sizeof(wchar_t));
    if (!text) {
        printf("error: out of memory for the overridden command line\n");
        return NULL;
    }
    memcpy(text, raw, chars * sizeof(wchar_t));
    text[chars] = L'\0';

    if (!cag_cmdline_expand(text, &expanded)) {
        printf("warning: the overridden command line does not expand inside a "
               "command line's 32767 characters; the payload keeps its own\n");
        cag_dbglog_write(L"cmdline : override dropped (expansion failed)");
    } else {
        printf("cmdline : %ls\n", expanded);
        cag_dbglog_write(L"cmdline : stored   <%ls>", text);
        cag_dbglog_write(L"cmdline : expanded <%ls>", expanded);
    }
    fflush(stdout);
    free(text);
    return expanded;
}

/*
 * Runs the container appended to this executable. The container and the file
 * bytes behind it stay alive for the whole run; the VFS takes its own copies
 * and the registry seed is added value by value.
 *
 * `child` describes a child of a packed process and is NULL for every ordinary
 * run:
 *   mode ROOT (bit 4)  the image came out of the launcher's section (that
 *                      launcher already expanded the kind 8 command line, so it
 *                      is never expanded twice) and the container payload runs.
 *   mode SPAWN (bit 5) a payload spawned one of the container's EXE entries;
 *                      that entry runs instead of the payload, with the
 *                      spawner's command line and the spawner's store snapshot
 *                      replayed on top of the container.
 */
static int run_packed(const unsigned char *file, size_t file_size, cag_container *container,
                      const cag_child_boot *child)
{
    cag_vfs *vfs = NULL;
    cag_reg *reg = NULL;
    cag_stub_opts opts;
    cag_container_splash splash;
    cag_splash_opts splash_opts;
    cag_result rc;
    const cag_container_entry *payload = NULL;
    const void *payload_data = NULL;
    const wchar_t *bootstrap_path = NULL;
    size_t entry_count = cag_container_entry_count(container);
    size_t value_count = cag_container_value_count(container);
    size_t payload_index = cag_container_payload_index(container);
    BOOL have_splash;
    BOOL child_mode = child != NULL;
    BOOL spawn_mode = child && child->mode == CAG_CHILD_MODE_SPAWN;
    const wchar_t *child_command = child ? child->command : NULL;
    BOOL snapshot_has_registry = child &&
                                 cag_store_snapshot_has_registry(child->snapshot,
                                                                 child->snapshot_size);
    int code = -1;
    int status = 1;
    size_t compressed_entries = 0;
    size_t delete_file_count = 0;
    size_t delete_reg_count = 0;
    size_t cache_dir_entries = 0;
    uint64_t compressed_raw = 0;
    uint64_t compressed_stored = 0;
    uint32_t flags = cag_container_flags(container);
    BOOL write_virtual = (flags & CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES) != 0;
    BOOL debug_log = (flags & CAG_CONTAINER_FLAG_DEBUG_LOG) != 0;
    BOOL hide_virtual = (flags & CAG_CONTAINER_FLAG_HIDE_VIRTUAL_FILES) != 0;
    BOOL cache_uncompressed = (flags & CAG_CONTAINER_FLAG_CACHE_UNCOMPRESSED) != 0;
    BOOL run_as_virtual = (flags & CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE) != 0;
    BOOL share_env = (flags & CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT) != 0;
    wchar_t *command_expanded = NULL; /* the text the payload must report */
    size_t command_entries = 0;
    size_t i;

    printf("CAgent packed stub\n");
    /* Count the entries that are not files first: the banner reports the
     * container's entry count minus the delete and command-line entries (the
     * splash entry is not in the store either, but it is reported on its own
     * line below). */
    for (i = 0; i < entry_count; i++) {
        const cag_container_entry *e = cag_container_entry_at(container, i);

        if (e->kind == CAG_CONTAINER_KIND_DELETE_FILE)
            delete_file_count++;
        else if (e->kind == CAG_CONTAINER_KIND_DELETE_KEY ||
                 e->kind == CAG_CONTAINER_KIND_DELETE_VALUE)
            delete_reg_count++;
        else if (e->kind == CAG_CONTAINER_KIND_COMMAND_LINE)
            command_entries++;
        else if (e->kind == CAG_CONTAINER_KIND_CACHE_DIR)
            cache_dir_entries++;
    }
    printf("container: %llu file(s), %llu registry value(s), %llu hidden entr%s, "
           "stub %llu bytes\n",
           (unsigned long long)(entry_count - delete_file_count - delete_reg_count -
                                command_entries - cache_dir_entries),
           (unsigned long long)value_count,
           (unsigned long long)(delete_file_count + delete_reg_count),
           (delete_file_count + delete_reg_count) == 1 ? "y" : "ies",
           (unsigned long long)cag_container_prefix_size(container));
    fflush(stdout);

    /*
     * A spawn child runs the image its parent named, not the container's
     * payload entry. The path is one the container carries (the parent checked
     * that before it decided to attach), so the entry is found here and the
     * ordinary per-entry loop below stores its bytes.
     */
    if (spawn_mode) {
        if (child->image_kind != CAG_CHILD_IMAGE_STORE || !child->path) {
            printf("error: spawn mode without a store image path\n");
            return 1;
        }
        payload_index = entry_count;
        for (i = 0; i < entry_count; i++) {
            const cag_container_entry *e = cag_container_entry_at(container, i);

            if (e->kind == CAG_CONTAINER_KIND_EXE && e->path &&
                _wcsicmp(e->path, child->path) == 0) {
                payload_index = i;
                break;
            }
        }
        if (payload_index == entry_count) {
            printf("error: the container does not carry %ls\n", child->path);
            return 1;
        }
    }

    /*
     * Run-as-virtual-exe (container flag bit 4): this process is only the
     * launcher. It hands the whole packed image to a suspended copy of itself
     * in a one-shot section and waits, so the payload gets a process of its own
     * without a VFS or a hook ever being built here -- the child builds both,
     * once, from the same container. The child re-enters run_packed() with
     * child_mode set, so everything below this block is the one code path both
     * modes share.
     */
    if (run_as_virtual && !child_mode) {
        wchar_t *launch_command = expand_container_command_line(container);
        cag_result launch_rc;

        printf("virtual : run-as-virtual-exe (header flag 0x%08lx)\n",
               (unsigned long)CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE);
        fflush(stdout);
        launch_rc = cag_proc_launch(file, file_size, container, launch_command, &code);
        free(launch_command);

        printf("\nstub result : %s (%d)\n", launch_rc == CAG_OK ? "CAG_OK" : "error",
               (int)launch_rc);
        printf("payload exit: %d\n", code);
        return launch_rc == CAG_OK ? code : 1;
    }

    if (debug_log) {
        if (cag_dbglog_open()) {
            printf("debug   : %ls\n", cag_dbglog_path());
            cag_dbglog_write(L"=== openapppacker debug log, pid %lu ===",
                             (unsigned long)GetCurrentProcessId());
            cag_dbglog_write(L"startup : exe %ls", cag_cmdline_exe_path());
            cag_dbglog_write(L"startup : started as: %ls", cag_cmdline_original());
            cag_dbglog_write(L"container: %llu entries, %llu registry value(s), flags 0x%08lx%s%s%s%s%s%s",
                             (unsigned long long)cag_container_entry_count(container),
                             (unsigned long long)cag_container_value_count(container),
                             (unsigned long)flags,
                             write_virtual ? L", virtualize-writes" : L"",
                             debug_log ? L", debug-log" : L"",
                             hide_virtual ? L", hide-virtual-files" : L"",
                             cache_uncompressed ? L", cache-uncompressed" : L"",
                             run_as_virtual ? L", run-as-virtual-exe" : L"",
                             share_env ? L", share-environment" : L"");
            if (child_mode)
                cag_dbglog_write(L"virtual : child process (mode %lu, depth %lu, launcher "
                                 L"supplied the image and the command line)",
                                 (unsigned long)child->mode, (unsigned long)child->depth);
        } else {
            printf("warning: the container asks for a debug log but %ls could not be created\n",
                   L"%TEMP%\\openapppacker-<pid>.log");
        }
    }

    vfs = cag_vfs_create();
    if (!vfs) {
        printf("error: cag_vfs_create failed\n");
        return 1;
    }
    if (!register_overlay_roots(vfs)) {
        printf("error: cannot register the C: overlay root\n");
        goto cleanup;
    }

    /* The container decides whether the payload's writes are redirected into
     * the store. Off unless the pack was built with --virtualize-writes, so an
     * older container keeps writing through to disk exactly as it always did. */
    if (write_virtual) {
        if (cag_vfs_enable_write_virtualization(vfs, TRUE) != CAG_OK) {
            printf("error: cannot enable write redirection\n");
            goto cleanup;
        }
        printf("writes  : virtualized (payload writes stay in the store)\n");
        fflush(stdout);
    }

    /* Store-only names must not be offered by a file dialog. The detours live
     * in the engine; the flag only decides whether an active dialog scope
     * filters the listing. */
    if (hide_virtual) {
        cag_vfs_set_file_dialog_filter(TRUE);
        printf("dialogs : store-only names hidden from standard file dialogs\n");
        fflush(stdout);
    }

    /*
     * The live writable layer. The two flags that decide
     * it are the ones that already mean "share this environment" (bit 5) and
     * "redirect writes" (bit 5's write half): together they say every redirected
     * write must be visible to every participant, so the bytes go into one named
     * section that all of them map. A child joins the section its spawner named
     * -- the id travels in the hand-off, exactly like the command line -- and a
     * root creates one. A failure is not fatal: the run degrades to the
     * per-process store (a spawn then still copies files in its snapshot),
     * never to writing the disk.
     */
    if (write_virtual && share_env) {
        uint64_t env_id = child_mode ? child->env_id : 0;
        BOOL joining = env_id != 0 && env_id != CAG_LIVE_ID_NONE;
        BOOL wanted = TRUE;
        cag_result live_rc = CAG_OK;
        wchar_t live_flag[8];
        DWORD live_flag_len;

        /* Test/operator seam: CAG_SHARE_LIVE=0 leaves the layer out, which is
         * exactly the stage-1 behaviour (a snapshot at spawn, writes stay in the
         * process that made them). The suite packs one container and runs it
         * both ways to show the difference. */
        live_flag[0] = L'\0';
        live_flag_len = GetEnvironmentVariableW(L"CAG_SHARE_LIVE", live_flag,
                                                (DWORD)(sizeof(live_flag) / sizeof(live_flag[0])));
        if (live_flag_len == 1 && live_flag[0] == L'0') {
            wanted = FALSE;
            printf("live    : disabled by CAG_SHARE_LIVE=0; writes stay process-local\n");
        } else if (env_id == CAG_LIVE_ID_NONE) {
            /* The spawner had no arena: inventing one here would put this
             * process's writes somewhere no other participant looks. */
            wanted = FALSE;
            cag_dbglog_write(L"live    : none (the spawner had none); staying process-local");
        }

        if (wanted && joining) {
            live_rc = cag_live_join(vfs, env_id);
            if (live_rc == CAG_OK) {
                printf("live    : joined the shared file arena (%016llx)\n",
                       (unsigned long long)env_id);
                cag_dbglog_write(L"live    : joined arena %016llx", (unsigned long long)env_id);
            }
        } else if (wanted) {
            env_id = cag_live_new_id();
            live_rc = cag_live_create(vfs, env_id, cag_live_default_size());
            if (live_rc == CAG_OK) {
                printf("live    : shared file arena %016llx (%llu MiB, memory only)\n",
                       (unsigned long long)env_id,
                       (unsigned long long)(cag_live_default_size() >> 20));
                cag_dbglog_write(L"live    : created arena %016llx", (unsigned long long)env_id);
            }
        }
        if (wanted && live_rc != CAG_OK) {
            printf("warning: the shared file arena is unavailable (%d); this run keeps its "
                   "writes to itself\n", (int)live_rc);
            cag_dbglog_write(L"live    : unavailable (%d); writes stay process-local", (int)live_rc);
        }
        fflush(stdout);
    }

    /* Inflate each compressed entry once per user, not once per run. A cache
     * that cannot be created or written degrades to the in-memory path. */
    /* Inflate each compressed entry once per user, not once per run. The
     * directory is the one the container carries (kind 9, chosen at pack time);
     * with no such entry it is %LOCALAPPDATA%\OpenAppPacker\cache. A directory
     * this build cannot use, and a cache that cannot be created or written,
     * degrade to the in-memory path -- never to a failed launch. */
    if (cache_uncompressed) {
        const wchar_t *cache_dir = cag_container_cache_directory(container, NULL);
        wchar_t cache_dir_used[CAG_CACHE_DIR_CHARS];

        if (cag_vfs_enable_uncompressed_cache(vfs, cache_dir, 0) == CAG_OK &&
            cag_vfs_cache_directory(vfs, cache_dir_used, CAG_CACHE_DIR_CHARS)) {
            printf("cache   : inflated entries cached under %ls\n", cache_dir_used);
            cag_dbglog_write(L"cache   : enabled under %ls", cache_dir_used);
        } else {
            printf("warning: the container asks for the uncompressed cache but no cache "
                   "directory is available; entries are inflated in memory\n");
            cag_dbglog_write(L"cache   : unavailable, using the in-memory path");
        }
        fflush(stdout);
    }

    for (i = 0; i < entry_count; i++) {
        const cag_container_entry *e = cag_container_entry_at(container, i);
        const void *data = cag_container_entry_data(container, e);
        BOOL compressed = cag_container_entry_is_compressed(e);
        cag_result add;

        /* The splash image belongs to the stub: it is never part of the
         * payload's virtual file system. */
        if (e->kind == CAG_CONTAINER_KIND_SPLASH)
            continue;
        /* The command line is not a file either: it is read once, below. */
        if (e->kind == CAG_CONTAINER_KIND_COMMAND_LINE)
            continue;
        /* The cache directory names a real directory on this machine; it is
         * consumed above, when the cache is enabled, and is never a virtual
         * file. */
        if (e->kind == CAG_CONTAINER_KIND_CACHE_DIR)
            continue;
        /* Virtual-delete entries are not files either: they are applied to the
         * store and the registry below, once the payload's own tree is in. */
        if (e->kind == CAG_CONTAINER_KIND_DELETE_FILE ||
            e->kind == CAG_CONTAINER_KIND_DELETE_KEY ||
            e->kind == CAG_CONTAINER_KIND_DELETE_VALUE)
            continue;
        /* A compressed entry goes in as its zlib stream: the store inflates
         * it once, on first use, and caches the plain bytes. The stream itself
         * is copied (it is bounded by the compressed-entry ceiling), because
         * inflation needs a stable blob and the node replaces it on use.
         *
         * An uncompressed entry is registered as a view over the packed image
         * instead: no malloc, no memcpy, and every read is served straight out
         * of the mapping. That is what removes the old "2x packed size" memory
         * profile and makes a 300 MiB entry cost 300 MiB of page cache the
         * kernel can evict, not 300 MiB of commit. */
        if (compressed)
            add = cag_vfs_add_file_sealed(vfs, e->path, data, (size_t)e->stored_size,
                                          (size_t)e->size, FILE_ATTRIBUTE_NORMAL);
        else
            add = cag_vfs_add_file_view(vfs, e->path, data, (size_t)e->size,
                                        FILE_ATTRIBUTE_NORMAL);
        if (add != CAG_OK) {
            printf("error: cannot add %ls to the virtual store (%d)\n", e->path, (int)add);
            goto cleanup;
        }
        printf("  %-4s %ls (%llu bytes%s)\n", entry_kind_name(e->kind), e->path,
               (unsigned long long)e->size, compressed ? ", compressed" : "");
        cag_dbglog_write(L"entry   : %hs %ls (%llu bytes%ls)", entry_kind_name(e->kind),
                         e->path, (unsigned long long)e->size,
                         compressed ? L", compressed" : L"");
        if (compressed) {
            const void *probe = NULL;
            size_t probe_size = 0;

            compressed_entries++;
            compressed_raw += e->size;
            compressed_stored += e->stored_size;
            /* Touching the file here is both the corruption check and the one
             * inflation it will ever pay for: a damaged stream has to be a
             * clear error from the stub, not a puzzling failure inside the
             * payload. */
            if (!cag_vfs_lookup_file(vfs, e->path, &probe, &probe_size) ||
                probe_size != (size_t)e->size) {
                printf("error: %ls: the compressed payload is corrupt\n", e->path);
                goto cleanup;
            }
            data = probe;
        }
        if (i == payload_index) {
            payload = e;
            payload_data = data;
        }
    }
    if (compressed_entries)
        printf("store   : %llu compressed file(s) of %llu (%llu -> %llu bytes stored)\n",
               (unsigned long long)compressed_entries, (unsigned long long)entry_count,
               (unsigned long long)compressed_raw, (unsigned long long)compressed_stored);

    /*
     * The command line the payload must report.
     *
     * In a virtual-process child the launcher already expanded the kind 8 text
     * with the launcher's <OriginalCmdLine>/<ExePath>/<TempDir> values, so the
     * child uses that text verbatim and never re-expands it. Everywhere else
     * expansion happens here, at launch time, which is the only moment those
     * tokens describe this run rather than the machine that built the pack.
     */
    if (child_mode) {
        if (child_command && child_command[0]) {
            command_expanded = _wcsdup(child_command);
            if (!command_expanded) {
                printf("error: out of memory for the inherited command line\n");
                goto cleanup;
            }
            printf("cmdline : %ls (inherited)\n", command_expanded);
            cag_dbglog_write(L"cmdline : inherited <%ls>", command_expanded);
        } else {
            cag_dbglog_write(L"cmdline : none inherited (payload keeps the packed "
                             L"exe's arguments)");
        }
        fflush(stdout);
    } else {
        command_expanded = expand_container_command_line(container);
    }

    memset(&splash_opts, 0, sizeof(splash_opts));
    have_splash = cag_container_splash_at(container, &splash);
    /* A spawn child is a second process of the same run: the splash belongs to
     * the first one and must not appear again. A bit 4 child never had one
     * (the launcher returns before this point), so it still shows its own. */
    if (spawn_mode)
        have_splash = FALSE;
    if (have_splash) {
        splash_opts.image = splash.image;
        splash_opts.image_size = splash.image_size;
        splash_opts.timeout_ms = splash.timeout_ms;
        splash_opts.hide_on_window =
            (splash.flags & CAG_CONTAINER_SPLASH_HIDE_ON_WINDOW) != 0;
        printf("  splash %ls (%llu bytes, %lu ms%s)\n", splash.label,
               (unsigned long long)splash.image_size, (unsigned long)splash.timeout_ms,
               splash_opts.hide_on_window ? ", hide-on-window" : "");
    }
    if (!payload || !payload_data || payload->size == 0) {
        printf("error: container has no runnable payload\n");
        goto cleanup;
    }

    if (value_count || delete_reg_count || write_virtual || snapshot_has_registry) {
        reg = cag_reg_create();
        if (!reg) {
            printf("error: cag_reg_create failed\n");
            goto cleanup;
        }
        /* Registry write redirection rides the same flag as the file-system
         * one: the pack asked for "virtualize all changes of file system and
         * registry", so a payload's writes, creates and deletes stay in the
         * store and the real hive is left exactly as it was. */
        if (write_virtual) {
            if (cag_reg_enable_write_virtualization(reg, TRUE) != CAG_OK) {
                printf("error: cannot enable registry write redirection\n");
                goto cleanup;
            }
            printf("regwrites: virtualized (payload writes stay in the store)\n");
            fflush(stdout);
        }
        for (i = 0; i < value_count; i++) {
            const cag_container_value *v = cag_container_value_at(container, i);

            if (cag_reg_add_value(reg, v->key, v->name, v->type, v->data, v->size, 0) !=
                CAG_OK) {
                printf("error: cannot seed registry value on %ls\n", v->key);
                goto cleanup;
            }
        }
        if (value_count)
            printf("registry: %llu value(s) seeded in the virtual store\n",
                   (unsigned long long)value_count);
        /* Hidden registry entries, applied after the seeds so an entry can
         * hide a value the same container carries. */
        for (i = 0; i < entry_count; i++) {
            const cag_container_entry *e = cag_container_entry_at(container, i);

            if (e->kind == CAG_CONTAINER_KIND_DELETE_KEY) {
                if (cag_reg_add_deleted_key(reg, e->path) != CAG_OK) {
                    printf("warning: cannot hide registry key %ls\n", e->path);
                } else {
                    printf("  vdel key   %ls\n", e->path);
                    cag_dbglog_write(L"hidden  : key %ls -> deleted (opens fail, absent from enumeration)",
                                     e->path);
                }
            } else if (e->kind == CAG_CONTAINER_KIND_DELETE_VALUE) {
                wchar_t *name = delete_extra_dup(container, e);

                if (cag_reg_add_deleted_value(reg, e->path, name) != CAG_OK) {
                    printf("warning: cannot hide registry value %ls[%ls]\n", e->path,
                           name ? name : L"(default)");
                } else {
                    printf("  vdel value %ls [%ls]\n", e->path,
                           (name && name[0]) ? name : L"(default)");
                    cag_dbglog_write(L"hidden  : value %ls [%ls] -> deleted",
                                     e->path, (name && name[0]) ? name : L"(default)");
                }
                free(name);
            }
        }
    }

    /* Hidden files and directories. Applied to the store after every embedded
     * entry is in, so the embedded-wins precedence does not depend on the
     * order the container happens to store its entries in. */
    for (i = 0; i < entry_count && delete_file_count; i++) {
        const cag_container_entry *e = cag_container_entry_at(container, i);
        wchar_t *real_path;
        cag_result hide;

        if (e->kind != CAG_CONTAINER_KIND_DELETE_FILE)
            continue;
        real_path = delete_extra_dup(container, e);
        hide = cag_vfs_add_deleted_path(vfs, e->path, real_path);
        if (hide != CAG_OK) {
            printf("warning: cannot hide %ls%ls%ls (not inside a virtual root)\n", e->path,
                   real_path ? L" = " : L"", real_path ? real_path : L"");
        } else {
            printf("  vdel file  %ls%ls%ls\n", e->path, real_path ? L" = " : L"",
                   real_path ? real_path : L"");
            cag_dbglog_write(L"hidden  : file %ls%ls%ls -> deleted", e->path,
                             real_path ? L" = " : L"", real_path ? real_path : L"");
        }
        free(real_path);
    }
    if (delete_file_count || delete_reg_count)
        printf("vdelete: %llu path(s) and %llu registry entr%s hidden\n",
               (unsigned long long)delete_file_count,
               (unsigned long long)delete_reg_count,
               delete_reg_count == 1 ? "y" : "ies");
    fflush(stdout);

    /*
     * Stage 1b: the store snapshot the spawner took when it created this
     * process. It is replayed after the container's entries and seed (so it
     * wins over both: it already contains everything the container had) and
     * before the payload is mapped. A snapshot that cannot be replayed is a
     * degraded child, never a failed launch: the container view is complete on
     * its own.
     */
    if (child && child->snapshot && child->snapshot_size) {
        cag_result snap = cag_store_snapshot_restore(vfs, reg, child->snapshot,
                                                     child->snapshot_size);

        if (snap == CAG_OK) {
            printf("store   : spawn snapshot replayed (%llu bytes)\n",
                   (unsigned long long)child->snapshot_size);
            cag_dbglog_write(L"store   : spawn snapshot replayed (%llu bytes)",
                             (unsigned long long)child->snapshot_size);
        } else {
            printf("warning: the spawn snapshot could not be replayed (%d); the child "
                   "keeps the container view\n", (int)snap);
            cag_dbglog_write(L"store   : spawn snapshot REJECTED (%d); container view kept",
                             (int)snap);
        }
        fflush(stdout);
    }

    if (cag_stub_image_is_managed(payload_data, (size_t)payload->size)) {
        static const wchar_t *candidates[2] = { CAG_STUB_DEFAULT_BOOTSTRAP,
                                                L"C:\\clr_bootstrap.dll" };
        const void *bootstrap = NULL;
        size_t bootstrap_size = 0;
        size_t c;

        for (c = 0; c < 2 && !bootstrap; c++) {
            if (cag_vfs_lookup_file(vfs, candidates[c], &bootstrap, &bootstrap_size) &&
                bootstrap_size)
                bootstrap_path = candidates[c];
            else
                bootstrap = NULL;
        }
        if (!bootstrap) {
            printf("error: managed payload but the container has no embedded %ls "
                   "(pack it with --dll %ls=<path>)\n",
                   CAG_STUB_DEFAULT_BOOTSTRAP, CAG_STUB_DEFAULT_BOOTSTRAP);
            goto cleanup;
        }
        printf("bootstrap: %ls (%llu bytes, embedded)\n", bootstrap_path,
               (unsigned long long)bootstrap_size);
    }

    printf("payload : %ls (%s)\n", payload->path,
           cag_stub_image_is_managed(payload_data, (size_t)payload->size) ? "managed"
                                                                          : "native");
    fflush(stdout);

    memset(&opts, 0, sizeof(opts));
    opts.vfs = vfs;
    opts.exe_image = payload_data;
    opts.exe_size = (size_t)payload->size;
    opts.exe_virtual_path = payload->path;
    opts.bootstrap_virtual_path = bootstrap_path;
    opts.reg = reg;
    opts.splash = have_splash ? &splash_opts : NULL;
    opts.command_line = command_expanded;
    /* Only a virtual-process child makes the payload the process's main
     * module; every other caller leaves the Ldr list exactly as the loader
     * built it. */
    opts.adopt_main_module = child_mode;
    /*
     * Container bit 5: this process attaches its own children too, so the
     * snapshot chain is transitive. `child->depth` is the generation the
     * spawner was handed; a bit 4 or ordinary run is generation 0.
     */
    opts.share_env = share_env;
    opts.host_image = file;
    opts.host_image_size = file_size;
    opts.host_container = container;
    opts.spawn_depth = child ? child->depth : 0;
    opts.exit_code = &code;

    rc = cag_stub_run(&opts);

    fflush(stdout);
    printf("\nstub result : %s (%d)\n", rc == CAG_OK ? "CAG_OK" : "error", (int)rc);
    printf("payload exit: %d\n", code);
    if (rc == CAG_OK)
        status = code;

cleanup:
    if (debug_log)
        cag_dbglog_write(L"stub    : teardown complete");
    if (reg)
        cag_reg_destroy(reg);
    if (vfs)
        cag_vfs_destroy(vfs);
    free(command_expanded);
    cag_dbglog_close();
    return status;
}

int main(int argc, char **argv)
{
    wchar_t self_path[32768];
    mapped_file self_image;
    wchar_t *exe_arg = NULL;
    cli_file dlls[CAG_CLI_MAX_FILES];
    size_t dll_count = 0;
    cli_file files[CAG_CLI_MAX_FILES];
    size_t file_count = 0;
    BOOL reg_demo = FALSE;
    unsigned char *image = NULL;
    size_t image_size = 0;
    wchar_t exe_vpath[CAG_CLI_PATH];
    const wchar_t *bootstrap_path = NULL;
    cag_vfs *vfs = NULL;
    cag_reg *reg = NULL;
    cag_stub_opts opts;
    cag_result rc;
    int code = -1;
    int exit_status = 1;
    size_t i;

    /*
     * Record the command line and the executable path before any hook exists:
     * once the loader's detours are in, both answer with the payload's virtual
     * identity, and the override tokens must describe the real process.
     */
    cag_cmdline_capture();

    /*
     * Virtual-process child: the packed exe that started us asked for "run as
     * virtual exe" (container flag bit 4), so it passed the whole packed image
     * and its already-expanded command line in a one-shot section. This runs
     * before this process reads its own file, and it is the only difference
     * between the child and an ordinary packed launch -- from run_packed()
     * onwards both are the same code.
     */
    {
        cag_child_boot boot;
        cag_result boot_rc = cag_proc_child_boot(&boot);

        if (boot_rc == CAG_OK) {
            int packed_status = run_packed(boot.image, boot.image_size, boot.container, &boot);

            cag_proc_child_boot_free(&boot);
            return packed_status;
        }
        if (boot_rc != CAG_ERR_NOT_FOUND) {
            printf("error: virtual mode: cannot adopt the inherited launch (error %d)\n",
                   (int)boot_rc);
            return 1;
        }
    }

    /*
     * Packed mode: when this executable carries a container it is the whole
     * program. This runs before command line parsing and before any hook is
     * installed.
     *
     * The image is MAPPED, not read. One contiguous view is what the container
     * reader already expects (base + offset), and every entry the payload asks
     * for is then served from the view. The mapping and the file handle stay
     * alive until run_packed() has returned and the VFS (which may hold views
     * into the mapping) has been destroyed; only then is it unmapped.
     */
    mapped_file_init(&self_image);
    if (GetModuleFileNameW(NULL, self_path,
                           (DWORD)(sizeof(self_path) / sizeof(self_path[0]))) > 0) {
        HANDLE self_handle = INVALID_HANDLE_VALUE;
        size_t self_size = 0;

        if (open_and_size(self_path, &self_handle, &self_size)) {
            if (!cag_container_image_size_supported((uint64_t)self_size)) {
                /*
                 * Too large to map as one view on this architecture. Distinguish
                 * a real pack from an unrelated oversized executable by reading
                 * only its 12-byte tail; the reader itself could not be called
                 * without the mapping this build refuses.
                 */
                if (file_carries_container_tail(self_handle, self_size)) {
                    printf("error: this %s stub maps a packed image as a single view and "
                           "cannot run an image larger than %llu bytes (this one is %llu "
                           "bytes)%s\n",
                           sizeof(void *) == 4 ? "32-bit" : "64-bit",
                           (unsigned long long)CAG_CONTAINER_MAX_IMAGE_SIZE,
                           (unsigned long long)self_size,
                           sizeof(void *) == 4
                               ? "; the 32-bit user address space cannot hold a larger "
                                 "view -- pack with the x64 stub"
                               : "; reduce the payload");
                    CloseHandle(self_handle);
                    return 1;
                }
                CloseHandle(self_handle); /* not a pack: the CLI path decides */
            } else if (map_open_file(self_handle, self_size, &self_image)) {
                cag_container *container = NULL;
                cag_result scan = cag_container_scan(self_image.base, self_image.size,
                                                     &container);

                if (scan == CAG_OK) {
                    int packed_status = run_packed(self_image.base, self_image.size,
                                                   container, NULL);

                    cag_container_close(container);
                    mapped_file_close(&self_image);
                    return packed_status;
                }
                if (scan == CAG_ERR_IO) {
                    printf("error: the embedded container is truncated or corrupt\n");
                    mapped_file_close(&self_image);
                    return 1;
                }
                mapped_file_close(&self_image);
            } else {
                mapped_file_close(&self_image); /* map_open_file kept the handle */
            }
        }
    }

    for (i = 1; i < (size_t)argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            usage();
            return 0;
        } else if (!strcmp(argv[i], "--exe") && i + 1 < (size_t)argc) {
            exe_arg = cag_utf8_to_wide_dup(argv[++i]);
        } else if (!strcmp(argv[i], "--dll") && i + 1 < (size_t)argc) {
            char *spec = argv[++i];
            char *eq = strchr(spec, '=');

            if (dll_count >= CAG_CLI_MAX_FILES) {
                printf("error: too many --dll arguments\n");
                return 1;
            }
            if (eq) {
                *eq = '\0';
                if (MultiByteToWideChar(CP_UTF8, 0, spec, -1, dlls[dll_count].vpath,
                                        CAG_CLI_PATH) <= 0 ||
                    MultiByteToWideChar(CP_UTF8, 0, eq + 1, -1, dlls[dll_count].source,
                                        CAG_CLI_PATH) <= 0) {
                    printf("error: bad --dll argument\n");
                    return 1;
                }
            } else {
                dlls[dll_count].vpath[0] = L'\0';
                if (MultiByteToWideChar(CP_UTF8, 0, spec, -1, dlls[dll_count].source,
                                        CAG_CLI_PATH) <= 0) {
                    printf("error: bad --dll argument\n");
                    return 1;
                }
            }
            dll_count++;
        } else if (!strcmp(argv[i], "--file") && i + 1 < (size_t)argc) {
            char *spec = argv[++i];
            char *eq = strchr(spec, '=');

            if (!eq || file_count >= CAG_CLI_MAX_FILES) {
                printf("error: --file expects <vpath>=<path>\n");
                return 1;
            }
            *eq = '\0';
            if (MultiByteToWideChar(CP_UTF8, 0, spec, -1, files[file_count].vpath,
                                    CAG_CLI_PATH) <= 0 ||
                MultiByteToWideChar(CP_UTF8, 0, eq + 1, -1, files[file_count].source,
                                    CAG_CLI_PATH) <= 0) {
                printf("error: bad --file argument\n");
                return 1;
            }
            file_count++;
        } else if (!strcmp(argv[i], "--reg-demo")) {
            reg_demo = TRUE;
        } else {
            printf("error: unknown argument '%s'\n\n", argv[i]);
            usage();
            return 1;
        }
    }

    if (!exe_arg) {
        printf("error: no embedded container and no --exe payload\n\n");
        usage();
        return 1;
    }

    image = read_whole_file(exe_arg, &image_size);
    if (!image)
        return 1;
    if (!build_virtual_path(exe_vpath, CAG_CLI_PATH, exe_arg)) {
        printf("error: cannot build a virtual path for the payload\n");
        return 1;
    }

    printf("CAgent stub\n");
    printf("payload: %ls (%s)\n", exe_vpath,
           cag_stub_image_is_managed(image, image_size) ? "managed" : "native");
    fflush(stdout);

    vfs = cag_vfs_create();
    if (!vfs) {
        printf("error: cag_vfs_create failed\n");
        return 1;
    }
    if (!register_overlay_roots(vfs)) {
        printf("error: cannot register the C: overlay root\n");
        goto cleanup;
    }

    if (!add_file(vfs, exe_vpath, exe_arg))
        goto cleanup;

    for (i = 0; i < dll_count; i++) {
        if (!dlls[i].vpath[0] &&
            !build_virtual_path(dlls[i].vpath, CAG_CLI_PATH, dlls[i].source))
            goto cleanup;
        if (!add_file(vfs, dlls[i].vpath, dlls[i].source))
            goto cleanup;
    }
    for (i = 0; i < file_count; i++) {
        if (!add_file(vfs, files[i].vpath, files[i].source))
            goto cleanup;
    }

    if (cag_stub_image_is_managed(image, image_size)) {
        wchar_t self[MAX_PATH];
        wchar_t *slash;
        wchar_t bootstrap[MAX_PATH];
        BOOL present = FALSE;

        for (i = 0; i < file_count; i++) {
            if (_wcsicmp(files[i].vpath, CAG_STUB_DEFAULT_BOOTSTRAP) == 0)
                present = TRUE;
            else if (_wcsicmp(files[i].vpath, L"C:\\clr_bootstrap.dll") == 0) {
                present = TRUE;
                bootstrap_path = L"C:\\clr_bootstrap.dll";
            }
        }
        for (i = 0; i < dll_count; i++) {
            if (_wcsicmp(dlls[i].vpath, CAG_STUB_DEFAULT_BOOTSTRAP) == 0)
                present = TRUE;
            else if (_wcsicmp(dlls[i].vpath, L"C:\\clr_bootstrap.dll") == 0) {
                present = TRUE;
                bootstrap_path = L"C:\\clr_bootstrap.dll";
            }
        }
        if (!present) {
            if (GetModuleFileNameW(NULL, self, MAX_PATH) == 0)
                goto cleanup;
            slash = wcsrchr(self, L'\\');
            if (!slash)
                goto cleanup;
            slash[1] = L'\0';
            if (swprintf_s(bootstrap, MAX_PATH, L"%sclr_bootstrap.dll", self) <= 0)
                goto cleanup;
            if (!add_file(vfs, CAG_STUB_DEFAULT_BOOTSTRAP, bootstrap))
                goto cleanup;
        }
    }

    if (reg_demo) {
        static const wchar_t text[] = L"hello-registry";

        reg = cag_reg_create();
        if (!reg ||
            cag_reg_add_value(reg, L"HKLM\\Software\\CAgentDemo", L"Greeting", REG_SZ, text,
                              (DWORD)sizeof(text), 0) != CAG_OK) {
            printf("error: cannot build the demo registry store\n");
            goto cleanup;
        }
        printf("registry: HKLM\\Software\\CAgentDemo Greeting=REG_SZ \"hello-registry\"\n");
        fflush(stdout);
    }

    memset(&opts, 0, sizeof(opts));
    opts.vfs = vfs;
    opts.exe_image = image;
    opts.exe_size = image_size;
    opts.exe_virtual_path = exe_vpath;
    opts.bootstrap_virtual_path = bootstrap_path;
    opts.reg = reg;
    opts.exit_code = &code;

    rc = cag_stub_run(&opts);

    fflush(stdout);
    printf("\nstub result : %s (%d)\n", rc == CAG_OK ? "CAG_OK" : "error", (int)rc);
    printf("payload exit: %d\n", code);
    if (rc == CAG_OK && code == 0) {
        printf("PASS\n");
        exit_status = 0;
    } else {
        printf("FAIL\n");
    }

cleanup:
    if (reg)
        cag_reg_destroy(reg);
    if (vfs)
        cag_vfs_destroy(vfs);
    free(image);
    free(exe_arg);
    return exit_status;
}
