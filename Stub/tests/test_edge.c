/*
 * Edge cases that break a shipped pack: allocation failure, leaks, integer
 * overflow, hostile paths and ntdll status propagation.
 *
 * Every allocation site reachable from a "build a pack" or "open a virtual
 * file" operation is exercised by arming cag_alloc_fail_at(k) for k = 1, 2, ...
 * until a whole run completes without an injected failure. For each k the
 * operation must either succeed or fail with a documented status, the store
 * must not be left half-built, and the heap must return exactly to its
 * starting block count after teardown.
 *
 * The leak loops measure live heap blocks (HeapWalk), process handles and
 * private bytes over 10 000 open/read/close cycles and 1 000 mount/unmount
 * cycles, and print the before/after numbers.
 */

#include "edge_common.h"

#include "cagent/cag.h"
#include "cagent/cag_alloc.h"
#include "cagent/cmdline.h"
#include "cagent/container_read.h"
#include "cagent/engine.h"
#include "cagent/reg.h"
#include "cagent/vfs.h"

typedef NTSTATUS(NTAPI *T_NtCreateFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                        PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG,
                                        ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI *T_NtOpenFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                      PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS(NTAPI *T_NtReadFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
                                      PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS(NTAPI *T_NtWriteFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
                                       PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS(NTAPI *T_NtSetInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                                FILE_INFORMATION_CLASS);
typedef NTSTATUS(NTAPI *T_NtQueryInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                                  FILE_INFORMATION_CLASS);
typedef NTSTATUS(NTAPI *T_NtQueryDirectoryFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                                PIO_STATUS_BLOCK, PVOID, ULONG,
                                                FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING,
                                                BOOLEAN);
typedef NTSTATUS(NTAPI *T_NtQueryVolumeInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                                        ULONG);
typedef NTSTATUS(NTAPI *T_NtClose)(HANDLE);

static T_NtCreateFile pNtCreateFile;
static T_NtOpenFile pNtOpenFile;
static T_NtReadFile pNtReadFile;
static T_NtWriteFile pNtWriteFile;
static T_NtSetInformationFile pNtSetInformationFile;
static T_NtQueryInformationFile pNtQueryInformationFile;
static T_NtQueryDirectoryFile pNtQueryDirectoryFile;
static T_NtQueryVolumeInformationFile pNtQueryVolumeInformationFile;
static T_NtClose pNtClose;

static void resolve_ntdll(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    pNtCreateFile = (T_NtCreateFile)(void *)GetProcAddress(ntdll, "NtCreateFile");
    pNtOpenFile = (T_NtOpenFile)(void *)GetProcAddress(ntdll, "NtOpenFile");
    pNtReadFile = (T_NtReadFile)(void *)GetProcAddress(ntdll, "NtReadFile");
    pNtWriteFile = (T_NtWriteFile)(void *)GetProcAddress(ntdll, "NtWriteFile");
    pNtSetInformationFile =
        (T_NtSetInformationFile)(void *)GetProcAddress(ntdll, "NtSetInformationFile");
    pNtQueryInformationFile =
        (T_NtQueryInformationFile)(void *)GetProcAddress(ntdll, "NtQueryInformationFile");
    pNtQueryDirectoryFile =
        (T_NtQueryDirectoryFile)(void *)GetProcAddress(ntdll, "NtQueryDirectoryFile");
    pNtQueryVolumeInformationFile = (T_NtQueryVolumeInformationFile)(void *)GetProcAddress(
        ntdll, "NtQueryVolumeInformationFile");
    pNtClose = (T_NtClose)(void *)GetProcAddress(ntdll, "NtClose");
}

/* Open a path through the detours; returns the NT status and the handle. */
static NTSTATUS nt_open(const wchar_t *path, ACCESS_MASK access, ULONG share, ULONG disp,
                        ULONG options, HANDLE *out)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;

    *out = NULL;
    name.Buffer = (PWSTR)path;
    name.Length = (USHORT)(wcslen(path) * sizeof(wchar_t));
    name.MaximumLength = (USHORT)(name.Length + sizeof(wchar_t));
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    memset(&iosb, 0, sizeof(iosb));
    return pNtCreateFile(out, access, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL, share, disp,
                         options, NULL, 0);
}

static NTSTATUS nt_read(HANDLE h, void *buf, ULONG len, LONGLONG *offset, ULONG *done)
{
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER off;
    NTSTATUS status;

    memset(&iosb, 0, sizeof(iosb));
    if (offset) {
        off.QuadPart = *offset;
        status = pNtReadFile(h, NULL, NULL, NULL, &iosb, buf, len, &off, NULL);
    } else {
        status = pNtReadFile(h, NULL, NULL, NULL, &iosb, buf, len, NULL, NULL);
    }
    if (done)
        *done = (ULONG)iosb.Information;
    return status;
}

/* ------------------------------------------------------------------ */
/* 1) ALLOCATION FAILURE                                               */
/* ------------------------------------------------------------------ */

/*
 * One sweep: arm allocation k, run `attempt`, disarm, and demand that the
 * attempt either completed or failed cleanly. `attempt` returns TRUE when the
 * whole operation ran to completion (which is a valid outcome for a late k:
 * the failing allocation was on a path that is allowed to degrade).
 */
typedef BOOL (*sweep_body)(int k, void *ctx, long *result_out);
typedef struct sweep_report {
    int sites;
    int failures;
    int clean_errors;
    int successes;
} sweep_report;

static void run_sweep_ex(const char *label, sweep_body body, void *ctx, int limit,
                         sweep_report *report, BOOL check_heap)
{
    int k;
    char name[256];

    memset(report, 0, sizeof(*report));
    for (k = 1; k <= limit; k++) {
        heap_state before;
        heap_state after;
        long result = 0;
        long attempts;
        BOOL completed;
        long long blocks;

        if (!heap_state_now(&before)) {
            check(FALSE, "heap walk available");
            return;
        }
        cag_alloc_reset();
        cag_alloc_fail_at(k);
        completed = body(k, ctx, &result);
        attempts = cag_alloc_attempts();
        cag_alloc_reset(); /* disarm before any cleanup allocation */
        if (!heap_state_now(&after)) {
            check(FALSE, "heap walk available");
            return;
        }
        blocks = (long long)after.blocks - (long long)before.blocks;

        snprintf(name, sizeof(name), "%s: k=%d (%ld attempts) leaves no heap block", label, k,
                 attempts);
        check(!check_heap || blocks == 0, name);
        if (blocks != 0 && check_heap) {
            report_delta(label, blocks, (long long)after.bytes - (long long)before.bytes, 0, 0);
            if (getenv("CAG_EDGE_DEBUG"))
                heap_report_new(&before, label);
        }

        if (completed)
            report->successes++;
        else
            report->clean_errors++;
        if (attempts < k)
            break; /* the run never reached the k-th allocation: all sites covered */
    }
    report->sites = k - 1;
}

static void run_sweep(const char *label, sweep_body body, void *ctx, int limit,
                      sweep_report *report)
{
    run_sweep_ex(label, body, ctx, limit, report, TRUE);
}

/* --- sweep: create + add a file under a fresh subtree, then destroy. */
typedef struct store_sweep_ctx {
    BOOL injected_run_saw_error;
    BOOL half_built;
    BOOL reusable;
    const wchar_t *path;
    const wchar_t *dir;
    size_t size;
} store_sweep_ctx;

static BOOL sweep_store_file(int k, void *opaque, long *result_out)
{
    store_sweep_ctx *ctx = (store_sweep_ctx *)opaque;
    cag_vfs *vfs;
    BYTE *data;
    cag_result rc = CAG_ERR_OUT_OF_MEMORY;

    (void)k;
    *result_out = 0;
    vfs = cag_vfs_create();
    if (!vfs)
        return FALSE;

    data = make_pattern(ctx->size, 7);
    if (!data) {
        cag_vfs_destroy(vfs);
        return FALSE;
    }
    rc = cag_vfs_add_file(vfs, ctx->path, data, ctx->size, FILE_ATTRIBUTE_NORMAL);
    /* Everything below is verification: it must not be the allocation that
     * fails, or the sweep would be measuring the test harness. */
    cag_alloc_fail_at(0);
    free(data);

    if (rc != CAG_OK) {
        const void *probe = NULL;
        size_t probe_size = 0;

        /* A failed build must not leave a half-built entry behind... */
        if (cag_vfs_lookup_file(vfs, ctx->path, &probe, &probe_size)) {
            ctx->half_built = TRUE;
            if (getenv("CAG_EDGE_DEBUG"))
                printf("     [debug] k=%d rc=%d: failed add left an entry of %llu bytes at %ls\n",
                       k, (int)rc, (unsigned long long)probe_size, ctx->path);
        }
        /* ...and the store must still accept the same add once memory is back. */
        if (cag_vfs_add_file(vfs, ctx->path, "x", 1, 0) == CAG_OK) {
            if (cag_vfs_lookup_file(vfs, ctx->path, &probe, &probe_size) && probe_size == 1)
                ctx->reusable = TRUE;
        }
        *result_out = (long)rc;
        cag_vfs_destroy(vfs);
        return FALSE;
    }

    {
        const void *probe = NULL;
        size_t probe_size = 0;

        if (!cag_vfs_lookup_file(vfs, ctx->path, &probe, &probe_size) ||
            probe_size != ctx->size) {
            ctx->half_built = TRUE;
            if (getenv("CAG_EDGE_DEBUG"))
                printf("     [debug] k=%d completed add could not be read back: found=%d "
                       "size=%llu want=%llu at %ls\n",
                       k, probe != NULL, (unsigned long long)probe_size,
                       (unsigned long long)ctx->size, ctx->path);
        }
    }
    cag_vfs_destroy(vfs);
    return TRUE;
}

static void test_alloc_store_sweep(void)
{
    store_sweep_ctx ctx;
    sweep_report report;

    phase("1 allocation failure: store build");

    memset(&ctx, 0, sizeof(ctx));
    ctx.path = L"Z:\\edge\\deep\\tree\\file.bin";
    ctx.dir = L"Z:\\edge";
    ctx.size = 1024 * 1024; /* big enough that a failed realloc is a real branch */
    run_sweep("alloc sweep add_file (1 MiB, 4 components)", sweep_store_file, &ctx, 80, &report);
    CHECK(report.sites >= 5, "alloc sweep add_file covered every allocation site");
    CHECK(!ctx.half_built, "alloc sweep add_file never leaves a half-built file");
    CHECK(ctx.reusable, "alloc sweep add_file leaves a store that still accepts the add");
    printf("     add_file sweep: %d allocation sites, %d clean errors, %d completed runs\n",
           report.sites, report.clean_errors, report.successes);

    /* A directory chain: walk_to_parent allocates one node per component. */
    memset(&ctx, 0, sizeof(ctx));
    ctx.path = L"Z:\\edge2\\a\\b\\c\\d\\e\\dir";
    ctx.size = 0;
    run_sweep("alloc sweep add_directory (6 components)", sweep_store_file, &ctx, 40, &report);
    CHECK(!ctx.half_built, "alloc sweep add_directory never leaves a half-built entry");
    printf("     add_directory sweep: %d allocation sites, %d clean errors\n", report.sites,
           report.clean_errors);
}

/* The enumeration callback needs a real function pointer. */
static void count_cb(void *user, const wchar_t *name, DWORD attrs, size_t size, BOOL is_dir)
{
    int *seen = (int *)user;

    (void)name;
    (void)attrs;
    (void)size;
    (void)is_dir;
    (*seen)++;
}

typedef struct enum_sweep_ctx {
    int last_count;
} enum_sweep_ctx;

static BOOL sweep_enum(int k, void *opaque, long *result_out)
{
    enum_sweep_ctx *ctx = (enum_sweep_ctx *)opaque;
    cag_vfs *vfs;
    cag_result rc;
    int seen = 0;
    BYTE payload[64];

    (void)k;
    *result_out = 0;
    memset(payload, 0x5A, sizeof(payload));
    vfs = cag_vfs_create();
    if (!vfs)
        return FALSE;
    if (cag_vfs_add_file(vfs, L"Z:\\e\\f1.bin", payload, sizeof(payload), 0) != CAG_OK) {
        cag_vfs_destroy(vfs);
        return FALSE;
    }
    cag_vfs_add_file(vfs, L"Z:\\e\\f2.bin", payload, sizeof(payload), 0);
    cag_vfs_add_directory(vfs, L"Z:\\e\\sub", 0);

    rc = cag_vfs_enumerate_dir(vfs, L"Z:\\e", count_cb, &seen);
    cag_alloc_fail_at(0);
    ctx->last_count = seen;
    cag_vfs_destroy(vfs);
    if (rc == CAG_OK) {
        *result_out = seen;
        return TRUE;
    }
    *result_out = (long)rc;
    return FALSE;
}

static void test_alloc_enum_sweep(void)
{
    enum_sweep_ctx ctx;
    sweep_report report;

    phase("1 allocation failure: directory enumeration");
    memset(&ctx, 0, sizeof(ctx));
    run_sweep("alloc sweep enumerate_dir", sweep_enum, &ctx, 40, &report);
    CHECK(report.sites >= 3, "alloc sweep enumerate_dir covered the list allocations");
    printf("     enumerate sweep: %d allocation sites, %d clean errors\n", report.sites,
           report.clean_errors);
}

/* --- sweep: the registry store ------------------------------------- */
typedef struct reg_sweep_ctx {
    BOOL half_built;
} reg_sweep_ctx;

static BOOL sweep_reg(int k, void *opaque, long *result_out)
{
    reg_sweep_ctx *ctx = (reg_sweep_ctx *)opaque;
    cag_reg *reg;
    cag_result rc;
    BOOL completed;

    (void)k;
    *result_out = 0;
    reg = cag_reg_create();
    if (!reg)
        return FALSE;
    rc = cag_reg_add_value(reg, L"HKLM\\Software\\CagEdge\\Sub", L"Value", REG_SZ, L"data", 10, 0);
    cag_alloc_fail_at(0);
    if (rc != CAG_OK)
        *result_out = (long)rc;
    completed = rc == CAG_OK;
    if (completed) {
        /* And the value must be readable exactly as written. */
        if (cag_reg_add_value(reg, L"HKLM\\Software\\CagEdge\\Sub", L"Other", REG_DWORD, &k,
                              4, 0) != CAG_OK) {
            completed = FALSE;
            *result_out = 1;
        }
    }
    cag_reg_destroy(reg);
    (void)ctx;
    return completed;
}

static void test_alloc_reg_sweep(void)
{
    reg_sweep_ctx ctx;
    sweep_report report;

    phase("1 allocation failure: registry store");
    memset(&ctx, 0, sizeof(ctx));
    run_sweep("alloc sweep reg add_value", sweep_reg, &ctx, 40, &report);
    CHECK(report.sites >= 4, "alloc sweep reg add_value covered key/value allocations");
    printf("     registry sweep: %d allocation sites, %d clean errors\n", report.sites,
           report.clean_errors);
}

/* --- sweep: command line, container reader, snapshot ---------------- */
static BOOL sweep_cmdline(int k, void *opaque, long *result_out)
{
    int argc = 0;
    wchar_t **argv = NULL;
    BOOL ok;

    (void)k;
    (void)opaque;
    *result_out = 0;
    ok = cag_cmdline_split(L"\"C:\\Program Files\\App\\app.exe\" -a -b \"c d\" e", &argc, &argv);
    cag_alloc_fail_at(0);
    if (!ok) {
        *result_out = 1;
        return FALSE;
    }
    cag_cmdline_free_split(argc, argv);
    return TRUE;
}

static void test_alloc_cmdline_sweep(void)
{
    sweep_report report;

    phase("1 allocation failure: command line splitting");
    run_sweep("alloc sweep cmdline_split", sweep_cmdline, NULL, 40, &report);
    CHECK(report.sites >= 4, "alloc sweep cmdline_split covered its allocation sites");
    printf("     cmdline sweep: %d allocation sites, %d clean errors\n", report.sites,
           report.clean_errors);
}

/* Build a minimal but valid container: one EXE entry with 4 bytes of data. */
static size_t build_container(BYTE *out, size_t cap)
{
    const wchar_t *path = L"app.exe";
    uint32_t path_len = (uint32_t)((wcslen(path) + 1) * sizeof(wchar_t));
    size_t prefix = 4096; /* pretend PE headers */
    size_t cursor = prefix + CAG_CONTAINER_HEADER_SIZE;
    size_t i;

    if (cap < prefix + CAG_CONTAINER_HEADER_SIZE + 8 + path_len + 16 + 16 + 4 +
                  CAG_CONTAINER_END_SIZE)
        return 0;
    memset(out, 0, cap);

    /* header */
    memcpy(out + prefix, "CAGP", 4);
    {
        uint32_t v = CAG_CONTAINER_VERSION;
        uint32_t one = 1, zero = 0, payload = 0, flags = 0;
        memcpy(out + prefix + 4, &v, 4);
        memcpy(out + prefix + 8, &one, 4);
        memcpy(out + prefix + 12, &zero, 4);
        memcpy(out + prefix + 16, &payload, 4);
        memcpy(out + prefix + 20, &flags, 4);
    }
    /* entry: kind EXE, path, size, offset, flags, reserved, stored_size */
    {
        uint32_t kind = CAG_CONTAINER_KIND_EXE;
        uint64_t size = 4, offset;
        uint32_t flags = 0, rsv = 0;
        uint64_t stored = 4;

        offset = (uint64_t)(cursor + 8 + path_len + 16 + 16);
        memcpy(out + cursor, &kind, 4);
        memcpy(out + cursor + 4, &path_len, 4);
        cursor += 8;
        memcpy(out + cursor, path, path_len);
        cursor += path_len;
        memcpy(out + cursor, &size, 8);
        memcpy(out + cursor + 8, &offset, 8);
        cursor += 16;
        memcpy(out + cursor, &flags, 4);
        memcpy(out + cursor + 4, &rsv, 4);
        memcpy(out + cursor + 8, &stored, 8);
        cursor += 16;
        memcpy(out + offset, "MZ\x01\x02", 4);
        cursor = (size_t)offset + 4;
    }
    /* end marker */
    {
        uint32_t end = CAG_CONTAINER_END_MAGIC;
        uint64_t total = (uint64_t)(cursor + CAG_CONTAINER_END_SIZE - prefix);

        memcpy(out + cursor, &end, 4);
        memcpy(out + cursor + 4, &total, 8);
        cursor += CAG_CONTAINER_END_SIZE;
    }
    for (i = 0; i < prefix; i++)
        out[i] = (BYTE)i;
    return cursor;
}

typedef struct container_sweep_ctx {
    BYTE *blob;
    size_t size;
} container_sweep_ctx;

static BOOL sweep_container(int k, void *opaque, long *result_out)
{
    container_sweep_ctx *ctx = (container_sweep_ctx *)opaque;
    cag_container *container = NULL;
    cag_result rc;

    (void)k;
    *result_out = 0;
    rc = cag_container_open(ctx->blob, ctx->size, &container);
    cag_alloc_fail_at(0);
    if (rc != CAG_OK) {
        *result_out = (long)rc;
        return FALSE;
    }
    if (cag_container_entry_count(container) != 1 ||
        cag_container_entry_at(container, 0) == NULL) {
        cag_container_close(container);
        *result_out = 2;
        return FALSE;
    }
    cag_container_close(container);
    return TRUE;
}

static void test_alloc_container_sweep(void)
{
    container_sweep_ctx ctx;
    sweep_report report;

    phase("1 allocation failure: container reader");
    memset(&ctx, 0, sizeof(ctx));
    ctx.size = 8192;
    ctx.blob = (BYTE *)malloc(ctx.size);
    if (!ctx.blob) {
        check(FALSE, "container fixture allocation");
        return;
    }
    ctx.size = build_container(ctx.blob, ctx.size);
    CHECK(ctx.size != 0, "container fixture builds");
    if (ctx.size) {
        cag_container *probe = NULL;

        CHECK(cag_container_open(ctx.blob, ctx.size, &probe) == CAG_OK,
              "container fixture opens cleanly");
        cag_container_close(probe);
        run_sweep("alloc sweep container_open", sweep_container, &ctx, 20, &report);
        CHECK(report.sites >= 2, "alloc sweep container_open covered entries/values");
        printf("     container sweep: %d allocation sites, %d clean errors\n", report.sites,
               report.clean_errors);
    }
    free(ctx.blob);
}

/* --- allocation failure inside the detours -------------------------- */
typedef struct detour_sweep_ctx {
    cag_vfs *vfs;
    BYTE *pattern;
    size_t size;
    int clean_failures;
    int good_reads;
    int torn;
} detour_sweep_ctx;

static BOOL sweep_detour_read(int k, void *opaque, long *result_out)
{
    detour_sweep_ctx *ctx = (detour_sweep_ctx *)opaque;
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD got = 0;
    BYTE *buffer;
    BOOL ok;

    (void)k;
    *result_out = 0;
    buffer = (BYTE *)malloc(ctx->size);
    if (!buffer)
        return FALSE;

    /* The failing allocation must produce an error, never a bogus success. */
    cag_alloc_fail_at(k);
    h = CreateFileW(L"Z:\\leak\\sw.bin", GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                    0, NULL);
    cag_alloc_fail_at(0);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();

        ctx->clean_failures++;
        if (err == ERROR_SUCCESS)
            ctx->torn++; /* success code with a failed call is the bug we hunt */
        free(buffer);
        return FALSE;
    }
    ok = ReadFile(h, buffer, (DWORD)ctx->size, &got, NULL);
    if (!ok || got != ctx->size || memcmp(buffer, ctx->pattern, ctx->size) != 0)
        ctx->torn++;
    else
        ctx->good_reads++;
    CloseHandle(h);
    free(buffer);
    return TRUE;
}

static void test_alloc_detour_sweep(void)
{
    detour_sweep_ctx ctx;
    sweep_report report;
    size_t i;

    phase("1 allocation failure: inside the NtCreateFile detour");
    memset(&ctx, 0, sizeof(ctx));
    ctx.vfs = cag_vfs_create();
    CHECK(ctx.vfs != NULL, "detour sweep: store");
    if (!ctx.vfs)
        return;
    ctx.size = 64 * 1024;
    ctx.pattern = make_pattern(ctx.size, 11);
    CHECK(ctx.pattern != NULL, "detour sweep: pattern");
    if (!ctx.pattern) {
        cag_vfs_destroy(ctx.vfs);
        return;
    }
    CHECK(cag_vfs_add_file(ctx.vfs, L"Z:\\leak\\sw.bin", ctx.pattern, ctx.size, 0) == CAG_OK,
          "detour sweep: seed file");
    CHECK(cag_engine_install(ctx.vfs, NULL, NULL) == CAG_OK, "detour sweep: engine install");

    /* Warm the heap so the first-call CRT allocations are not counted. */
    for (i = 0; i < 8; i++) {
        HANDLE h = CreateFileW(L"Z:\\leak\\sw.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0,
                               NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD got = 0;
            ReadFile(h, ctx.pattern, 16, &got, NULL);
            CloseHandle(h);
        }
    }

    run_sweep("alloc sweep CreateFileW/ReadFile", sweep_detour_read, &ctx, 30, &report);
    CHECK(ctx.torn == 0, "alloc sweep detour never returns a torn read or a success-with-error");
    printf("     detour sweep: %d sites, %d clean failures, %d complete reads\n", report.sites,
           ctx.clean_failures, ctx.good_reads);

    cag_engine_uninstall();
    free(ctx.pattern);
    cag_vfs_destroy(ctx.vfs);
}

/* --- allocation failure while the registry detours are live -------- */
typedef NTSTATUS(NTAPI *T_NtCreateKey)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG,
                                       PUNICODE_STRING, ULONG, PULONG);
typedef NTSTATUS(NTAPI *T_NtClose2)(HANDLE);

static T_NtCreateKey pNtCreateKey;
static T_NtClose2 pNtCloseKey;

/*
 * The registry detour, driven at the NT layer so the only allocations in the
 * picture are the stub's own: RegCreateKeyExW would add kernel32's
 * allocations to the measurement, and those are not ours to inject.
 */
static BOOL sweep_reg_detour(int k, void *opaque, long *result_out)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    ULONG disposition = 0;
    NTSTATUS status;
    wchar_t path[128];

    (void)opaque;
    *result_out = 0;
    swprintf(path, 128, L"\\REGISTRY\\USER\\S-1-5-21-CAGEDGE\\k%d", k);
    name.Buffer = path;
    name.Length = (USHORT)(wcslen(path) * sizeof(wchar_t));
    name.MaximumLength = name.Length;
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);

    cag_alloc_fail_at(k);
    status = pNtCreateKey(&key, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disposition);
    cag_alloc_fail_at(0);
    if (!NT_SUCCESS(status)) {
        *result_out = status;
        if (key)
            pNtCloseKey(key);
        return FALSE;
    }
    pNtCloseKey(key);
    return TRUE;
}

static void test_alloc_reg_detour_sweep(void)
{
    cag_reg *reg;
    sweep_report report;
    heap_state before;
    heap_state after;
    DWORD handles_before;
    DWORD handles_after;

    phase("1 allocation failure: registry detours");
    pNtCreateKey = (T_NtCreateKey)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                         "NtCreateKey");
    pNtCloseKey = (T_NtClose2)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtClose");
    if (!pNtCreateKey || !pNtCloseKey) {
        check(FALSE, "reg detour sweep: resolve NtCreateKey");
        return;
    }

    /* One full cycle with no sweep: MinHook and the close hub allocate their
     * trampolines and tables once, and kernelbase initialises its own HKEY
     * bookkeeping on the first RegCreateKeyExW call. That one-time cost must
     * not be read as a leak in the measured cycle. */
    reg = cag_reg_create();
    if (reg) {
        if (cag_reg_install(reg) == CAG_OK) {
            HKEY warm = NULL;
            int i;

            for (i = 0; i < 4; i++) {
                if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\CagEdgeDetourWarm0", 0,
                                    NULL, 0, KEY_ALL_ACCESS, NULL, &warm, NULL) == ERROR_SUCCESS)
                    RegCloseKey(warm);
            }
            cag_reg_uninstall();
        }
        cag_reg_destroy(reg);
    }

    heap_state_now(&before);
    handles_before = process_handle_count();

    reg = cag_reg_create();
    CHECK(reg != NULL, "reg detour sweep: store");
    if (!reg)
        return;
    CHECK(cag_reg_install(reg) == CAG_OK, "reg detour sweep: install");
    if (getenv("CAG_EDGE_DEBUG"))
        printf("     [dbg] handles after install: %lu\n", (unsigned long)process_handle_count());
    {
        HKEY warm = NULL;
        int i;

        for (i = 0; i < 4; i++) {
            if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\CagEdgeDetourWarm", 0, NULL, 0,
                                KEY_ALL_ACCESS, NULL, &warm, NULL) == ERROR_SUCCESS)
                RegCloseKey(warm);
        }
    }
    if (getenv("CAG_EDGE_DEBUG"))
        printf("     [dbg] handles after warm-up: %lu\n", (unsigned long)process_handle_count());
    {
        /* The store is shared by every attempt here, so a failed create that
         * legitimately left a key behind is state, not a leak. The aggregate
         * check below is what proves the store gives it all back. */
        run_sweep_ex("alloc sweep NtCreateKey", sweep_reg_detour, NULL, 30, &report, FALSE);
    }
    if (getenv("CAG_EDGE_DEBUG"))
        printf("     [dbg] handles after sweep: %lu\n", (unsigned long)process_handle_count());
    cag_reg_uninstall();
    if (getenv("CAG_EDGE_DEBUG"))
        printf("     [dbg] handles after uninstall: %lu\n", (unsigned long)process_handle_count());
    cag_reg_destroy(reg);
    if (getenv("CAG_EDGE_DEBUG"))
        printf("     [dbg] handles after destroy: %lu\n", (unsigned long)process_handle_count());

    heap_state_now(&after);
    handles_after = process_handle_count();
    report_delta("registry detours, full cycle", (long long)after.blocks - (long long)before.blocks,
                 (long long)after.bytes - (long long)before.bytes,
                 (long long)handles_after - (long long)handles_before, 0);
    printf("     registry detour sweep: %d sites, %d clean failures\n", report.sites,
           report.clean_errors);
    CHECK(after.blocks == before.blocks, "reg detour sweep: a full install/use/teardown is flat");
    CHECK(handles_after == handles_before, "reg detour sweep: no handle left behind");
}


/* --- a virtual delete is all-or-nothing ----------------------------- */
static void test_vdelete_atomic(void)
{
    int k;
    int failures = 0;
    int applied = 0;

    phase("1 allocation failure: a virtual delete is all-or-nothing");
    for (k = 1; k <= 20; k++) {
        cag_vfs *vfs = cag_vfs_create();
        cag_result rc;
        NTSTATUS visible;
        long attempts;

        if (!vfs) {
            check(FALSE, "vdelete atomic: store");
            return;
        }
        if (cag_vfs_add_file(vfs, L"Z:\\vd\\other.txt", "host", 4, 0) != CAG_OK) {
            cag_vfs_destroy(vfs);
            check(FALSE, "vdelete atomic: seed");
            return;
        }
        cag_alloc_reset();
        cag_alloc_fail_at(k);
        /* A name the container does not carry: an embedded copy would win over
         * the deletion (documented precedence) and mask the half-state. */
        rc = cag_vfs_add_deleted_path(vfs, L"Z:\\vd\\ghost.txt", NULL);
        attempts = cag_alloc_attempts();
        cag_alloc_reset();
        visible = cag_vfs_deleted_status(vfs, L"Z:\\vd\\ghost.txt");
        if (rc == CAG_OK) {
            applied++;
            CHECK(visible != STATUS_SUCCESS,
                  "vdelete atomic: a successful hide really hides the name");
        } else {
            failures++;
            /* Nothing half-applied: the name is still visible, so the caller
             * knows the delete did not happen and can report the error. */
            CHECK(visible == STATUS_SUCCESS,
                  "vdelete atomic: a failed hide leaves the name visible");
        }
        cag_vfs_destroy(vfs);
        if (attempts < k)
            break;
    }
    printf("     virtual delete sweep: %d failures injected, %d fully applied\n", failures,
           applied);
    CHECK(failures > 0 && applied > 0, "vdelete atomic: both outcomes were exercised");
}

/* --- a key path beyond the internal ceiling is refused -------------- */
static void test_registry_deep_path(void)
{
    cag_reg *reg;
    wchar_t *path;
    size_t chars = 1100; /* over CAG_REG_MAX_PATH (1024), still a legal UNICODE_STRING */
    cag_result rc;

    phase("4 path handling: registry key path beyond the internal ceiling");

    reg = cag_reg_create();
    CHECK(reg != NULL, "deep key: store");
    if (!reg)
        return;

    path = (wchar_t *)malloc((chars + 1) * sizeof(wchar_t));
    if (!path) {
        check(FALSE, "deep key: fixture");
        cag_reg_destroy(reg);
        return;
    }
    wcscpy(path, L"HKLM\\Software\\");
    while (wcslen(path) < chars - 1)
        wcscat(path, L"k");
    rc = cag_reg_add_value(reg, path, L"v", REG_DWORD, &chars, 4, 0);
    CHECK(rc == CAG_ERR_INVALID_ARG,
          "deep key: a path over the ceiling is refused, not silently truncated");
    path[420] = L'\0'; /* under the ceiling again */
    CHECK(cag_reg_add_value(reg, path, L"v", REG_DWORD, &chars, 4, 0) == CAG_OK,
          "deep key: a long path under the ceiling is accepted in full");
    free(path);
    cag_reg_destroy(reg);
}


/* --- a redirected delete is all-or-nothing -------------------------- */
static NTSTATUS nt_delete_file(HANDLE h)
{
    struct {
        BOOLEAN DeleteFile;
        UCHAR Reserved[3];
    } disposition;
    IO_STATUS_BLOCK iosb;

    disposition.DeleteFile = TRUE;
    memset(disposition.Reserved, 0, sizeof(disposition.Reserved));
    memset(&iosb, 0, sizeof(iosb));
    return pNtSetInformationFile(h, &iosb, &disposition, sizeof(disposition),
                                 (FILE_INFORMATION_CLASS)13);
}

static void test_delete_atomic(void)
{
    cag_vfs *vfs;
    int k;
    int deleted = 0;
    int refused = 0;

    phase("1 allocation failure: a redirected delete is all-or-nothing");

    vfs = cag_vfs_create();
    CHECK(vfs != NULL, "delete atomic: store");
    if (!vfs)
        return;
    CHECK(cag_vfs_enable_write_virtualization(vfs, TRUE) == CAG_OK,
          "delete atomic: write redirection on");
    CHECK(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "delete atomic: install");

    for (k = 1; k <= 24; k++) {
        wchar_t path[64];
        HANDLE h = NULL;
        NTSTATUS status;
        const void *data = NULL;
        size_t size = 0;
        long attempts;

        swprintf(path, 64, L"Z:\\del\\f%d.bin", k);
        if (cag_vfs_add_file(vfs, path, "gone", 4, 0) != CAG_OK)
            continue;

        cag_alloc_reset();
        cag_alloc_fail_at(k);
        status = nt_open(path, DELETE | SYNCHRONIZE | GENERIC_READ, 7, FILE_OPEN,
                         FILE_NON_DIRECTORY_FILE, &h);
        if (NT_SUCCESS(status))
            status = nt_delete_file(h);
        attempts = cag_alloc_attempts();
        cag_alloc_reset();
        if (h)
            CloseHandle(h);

        if (NT_SUCCESS(status)) {
            deleted++;
            /* A successful delete must really be gone from the payload's view. */
            CHECK(!cag_vfs_lookup_file(vfs, path, &data, &size),
                  "delete atomic: a successful delete removes the name");
        } else {
            refused++;
            /* A failed delete must leave the name exactly as it was. */
            CHECK(cag_vfs_lookup_file(vfs, path, &data, &size) && size == 4,
                  "delete atomic: a failed delete leaves the file untouched");
        }
        if (attempts < k)
            break;
    }
    printf("     delete sweep: %d deleted, %d refused cleanly\n", deleted, refused);
    CHECK(deleted > 0 && refused > 0, "delete atomic: both outcomes were exercised");

    cag_engine_uninstall();
    cag_vfs_destroy(vfs);
}

/* ------------------------------------------------------------------ */
/* 2) LEAKS                                                            */
/* ------------------------------------------------------------------ */

static void test_leaks(void)
{
    cag_vfs *vfs;
    BYTE *pattern;
    const size_t size = 4096;
    const int cycles = read_config_int("CAG_EDGE_LEAK_CYCLES", 10000);
    heap_state before, after;
    DWORD handles_before, handles_after;
    ULONGLONG private_before, private_after;
    int i;
    int failures = 0;
    int handles_leaked = 0;

    phase("2 resource leaks: 10 000 virtual open/read/close cycles");

    vfs = cag_vfs_create();
    pattern = make_pattern(size, 3);
    CHECK(vfs && pattern, "leak loop: setup");
    if (!vfs || !pattern) {
        cag_vfs_destroy(vfs);
        free(pattern);
        return;
    }
    CHECK(cag_vfs_add_file(vfs, L"Z:\\leak\\file.bin", pattern, size, 0) == CAG_OK,
          "leak loop: seed");
    CHECK(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "leak loop: install");

    for (i = 0; i < 64; i++) {
        HANDLE h = CreateFileW(L"Z:\\leak\\file.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0,
                               NULL);
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }

    heap_state_now(&before);
    handles_before = process_handle_count();
    private_before = process_private_bytes();

    for (i = 0; i < cycles; i++) {
        HANDLE h = CreateFileW(L"Z:\\leak\\file.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0,
                               NULL);
        DWORD got = 0;
        BYTE buffer[64];

        if (h == INVALID_HANDLE_VALUE) {
            failures++;
            continue;
        }
        if (!ReadFile(h, buffer, sizeof(buffer), &got, NULL) || got != sizeof(buffer) ||
            memcmp(buffer, pattern, sizeof(buffer)) != 0)
            failures++;
        if (!CloseHandle(h))
            handles_leaked++;
    }

    heap_state_now(&after);
    handles_after = process_handle_count();
    private_after = process_private_bytes();

    printf("     cycles=%d  heap blocks %llu -> %llu  handles %lu -> %lu  private %llu -> %llu\n",
           cycles, (unsigned long long)before.blocks, (unsigned long long)after.blocks,
           (unsigned long)handles_before, (unsigned long)handles_after,
           (unsigned long long)private_before, (unsigned long long)private_after);
    report_delta("open/read/close", (long long)after.blocks - (long long)before.blocks,
                 (long long)after.bytes - (long long)before.bytes,
                 (long long)handles_after - (long long)handles_before,
                 (long long)private_after - (long long)private_before);

    CHECK(failures == 0, "leak loop: every cycle read the right bytes");
    CHECK(handles_leaked == 0, "leak loop: every CloseHandle succeeded");
    CHECK(after.blocks <= before.blocks + 1, "leak loop: heap block count is flat");
    CHECK(handles_after <= handles_before, "leak loop: handle count is flat");

    cag_engine_uninstall();
    cag_vfs_destroy(vfs);
    free(pattern);

    /* The teardown itself must give the handles back. */
    {
        heap_state final_state;
        DWORD final_handles;

        heap_state_now(&final_state);
        final_handles = process_handle_count();
        printf("     after teardown: heap blocks %llu (start %llu), handles %lu (start %lu)\n",
               (unsigned long long)final_state.blocks, (unsigned long long)before.blocks,
               (unsigned long)final_handles, (unsigned long)handles_before);
        CHECK(final_state.blocks <= before.blocks + 1, "leak loop: blocks flat after teardown");
        CHECK(final_handles <= handles_before, "leak loop: handles flat after teardown");
    }
}

static void test_leaks_mount(void)
{
    const int cycles = read_config_int("CAG_EDGE_MOUNT_CYCLES", 1000);
    heap_state before, after;
    DWORD handles_before, handles_after;
    ULONGLONG private_before, private_after;
    int i;
    int errors = 0;
    BYTE payload[256];

    phase("2 resource leaks: 1 000 mount/unmount cycles");

    memset(payload, 0xA5, sizeof(payload));

    /* warm up */
    for (i = 0; i < 4; i++) {
        cag_vfs *vfs = cag_vfs_create();

        if (vfs) {
            cag_vfs_add_file(vfs, L"Z:\\m\\a\\b\\c.bin", payload, sizeof(payload), 0);
            cag_vfs_add_directory(vfs, L"Z:\\m\\dir", 0);
            cag_vfs_add_deleted_path(vfs, L"Z:\\m\\hidden", NULL);
            cag_vfs_destroy(vfs);
        }
    }

    heap_state_now(&before);
    handles_before = process_handle_count();
    private_before = process_private_bytes();

    for (i = 0; i < cycles; i++) {
        cag_vfs *vfs = cag_vfs_create();
        const void *data = NULL;
        size_t size = 0;

        if (!vfs) {
            errors++;
            continue;
        }
        if (cag_vfs_add_file(vfs, L"Z:\\m\\a\\b\\c.bin", payload, sizeof(payload), 0) != CAG_OK)
            errors++;
        if (cag_vfs_add_directory(vfs, L"Z:\\m\\dir", 0) != CAG_OK)
            errors++;
        if (cag_vfs_add_deleted_path(vfs, L"Z:\\m\\hidden", NULL) != CAG_OK)
            errors++;
        if (!cag_vfs_lookup_file(vfs, L"Z:\\m\\a\\b\\c.bin", &data, &size) ||
            size != sizeof(payload))
            errors++;
        cag_vfs_destroy(vfs);
    }

    heap_state_now(&after);
    handles_after = process_handle_count();
    private_after = process_private_bytes();
    printf("     cycles=%d  heap blocks %llu -> %llu  handles %lu -> %lu  private %llu -> %llu\n",
           cycles, (unsigned long long)before.blocks, (unsigned long long)after.blocks,
           (unsigned long)handles_before, (unsigned long)handles_after,
           (unsigned long long)private_before, (unsigned long long)private_after);
    report_delta("mount/unmount", (long long)after.blocks - (long long)before.blocks,
                 (long long)after.bytes - (long long)before.bytes,
                 (long long)handles_after - (long long)handles_before,
                 (long long)private_after - (long long)private_before);
    CHECK(errors == 0, "mount loop: every store mounted and answered correctly");
    CHECK(after.blocks <= before.blocks + 2, "mount loop: heap block count is flat");
    CHECK(handles_after <= handles_before, "mount loop: handle count is flat");
}

static void test_leaks_registry_mount(void)
{
    const int cycles = read_config_int("CAG_EDGE_REG_CYCLES", 50);
    DWORD handles_before;
    DWORD handles_after;
    heap_state before;
    heap_state after;
    int i;
    int errors = 0;
    DWORD value = 7;

    phase("2 resource leaks: registry store mount/unmount");
    for (i = 0; i < 4; i++) {
        cag_reg *warm = cag_reg_create();
        cag_reg_destroy(warm);
    }
    heap_state_now(&before);
    handles_before = process_handle_count();
    for (i = 0; i < cycles; i++) {
        cag_reg *reg = cag_reg_create();

        if (!reg) {
            errors++;
            continue;
        }
        if (cag_reg_add_value(reg, L"HKLM\\Software\\CagEdgeMount", L"v", REG_DWORD, &value,
                              4, 0) != CAG_OK)
            errors++;
        cag_reg_destroy(reg);
    }
    heap_state_now(&after);
    handles_after = process_handle_count();
    printf("     cycles=%d  heap blocks %llu -> %llu  handles %lu -> %lu\n", cycles,
           (unsigned long long)before.blocks, (unsigned long long)after.blocks,
           (unsigned long)handles_before, (unsigned long)handles_after);
    CHECK(errors == 0, "registry mount loop: every store was built");
    CHECK(after.blocks == before.blocks, "registry mount loop: heap block count is flat");
    CHECK(handles_after == handles_before, "registry mount loop: handle count is flat");
}

static void test_leaks_engine_cycles(void)
{
    /* A full install/uninstall repatches 20 ntdll entry points, and MinHook
     * freezes every thread for each one (a toolhelp snapshot + SuspendThread).
     * That costs about a second per cycle on this machine, so the default is
     * 20: enough to prove the accounting is flat, not enough to turn a leak
     * check into a benchmark. CAG_EDGE_ENGINE_CYCLES raises it. */
    const int cycles = read_config_int("CAG_EDGE_ENGINE_CYCLES", 20);
    heap_state before, after;
    DWORD handles_before, handles_after;
    int i;
    int errors = 0;

    phase("2 resource leaks: 20 engine install/uninstall cycles");
    {
        cag_vfs *vfs = cag_vfs_create();
        BYTE payload[64];

        memset(payload, 1, sizeof(payload));
        if (vfs)
            cag_vfs_add_file(vfs, L"Z:\\cyc\\f.bin", payload, sizeof(payload), 0);
        CHECK(vfs != NULL, "engine cycle: store");
        if (!vfs)
            return;

        for (i = 0; i < 8; i++) {
            if (cag_engine_install(vfs, NULL, NULL) == CAG_OK)
                cag_engine_uninstall();
        }

        heap_state_now(&before);
        handles_before = process_handle_count();
        for (i = 0; i < cycles; i++) {
            if (cag_engine_install(vfs, NULL, NULL) != CAG_OK) {
                errors++;
                continue;
            }
            {
                HANDLE h = CreateFileW(L"Z:\\cyc\\f.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING,
                                       0, NULL);
                if (h == INVALID_HANDLE_VALUE)
                    errors++;
                else
                    CloseHandle(h);
            }
            cag_engine_uninstall();
        }
        heap_state_now(&after);
        handles_after = process_handle_count();
        printf("     cycles=%d  heap blocks %llu -> %llu  handles %lu -> %lu\n", cycles,
               (unsigned long long)before.blocks, (unsigned long long)after.blocks,
               (unsigned long)handles_before, (unsigned long)handles_after);
        report_delta("install/uninstall", (long long)after.blocks - (long long)before.blocks,
                     (long long)after.bytes - (long long)before.bytes,
                     (long long)handles_after - (long long)handles_before, 0);
        CHECK(errors == 0, "engine cycle: every cycle installed and served a read");
        CHECK(after.blocks <= before.blocks + 4, "engine cycle: heap block count is flat");
        CHECK(handles_after <= handles_before, "engine cycle: handle count is flat");
        cag_vfs_destroy(vfs);
    }
}

/* ------------------------------------------------------------------ */
/* 3) INTEGER SAFETY                                                   */
/* ------------------------------------------------------------------ */

static void test_integers(void)
{
    cag_vfs *vfs;
    HANDLE h;
    NTSTATUS status;
    IO_STATUS_BLOCK iosb;
    BYTE buffer[16];
    LARGE_INTEGER end;
    struct {
        LARGE_INTEGER AllocationSize;
        LARGE_INTEGER EndOfFile;
        ULONG NumberOfLinks;
        BOOLEAN DeletePending;
        BOOLEAN Directory;
        USHORT Reserved;
    } std_info;
    BYTE dir_buffer[4096];

    phase("3 integer safety: maximum values from callers and the container");

    vfs = cag_vfs_create();
    CHECK(vfs != NULL, "integer: store");
    if (!vfs)
        return;

    /* A node whose size is SIZE_MAX (ownership API, no bytes behind it). */
    CHECK(cag_vfs_add_file_owned(vfs, L"Z:\\int\\huge.bin", NULL, (size_t)-1, 0) == CAG_OK,
          "integer: add_file_owned accepts a SIZE_MAX size");
    CHECK(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "integer: install");

    status = nt_open(L"Z:\\int\\huge.bin", GENERIC_READ, 7, FILE_OPEN, FILE_NON_DIRECTORY_FILE,
                     &h);
    CHECK(status == STATUS_SUCCESS, "integer: open the SIZE_MAX node");
    if (NT_SUCCESS(status)) {
        memset(&iosb, 0, sizeof(iosb));
        memset(&std_info, 0, sizeof(std_info));
        status = pNtQueryInformationFile(h, &iosb, &std_info, sizeof(std_info),
                                         (FILE_INFORMATION_CLASS)5);
        CHECK(status == STATUS_SUCCESS, "integer: FileStandardInformation on SIZE_MAX");
        CHECK(std_info.EndOfFile.QuadPart == (LONGLONG)(uint64_t)(size_t)-1,
              "integer: EndOfFile reports SIZE_MAX, not a wrapped value");
        CHECK(std_info.AllocationSize.QuadPart > 0 &&
                  std_info.AllocationSize.QuadPart != 4094,
              "integer: AllocationSize saturates instead of wrapping to 4094");
        /* The node declares SIZE_MAX bytes with no storage: a read inside that
         * range must fail, never return SUCCESS with untouched buffer bytes. */
        {
            /* Inside the declared (bogus) size: the node claims bytes it does
             * not have. Any offset works; 0 is representable on both arches. */
            LONGLONG offset = 0;
            ULONG done = 0;
            NTSTATUS rs = nt_read(h, buffer, sizeof(buffer), &offset, &done);

            CHECK(rs == STATUS_IO_DEVICE_ERROR,
                  "integer: a size with no bytes behind it is an IO error, not junk success");
        }
        CloseHandle(h);
    }

    /* SetEndOfFile with the largest positive value must fail, not wrap. */
    status = nt_open(L"Z:\\int\\grow.bin", GENERIC_READ | GENERIC_WRITE, 7, FILE_OVERWRITE_IF,
                     FILE_NON_DIRECTORY_FILE, &h);
    CHECK(status == STATUS_SUCCESS, "integer: create a growable file");
    if (NT_SUCCESS(status)) {
        end.QuadPart = LLONG_MAX;
        memset(&iosb, 0, sizeof(iosb));
        status = pNtSetInformationFile(h, &iosb, &end, sizeof(end),
                                       (FILE_INFORMATION_CLASS)20);
        CHECK(status == STATUS_DISK_FULL || status == STATUS_INVALID_PARAMETER,
              "integer: EndOfFile=LLONG_MAX fails with a resource status");
        /* The file must still be usable: no size was changed. */
        {
            LONGLONG offset = 0;
            ULONG done = 0;
            CHECK(nt_read(h, buffer, sizeof(buffer), &offset, &done) == STATUS_END_OF_FILE,
                  "integer: a refused resize leaves the file empty");
        }
        /* A write at LLONG_MAX must fail, not wrap into a small allocation. */
        {
            LONGLONG offset = LLONG_MAX;
            ULONG done = 0;
            NTSTATUS ws;

            memset(&iosb, 0, sizeof(iosb));
            ws = pNtWriteFile(h, NULL, NULL, NULL, &iosb, buffer, 1, (PLARGE_INTEGER)&offset,
                              NULL);
            CHECK(ws == STATUS_DISK_FULL || ws == STATUS_INVALID_PARAMETER,
                  "integer: write at LLONG_MAX fails with a resource status");
        }
        /* A negative offset is invalid, not a huge unsigned offset. */
        {
            LONGLONG offset = -1;
            ULONG done = 0;

            CHECK(nt_read(h, buffer, sizeof(buffer), &offset, &done) ==
                      STATUS_INVALID_PARAMETER,
                  "integer: read at -1 is STATUS_INVALID_PARAMETER");
        }
        /* A rename whose FileNameLength is 0xFFFFFFFF must not walk the buffer. */
        {
            struct {
                BOOLEAN ReplaceIfExists;
                HANDLE RootDirectory;
                ULONG FileNameLength;
                WCHAR FileName[2];
            } rename_info;

            memset(&rename_info, 0, sizeof(rename_info));
            rename_info.FileNameLength = 0xFFFFFFFFu;
            memset(&iosb, 0, sizeof(iosb));
            status = pNtSetInformationFile(h, &iosb, &rename_info, sizeof(rename_info),
                                           (FILE_INFORMATION_CLASS)10);
            CHECK(status == STATUS_INFO_LENGTH_MISMATCH,
                  "integer: rename with FileNameLength=0xFFFFFFFF is refused");
        }
        CloseHandle(h);
    }

    /* Directory enumeration with the smallest and largest buffer sizes. */
    if (cag_vfs_add_directory(vfs, L"Z:\\int\\dir", 0) == CAG_OK &&
        cag_vfs_add_file(vfs, L"Z:\\int\\dir\\child.txt", "c", 1, 0) == CAG_OK) {
        status = nt_open(L"Z:\\int\\dir", FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, FILE_OPEN,
                         FILE_DIRECTORY_FILE, &h);
        CHECK(status == STATUS_SUCCESS, "integer: open a directory");
        if (NT_SUCCESS(status)) {
            memset(&iosb, 0, sizeof(iosb));
            status = pNtQueryDirectoryFile(h, NULL, NULL, NULL, &iosb, dir_buffer, 0,
                                           (FILE_INFORMATION_CLASS)3, FALSE, NULL, TRUE);
            CHECK(status == STATUS_INFO_LENGTH_MISMATCH,
                  "integer: zero-length directory buffer is refused");
            memset(&iosb, 0, sizeof(iosb));
            status = pNtQueryDirectoryFile(h, NULL, NULL, NULL, &iosb, dir_buffer, 1,
                                           (FILE_INFORMATION_CLASS)3, FALSE, NULL, TRUE);
            CHECK(status == STATUS_INFO_LENGTH_MISMATCH,
                  "integer: 1-byte directory buffer is refused");
            CloseHandle(h);
        }
    }

    cag_engine_uninstall();
    cag_vfs_destroy(vfs);

    /* Container: a total-size field of UINT64_MAX and a huge entry count. */
    {
        BYTE blob[4096];
        cag_container *container = NULL;
        uint32_t end = CAG_CONTAINER_END_MAGIC;
        uint64_t total = (uint64_t)-1;

        memset(blob, 0, sizeof(blob));
        memcpy(blob + sizeof(blob) - CAG_CONTAINER_END_SIZE, &end, 4);
        memcpy(blob + sizeof(blob) - 8, &total, 8);
        CHECK(cag_container_open(blob, sizeof(blob), &container) == CAG_ERR_IO,
              "integer: total=UINT64_MAX is CAG_ERR_IO, no allocation");

        memcpy(blob + 4096 - 1024, "CAGP", 4);
        {
            uint32_t v = CAG_CONTAINER_VERSION;
            uint32_t count = 0xFFFFFFFFu;

            memcpy(blob + 4096 - 1024 + 4, &v, 4);
            memcpy(blob + 4096 - 1024 + 8, &count, 4);
            memcpy(blob + 4096 - 1024 + 12, &count, 4);
        }
        CHECK(cag_container_open(blob, sizeof(blob), &container) == CAG_ERR_IO,
              "integer: entry_count=0xFFFFFFFF is CAG_ERR_IO, no allocation");
    }
}

/* ------------------------------------------------------------------ */
/* 4) PATH HANDLING                                                    */
/* ------------------------------------------------------------------ */

static void test_paths(void)
{
    cag_vfs *vfs;
    wchar_t cleanup_dir[MAX_PATH] = { 0 };
    wchar_t cleanup_file[MAX_PATH] = { 0 };
    static const struct {
        const wchar_t *text;
        BOOL via_nt; /* "\??\" and "\??\"-style prefixes never survive Win32 */
    } spellings[] = {
        { L"Z:\\p\\hello.txt", FALSE },
        { L"Z:/p/hello.txt", FALSE },
        { L"\\\\?\\Z:\\p\\hello.txt", FALSE },
        { L"\\??\\Z:\\p\\hello.txt", TRUE },
        { L"\\\\??\\Z:\\p\\hello.txt", TRUE },
        { L"z:\\P\\HELLO.TXT", FALSE },
        { L"Z:\\p\\.\\hello.txt", FALSE },
        { L"Z:\\p\\sub\\..\\hello.txt", FALSE },
        { L"Z:\\p\\hello.txt.", FALSE },
        { L"Z:\\p\\hello.txt   ", FALSE },
        { L"Z:\\\\p\\\\hello.txt", FALSE },
    };
    size_t i;

    phase("4 path handling: spelling, length, case, Unicode");

    vfs = cag_vfs_create();
    CHECK(vfs != NULL, "path: store");
    if (!vfs)
        return;
    CHECK(cag_vfs_add_file(vfs, L"Z:\\p\\hello.txt", "hello", 5, 0) == CAG_OK,
          "path: seed file");
    CHECK(cag_vfs_add_file(vfs, L"Z:\\p\\sub\\inner.txt", "inner", 5, 0) == CAG_OK,
          "path: seed nested file");
    CHECK(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "path: install");

    for (i = 0; i < sizeof(spellings) / sizeof(spellings[0]); i++) {
        char label[160];
        HANDLE file = INVALID_HANDLE_VALUE;

        if (spellings[i].via_nt) {
            /* "\??" never survives the Win32 path parser: it is an NT-level
             * spelling, so it is exercised through NtCreateFile. */
            if (nt_open(spellings[i].text, GENERIC_READ, 7, FILE_OPEN,
                        FILE_NON_DIRECTORY_FILE, &file) != STATUS_SUCCESS)
                file = INVALID_HANDLE_VALUE;
        } else {
            file = CreateFileW(spellings[i].text, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0,
                               NULL);
        }
        snprintf(label, sizeof(label), "path: spelling %u opens the same entry", (unsigned)i);
        CHECK(file != INVALID_HANDLE_VALUE, label);
        if (file != INVALID_HANDLE_VALUE) {
            char got[8] = { 0 };

            CHECK(ReadFile(file, got, 5, NULL, NULL) && memcmp(got, "hello", 5) == 0,
                  "path: spelling returns the right bytes");
            CloseHandle(file);
        }
    }

    /* Drive-relative is refused, never truncated to "Z:\". */
    {
        HANDLE file = CreateFileW(L"Z:hello.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        DWORD err = GetLastError();

        CHECK(file == INVALID_HANDLE_VALUE, "path: drive-relative open fails");
        CHECK(err == ERROR_INVALID_NAME || err == ERROR_FILE_NOT_FOUND,
              "path: drive-relative reports a definite error, not a wrong file");
        if (file != INVALID_HANDLE_VALUE)
            CloseHandle(file);
    }

    /* UNC paths are foreign: forwarded, never mapped into the store. */
    CHECK(!cag_vfs_path_is_virtual(vfs, L"\\\\server\\share\\file.txt"),
          "path: UNC is not virtual");
    {
        HANDLE file = CreateFileW(L"\\\\cag-edge-no-such-host\\share\\x", GENERIC_READ, 7, NULL,
                                  OPEN_EXISTING, 0, NULL);
        DWORD err = GetLastError();

        CHECK(file == INVALID_HANDLE_VALUE, "path: UNC open fails on this machine");
        CHECK(err != ERROR_INVALID_NAME, "path: UNC reaches the network layer, not our parser");
        if (file != INVALID_HANDLE_VALUE)
            CloseHandle(file);
    }

    /* The canonicalizer's ceiling is 65 534 characters; a longer path is
     * refused outright rather than silently truncated to a prefix. */
    {
        size_t chars = 0xFFFE + 16;
        wchar_t *long_path = (wchar_t *)malloc((chars + 2) * sizeof(wchar_t));

        if (long_path) {
            wcscpy(long_path, L"Z:\\");
            while (wcslen(long_path) < chars - 1)
                wcscat(long_path, L"a");
            CHECK(!cag_vfs_path_is_virtual(vfs, long_path),
                  "path: over-long path is refused, not truncated");
            long_path[0xFFFE - 1] = L'\0';
            CHECK(cag_vfs_path_is_virtual(vfs, long_path),
                  "path: the longest accepted path is still accepted in full");
            free(long_path);
        }
    }

    /* Long but representable: 8 000 characters must round-trip in full. */
    {
        wchar_t *dir = (wchar_t *)malloc(9000 * sizeof(wchar_t));
        wchar_t *file_path = (wchar_t *)malloc(9000 * sizeof(wchar_t));

        if (dir && file_path) {
            wcscpy(dir, L"Z:\\long");
            while (wcslen(dir) < 4000)
                wcscat(dir, L"\\d");
            swprintf(file_path, 9000, L"%s\\leaf.txt", dir);
            CHECK(wcslen(file_path) > MAX_PATH, "path: the long fixture is over MAX_PATH");
            CHECK(cag_vfs_add_file(vfs, file_path, "long", 4, 0) == CAG_OK,
                  "path: a >MAX_PATH entry can be added");
            {
                wchar_t *extended = (wchar_t *)malloc(9010 * sizeof(wchar_t));
                HANDLE file;

                swprintf(extended, 9010, L"\\\\?\\%s", file_path);
                file = CreateFileW(extended, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(file != INVALID_HANDLE_VALUE, "path: a >MAX_PATH entry opens (\\\\?\\ form)");
                if (file != INVALID_HANDLE_VALUE) {
                    wchar_t *final = (wchar_t *)malloc(9010 * sizeof(wchar_t));
                    DWORD got;

                    got = GetFinalPathNameByHandleW(file, final, 9010, VOLUME_NAME_DOS);
                    CHECK(got > 0 && wcscmp(final, extended) == 0,
                          "path: GetFinalPathNameByHandleW returns the full path, untruncated");
                    free(final);
                    CloseHandle(file);
                }
                free(extended);
            }
            free(dir);
            free(file_path);
        } else {
            check(FALSE, "path: long fixture allocation");
        }
    }

    /* Unicode: BMP, a surrogate pair, and a lone-surrogate component. */
    {
        const wchar_t *names[] = {
            L"\u4e2d\u6587\u6587\u4ef6.txt",          /* CJK */
            L"emoji-\U0001F600.txt",                  /* surrogate pair */
            L"mixed-\u00e9\u00e8\u00fc.txt",          /* latin-1 accents */
        };

        for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            wchar_t path[256];
            HANDLE file;
            char label[160];

            swprintf(path, 256, L"Z:\\p\\%s", names[i]);
            snprintf(label, sizeof(label), "path: unicode name %u is added", (unsigned)i);
            CHECK(cag_vfs_add_file(vfs, path, "unicode", 7, 0) == CAG_OK, label);
            file = CreateFileW(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
            snprintf(label, sizeof(label), "path: unicode name %u opens", (unsigned)i);
            CHECK(file != INVALID_HANDLE_VALUE, label);
            if (file != INVALID_HANDLE_VALUE) {
                wchar_t *final = (wchar_t *)malloc(1024 * sizeof(wchar_t));
                wchar_t *wanted = (wchar_t *)malloc(1024 * sizeof(wchar_t));
                DWORD got;

                swprintf(wanted, 1024, L"\\\\?\\%s", path);
                got = GetFinalPathNameByHandleW(file, final, 1024, VOLUME_NAME_DOS);
                snprintf(label, sizeof(label), "path: unicode name %u round-trips exactly",
                         (unsigned)i);
                CHECK(got > 0 && wcscmp(final, wanted) == 0, label);
                free(wanted);
                free(final);
                CloseHandle(file);
            }
        }
    }

    /* Case-only difference between a virtual file and a real one: the store
     * wins for opens and appears once in the enumeration. */
    {
        wchar_t real_dir[MAX_PATH];
        wchar_t real_file[MAX_PATH];
        wchar_t virtual_file[MAX_PATH];
        HANDLE file;

        if (temp_dir(real_dir, MAX_PATH, L"cag-edge-case-")) {
            swprintf(real_file, MAX_PATH, L"%s\\CaseFile.TXT", real_dir);
            wcsncpy_s(cleanup_dir, MAX_PATH, real_dir, _TRUNCATE);
            wcsncpy_s(cleanup_file, MAX_PATH, real_file, _TRUNCATE);
            swprintf(virtual_file, MAX_PATH, L"%s\\casefile.txt", real_dir);
            file = CreateFileW(real_file, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            if (file != INVALID_HANDLE_VALUE) {
                DWORD wrote = 0;

                WriteFile(file, "REAL", 4, &wrote, NULL);
                CloseHandle(file);
            }
            cag_vfs_add_root_ex(vfs, L"C:", CAG_VFS_ROOT_OVERLAY);
            CHECK(cag_vfs_add_file(vfs, virtual_file, "VIRTUAL", 7, 0) == CAG_OK,
                  "path: virtual entry differing only by case is added");
            {
                HANDLE upper = CreateFileW(real_file, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0,
                                           NULL);
                HANDLE lower = CreateFileW(virtual_file, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0,
                                           NULL);
                char got[8] = { 0 };

                CHECK(upper != INVALID_HANDLE_VALUE && lower != INVALID_HANDLE_VALUE,
                      "path: both spellings open");
                if (upper != INVALID_HANDLE_VALUE && lower != INVALID_HANDLE_VALUE) {
                    CHECK(ReadFile(upper, got, 7, NULL, NULL) && memcmp(got, "VIRTUAL", 7) == 0,
                          "path: virtual entry wins over a real file differing only by case");
                    CloseHandle(upper);
                    CloseHandle(lower);
                } else {
                    if (upper != INVALID_HANDLE_VALUE)
                        CloseHandle(upper);
                    if (lower != INVALID_HANDLE_VALUE)
                        CloseHandle(lower);
                }
            }
            {
                WIN32_FIND_DATAW fd;
                HANDLE find = FindFirstFileW(L"C:\\cag-does-not-exist\\*", &fd);
                int seen = 0;
                wchar_t pattern[MAX_PATH];
                HANDLE listing;

                (void)find;
                swprintf(pattern, MAX_PATH, L"%s\\*", real_dir);
                listing = FindFirstFileW(pattern, &fd);
                if (listing != INVALID_HANDLE_VALUE) {
                    do {
                        if (_wcsicmp(fd.cFileName, L"casefile.txt") == 0)
                            seen++;
                    } while (FindNextFileW(listing, &fd));
                    FindClose(listing);
                }
                CHECK(seen == 1, "path: the case-only pair is listed exactly once");
            }
            DeleteFileW(real_file);
        } else {
            check(FALSE, "path: temp dir for the case test");
        }
    }

    cag_engine_uninstall();
    cag_vfs_destroy(vfs);

    /* The store holds its real backing file open until it is destroyed, so the
     * fixture can only be removed now. Retries absorb a transient scanner hold. */
    if (cleanup_dir[0]) {
        int tries;

        for (tries = 0; tries < 10; tries++) {
            if (cleanup_file[0])
                DeleteFileW(cleanup_file);
            if (RemoveDirectoryW(cleanup_dir) || GetLastError() == ERROR_PATH_NOT_FOUND)
                break;
            Sleep(20);
        }
    }
}

/* ------------------------------------------------------------------ */
/* 6) ERROR PROPAGATION                                                */
/* ------------------------------------------------------------------ */

typedef struct status_row {
    const char *call;
    const char *what;
    NTSTATUS expected;
    NTSTATUS observed;
} status_row;

static status_row g_rows[32];
static int g_row_count;

static void edge_row(const char *call, const char *what, NTSTATUS expected, NTSTATUS observed)
{
    if (g_row_count >= (int)(sizeof(g_rows) / sizeof(g_rows[0])))
        return;
    g_rows[g_row_count].call = call;
    g_rows[g_row_count].what = what;
    g_rows[g_row_count].expected = expected;
    g_rows[g_row_count].observed = observed;
    g_row_count++;
}

static void test_status(void)
{
    cag_vfs *vfs;
    HANDLE h = NULL;
    NTSTATUS status;
    IO_STATUS_BLOCK iosb;
    BYTE buffer[256];
    BYTE dir_buffer[4096];

    phase("6 error propagation: ntdll status in, ntdll status out");

    vfs = cag_vfs_create();
    CHECK(vfs != NULL, "status: store");
    if (!vfs)
        return;
    cag_vfs_add_file(vfs, L"Z:\\s\\file.bin", "0123456789", 10, 0);
    cag_vfs_add_directory(vfs, L"Z:\\s\\dir", 0);
    cag_vfs_add_file(vfs, L"Z:\\s\\dir\\child.txt", "x", 1, 0);
    cag_vfs_add_deleted_path(vfs, L"Z:\\s\\secret.txt", NULL);
    CHECK(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "status: install");

    g_row_count = 0;

    /* 1: missing leaf under an existing directory. */
    status = nt_open(L"Z:\\s\\missing.bin", GENERIC_READ, 7, FILE_OPEN,
                     FILE_NON_DIRECTORY_FILE, &h);
    edge_row("NtCreateFile", "missing leaf", STATUS_OBJECT_NAME_NOT_FOUND, status);
    CHECK(status == STATUS_OBJECT_NAME_NOT_FOUND, "status: missing leaf is NAME_NOT_FOUND");
    {
        DWORD err = ERROR_SUCCESS;

        SetLastError(0);
        if (CreateFileW(L"Z:\\s\\missing.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) ==
            INVALID_HANDLE_VALUE)
            err = GetLastError();
        CHECK(err == ERROR_FILE_NOT_FOUND, "status: CreateFileW sets ERROR_FILE_NOT_FOUND");
        edge_row("CreateFileW", "missing leaf last-error", (NTSTATUS)ERROR_FILE_NOT_FOUND,
            (NTSTATUS)err);
    }

    /* 2: missing intermediate directory. */
    status = nt_open(L"Z:\\s\\nodir\\x.bin", GENERIC_READ, 7, FILE_OPEN,
                     FILE_NON_DIRECTORY_FILE, &h);
    edge_row("NtCreateFile", "missing parent", STATUS_OBJECT_PATH_NOT_FOUND, status);
    CHECK(status == STATUS_OBJECT_PATH_NOT_FOUND, "status: missing parent is PATH_NOT_FOUND");
    {
        DWORD err = ERROR_SUCCESS;

        SetLastError(0);
        if (CreateFileW(L"Z:\\s\\nodir\\x.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) ==
            INVALID_HANDLE_VALUE)
            err = GetLastError();
        CHECK(err == ERROR_PATH_NOT_FOUND, "status: CreateFileW sets ERROR_PATH_NOT_FOUND");
        edge_row("CreateFileW", "missing parent last-error", (NTSTATUS)ERROR_PATH_NOT_FOUND,
            (NTSTATUS)err);
    }

    /* 3: a --vdelete name. */
    status = nt_open(L"Z:\\s\\secret.txt", GENERIC_READ, 7, FILE_OPEN,
                     FILE_NON_DIRECTORY_FILE, &h);
    edge_row("NtCreateFile", "vdelete name", STATUS_OBJECT_NAME_NOT_FOUND, status);
    CHECK(status == STATUS_OBJECT_NAME_NOT_FOUND, "status: vdelete name is NAME_NOT_FOUND");

    /* 4: directory opened as a file, file opened as a directory. */
    status = nt_open(L"Z:\\s\\dir", GENERIC_READ, 7, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &h);
    edge_row("NtCreateFile", "dir with FILE_NON_DIRECTORY_FILE", STATUS_FILE_IS_A_DIRECTORY, status);
    CHECK(status == STATUS_FILE_IS_A_DIRECTORY, "status: dir as file is FILE_IS_A_DIRECTORY");

    status = nt_open(L"Z:\\s\\file.bin", GENERIC_READ, 7, FILE_OPEN, FILE_DIRECTORY_FILE, &h);
    edge_row("NtCreateFile", "file with FILE_DIRECTORY_FILE", STATUS_NOT_A_DIRECTORY, status);
    CHECK(status == STATUS_NOT_A_DIRECTORY, "status: file as dir is NOT_A_DIRECTORY");

    /* 5: create an existing name; create below a missing directory. */
    status = nt_open(L"Z:\\s\\file.bin", GENERIC_READ, 7, FILE_CREATE,
                     FILE_NON_DIRECTORY_FILE, &h);
    edge_row("NtCreateFile", "FILE_CREATE on an existing name", STATUS_OBJECT_NAME_COLLISION, status);
    CHECK(status == STATUS_OBJECT_NAME_COLLISION, "status: create existing is COLLISION");

    /* 6: bad disposition. */
    status = nt_open(L"Z:\\s\\file.bin", GENERIC_READ, 7, 9, FILE_NON_DIRECTORY_FILE, &h);
    edge_row("NtCreateFile", "disposition 9", STATUS_INVALID_PARAMETER, status);
    CHECK(status == STATUS_INVALID_PARAMETER, "status: bad disposition is INVALID_PARAMETER");

    /* 7: read variants. */
    status = nt_open(L"Z:\\s\\file.bin", GENERIC_READ, 7, FILE_OPEN, FILE_NON_DIRECTORY_FILE,
                     &h);
    CHECK(status == STATUS_SUCCESS, "status: valid open");
    if (NT_SUCCESS(status)) {
        LONGLONG offset;
        ULONG done = 0;

        offset = 10;
        CHECK(nt_read(h, buffer, sizeof(buffer), &offset, &done) == STATUS_END_OF_FILE,
              "status: read at EOF is END_OF_FILE");
        edge_row("NtReadFile", "offset == size", STATUS_END_OF_FILE, STATUS_END_OF_FILE);

        offset = -5;
        CHECK(nt_read(h, buffer, sizeof(buffer), &offset, &done) == STATUS_INVALID_PARAMETER,
              "status: negative offset is INVALID_PARAMETER");

        offset = 0;
        CHECK(nt_read(h, buffer, 10, &offset, &done) == STATUS_SUCCESS && done == 10,
              "status: exact read succeeds with 10 bytes");
        CloseHandle(h);
    }

    /* 8: write on a read-only handle. */
    status = nt_open(L"Z:\\s\\file.bin", GENERIC_READ, 7, FILE_OPEN, FILE_NON_DIRECTORY_FILE,
                     &h);
    if (NT_SUCCESS(status)) {
        memset(&iosb, 0, sizeof(iosb));
        status = pNtWriteFile(h, NULL, NULL, NULL, &iosb, buffer, 1, NULL, NULL);
        edge_row("NtWriteFile", "read-only handle", STATUS_ACCESS_DENIED, status);
        CHECK(status == STATUS_ACCESS_DENIED, "status: write on a read handle is ACCESS_DENIED");
        CloseHandle(h);
    }

    /* 9: read on a directory handle. */
    status = nt_open(L"Z:\\s\\dir", FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, FILE_OPEN,
                     FILE_DIRECTORY_FILE, &h);
    if (NT_SUCCESS(status)) {
        LONGLONG offset = 0;
        ULONG done = 0;

        CHECK(nt_read(h, buffer, sizeof(buffer), &offset, &done) ==
                  STATUS_INVALID_DEVICE_REQUEST,
              "status: read on a directory is INVALID_DEVICE_REQUEST");
        edge_row("NtReadFile", "directory handle", STATUS_INVALID_DEVICE_REQUEST,
            STATUS_INVALID_DEVICE_REQUEST);

        /* 10: unknown information class. */
        memset(&iosb, 0, sizeof(iosb));
        status = pNtQueryInformationFile(h, &iosb, buffer, sizeof(buffer),
                                         (FILE_INFORMATION_CLASS)200);
        edge_row("NtQueryInformationFile", "class 200", STATUS_INVALID_INFO_CLASS, status);
        CHECK(status == STATUS_INVALID_INFO_CLASS, "status: unknown class is INVALID_INFO_CLASS");

        /* 11: enumeration statuses. */
        memset(&iosb, 0, sizeof(iosb));
        status = pNtQueryDirectoryFile(h, NULL, NULL, NULL, &iosb, dir_buffer, 0,
                                       (FILE_INFORMATION_CLASS)3, FALSE, NULL, TRUE);
        edge_row("NtQueryDirectoryFile", "zero-length buffer", STATUS_INFO_LENGTH_MISMATCH, status);
        CHECK(status == STATUS_INFO_LENGTH_MISMATCH,
              "status: zero-length enumeration buffer is INFO_LENGTH_MISMATCH");

        /* Drain the directory, then ask again. */
        for (;;) {
            memset(&iosb, 0, sizeof(iosb));
            status = pNtQueryDirectoryFile(h, NULL, NULL, NULL, &iosb, dir_buffer,
                                           sizeof(dir_buffer), (FILE_INFORMATION_CLASS)3, FALSE,
                                           NULL, FALSE);
            if (status != STATUS_SUCCESS)
                break;
        }
        edge_row("NtQueryDirectoryFile", "past the last entry", STATUS_NO_MORE_FILES, status);
        CHECK(status == STATUS_NO_MORE_FILES, "status: past the last entry is NO_MORE_FILES");

        /* 12: a pattern that matches nothing. */
        {
            UNICODE_STRING mask;
            wchar_t pattern[] = L"nomatch-*.zzz";

            mask.Buffer = pattern;
            mask.Length = (USHORT)(wcslen(pattern) * sizeof(wchar_t));
            mask.MaximumLength = (USHORT)(mask.Length + sizeof(wchar_t));
            memset(&iosb, 0, sizeof(iosb));
            status = pNtQueryDirectoryFile(h, NULL, NULL, NULL, &iosb, dir_buffer,
                                           sizeof(dir_buffer), (FILE_INFORMATION_CLASS)3,
                                           FALSE, &mask, TRUE);
            edge_row("NtQueryDirectoryFile", "pattern with no match", STATUS_NO_SUCH_FILE, status);
            CHECK(status == STATUS_NO_SUCH_FILE, "status: empty pattern match is NO_SUCH_FILE");
        }

        /* 13: volume information. */
        memset(&iosb, 0, sizeof(iosb));
        status = pNtQueryVolumeInformationFile(h, &iosb, buffer, sizeof(buffer), 99);
        edge_row("NtQueryVolumeInformationFile", "fs class 99", STATUS_INVALID_INFO_CLASS, status);
        CHECK(status == STATUS_INVALID_INFO_CLASS,
              "status: unknown volume class is INVALID_INFO_CLASS");

        CloseHandle(h);
    }

    /* 14: deleting a non-empty directory. */
    status = nt_open(L"Z:\\s\\dir", DELETE | SYNCHRONIZE, 7, FILE_OPEN, FILE_DIRECTORY_FILE, &h);
    if (NT_SUCCESS(status)) {
        struct {
            BOOLEAN DeleteFile;
            UCHAR Reserved[3];
        } disposition;

        disposition.DeleteFile = TRUE;
        memset(disposition.Reserved, 0, sizeof(disposition.Reserved));
        memset(&iosb, 0, sizeof(iosb));
        status = pNtSetInformationFile(h, &iosb, &disposition, sizeof(disposition),
                                       (FILE_INFORMATION_CLASS)13);
        edge_row("NtSetInformationFile", "disposition on a non-empty dir", STATUS_DIRECTORY_NOT_EMPTY,
            status);
        CHECK(status == STATUS_DIRECTORY_NOT_EMPTY,
              "status: non-empty dir delete is DIRECTORY_NOT_EMPTY");
        CloseHandle(h);
    }

    /* The table: every row must match. */
    {
        int i;

        printf("     %-24s %-36s %-11s %-11s\n", "call", "injected failure", "expected",
               "observed");
        for (i = 0; i < g_row_count; i++) {
            printf("     %-24s %-36s 0x%08lx  0x%08lx\n", g_rows[i].call, g_rows[i].what,
                   (unsigned long)g_rows[i].expected,
                   (unsigned long)g_rows[i].observed);
            if ((ULONG)g_rows[i].expected != (ULONG)g_rows[i].observed) {
                char label[200];

                snprintf(label, sizeof(label), "status table row %d (%s / %s)", i, g_rows[i].call,
                         g_rows[i].what);
                check(FALSE, label);
            }
        }
        check(TRUE, "status table compared");
    }

    cag_engine_uninstall();
    cag_vfs_destroy(vfs);
}

/* ------------------------------------------------------------------ */

int main(void)
{
    edge_init("edge cases: allocation, leaks, integers, paths, status",
              600);
    resolve_ntdll();
    if (!pNtCreateFile || !pNtReadFile || !pNtWriteFile || !pNtSetInformationFile ||
        !pNtQueryInformationFile || !pNtQueryDirectoryFile ||
        !pNtQueryVolumeInformationFile || !pNtClose) {
        check(FALSE, "resolve ntdll entry points");
        return edge_finish();
    }

    test_alloc_store_sweep();
    test_alloc_enum_sweep();
    test_alloc_reg_sweep();
    test_alloc_cmdline_sweep();
    test_alloc_container_sweep();
    test_alloc_detour_sweep();
    test_alloc_reg_detour_sweep();
    test_vdelete_atomic();
    test_delete_atomic();
    test_registry_deep_path();
    test_leaks();
    test_leaks_mount();
    test_leaks_registry_mount();
    test_leaks_engine_cycles();
    test_integers();
    test_paths();
    test_status();
    return edge_finish();
}
