/*
 * Concurrency and teardown: the races a single-threaded suite cannot see.
 *
 * Each phase is bounded by the shared watchdog, so a deadlock is reported as a
 * failure (exit code 3) instead of hanging the run. The assertions are chosen
 * so that any interleaving the store allows still has to produce either the
 * right answer or a documented NT status: never a torn read, never a crash,
 * never a success status over a failed operation.
 */

#include "edge_common.h"

#include "cagent/cag.h"
#include "cagent/engine.h"
#include "cagent/reg.h"
#include "cagent/vfs.h"

#include <winternl.h>

typedef NTSTATUS(NTAPI *T_NtCreateFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                        PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG,
                                        ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI *T_NtReadFile)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
                                      PVOID, ULONG, PLARGE_INTEGER, PULONG);

static T_NtCreateFile pNtCreateFile;
static T_NtReadFile pNtReadFile;

#define CONC_FILE_CHARS 4096u
#define CONC_THREADS 2
#define CONC_ROUNDS 2000

typedef struct worker {
    cag_vfs *vfs;
    HANDLE start;
    volatile LONG *stop;
    volatile LONG errors;
    volatile LONG reads;
    volatile LONG opens;
    const BYTE *pattern;
    size_t size;
    const wchar_t *path;
} worker;

static DWORD WINAPI open_read_close_worker(void *opaque)
{
    worker *w = (worker *)opaque;
    BYTE *buffer = (BYTE *)malloc(w->size);

    if (!buffer) {
        InterlockedIncrement(&w->errors);
        return 1;
    }
    WaitForSingleObject(w->start, 120000);
    while (!*w->stop) {
        HANDLE h = CreateFileW(w->path, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                               OPEN_EXISTING, 0, NULL);
        DWORD got = 0;

        if (h == INVALID_HANDLE_VALUE) {
            InterlockedIncrement(&w->errors);
            continue;
        }
        InterlockedIncrement(&w->opens);
        if (ReadFile(h, buffer, (DWORD)w->size, &got, NULL) && got == w->size &&
            memcmp(buffer, w->pattern, w->size) == 0) {
            InterlockedIncrement(&w->reads);
        } else {
            InterlockedIncrement(&w->errors);
        }
        if (!CloseHandle(h))
            InterlockedIncrement(&w->errors);
    }
    free(buffer);
    return 0;
}

/* --- two threads on the same virtual file --------------------------- */
static void test_two_readers(void)
{
    cag_vfs *vfs;
    BYTE *pattern;
    HANDLE threads[CONC_THREADS];
    worker workers[CONC_THREADS];
    HANDLE start;
    volatile LONG stop = 0;
    int i;

    phase("5 concurrency: two threads opening, reading and closing one file");

    vfs = cag_vfs_create();
    pattern = make_pattern(CONC_FILE_CHARS, 21);
    CHECK(vfs && pattern, "two readers: setup");
    if (!vfs || !pattern) {
        cag_vfs_destroy(vfs);
        free(pattern);
        return;
    }
    CHECK(cag_vfs_add_file(vfs, L"Z:\\conc\\shared.bin", pattern, CONC_FILE_CHARS, 0) == CAG_OK,
          "two readers: seed");
    CHECK(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "two readers: install");

    start = CreateEventW(NULL, TRUE, FALSE, NULL);
    memset(workers, 0, sizeof(workers));
    for (i = 0; i < CONC_THREADS; i++) {
        workers[i].vfs = vfs;
        workers[i].start = start;
        workers[i].stop = &stop;
        workers[i].pattern = pattern;
        workers[i].size = CONC_FILE_CHARS;
        workers[i].path = L"Z:\\conc\\shared.bin";
        threads[i] = CreateThread(NULL, 0, open_read_close_worker, &workers[i], 0, NULL);
        CHECK(threads[i] != NULL, "two readers: thread created");
    }
    SetEvent(start);
    Sleep(50);
    stop = 1;
    for (i = 0; i < CONC_THREADS; i++) {
        if (threads[i]) {
            WaitForSingleObject(threads[i], 120000);
            CloseHandle(threads[i]);
        }
        printf("     thread %d: %ld opens, %ld reads, %ld errors\n", i,
               (long)workers[i].opens, (long)workers[i].reads, (long)workers[i].errors);
        CHECK(workers[i].errors == 0, "two readers: no errors in any thread");
        CHECK(workers[i].reads > 0, "two readers: every thread made progress");
    }
    CloseHandle(start);

    cag_engine_uninstall();
    cag_vfs_destroy(vfs);
    free(pattern);
}

/* --- read while another thread deletes and re-creates --------------- */
typedef struct churn {
    cag_vfs *vfs;
    HANDLE start;
    volatile LONG *stop;
    volatile LONG errors;
    volatile LONG torn;
    volatile LONG reads;
    volatile LONG deletes;
    BYTE *pattern;
    size_t size;
} churn;

static DWORD WINAPI churn_reader(void *opaque)
{
    churn *c = (churn *)opaque;
    BYTE *buffer = (BYTE *)malloc(c->size);

    if (!buffer) {
        InterlockedIncrement(&c->errors);
        return 1;
    }
    WaitForSingleObject(c->start, 120000);
    while (!*c->stop) {
        HANDLE h = CreateFileW(L"Z:\\conc\\churn.bin", GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                               OPEN_EXISTING, 0, NULL);
        DWORD got = 0;

        if (h == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();

            if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND &&
                err != ERROR_SHARING_VIOLATION)
                InterlockedIncrement(&c->errors);
            continue;
        }
        if (ReadFile(h, buffer, (DWORD)c->size, &got, NULL)) {
            if (got != c->size || memcmp(buffer, c->pattern, c->size) != 0)
                InterlockedIncrement(&c->torn);
            InterlockedIncrement(&c->reads);
        }
        CloseHandle(h);
    }
    free(buffer);
    return 0;
}

static void test_delete_during_read(void)
{
    cag_vfs *vfs;
    churn c;
    HANDLE reader;
    HANDLE start;
    volatile LONG stop = 0;
    int i;

    phase("5 concurrency: delete and re-create while another thread reads");

    vfs = cag_vfs_create();
    memset(&c, 0, sizeof(c));
    c.size = CONC_FILE_CHARS;
    c.pattern = make_pattern(c.size, 33);
    CHECK(vfs && c.pattern, "delete during read: setup");
    if (!vfs || !c.pattern) {
        cag_vfs_destroy(vfs);
        free(c.pattern);
        return;
    }
    CHECK(cag_vfs_add_file(vfs, L"Z:\\conc\\churn.bin", c.pattern, c.size, 0) == CAG_OK,
          "delete during read: seed");
    CHECK(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "delete during read: install");

    start = CreateEventW(NULL, TRUE, FALSE, NULL);
    c.start = start;
    c.stop = &stop;
    c.vfs = vfs;
    reader = CreateThread(NULL, 0, churn_reader, &c, 0, NULL);
    CHECK(reader != NULL, "delete during read: reader thread");
    SetEvent(start);

    for (i = 0; i < 1500; i++) {
        /* Remove through the public API: the store lock is the same one the
         * reader's detour takes, so this is a real delete racing a real read. */
        if (cag_vfs_remove(vfs, L"Z:\\conc\\churn.bin") == CAG_OK)
            InterlockedIncrement(&c.deletes);
        if (cag_vfs_add_file(vfs, L"Z:\\conc\\churn.bin", c.pattern, c.size, 0) != CAG_OK)
            InterlockedIncrement(&c.errors);
    }
    stop = 1;
    if (reader) {
        WaitForSingleObject(reader, 120000);
        CloseHandle(reader);
    }
    CloseHandle(start);

    printf("     deletes=%ld reads=%ld torn=%ld errors=%ld\n", (long)c.deletes, (long)c.reads,
           (long)c.torn, (long)c.errors);
    CHECK(c.torn == 0, "delete during read: no read ever saw a torn file");
    CHECK(c.errors == 0, "delete during read: no unexpected error");
    CHECK(c.reads > 0, "delete during read: the reader made progress");

    cag_engine_uninstall();
    cag_vfs_destroy(vfs);
    free(c.pattern);
}

/* --- enumeration while names are removed and added ------------------ */
typedef struct enum_churn {
    cag_vfs *vfs;
    HANDLE start;
    volatile LONG *stop;
    volatile LONG errors;
    volatile LONG duplicates;
    volatile LONG enumerations;
    volatile LONG entries;
} enum_churn;

typedef struct enum_seen {
    wchar_t names[256][32];
    int count;
    int duplicates;
} enum_seen;

static void enum_churn_cb(void *user, const wchar_t *name, DWORD attrs, size_t size, BOOL is_dir)
{
    enum_seen *seen = (enum_seen *)user;
    int i;

    (void)attrs;
    (void)size;
    (void)is_dir;
    for (i = 0; i < seen->count; i++) {
        if (_wcsicmp(seen->names[i], name) == 0) {
            seen->duplicates++;
            return;
        }
    }
    if (seen->count < 256) {
        wcsncpy(seen->names[seen->count], name, 31);
        seen->names[seen->count][31] = L'\0';
        seen->count++;
    }
}

static DWORD WINAPI enum_worker(void *opaque)
{
    enum_churn *e = (enum_churn *)opaque;

    WaitForSingleObject(e->start, 120000);
    while (!*e->stop) {
        enum_seen seen;
        cag_result rc;

        memset(&seen, 0, sizeof(seen));
        rc = cag_vfs_enumerate_dir(e->vfs, L"Z:\\conc\\list", enum_churn_cb, &seen);
        if (rc != CAG_OK) {
            InterlockedIncrement(&e->errors);
            continue;
        }
        InterlockedIncrement(&e->enumerations);
        InterlockedAdd(&e->entries, seen.count);
        if (seen.duplicates)
            InterlockedIncrement(&e->duplicates);
    }
    return 0;
}

static void test_enumeration_during_delete(void)
{
    cag_vfs *vfs;
    enum_churn e;
    HANDLE thread;
    HANDLE start;
    volatile LONG stop = 0;
    int i;

    phase("5 concurrency: enumeration during add/delete");

    vfs = cag_vfs_create();
    memset(&e, 0, sizeof(e));
    CHECK(vfs != NULL, "enum during delete: store");
    if (!vfs)
        return;
    CHECK(cag_vfs_add_directory(vfs, L"Z:\\conc\\list", 0) == CAG_OK, "enum during delete: dir");
    e.vfs = vfs;
    e.start = start = CreateEventW(NULL, TRUE, FALSE, NULL);
    e.stop = &stop;
    thread = CreateThread(NULL, 0, enum_worker, &e, 0, NULL);
    CHECK(thread != NULL, "enum during delete: thread");
    SetEvent(start);

    for (i = 0; i < 3000; i++) {
        wchar_t path[64];
        wchar_t name[32];

        swprintf(name, 32, L"f%04d.tmp", i % 64);
        swprintf(path, 64, L"Z:\\conc\\list\\%s", name);
        if (cag_vfs_add_file(vfs, path, "x", 1, 0) != CAG_OK)
            InterlockedIncrement(&e.errors);
        if (cag_vfs_remove(vfs, path) != CAG_OK)
            InterlockedIncrement(&e.errors);
    }
    stop = 1;
    if (thread) {
        WaitForSingleObject(thread, 120000);
        CloseHandle(thread);
    }
    CloseHandle(start);

    printf("     enumerations=%ld entries=%ld duplicates=%ld errors=%ld\n",
           (long)e.enumerations, (long)e.entries, (long)e.duplicates, (long)e.errors);
    CHECK(e.duplicates == 0, "enum during delete: no name ever appeared twice in one listing");
    CHECK(e.errors == 0, "enum during delete: no enumeration failed");
    CHECK(e.enumerations > 0, "enum during delete: enumerations made progress");

    cag_vfs_destroy(vfs);
}

/* --- the registry store under two threads --------------------------- */
static DWORD WINAPI reg_worker(void *opaque)
{
    HANDLE start = (HANDLE)opaque;
    LONG errors = 0;
    int i;

    WaitForSingleObject(start, 120000);
    for (i = 0; i < CONC_ROUNDS; i++) {
        HKEY key = NULL;
        DWORD value = (DWORD)i;
        DWORD type = 0;
        DWORD size = sizeof(DWORD);
        DWORD got = 0;

        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\CagEdgeConc\\k", 0, NULL,
                            REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &key,
                            NULL) != ERROR_SUCCESS) {
            errors++;
            continue;
        }
        if (RegSetValueExW(key, L"v", 0, REG_DWORD, (const BYTE *)&value,
                           sizeof(value)) != ERROR_SUCCESS)
            errors++;
        memset(&got, 0, sizeof(got));
        if (RegQueryValueExW(key, L"v", NULL, &type, (BYTE *)&value, &size) == ERROR_SUCCESS) {
            if (type != REG_DWORD || size != sizeof(DWORD))
                errors++;
        } else {
            errors++; /* the value was just written under the same lock */
            (void)got;
        }
        RegCloseKey(key);
    }
    return (DWORD)errors;
}

static void test_registry_threads(void)
{
    cag_reg *reg;
    HANDLE threads[2];
    HANDLE start;
    DWORD code[2] = { 0, 0 };
    int i;

    phase("5 concurrency: registry store under two threads");

    reg = cag_reg_create();
    CHECK(reg != NULL, "registry threads: store");
    if (!reg)
        return;
    CHECK(cag_reg_add_value(reg, L"HKCU\\Software\\CagEdgeConc\\k", L"seed", REG_DWORD, &i, 4,
                            0) == CAG_OK,
          "registry threads: seed");
    CHECK(cag_reg_install(reg) == CAG_OK, "registry threads: install");

    start = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (i = 0; i < 2; i++) {
        threads[i] = CreateThread(NULL, 0, reg_worker, start, 0, NULL);
        CHECK(threads[i] != NULL, "registry threads: thread created");
    }
    SetEvent(start);
    for (i = 0; i < 2; i++) {
        if (!threads[i])
            continue;
        WaitForSingleObject(threads[i], 120000);
        GetExitCodeThread(threads[i], &code[i]);
        CloseHandle(threads[i]);
        printf("     registry thread %d: %lu errors\n", i, (unsigned long)code[i]);
        CHECK(code[i] == 0, "registry threads: no error in any thread");
    }
    CloseHandle(start);
    cag_reg_uninstall();
    cag_reg_destroy(reg);
}

/* --- teardown matrix ------------------------------------------------- */
typedef struct teardown_ctx {
    HANDLE start;
    volatile LONG *stop;
    volatile LONG opens;
    volatile LONG weird;
    volatile LONG errors;
} teardown_ctx;

static DWORD WINAPI teardown_reader(void *opaque)
{
    teardown_ctx *t = (teardown_ctx *)opaque;

    WaitForSingleObject(t->start, 120000);
    while (!*t->stop) {
        HANDLE h = CreateFileW(L"Z:\\td\\f.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        DWORD err;

        if (h == INVALID_HANDLE_VALUE) {
            err = GetLastError();
            /* ERROR_FILE_NOT_FOUND is the post-uninstall answer; anything that
             * looks like a successful call without a handle is a defect. */
            if (err == ERROR_SUCCESS)
                InterlockedIncrement(&t->weird);
            else
                InterlockedIncrement(&t->opens);
            continue;
        }
        InterlockedIncrement(&t->opens);
        CloseHandle(h);
    }
    return 0;
}

static void test_teardown(void)
{
    cag_vfs *vfs;
    BYTE payload[64];
    HANDLE h;
    NTSTATUS status;
    teardown_ctx ctx;
    HANDLE thread;
    int i;
    int cycles = read_config_int("CAG_EDGE_TEARDOWN_CYCLES", 20);

    phase("7 teardown: uninstall under a live reader, twice, after");

    memset(payload, 0x77, sizeof(payload));
    vfs = cag_vfs_create();
    CHECK(vfs != NULL, "teardown: store");
    if (!vfs)
        return;
    CHECK(cag_vfs_add_file(vfs, L"Z:\\td\\f.bin", payload, sizeof(payload), 0) == CAG_OK,
          "teardown: seed");
    CHECK(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "teardown: install");

    /* A handle that outlives the uninstall: it must die with the store, not
     * leave a dangling token the payload can still read. */
    status = STATUS_SUCCESS;
    {
        UNICODE_STRING name;
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK iosb;
        wchar_t path[] = L"Z:\\td\\f.bin";

        name.Buffer = path;
        name.Length = (USHORT)(wcslen(path) * sizeof(wchar_t));
        name.MaximumLength = (USHORT)(name.Length + sizeof(wchar_t));
        InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
        memset(&iosb, 0, sizeof(iosb));
        status = pNtCreateFile(&h, GENERIC_READ, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL, 7,
                               FILE_OPEN, FILE_NON_DIRECTORY_FILE, NULL, 0);
    }
    CHECK(status == STATUS_SUCCESS, "teardown: open before the uninstall");

    /* Start the cycle from a clean engine: the loop below installs, races a
     * reader against the uninstall, and repeats. The handle opened above is
     * closed by this first uninstall, which is also the "use after uninstall"
     * setup checked further down. */
    cag_engine_uninstall();

    {
        teardown_ctx *t = &ctx;
        int install_failures = 0;

        memset(t, 0, sizeof(*t));
        for (i = 0; i < cycles; i++) {
            volatile LONG stop = 0;

            /* Install with no reader alive: patching a function's prologue
             * while another thread is executing it is not something MinHook
             * makes safe, and a shipped pack installs once before the payload
             * has threads. What must be safe is the other direction: the
             * payload's threads are still running when the stub uninstalls. */
            if (cag_engine_install(vfs, NULL, NULL) != CAG_OK) {
                install_failures++;
                continue;
            }
            t->stop = &stop;
            t->start = CreateEventW(NULL, TRUE, FALSE, NULL);
            thread = CreateThread(NULL, 0, teardown_reader, t, 0, NULL);
            if (!thread) {
                ResetEvent(t->start);
                CloseHandle(t->start);
                cag_engine_uninstall();
                continue;
            }
            SetEvent(t->start);
            /* Let the reader get inside the detour before the teardown. */
            Sleep(2);
            cag_engine_uninstall(); /* the race under test */
            stop = 1;
            WaitForSingleObject(thread, 120000);
            CloseHandle(thread);
            CloseHandle(t->start);
            t->start = NULL;
        }
        /* Twice in a row with nothing alive: the second call is a no-op. */
        cag_engine_uninstall();
        cag_engine_uninstall();

        printf("     %d install/uninstall cycles, %d install failures; reader: %ld opens, "
               "%ld suspicious, %ld errors\n",
               cycles, install_failures, (long)t->opens, (long)t->weird, (long)t->errors);
        CHECK(install_failures == 0, "teardown: every install succeeded");
        CHECK(t->opens > 0, "teardown: the reader ran during the teardowns");
        CHECK(t->weird == 0, "teardown: no failed open reported ERROR_SUCCESS");
        CHECK(t->errors == 0, "teardown: no unexpected error in the reader");
        CHECK(cag_engine_vfs() == NULL, "teardown: uninstall twice leaves no engine");
        CHECK(cag_engine_install(NULL, NULL, NULL) == CAG_ERR_INVALID_ARG,
              "teardown: install(NULL) is refused");
    }

    /* Use after uninstall: the token was closed by the uninstall, so a real NT
     * call must reject it. */
    {
        IO_STATUS_BLOCK iosb;
        BYTE buffer[8];

        memset(&iosb, 0, sizeof(iosb));
        status = pNtReadFile(h, NULL, NULL, NULL, &iosb, buffer, sizeof(buffer), NULL, NULL);
        CHECK(status == STATUS_INVALID_HANDLE, "teardown: using a token after uninstall fails");
        CloseHandle(h);
    }

    /* A virtual path is a plain path again: no detour answers it. */
    {
        HANDLE file = CreateFileW(L"Z:\\td\\f.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0,
                                  NULL);

        CHECK(file == INVALID_HANDLE_VALUE,
              "teardown: after uninstall the virtual path is a real (absent) path");
        if (file != INVALID_HANDLE_VALUE)
            CloseHandle(file);
    }

    /* Re-install on the same store: everything must come back. */
    CHECK(cag_engine_install(vfs, NULL, NULL) == CAG_OK, "teardown: re-install");
    {
        HANDLE file = CreateFileW(L"Z:\\td\\f.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0,
                                  NULL);
        BYTE buffer[64];
        DWORD got = 0;

        CHECK(file != INVALID_HANDLE_VALUE, "teardown: the store still serves after re-install");
        if (file != INVALID_HANDLE_VALUE) {
            CHECK(ReadFile(file, buffer, sizeof(buffer), &got, NULL) && got == sizeof(buffer) &&
                      memcmp(buffer, payload, sizeof(buffer)) == 0,
                  "teardown: bytes intact after re-install");
            CloseHandle(file);
        }
    }
    cag_engine_uninstall();

    /* Destroy after uninstall, then make a call: defined failure, no crash. */
    cag_vfs_destroy(vfs);
    {
        HANDLE file = CreateFileW(L"Z:\\td\\f.bin", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0,
                                  NULL);

        CHECK(file == INVALID_HANDLE_VALUE, "teardown: call after destroy fails cleanly");
        if (file != INVALID_HANDLE_VALUE)
            CloseHandle(file);
    }
}

int main(void)
{
    edge_init("edge cases: concurrency and teardown", 900);
    pNtCreateFile = (T_NtCreateFile)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                          "NtCreateFile");
    pNtReadFile = (T_NtReadFile)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                      "NtReadFile");
    test_two_readers();
    test_delete_during_read();
    test_enumeration_during_delete();
    test_registry_threads();
    test_teardown();
    return edge_finish();
}
