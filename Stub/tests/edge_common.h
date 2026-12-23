/*
 * Shared scaffolding for the edge-case suites (test_edge, test_edge_conc).
 *
 * Every check prints "PASS <name>" or "FAIL <name>"; the process exits 0 only
 * when every check passed. A watchdog thread turns a hang into a failure: if
 * the suite has not finished within its budget, it prints the phase that was
 * running and terminates the process with a distinct exit code. A hung suite
 * must never be indistinguishable from a slow one.
 */
#ifndef CAG_TEST_EDGE_COMMON_H
#define CAG_TEST_EDGE_COMMON_H

#include <windows.h>
#include <psapi.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_NO_MORE_FILES
#define STATUS_NO_MORE_FILES ((NTSTATUS)0x80000006L)
#endif
#ifndef STATUS_NO_SUCH_FILE
#define STATUS_NO_SUCH_FILE ((NTSTATUS)0xC000000FL)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_PATH_NOT_FOUND
#define STATUS_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xC000003AL)
#endif
#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#endif
#ifndef STATUS_OBJECT_NAME_INVALID
#define STATUS_OBJECT_NAME_INVALID ((NTSTATUS)0xC0000033L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_INVALID_INFO_CLASS
#define STATUS_INVALID_INFO_CLASS ((NTSTATUS)0xC0000003L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif
#ifndef STATUS_END_OF_FILE
#define STATUS_END_OF_FILE ((NTSTATUS)0xC0000011L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_INVALID_DEVICE_REQUEST
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#endif
#ifndef STATUS_DIRECTORY_NOT_EMPTY
#define STATUS_DIRECTORY_NOT_EMPTY ((NTSTATUS)0xC0000101L)
#endif
#ifndef STATUS_FILE_IS_A_DIRECTORY
#define STATUS_FILE_IS_A_DIRECTORY ((NTSTATUS)0xC00000BAL)
#endif
#ifndef STATUS_NOT_A_DIRECTORY
#define STATUS_NOT_A_DIRECTORY ((NTSTATUS)0xC0000103L)
#endif
#ifndef STATUS_INSUFFICIENT_RESOURCES
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#endif
#ifndef STATUS_DISK_FULL
#define STATUS_DISK_FULL ((NTSTATUS)0xC000007FL)
#endif
#ifndef STATUS_IO_DEVICE_ERROR
#define STATUS_IO_DEVICE_ERROR ((NTSTATUS)0xC0000185L)
#endif

/* --------------------------------------------------------------- checks */

static int g_checks;
static int g_failures;
static const char *g_phase = "startup";

static void check(BOOL ok, const char *name)
{
    g_checks++;
    if (!ok) {
        g_failures++;
        printf("FAIL %s\n", name);
    } else {
        printf("PASS %s\n", name);
    }
    fflush(stdout);
}

static void phase(const char *name)
{
    g_phase = name;
    printf("---- %s\n", name);
    fflush(stdout);
}

#define CHECK(cond, name) check((cond) ? TRUE : FALSE, name)

static int read_config_int(const char *name, int fallback)
{
    const char *text = getenv(name);
    int value;

    if (!text || !*text)
        return fallback;
    value = atoi(text);
    return value > 0 ? value : fallback;
}

/* ------------------------------------------------------------- watchdog */

static HANDLE g_done_event;
static DWORD g_watchdog_seconds = 300;

static DWORD WINAPI watchdog_thread(void *started_opaque)
{
    DWORD wait;

    /*
     * Tell edge_init the watchdog is armed before doing anything else. The
     * thread's one-time start-up bookkeeping is allocated by then; without
     * this handshake it could land inside the first measured window and be
     * reported as a leak in whatever operation that window ran (the first
     * allocation sweep, k=1). An empty-body sweep reproduced it, so it was
     * never the operation under test.
     */
    SetEvent((HANDLE)started_opaque);
    wait = WaitForSingleObject(g_done_event, g_watchdog_seconds * 1000u);
    if (wait == WAIT_TIMEOUT) {
        fflush(stdout);
        fprintf(stderr, "EDGE TIMEOUT: phase '%s' did not finish within %lu s\n", g_phase,
                (unsigned long)g_watchdog_seconds);
        fflush(stderr);
        TerminateProcess(GetCurrentProcess(), 3);
    }
    return 0;
}

static void edge_init(const char *title, DWORD budget_seconds)
{
    HANDLE thread;
    HANDLE started;

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    g_watchdog_seconds = budget_seconds;
    printf("== %s\n", title);
    g_done_event = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* Wait until the watchdog has started so its one-time thread start-up
     * allocation happens before any test takes a heap baseline. */
    started = CreateEventW(NULL, TRUE, FALSE, NULL);
    thread = CreateThread(NULL, 0, watchdog_thread, started, 0, NULL);
    if (thread) {
        if (started)
            WaitForSingleObject(started, 5000);
        CloseHandle(thread);
    }
    if (started)
        CloseHandle(started);
}

static int edge_finish(void)
{
    if (g_done_event)
        SetEvent(g_done_event);
    if (g_failures == 0) {
        printf("ALL PASS (%d checks)\n", g_checks);
        return 0;
    }
    printf("%d FAILED of %d checks\n", g_failures, g_checks);
    return 1;
}

/* ---------------------------------------------------- process accounting */

typedef struct heap_state {
    size_t blocks;
    size_t bytes;
} heap_state;

/*
 * Live blocks and bytes in the process heap. The static CRT (/MT) allocates
 * from this heap, so a block that is never freed shows up here. Deltas are
 * what the leak checks compare; absolute values mean nothing.
 */
static BOOL heap_state_now(heap_state *out)
{
    HANDLE heap = GetProcessHeap();
    PROCESS_HEAP_ENTRY entry;
    size_t blocks = 0;
    size_t bytes = 0;
    BOOL ok;

    memset(out, 0, sizeof(*out));
    if (!HeapLock(heap))
        return FALSE;
    memset(&entry, 0, sizeof(entry));
    entry.lpData = NULL;
    while (HeapWalk(heap, &entry)) {
        if (entry.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
            blocks++;
            bytes += entry.cbData;
        }
    }
    ok = GetLastError() == ERROR_NO_MORE_ITEMS;
    HeapUnlock(heap);
    out->blocks = blocks;
    out->bytes = bytes;
    return ok;
}

/* Sizes of the blocks that are live now but were not in `before`. Debug aid:
 * a leak of a known size usually names the structure that leaked. */
typedef struct heap_block {
    void *ptr;
    size_t size;
} heap_block;

static size_t heap_collect(heap_block *out, size_t cap)
{
    HANDLE heap = GetProcessHeap();
    PROCESS_HEAP_ENTRY entry;
    size_t count = 0;

    if (!HeapLock(heap))
        return 0;
    memset(&entry, 0, sizeof(entry));
    entry.lpData = NULL;
    while (HeapWalk(heap, &entry)) {
        if ((entry.wFlags & PROCESS_HEAP_ENTRY_BUSY) && count < cap) {
            out[count].ptr = entry.lpData;
            out[count].size = entry.cbData;
            count++;
        }
    }
    HeapUnlock(heap);
    return count;
}

static void heap_report_new(const heap_state *before, const char *label)
{
    static heap_block old_blocks[8192];
    static heap_block new_blocks[8192];
    size_t old_count = heap_collect(old_blocks, 8192);
    size_t new_count = heap_collect(new_blocks, 8192);
    size_t i;
    int shown = 0;

    (void)before;
    printf("     new blocks after %s:", label);
    for (i = 0; i < new_count; i++) {
        size_t j;
        BOOL found = FALSE;

        for (j = 0; j < old_count; j++) {
            if (old_blocks[j].ptr == new_blocks[i].ptr) {
                found = TRUE;
                break;
            }
        }
        if (!found && shown < 12) {
            printf(" %llu", (unsigned long long)new_blocks[i].size);
            shown++;
        }
    }
    printf("\n");
}

static DWORD process_handle_count(void)
{
    DWORD count = 0;

    if (!GetProcessHandleCount(GetCurrentProcess(), &count))
        return (DWORD)-1;
    return count;
}

static ULONGLONG process_private_bytes(void)
{
    PROCESS_MEMORY_COUNTERS_EX counters;

    memset(&counters, 0, sizeof(counters));
    if (!GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&counters,
                              sizeof(counters)))
        return 0;
    return (ULONGLONG)counters.PrivateUsage;
}

static void report_delta(const char *what, long long blocks, long long bytes,
                         long long handles, long long private_bytes)
{
    printf("     %s: blocks %+lld, heap bytes %+lld, handles %+lld, private bytes %+lld\n", what,
           blocks, bytes, handles, private_bytes);
    fflush(stdout);
}

/* ------------------------------------------------------------ utilities */

static BYTE *make_pattern(size_t size, unsigned seed)
{
    BYTE *data = (BYTE *)malloc(size);
    size_t i;

    if (!data)
        return NULL;
    for (i = 0; i < size; i++)
        data[i] = (BYTE)((i * 31u + seed) & 0xFFu);
    return data;
}

static wchar_t *wide_printf(const wchar_t *fmt, ...)
{
    wchar_t buffer[4096];
    va_list ap;
    size_t chars;

    va_start(ap, fmt);
    _vsnwprintf_s(buffer, sizeof(buffer) / sizeof(buffer[0]), _TRUNCATE, fmt, ap);
    va_end(ap);
    buffer[sizeof(buffer) / sizeof(buffer[0]) - 1] = L'\0';
    chars = wcslen(buffer);
    {
        wchar_t *copy = (wchar_t *)malloc((chars + 1) * sizeof(wchar_t));

        if (copy)
            memcpy(copy, buffer, (chars + 1) * sizeof(wchar_t));
        return copy;
    }
}

/* A fresh, empty directory under %TEMP% that the caller may fill. */
static BOOL temp_dir(wchar_t *out, size_t cch, const wchar_t *leaf)
{
    wchar_t base[MAX_PATH];
    DWORD len = GetTempPathW((DWORD)(sizeof(base) / sizeof(base[0])), base);

    if (len == 0 || len >= sizeof(base) / sizeof(base[0]))
        return FALSE;
    if (swprintf(out, cch, L"%s%s%lu-%llu", base, leaf, (unsigned long)GetCurrentProcessId(),
                 (unsigned long long)GetTickCount64()) < 0)
        return FALSE;
    if (!CreateDirectoryW(out, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
        return FALSE;
    return TRUE;
}

#endif /* CAG_TEST_EDGE_COMMON_H */
