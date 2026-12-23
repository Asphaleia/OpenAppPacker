/*
 * payload_tls.c -- fixture that genuinely uses image TLS.
 *
 * Built from this tree it has:
 *   - a real IMAGE_TLS_DIRECTORY (the __declspec(thread) variable forces one;
 *     the test re-checks the built PE rather than trusting that),
 *   - two callbacks registered through .CRT$XLB, so the intra-module order is
 *     observable as well as the reason codes,
 *   - a __declspec(thread) variable with a non-zero initializer that main and
 *     a second thread both read and write, so per-thread blocks are visible,
 *   - a thread of its own, so DLL_THREAD_ATTACH / DLL_THREAD_DETACH happen.
 *
 * Two output channels on purpose:
 *
 *   stdout  -- for a human running the fixture directly: the TLS index, the
 *              per-thread block pointers and the observed values.
 *   a trace file named by CAG_TLS_TRACE -- one line per event, written with
 *              raw CreateFileW/WriteFile. The TLS callback runs before this
 *              image's CRT is initialized (PROCESS_ATTACH) and after it is
 *              gone (PROCESS_DETACH), so the trace may not use stdio; a suite
 *              that maps this image in-process also cannot read its own
 *              stdout, so every value the test needs goes through the trace.
 *
 * Trace grammar (one record per line, tokens separated by single spaces):
 *
 *   EV <cb_first|cb_second|ENTRY|ENTRY_END|WORKER_BEGIN|WORKER_END> <REASON>
 *      tid=<decimal> var=<decimal> mod=<0xhex>
 *   VAL <name> <decimal|0xhex>
 *   SEQ <reason> <reason> ...          (reason codes in callback order)
 *
 * The callbacks read the thread-local variable. A loader that runs them
 * before installing the block faults here instead of reporting a wrong value,
 * which is exactly the point: the real loader installs TLS data for the
 * loading thread before DLL_PROCESS_ATTACH (measured on Windows 11: the
 * callback sees the declared initializer).
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TLS_INITIAL 4242
#define TLS_MAIN    5150
#define TLS_WORKER  9090

#define TLS_TRACE_ENV L"CAG_TLS_TRACE"

/* ------------------------------------------------------- thread-local data */

static __declspec(thread) int g_tls_value = TLS_INITIAL;

/*
 * Whether this run may touch the thread-local variable. The suite runs this
 * fixture two ways: with the real TLS directory, where the mapper installs a
 * static TLS index and CAG_TLS_VARS=1 exercises the values, and with the
 * template patched away, where CAG_TLS_VARS=0 keeps every access out.
 */
static int g_use_vars;

/* ------------------------------------------------------------- event trace */

#define TLS_MAX_EVENTS 16

static HANDLE        g_trace_file = INVALID_HANDLE_VALUE;
static volatile LONG g_trace_lock;
static int           g_trace_path_done;
static wchar_t       g_trace_path[MAX_PATH];

static volatile LONG g_event_count;
static int           g_event_reason[TLS_MAX_EVENTS];

static void trace_lock(void)
{
    while (InterlockedExchange(&g_trace_lock, 1) != 0)
        Sleep(0);
}

static void trace_unlock(void)
{
    InterlockedExchange(&g_trace_lock, 0);
}

static char *put_text(char *p, const char *text)
{
    while (*text)
        *p++ = *text++;
    return p;
}

static char *put_uint(char *p, unsigned long value)
{
    char tmp[24];
    int n = 0;

    do {
        tmp[n++] = (char)('0' + (int)(value % 10));
        value /= 10;
    } while (value != 0 && n < (int)sizeof(tmp));
    while (n > 0)
        *p++ = tmp[--n];
    return p;
}

static char *put_ptr(char *p, const void *ptr)
{
    static const char hex[] = "0123456789abcdef";
    unsigned long long value = (unsigned long long)(ULONG_PTR)ptr;
    char tmp[16];
    int n = 0;

    do {
        tmp[n++] = hex[value & 0xF];
        value >>= 4;
    } while (value != 0 && n < (int)sizeof(tmp));
    *p++ = '0';
    *p++ = 'x';
    while (n > 0)
        *p++ = tmp[--n];
    return p;
}

static void trace_append(const char *line, size_t length)
{
    DWORD wrote = 0;

    trace_lock();
    if (!g_trace_path_done) {
        DWORD n;
        DWORD cap = (DWORD)(sizeof(g_trace_path) / sizeof(g_trace_path[0]));

        g_trace_path_done = 1;
        n = GetEnvironmentVariableW(TLS_TRACE_ENV, g_trace_path, cap);
        if (n == 0 || n >= cap)
            g_trace_path[0] = L'\0';
    }
    if (g_trace_path[0] != L'\0' && g_trace_file == INVALID_HANDLE_VALUE) {
        /* FILE_SHARE_DELETE lets the suite remove the per-run directory while
         * this handle is still open; the payload keeps it for its whole life. */
        g_trace_file = CreateFileW(g_trace_path, FILE_APPEND_DATA,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                   OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (g_trace_file != INVALID_HANDLE_VALUE)
        WriteFile(g_trace_file, line, (DWORD)length, &wrote, NULL);
    trace_unlock();
}

static void trace_event(const char *tag, const char *reason, unsigned long value,
                        const void *module)
{
    char line[224];
    char *p = line;

    p = put_text(p, "EV ");
    p = put_text(p, tag);
    *p++ = ' ';
    p = put_text(p, reason);
    p = put_text(p, " tid=");
    p = put_uint(p, GetCurrentThreadId());
    p = put_text(p, " var=");
    p = put_uint(p, value);
    p = put_text(p, " mod=");
    p = put_ptr(p, module);
    p = put_text(p, "\r\n");
    trace_append(line, (size_t)(p - line));
}

static void trace_value(const char *name, unsigned long value)
{
    char line[128];
    char *p = line;

    p = put_text(p, "VAL ");
    p = put_text(p, name);
    *p++ = ' ';
    p = put_uint(p, value);
    p = put_text(p, "\r\n");
    trace_append(line, (size_t)(p - line));
}

static void trace_pointer(const char *name, const void *value)
{
    char line[128];
    char *p = line;

    p = put_text(p, "VAL ");
    p = put_text(p, name);
    *p++ = ' ';
    p = put_ptr(p, value);
    p = put_text(p, "\r\n");
    trace_append(line, (size_t)(p - line));
}

static void trace_sequence(void)
{
    char line[192];
    char *p = line;
    LONG count = InterlockedCompareExchange(&g_event_count, 0, 0);
    LONG i;

    p = put_text(p, "SEQ");
    for (i = 0; i < count && i < TLS_MAX_EVENTS; i++) {
        *p++ = ' ';
        p = put_uint(p, (unsigned long)g_event_reason[i]);
    }
    p = put_text(p, "\r\n");
    trace_append(line, (size_t)(p - line));
}

static void record_reason(DWORD reason)
{
    LONG slot = InterlockedIncrement(&g_event_count) - 1;

    if (slot >= 0 && slot < TLS_MAX_EVENTS)
        g_event_reason[slot] = (int)reason;
}

/*
 * The thread-local value as seen by a callback. Defined next to the TLS
 * directory helpers below; declared here because the callbacks come first.
 */
static unsigned long safe_tls_value(PVOID module);

/* ------------------------------------------------------------ TLS callbacks */

static const char *reason_name(DWORD reason)
{
    switch (reason) {
    case DLL_PROCESS_ATTACH: return "PROCESS_ATTACH";
    case DLL_PROCESS_DETACH: return "PROCESS_DETACH";
    case DLL_THREAD_ATTACH:  return "THREAD_ATTACH";
    case DLL_THREAD_DETACH:  return "THREAD_DETACH";
    default:                 return "UNKNOWN";
    }
}

static void NTAPI tls_callback_first(PVOID module, DWORD reason, PVOID reserved)
{
    (void)reserved;
    record_reason(reason);
    trace_event("cb_first", reason_name(reason), safe_tls_value(module), module);
}

static void NTAPI tls_callback_second(PVOID module, DWORD reason, PVOID reserved)
{
    (void)reserved;
    record_reason(reason);
    trace_event("cb_second", reason_name(reason), safe_tls_value(module), module);
}

#pragma section(".CRT$XLB", long, read)
__declspec(allocate(".CRT$XLB")) static PIMAGE_TLS_CALLBACK g_tls_cb_first = tls_callback_first;
__declspec(allocate(".CRT$XLB")) static PIMAGE_TLS_CALLBACK g_tls_cb_second = tls_callback_second;

/* ------------------------------------------------------------- self image */

/*
 * The mapped payload is not the process's main module, so GetModuleHandleW(NULL)
 * does not name it. The image was mapped (or loaded) as one allocation, so the
 * allocation base of any address inside it is its base.
 */
static const unsigned char *self_image_base(void)
{
    MEMORY_BASIC_INFORMATION info;
    const unsigned char *base;

    if (VirtualQuery((LPCVOID)(const void *)&self_image_base, &info,
                     sizeof(info)) == 0)
        return NULL;
    base = (const unsigned char *)info.AllocationBase;
    if (!base)
        return NULL;
    if (((const IMAGE_DOS_HEADER *)base)->e_magic != IMAGE_DOS_SIGNATURE)
        return NULL;
    return base;
}

static const IMAGE_TLS_DIRECTORY *self_tls_directory(const unsigned char *base)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt;
    IMAGE_DATA_DIRECTORY dir;

    if (dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000)
        return NULL;
    nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return NULL;
    dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (dir.VirtualAddress == 0)
        return NULL;
    return (const IMAGE_TLS_DIRECTORY *)(base + dir.VirtualAddress);
}

/* The array the compiler's __declspec(thread) access reads. */
static void **static_tls_array(void)
{
#if defined(_WIN64)
    return (void **)(ULONG_PTR)__readgsqword(0x58);
#else
    return (void **)(ULONG_PTR)__readfsdword(0x2C);
#endif
}

static unsigned long safe_tls_value(PVOID module)
{
    const IMAGE_TLS_DIRECTORY *tls = self_tls_directory((const unsigned char *)module);
    void **slots;
    DWORD index;

    if (!tls || tls->EndAddressOfRawData <= tls->StartAddressOfRawData)
        return 0;
    index = tls->AddressOfIndex ? *(const DWORD *)(ULONG_PTR)tls->AddressOfIndex
                                : 0xFFFFFFFFu;
    slots = static_tls_array();
    if (index == 0xFFFFFFFFu || !slots || !slots[index])
        return 0;
    return (unsigned long)(unsigned)g_tls_value;
}




/* -------------------------------------------------------------- worker --- */

static DWORD WINAPI worker_thread(LPVOID param)
{
    void **slots;
    DWORD index;
    int initial;

    slots = static_tls_array();
    index = param ? *(const DWORD *)(ULONG_PTR)param : 0xFFFFFFFFu;

    initial = g_use_vars ? g_tls_value : 0;
    trace_event("WORKER_BEGIN", "worker", (unsigned long)(unsigned)initial, NULL);
    trace_value("worker_tid", (unsigned long)GetCurrentThreadId());
    trace_value("worker_initial", (unsigned long)(unsigned)initial);
    trace_pointer("worker_block", (slots && index != 0xFFFFFFFFu) ? slots[index] : NULL);

    if (g_use_vars)
        g_tls_value = TLS_WORKER;
    trace_value("worker_written", (unsigned long)(unsigned)g_tls_value);
    trace_event("WORKER_END", "worker", (unsigned long)(unsigned)g_tls_value, NULL);

    printf("TLS_WORKER_INITIAL %d (tid %lu)\n", initial,
           (unsigned long)GetCurrentThreadId());
    fflush(stdout);
    return 0;
}

/* ------------------------------------------------------------------ main - */

int main(void)
{
    const unsigned char *base;
    const IMAGE_TLS_DIRECTORY *tls;
    void **slots;
    DWORD index = 0xFFFFFFFFu;
    unsigned long raw = 0;
    unsigned long zero = 0;
    unsigned long sequence_length;
    long i;
    int entry_initial;
    int after_join;
    int zero_fill_ok = 1;
    HANDLE thread;
    DWORD thread_id = 0;

    base = self_image_base();
    tls = base ? self_tls_directory(base) : NULL;
    slots = static_tls_array();

    if (tls && tls->AddressOfIndex)
        index = *(const DWORD *)(ULONG_PTR)tls->AddressOfIndex;
    if (tls) {
        raw = (unsigned long)(tls->EndAddressOfRawData - tls->StartAddressOfRawData);
        zero = (unsigned long)tls->SizeOfZeroFill;
    }

    printf("TLS_IMAGE_BASE %p\n", (const void *)base);
    printf("TLS_INDEX %lu\n", (unsigned long)index);
    printf("TLS_RAW_SIZE %lu\n", raw);
    printf("TLS_ZERO_FILL %lu\n", zero);
    printf("TLS_HAS_DIRECTORY %d\n", tls != NULL);
    printf("TLS_HAS_CALLBACKS %d\n", tls && tls->AddressOfCallBacks != 0);
    printf("TLS_MAIN_TID %lu\n", (unsigned long)GetCurrentThreadId());

    trace_value("has_directory", tls != NULL ? 1u : 0u);
    trace_value("has_callbacks", (tls && tls->AddressOfCallBacks != 0) ? 1u : 0u);
    trace_value("index", (unsigned long)index);
    trace_value("raw_size", raw);
    trace_value("zero_fill", zero);
    trace_value("main_tid", (unsigned long)GetCurrentThreadId());

    g_use_vars = 0;
    {
        wchar_t flag[8];
        DWORD n = GetEnvironmentVariableW(L"CAG_TLS_VARS", flag,
                                          (DWORD)(sizeof(flag) / sizeof(flag[0])));

        if (n > 0 && n < sizeof(flag) / sizeof(flag[0]) && flag[0] == L'1')
            g_use_vars = 1;
    }

    entry_initial = g_use_vars ? g_tls_value : 0;
    printf("TLS_ENTRY_INITIAL %d\n", entry_initial);
    if (slots && index != 0xFFFFFFFFu)
        printf("TLS_ENTRY_BLOCK %p\n", slots[index]);
    trace_value("entry_initial", (unsigned long)(unsigned)entry_initial);
    trace_pointer("entry_block", (slots && index != 0xFFFFFFFFu) ? slots[index] : NULL);
    trace_event("ENTRY", "entry", (unsigned long)(unsigned)entry_initial, NULL);

    /* Zero-fill region of this thread's own block must have been zeroed. */
    if (slots && index != 0xFFFFFFFFu && slots[index] && zero != 0) {
        const unsigned char *tail = (const unsigned char *)slots[index] + raw;
        unsigned long k;

        for (k = 0; k < zero; k++) {
            if (tail[k] != 0) {
                zero_fill_ok = 0;
                break;
            }
        }
    }
    printf("TLS_ZERO_FILL_OK %d\n", zero_fill_ok);
    trace_value("zero_fill_ok", (unsigned long)zero_fill_ok);

    g_tls_value = TLS_MAIN;
    printf("TLS_MAIN_WRITTEN %d\n", g_tls_value);
    trace_value("main_written", (unsigned long)(unsigned)g_tls_value);

    thread = CreateThread(NULL, 0, worker_thread, &index, 0, &thread_id);
    if (!thread) {
        printf("TLS_WORKER_CREATE_FAILED %lu\n", (unsigned long)GetLastError());
        trace_value("worker_create_failed", (unsigned long)GetLastError());
    } else {
        WaitForSingleObject(thread, 30000);
        CloseHandle(thread);
    }

    after_join = g_use_vars ? g_tls_value : 0;
    printf("TLS_MAIN_AFTER_JOIN %d\n", after_join);
    trace_value("main_after_join", (unsigned long)(unsigned)after_join);
    trace_sequence();

    sequence_length = (unsigned long)g_event_count;
    if (sequence_length > TLS_MAX_EVENTS)
        sequence_length = TLS_MAX_EVENTS;
    if (sequence_length == 0) {
        printf("TLS_SEQUENCE none\n");
    } else {
        printf("TLS_SEQUENCE");
        for (i = 0; i < (long)sequence_length; i++)
            printf(" %d", g_event_reason[i]);
        printf("\n");
    }

    trace_event("ENTRY_END", "entry", (unsigned long)(unsigned)after_join, NULL);
    trace_value("payload_ok", 1);
    trace_value("payload_exit", 0);
    printf("TLS_PAYLOAD_OK\n");
    fflush(stdout);
    return 0;
}
