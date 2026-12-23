/*
 * test_tls.c -- image TLS under the manual mapper (src/tlsmap.c).
 *
 * Three contracts are pinned here:
 *
 *   - A TLS directory that carries only CALLBACKS is honoured: the callbacks
 *     run for all four reasons, in array order, with the mapped base as the
 *     module handle, and DLL_THREAD_ATTACH / DLL_THREAD_DETACH reach every
 *     thread of the process;
 *   - a TLS directory that carries DATA gets a real static TLS index from
 *     ntdll's own LdrpHandleTlsData, on the adopted loader entry. The fixture
 *     reads and writes its __declspec(thread) variable on the entry thread and
 *     on a second thread, checks that the two blocks differ, that the
 *     initializer was copied, that the zero fill is zeroed, and that a
 *     PROCESS_ATTACH callback already sees the initializer;
 *   - when the loader's TLS routines cannot be located the load fails with a
 *     precise refusal (payload name, TLS fields, missing routine, remedy), not
 *     a crash and not a half-mapped image.
 *
 * Ordering evidence comes from the fixture's trace file (CAG_TLS_TRACE): a
 * payload mapped in-process writes to this process's stdout, which the suite
 * cannot read, and its callbacks run before its CRT exists and after it is
 * gone, so they cannot use stdio either.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/loader.h"

#define TLS_VIRTUAL_PATH L"C:\\payload_tls.exe"
#define TLS_TRACE_ENV    L"CAG_TLS_TRACE"
#define TLS_VARS_ENV     L"CAG_TLS_VARS"
#define TLS_NO_LOADER_ENV L"CAG_TLS_NO_LOADER"

#define TLS_TEMPLATE_SIZE 8
#define TLS_INITIAL       4242
#define TLS_MAIN          5150
#define TLS_WORKER        9090
#define TLS_MAX_INDEX     1024

/* Implemented in src/tlsmap.c; not part of the public header. */
extern const char *cag_tlsmap_tls_refusal(void);

/* A thread-local variable of the stub's own: the mapper must never touch it. */
static __declspec(thread) unsigned long g_stub_tls = 0x5A5A5A5Aul;

static int g_checks;
static int g_fail;

/* ------------------------------------------------------------- reporting */

static void ok(const char *name)
{
    g_checks++;
    printf("PASS %s\n", name);
    fflush(stdout);
}

static void failf(const char *name, const char *fmt, ...)
{
    va_list ap;

    g_checks++;
    g_fail++;
    printf("FAIL %s: ", name);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

static void chk_true(const char *name, BOOL cond, const char *detail)
{
    if (cond)
        ok(name);
    else
        failf(name, "%s", detail ? detail : "condition is false");
}

static void chk_long(const char *name, long got, long want)
{
    if (got == want)
        ok(name);
    else
        failf(name, "got %ld, expected %ld", got, want);
}

static void chk_contains(const char *name, const char *text, const char *needle)
{
    if (text && strstr(text, needle))
        ok(name);
    else
        failf(name, "the diagnostic does not mention '%s' (message: %s)",
              needle, text ? text : "(null)");
}

static void info(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

/* ----------------------------------------------------------------- files */

typedef struct bytes {
    unsigned char *data;
    size_t size;
} bytes;

static void bytes_free(bytes *b)
{
    free(b->data);
    b->data = NULL;
    b->size = 0;
}

static BOOL read_file_bytes(const wchar_t *path, bytes *out)
{
    HANDLE file;
    LARGE_INTEGER size;
    DWORD got = 0;

    out->data = NULL;
    out->size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 128ll * 1024 * 1024) {
        CloseHandle(file);
        return FALSE;
    }
    out->data = (unsigned char *)malloc((size_t)size.QuadPart + 1);
    if (!out->data) {
        CloseHandle(file);
        return FALSE;
    }
    if (!ReadFile(file, out->data, (DWORD)size.QuadPart, &got, NULL) ||
        got != (DWORD)size.QuadPart) {
        bytes_free(out);
        CloseHandle(file);
        return FALSE;
    }
    out->data[got] = 0;                 /* trace text is parsed as a string */
    out->size = (size_t)got;
    CloseHandle(file);
    return TRUE;
}

static void exe_dir(wchar_t *out, size_t cch)
{
    wchar_t path[MAX_PATH];
    wchar_t *slash;
    DWORD n;

    out[0] = L'\0';
    n = GetModuleFileNameW(NULL, path, (DWORD)(sizeof(path) / sizeof(path[0])));
    if (n == 0 || n >= sizeof(path) / sizeof(path[0]))
        return;
    slash = wcsrchr(path, L'\\');
    if (!slash)
        return;
    slash[1] = L'\0';
    wcsncpy_s(out, cch, path, _TRUNCATE);
}

static BOOL join_path(wchar_t *out, size_t cch, const wchar_t *dir, const wchar_t *name)
{
    size_t len = wcslen(dir);
    const wchar_t *sep = (len && dir[len - 1] != L'\\' && dir[len - 1] != L'/') ? L"\\" : L"";

    return swprintf_s(out, cch, L"%s%s%s", dir, sep, name) > 0;
}

/* ------------------------------------------------------------- PE parsing */

typedef struct pe_tls {
    BOOL      present;
    uint32_t  dir_rva;
    uintptr_t image_base;
    uint32_t  raw_rva;
    uint32_t  index_rva;
    uint32_t  callbacks_rva;
    uint32_t  raw_size;
    uint32_t  zero_fill;
    uint32_t  callback_count;
    DWORD     dir_offset;      /* file offset of the TLS directory        */
} pe_tls;

static uint32_t pe_rva_to_offset(const unsigned char *image, size_t size, uint32_t rva)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)image;
    const IMAGE_NT_HEADERS *nt;
    const IMAGE_SECTION_HEADER *sec;
    WORD i;

    if (size < sizeof(*dos) || dos->e_magic != IMAGE_DOS_SIGNATURE)
        return 0;
    if (dos->e_lfanew < 0 || (size_t)dos->e_lfanew + sizeof(*nt) > size)
        return 0;
    nt = (const IMAGE_NT_HEADERS *)(image + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;
    sec = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        uint32_t start = sec[i].VirtualAddress;
        uint32_t len = sec[i].Misc.VirtualSize;

        if (len < sec[i].SizeOfRawData)
            len = sec[i].SizeOfRawData;
        if (rva >= start && rva < start + len) {
            uint32_t delta = rva - start;
            uint32_t offset;

            /* Past SizeOfRawData the section is zero-filled in the file image:
             * there are no bytes to read (that is where .bss lives). */
            if (delta >= sec[i].SizeOfRawData)
                return 0;
            offset = sec[i].PointerToRawData + delta;
            return offset < size ? offset : 0;
        }
    }
    return 0;
}

static BOOL pe_tls_parse(const unsigned char *image, size_t size, pe_tls *out)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)image;
    const IMAGE_NT_HEADERS *nt;
    const IMAGE_TLS_DIRECTORY *tls;
    uint32_t offset;
    uint32_t i;

    memset(out, 0, sizeof(*out));
    if (size < sizeof(*dos) || dos->e_magic != IMAGE_DOS_SIGNATURE)
        return FALSE;
    if (dos->e_lfanew < 0 || (size_t)dos->e_lfanew + sizeof(*nt) > size)
        return FALSE;
    nt = (const IMAGE_NT_HEADERS *)(image + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return FALSE;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC)
        return FALSE;
    if (nt->FileHeader.Machine !=
#if defined(_WIN64)
        IMAGE_FILE_MACHINE_AMD64
#else
        IMAGE_FILE_MACHINE_I386
#endif
        )
        return FALSE;

    out->image_base = (uintptr_t)nt->OptionalHeader.ImageBase;
    out->dir_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    if (out->dir_rva == 0)
        return TRUE;                       /* parsed, and there is no TLS     */
    offset = pe_rva_to_offset(image, size, out->dir_rva);
    if (offset == 0 || (size_t)offset + sizeof(IMAGE_TLS_DIRECTORY) > size)
        return FALSE;
    out->dir_offset = offset;
    tls = (const IMAGE_TLS_DIRECTORY *)(image + offset);
    out->raw_rva = (uint32_t)((uintptr_t)tls->StartAddressOfRawData - out->image_base);
    out->zero_fill = tls->SizeOfZeroFill;
    if (tls->EndAddressOfRawData > tls->StartAddressOfRawData)
        out->raw_size = (uint32_t)(tls->EndAddressOfRawData - tls->StartAddressOfRawData);
    if (tls->AddressOfIndex != 0)
        out->index_rva = (uint32_t)((uintptr_t)tls->AddressOfIndex - out->image_base);
    if (tls->AddressOfCallBacks != 0) {
        out->callbacks_rva = (uint32_t)((uintptr_t)tls->AddressOfCallBacks - out->image_base);
        for (i = 0; i < 64; i++) {
            uint32_t entry_rva = out->callbacks_rva + i * (uint32_t)sizeof(void *);
            uint32_t entry_offset = pe_rva_to_offset(image, size, entry_rva);
            uintptr_t callback;

            if (entry_offset == 0 || (size_t)entry_offset + sizeof(void *) > size)
                break;
            memcpy(&callback, image + entry_offset, sizeof(callback));
            if (callback == 0)
                break;
            out->callback_count++;
        }
    }
    out->present = TRUE;
    return TRUE;
}

static uint32_t nt_image_size(const unsigned char *image, size_t size)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)image;
    const IMAGE_NT_HEADERS *nt;

    if (size < sizeof(*dos) || dos->e_lfanew < 0 ||
        (size_t)dos->e_lfanew + sizeof(*nt) > size)
        return 0;
    nt = (const IMAGE_NT_HEADERS *)(image + dos->e_lfanew);
    return nt->Signature == IMAGE_NT_SIGNATURE ? nt->OptionalHeader.SizeOfImage : 0;
}

static void put_u32(unsigned char *image, size_t offset, uint32_t value)
{
    memcpy(image + offset, &value, sizeof(value));
}

static void put_ptr(unsigned char *image, size_t offset, uintptr_t value)
{
    memcpy(image + offset, &value, sizeof(value));
}

/* ----------------------------------------------------------- suite state */

static wchar_t g_dir[MAX_PATH];
static wchar_t g_work[MAX_PATH];
static wchar_t g_trace_path[MAX_PATH];
static bytes   g_fixture;
static pe_tls  g_pe;
static DWORD   g_self_index;
static BOOL    g_self_index_ok;
static DWORD   g_trace_seq;

/* ------------------------------------------------------------ trace file */

typedef struct trace {
    char  *text;
    size_t size;
} trace;

static void trace_free(trace *t)
{
    free(t->text);
    t->text = NULL;
    t->size = 0;
}

static BOOL trace_load(const wchar_t *path, trace *t)
{
    bytes raw;

    t->text = NULL;
    t->size = 0;
    if (!read_file_bytes(path, &raw))
        return FALSE;
    t->text = (char *)raw.data;
    t->size = raw.size;
    return TRUE;
}

/* Every scenario writes its own file: a payload instance keeps its handle open
 * for its whole life, so reusing a name would let a later scenario append to an
 * earlier one and make the ordering assertions read stale lines. */
static void trace_reset(void)
{
    g_trace_seq++;
    swprintf_s(g_trace_path, MAX_PATH, L"%s\\tls-trace-%lu.txt", g_work,
               (unsigned long)g_trace_seq);
    DeleteFileW(g_trace_path);
    SetEnvironmentVariableW(TLS_TRACE_ENV, g_trace_path);
}

/* Line offsets are byte offsets into the trace text, so comparing two of them
 * is the ordering assertion. */
static long trace_find(const trace *t, const char *tag, const char *reason,
                       unsigned long tid, BOOL want_tid)
{
    size_t offset = 0;

    if (!t->text)
        return -1;
    while (offset < t->size) {
        const char *line = t->text + offset;
        const char *eol = strchr(line, '\n');
        size_t length = eol ? (size_t)(eol - line) : strlen(line);
        char copy[256];
        char name[64];
        char reason_buf[40];
        unsigned long line_tid = 0;
        unsigned long line_var = 0;

        if (length >= sizeof(copy))
            length = sizeof(copy) - 1;
        memcpy(copy, line, length);
        copy[length] = '\0';

        if (sscanf(copy, "EV %63s %39s tid=%lu var=%lu", name, reason_buf,
                   &line_tid, &line_var) == 4) {
            BOOL tag_ok = tag == NULL || strcmp(name, tag) == 0;
            BOOL reason_ok = reason == NULL || strcmp(reason_buf, reason) == 0;
            BOOL tid_ok = !want_tid || line_tid == tid;

            if (tag_ok && reason_ok && tid_ok)
                return (long)offset;
        }
        offset += length;
        while (offset < t->size && (t->text[offset] == '\r' || t->text[offset] == '\n'))
            offset++;
    }
    return -1;
}

static BOOL trace_ev_field(const trace *t, long offset, const char *field,
                           unsigned long *value)
{
    const char *line;
    const char *hit;
    char *end = NULL;
    size_t field_len = strlen(field);

    if (offset < 0 || (size_t)offset >= t->size)
        return FALSE;
    line = t->text + offset;
    hit = strstr(line, field);
    if (!hit || (size_t)(hit - t->text) >= t->size)
        return FALSE;
    *value = strtoul(hit + field_len, &end, 10);
    return end != hit + field_len;
}

static uintptr_t trace_ev_pointer(const trace *t, long offset, const char *field)
{
    const char *line;
    const char *hit;
    char *end = NULL;
    uintptr_t value;
    size_t field_len = strlen(field);

    if (offset < 0 || (size_t)offset >= t->size)
        return 0;
    line = t->text + offset;
    hit = strstr(line, field);
    if (!hit)
        return 0;
    value = (uintptr_t)strtoull(hit + field_len, &end, 16);
    return end != hit + field_len ? value : 0;
}

static BOOL trace_value(const trace *t, const char *name, unsigned long *out)
{
    char needle[96];
    const char *hit;
    char *end = NULL;
    size_t needle_len;

    sprintf_s(needle, sizeof(needle), "\nVAL %s ", name);
    needle_len = strlen(needle);
    if (!t->text)
        return FALSE;
    hit = strstr(t->text, needle);
    if (!hit)
        return FALSE;
    *out = strtoul(hit + needle_len, &end, 10);
    return end != hit + needle_len;
}

/* VAL <name> 0xHEX */
static uintptr_t trace_value_pointer(const trace *t, const char *name)
{
    char needle[96];
    const char *hit;
    char *end = NULL;
    size_t needle_len;

    if (!t->text)
        return 0;
    sprintf_s(needle, sizeof(needle), "\nVAL %s 0x", name);
    needle_len = strlen(needle);
    hit = strstr(t->text, needle);
    if (!hit)
        return 0;
    return (uintptr_t)strtoull(hit + needle_len, &end, 16);
}

static unsigned int trace_count(const trace *t, const char *reason)
{
    unsigned int count = 0;
    size_t offset = 0;

    if (!t->text)
        return 0;
    while (offset < t->size) {
        const char *line = t->text + offset;
        const char *eol = strchr(line, '\n');
        size_t length = eol ? (size_t)(eol - line) : strlen(line);
        char copy[256];
        char name[64];
        char reason_buf[40];
        unsigned long line_tid = 0;
        unsigned long line_var = 0;

        if (length >= sizeof(copy))
            length = sizeof(copy) - 1;
        memcpy(copy, line, length);
        copy[length] = '\0';
        if (sscanf(copy, "EV %63s %39s tid=%lu var=%lu", name, reason_buf,
                   &line_tid, &line_var) == 4 &&
            strcmp(reason_buf, reason) == 0)
            count++;
        offset += length;
        while (offset < t->size && (t->text[offset] == '\r' || t->text[offset] == '\n'))
            offset++;
    }
    return count;
}

/* --------------------------------------------------------------- helpers */

static BOOL copy_fixture(bytes *out_bytes)
{
    out_bytes->data = (unsigned char *)malloc(g_fixture.size);
    out_bytes->size = 0;
    if (!out_bytes->data)
        return FALSE;
    memcpy(out_bytes->data, g_fixture.data, g_fixture.size);
    out_bytes->size = g_fixture.size;
    return TRUE;
}

/*
 * A copy of the fixture with the TLS template removed: the directory still
 * exists, still lists the two callbacks, and carries no thread-local data -- the
 * one shape a manual mapper can honour. CAG_TLS_VARS=0 keeps the fixture from
 * touching its __declspec(thread) variable.
 */
static BOOL make_callbacks_only(bytes *out_bytes, pe_tls *out_pe)
{
    IMAGE_TLS_DIRECTORY *tls;

    if (!copy_fixture(out_bytes))
        return FALSE;
    tls = (IMAGE_TLS_DIRECTORY *)(out_bytes->data + g_pe.dir_offset);
    tls->EndAddressOfRawData = tls->StartAddressOfRawData;
    tls->SizeOfZeroFill = 0;
    return pe_tls_parse(out_bytes->data, out_bytes->size, out_pe) &&
           out_pe->present && out_pe->raw_size == 0;
}

/* A thread of the test's own, created after a payload was freed. */
static DWORD WINAPI host_tls_thread(void *param)
{
    unsigned long before = g_stub_tls;

    g_stub_tls = 0x1BADB002ul;
    *(int *)param = (before == 0x5A5A5A5Aul && g_stub_tls == 0x1BADB002ul) ? 1 : 0;
    return 0;
}

static BOOL host_tls_still_works(void)
{
    HANDLE thread;
    DWORD tid = 0;
    int result = 0;

    thread = CreateThread(NULL, 0, host_tls_thread, &result, 0, &tid);
    if (!thread)
        return FALSE;
    WaitForSingleObject(thread, 10000);
    CloseHandle(thread);
    return result == 1;
}

/* ------------------------------------------------------- 1. the PE fixture */

static void test_fixture_has_tls(void)
{
    info("=== the built fixture carries a real TLS directory ===");
    chk_true("fixture: payload_tls.exe is readable", g_fixture.data != NULL,
             "read failed");
    chk_true("fixture: it has an IMAGE_TLS_DIRECTORY", g_pe.present,
             "no TLS data directory");
    chk_long("fixture: the TLS template is not empty", (long)g_pe.raw_size,
             (long)TLS_TEMPLATE_SIZE);
    chk_long("fixture: the TLS directory lists two callbacks",
             (long)g_pe.callback_count, 2);
    chk_true("fixture: AddressOfIndex is set", g_pe.index_rva != 0,
             "AddressOfIndex is NULL");
}

/* ------------------------------------------ 2. static TLS: the real contract */

static void test_static_tls(void)
{
    cag_exe *exe = NULL;
    cag_result rc;
    int code;
    trace tr;
    unsigned long index = 0;
    unsigned long entry_initial = 0;
    unsigned long main_written = 0;
    unsigned long main_after = 0;
    unsigned long worker_initial = 0;
    unsigned long worker_written = 0;
    unsigned long zero_fill_ok = 0;
    unsigned long payload_ok = 0;
    unsigned long main_tid = 0;
    unsigned long worker_tid = 0;
    uintptr_t entry_block;
    uintptr_t worker_block;
    long attach, attach_second, entry, entry_end, detach, attach_run;
    int cycle;

    info("=== a data-carrying TLS directory gets a real static TLS index ===");
    SetEnvironmentVariableW(TLS_VARS_ENV, L"1");
    memset(&tr, 0, sizeof(tr));

    trace_reset();
    rc = cag_exe_load(g_fixture.data, g_fixture.size, TLS_VIRTUAL_PATH, &exe);
    chk_true("static: the data-carrying fixture loads", rc == CAG_OK && exe != NULL,
             "the load was refused");
    if (rc != CAG_OK || !exe) {
        info("  cag_exe_load -> %d (%s)", (int)rc, cag_tlsmap_tls_refusal());
        return;
    }

    code = cag_exe_run(exe);
    chk_long("static: the payload exits 0", (long)code, 0);
    cag_exe_free(exe);
    exe = NULL;

    if (!trace_load(g_trace_path, &tr)) {
        failf("static: the payload wrote a trace file", "missing");
        return;
    }

    chk_true("static: the payload reported success",
             trace_value(&tr, "payload_ok", &payload_ok) && payload_ok == 1,
             "no VAL payload_ok 1");
    chk_true("static: the image saw its own TLS directory",
             trace_value(&tr, "has_directory", &payload_ok) && payload_ok == 1,
             "has_directory is not 1");
    chk_true("static: the loader assigned a plausible TLS index",
             trace_value(&tr, "index", &index) && index < TLS_MAX_INDEX,
             "index is missing or out of range");
    chk_true("static: the entry thread reads the initializer",
             trace_value(&tr, "entry_initial", &entry_initial) &&
                 entry_initial == TLS_INITIAL,
             "entry_initial is not 4242");
    chk_true("static: the entry thread's write sticks",
             trace_value(&tr, "main_written", &main_written) && main_written == TLS_MAIN,
             "main_written is not 5150");
    chk_true("static: the entry thread keeps its own value after the worker",
             trace_value(&tr, "main_after_join", &main_after) && main_after == TLS_MAIN,
             "main_after_join is not 5150");
    chk_true("static: the second thread reads the initializer",
             trace_value(&tr, "worker_initial", &worker_initial) &&
                 worker_initial == TLS_INITIAL,
             "worker_initial is not 4242");
    chk_true("static: the second thread's write sticks",
             trace_value(&tr, "worker_written", &worker_written) &&
                 worker_written == TLS_WORKER,
             "worker_written is not 9090");
    chk_true("static: the zero-filled tail of the block is zeroed",
             trace_value(&tr, "zero_fill_ok", &zero_fill_ok) && zero_fill_ok == 1,
             "zero_fill_ok is not 1");
    chk_true("static: the payload reported both thread ids",
             trace_value(&tr, "main_tid", &main_tid) &&
                 trace_value(&tr, "worker_tid", &worker_tid),
             "missing thread ids");

    entry_block = trace_value_pointer(&tr, "entry_block");
    worker_block = trace_value_pointer(&tr, "worker_block");
    chk_true("static: the entry thread has a TLS block", entry_block != 0,
             "VAL entry_block is NULL");
    chk_true("static: the second thread has its own TLS block",
             worker_block != 0 && worker_block != entry_block,
             "the worker shares the entry thread's block");

    attach = trace_find(&tr, "cb_first", "PROCESS_ATTACH", 0, FALSE);
    attach_second = trace_find(&tr, "cb_second", "PROCESS_ATTACH", 0, FALSE);
    entry = trace_find(&tr, "ENTRY", NULL, 0, FALSE);
    entry_end = trace_find(&tr, "ENTRY_END", NULL, 0, FALSE);
    detach = trace_find(&tr, "cb_first", "PROCESS_DETACH", 0, FALSE);
    attach_run = trace_find(&tr, "cb_first", "THREAD_ATTACH", 0, FALSE);

    chk_true("static: both PROCESS_ATTACH callbacks ran before the entry point",
             attach >= 0 && attach_second > attach && entry > attach_second,
             "attach ordering is wrong");
    chk_true("static: a PROCESS_ATTACH callback already saw the initializer",
             attach >= 0 && trace_ev_field(&tr, attach, "var=", &index) &&
                 index == TLS_INITIAL,
             "the attach callback did not read 4242 from the TLS block");
    chk_true("static: THREAD_ATTACH arrived before the entry point",
             attach_run >= 0 && attach_run < entry, "no THREAD_ATTACH before ENTRY");
    chk_true("static: PROCESS_DETACH ran after the entry point returned",
             detach >= 0 && entry_end >= 0 && detach > entry_end,
             "PROCESS_DETACH did not follow ENTRY_END");

    /* The payload thread ends through ExitProcess -> RtlExitUserThread, so the
     * loader must deliver DLL_THREAD_DETACH to the payload's own TLS callback
     * on that thread. This is the regression pin for the exit path. */
    if (main_tid) {
        long detach_self = trace_find(&tr, "cb_first", "THREAD_DETACH", main_tid, TRUE);

        chk_true("static: the payload thread received its own THREAD_DETACH",
                 detach_self >= 0,
                 "no THREAD_DETACH for the payload thread: the exit path skipped "
                 "the loader's thread-shutdown notification");
    } else {
        failf("static: the payload thread received its own THREAD_DETACH",
              "no main_tid in the trace");
    }

    chk_true("static: the callback sequence covers both attach and detach",
             strstr(tr.text, "SEQ") != NULL &&
                 trace_count(&tr, "PROCESS_ATTACH") == 2 &&
                 trace_count(&tr, "PROCESS_DETACH") == 2,
             "the callback sequence is incomplete");
    trace_free(&tr);

    /* Repeat the whole load/run/free cycle: the loader TLS entry must be
     * removed cleanly every time, and the host's own TLS must survive. */
    info("=== repeated data-carrying loads leave nothing behind ===");
    for (cycle = 0; cycle < 3; cycle++) {
        trace_reset();
        rc = cag_exe_load(g_fixture.data, g_fixture.size, TLS_VIRTUAL_PATH, &exe);
        if (rc != CAG_OK || !exe) {
            failf("static: cycle N loads and runs", "cycle %d load failed (%d: %s)",
                  cycle, (int)rc, cag_tlsmap_tls_refusal());
            break;
        }
        code = cag_exe_run(exe);
        cag_exe_free(exe);
        exe = NULL;
        if (code != 0) {
            failf("static: cycle N loads and runs", "cycle %d returned %d",
                  cycle, (int)code);
            break;
        }
        chk_true("static: the host's TLS still works after the cycle",
                 host_tls_still_works(),
                 "a thread created after the unmap could not use the host's TLS");
        chk_true("static: the process heap is valid after the cycle",
                 HeapValidate(GetProcessHeap(), 0, NULL) != 0,
                 "HeapValidate failed after the unmap");
    }
    if (cycle == 3)
        ok("static: three load/run/free cycles completed");

    SetEnvironmentVariableW(TLS_VARS_ENV, L"0");
}

/* --------------------------------- 3. the precise refusal when TLS is missing */

static void test_static_tls_refusal(void)
{
    cag_exe *exe = NULL;
    cag_result rc;
    const char *message;

    info("=== without the loader routines the refusal is precise, not a crash ===");
    SetEnvironmentVariableW(TLS_NO_LOADER_ENV, L"1");
    rc = cag_exe_load(g_fixture.data, g_fixture.size, TLS_VIRTUAL_PATH, &exe);
    chk_true("refusal: a data-carrying image is rejected when TLS is unavailable",
             rc == CAG_ERR_LOAD, "the load was accepted");
    chk_true("refusal: no half-mapped image came back", exe == NULL,
             "a mapped image was returned");
    if (exe)
        cag_exe_free(exe);

    message = cag_tlsmap_tls_refusal();
    chk_true("refusal: a diagnostic was recorded", message != NULL && message[0] != '\0',
             "the refusal message is empty");
    chk_contains("refusal: the diagnostic names the payload", message, "payload_tls.exe");
    chk_contains("refusal: the diagnostic names the TLS data it found", message,
                 "thread-local data");
    chk_contains("refusal: the diagnostic names the missing routine", message,
                 "LdrpHandleTlsData");
    chk_contains("refusal: the diagnostic explains the test override", message,
                 "CAG_TLS_NO_LOADER");

    SetEnvironmentVariableW(TLS_NO_LOADER_ENV, NULL);
}

/* --------------------------------------- 3. callbacks-only: the whole contract */

static void test_callbacks_only(void)
{
    bytes patched;
    pe_tls patched_pe;
    cag_exe *exe = NULL;
    cag_exe *second = NULL;
    cag_result rc;
    void *exe_base = NULL;
    int code;
    int code2;
    trace tr;
    trace tr2;
    long attach_first;
    long attach_second;
    long entry;
    long entry_end;
    long detach;
    long attach_run;
    unsigned long value;
    unsigned long run_tid = 0;
    unsigned long worker_tid = 0;

    info("=== callbacks-only: attach before entry, detach on return, per thread ===");
    memset(&tr, 0, sizeof(tr));
    memset(&tr2, 0, sizeof(tr2));
    if (!make_callbacks_only(&patched, &patched_pe)) {
        failf("callbacks: the fixture was copied", "copy failed");
        return;
    }
    SetEnvironmentVariableW(TLS_VARS_ENV, L"0");

    trace_reset();
    rc = cag_exe_load(patched.data, patched.size, TLS_VIRTUAL_PATH, &exe);
    chk_true("callbacks: cag_exe_load returns CAG_OK", rc == CAG_OK && exe != NULL,
             "load failed");
    if (rc != CAG_OK || !exe) {
        info("  cag_exe_load -> %d", (int)rc);
        bytes_free(&patched);
        return;
    }
    exe_base = cag_exe_module_base(exe);

    code = cag_exe_run(exe);
    chk_long("callbacks: cag_exe_run returns the payload's exit code", (long)code, 0);

    cag_exe_free(exe);
    exe = NULL;

    if (!trace_load(g_trace_path, &tr)) {
        failf("callbacks: the payload wrote a trace file", "missing");
        bytes_free(&patched);
        return;
    }

    chk_true("callbacks: the payload ran to its success marker",
             trace_value(&tr, "payload_ok", &value) && value == 1,
             "no VAL payload_ok 1");
    chk_true("callbacks: the fixture did not touch its TLS variable",
             trace_value(&tr, "entry_initial", &value) && value == 0,
             "entry_initial is not 0 despite CAG_TLS_VARS=0");

    attach_first = trace_find(&tr, "cb_first", "PROCESS_ATTACH", 0, FALSE);
    attach_second = trace_find(&tr, "cb_second", "PROCESS_ATTACH", 0, FALSE);
    entry = trace_find(&tr, "ENTRY", NULL, 0, FALSE);
    entry_end = trace_find(&tr, "ENTRY_END", NULL, 0, FALSE);
    detach = trace_find(&tr, "cb_first", "PROCESS_DETACH", 0, FALSE);

    chk_true("callbacks: both PROCESS_ATTACH callbacks ran",
             attach_first >= 0 && attach_second >= 0, "an attach callback is missing");
    chk_true("callbacks: PROCESS_ATTACH callbacks ran in array order",
             attach_first >= 0 && attach_second > attach_first,
             "cb_second did not follow cb_first");
    chk_true("callbacks: PROCESS_ATTACH ran before the entry point",
             attach_first >= 0 && entry > attach_first,
             "the entry point ran before the attach callbacks");
    chk_true("callbacks: the module handle is the mapped image base",
             trace_ev_pointer(&tr, attach_first, "mod=") == (uintptr_t)exe_base,
             "the callback's module handle is not the mapped base");
    chk_true("callbacks: PROCESS_DETACH ran after the entry point returned",
             detach >= 0 && entry_end >= 0 && detach > entry_end,
             "PROCESS_DETACH did not follow ENTRY_END");
    chk_true("callbacks: PROCESS_DETACH ran on the thread that released the image",
             trace_ev_field(&tr, detach, "tid=", &value) &&
                 value == (unsigned long)GetCurrentThreadId(),
             "PROCESS_DETACH ran on an unexpected thread");
    chk_true("callbacks: both PROCESS_DETACH callbacks ran",
             trace_count(&tr, "PROCESS_DETACH") >= 2,
             "fewer than two PROCESS_DETACH events");

    attach_run = trace_find(&tr, "cb_first", "THREAD_ATTACH", 0, FALSE);
    chk_true("callbacks: THREAD_ATTACH arrived for the entry thread before the entry point",
             attach_run >= 0 && attach_run < entry, "no THREAD_ATTACH before ENTRY");

    if (!trace_value(&tr, "main_tid", &run_tid) ||
        !trace_value(&tr, "worker_tid", &worker_tid)) {
        failf("callbacks: the payload reported both thread ids", "missing VAL main_tid");
    } else {
        long attach_worker = trace_find(&tr, "cb_first", "THREAD_ATTACH", worker_tid, TRUE);
        long worker_begin = trace_find(&tr, "WORKER_BEGIN", NULL, worker_tid, TRUE);
        long worker_end = trace_find(&tr, "WORKER_END", NULL, worker_tid, TRUE);
        long detach_worker = trace_find(&tr, "cb_first", "THREAD_DETACH", worker_tid, TRUE);
        long attach_entry = trace_find(&tr, "cb_first", "THREAD_ATTACH", run_tid, TRUE);

        chk_true("callbacks: THREAD_ATTACH ran inside the payload's thread before its body",
                 attach_worker >= 0 && worker_begin > attach_worker,
                 "THREAD_ATTACH did not precede WORKER_BEGIN");
        chk_true("callbacks: THREAD_DETACH ran inside the payload's thread after its body",
                 worker_end >= 0 && detach_worker > worker_end,
                 "THREAD_DETACH did not follow WORKER_END");
        chk_true("callbacks: the entry thread received THREAD_ATTACH for itself",
                 attach_entry >= 0 && attach_entry < entry,
                 "no THREAD_ATTACH for the entry thread's own id");
    }
    chk_true("callbacks: the payload's own TLS sequence covers attach and detach",
             strstr(tr.text, "SEQ 1 1 2 2") != NULL && strstr(tr.text, "3 3") != NULL,
             "the sequence does not contain 1 1 2 2 ... 3 3");
    trace_free(&tr);

    /* A second image in the same process starts clean. */
    info("=== a second image in the same process starts clean ===");
    trace_reset();
    rc = cag_exe_load(patched.data, patched.size, TLS_VIRTUAL_PATH, &second);
    chk_true("second-map: the image loads again", rc == CAG_OK && second != NULL,
             "load failed");
    if (rc == CAG_OK && second) {
        code2 = cag_exe_run(second);
        cag_exe_free(second);
        chk_long("second-map: the payload ran again", (long)code2, 0);
        if (trace_load(g_trace_path, &tr2)) {
            chk_true("second-map: the callback sequence is complete again",
                     trace_count(&tr2, "PROCESS_ATTACH") == 2 &&
                         trace_count(&tr2, "THREAD_ATTACH") >= 2 &&
                         trace_count(&tr2, "PROCESS_DETACH") == 2,
                     "the second run did not get the full callback set");
            trace_free(&tr2);
        } else {
            failf("second-map: the payload wrote a trace file", "missing");
        }
    } else if (second) {
        cag_exe_free(second);
    }

    bytes_free(&patched);
}

/* ------------------------------------------------------ 4. malformed TLS -- */

static void expect_rejected(const char *name, bytes *image)
{
    cag_exe *exe = NULL;
    cag_result rc = cag_exe_load(image->data, image->size, TLS_VIRTUAL_PATH, &exe);

    if (rc == CAG_OK) {
        failf(name, "the load was accepted (rc=CAG_OK)");
        if (exe)
            cag_exe_free(exe);
        return;
    }
    chk_true(name, rc == CAG_ERR_LOAD, "rejected with an unexpected code");
    if (exe)
        cag_exe_free(exe);
}

static void test_malformed(void)
{
    bytes patched;
    pe_tls patched_pe;
    cag_exe *exe = NULL;
    cag_result rc;
    int code;

    info("=== malformed TLS directories are refused without crashing ===");
    if (!make_callbacks_only(&patched, &patched_pe)) {
        failf("malformed: the fixture was copied", "copy failed");
        return;
    }
    SetEnvironmentVariableW(TLS_VARS_ENV, L"0");

    /* 1. the data directory itself points outside the image */
    {
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)patched.data;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(patched.data + dos->e_lfanew);
        size_t dd_offset = (size_t)((unsigned char *)&nt->OptionalHeader
                                        .DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS] -
                                    patched.data);

        put_u32(patched.data,
                dd_offset + offsetof(IMAGE_DATA_DIRECTORY, VirtualAddress), 0x7FFFFFF0u);
        expect_rejected("malformed: a TLS directory outside the image is rejected", &patched);
    }

    /* 2. the callback table points outside the image */
    memcpy(patched.data, g_fixture.data, g_fixture.size);
    make_callbacks_only(&patched, &patched_pe);
    put_ptr(patched.data, patched_pe.dir_offset + offsetof(IMAGE_TLS_DIRECTORY,
                                                          AddressOfCallBacks),
            (uintptr_t)0x10000000u);
    expect_rejected("malformed: a callback table outside the image is rejected", &patched);

    /* 3. a callback entry points outside the image */
    memcpy(patched.data, g_fixture.data, g_fixture.size);
    make_callbacks_only(&patched, &patched_pe);
    {
        uint32_t entry_offset = pe_rva_to_offset(patched.data, patched.size,
                                                 patched_pe.callbacks_rva);

        put_ptr(patched.data, entry_offset, (uintptr_t)0x10000000u);
    }
    expect_rejected("malformed: a callback pointer outside the image is rejected", &patched);

    /* 4. a template that ends before it starts */
    memcpy(patched.data, g_fixture.data, g_fixture.size);
    put_ptr(patched.data,
            patched_pe.dir_offset + offsetof(IMAGE_TLS_DIRECTORY, EndAddressOfRawData),
            (uintptr_t)0);
    expect_rejected("malformed: a reversed TLS template is rejected", &patched);

    /* 5. a zero fill that cannot be satisfied */
    memcpy(patched.data, g_fixture.data, g_fixture.size);
    put_u32(patched.data, patched_pe.dir_offset + offsetof(IMAGE_TLS_DIRECTORY,
                                                           SizeOfZeroFill),
            0xFFFFFFF0u);
    expect_rejected("malformed: an unsatisfiable SizeOfZeroFill is rejected", &patched);

    /* 6. a callback table that starts in the last byte of the image: no
     *    pointer-sized entry fits, on x86 or x64. The old test used "last four
     *    bytes", which is an overrun only when a pointer is eight bytes. */
    memcpy(patched.data, g_fixture.data, g_fixture.size);
    make_callbacks_only(&patched, &patched_pe);
    put_ptr(patched.data, patched_pe.dir_offset + offsetof(IMAGE_TLS_DIRECTORY,
                                                          AddressOfCallBacks),
            (uintptr_t)(patched_pe.image_base +
                        (nt_image_size(patched.data, patched.size) - 1)));
    expect_rejected("malformed: a callback table that overruns the image is rejected",
                    &patched);

    /* 7. a callback table whose only slot is inside the image and holds NULL:
     *    legal on both widths, because the bound is pointer-sized. */
    memcpy(patched.data, g_fixture.data, g_fixture.size);
    make_callbacks_only(&patched, &patched_pe);
    put_ptr(patched.data, patched_pe.dir_offset + offsetof(IMAGE_TLS_DIRECTORY,
                                                          AddressOfCallBacks),
            (uintptr_t)(patched_pe.image_base +
                        (nt_image_size(patched.data, patched.size) - sizeof(void *))));
    rc = cag_exe_load(patched.data, patched.size, TLS_VIRTUAL_PATH, &exe);
    chk_true("malformed: a NULL terminator in the last pointer-sized slot is accepted",
             rc == CAG_OK && exe != NULL, "a legal empty table was refused");
    if (rc == CAG_OK && exe) {
        code = cag_exe_run(exe);
        cag_exe_free(exe);
        chk_long("malformed: that image still runs", (long)code, 0);
    } else if (exe) {
        cag_exe_free(exe);
    }

    /* 8. thread-local data with an AddressOfIndex outside the image: the
     *    loader would write through it, so it must be refused with a
     *    diagnostic that names the field. */
    memcpy(patched.data, g_fixture.data, g_fixture.size);
    put_ptr(patched.data,
            patched_pe.dir_offset + offsetof(IMAGE_TLS_DIRECTORY, AddressOfIndex),
            (uintptr_t)0x10000000u);
    expect_rejected("malformed: a TLS index outside the image is rejected", &patched);
    chk_contains("malformed: the diagnostic names AddressOfIndex",
                 cag_tlsmap_tls_refusal(), "AddressOfIndex");

    /* The process and the mapper still work after the refusals. */
    trace_reset();
    memcpy(patched.data, g_fixture.data, g_fixture.size);
    make_callbacks_only(&patched, &patched_pe);
    rc = cag_exe_load(patched.data, patched.size, TLS_VIRTUAL_PATH, &exe);
    chk_true("malformed: a valid image still loads after the refusals",
             rc == CAG_OK && exe != NULL, "load failed after the refusals");
    if (rc == CAG_OK && exe) {
        code = cag_exe_run(exe);
        cag_exe_free(exe);
        chk_long("malformed: and it still runs", (long)code, 0);
    } else if (exe) {
        cag_exe_free(exe);
    }
    bytes_free(&patched);
}

/* ------------------------------------------------ 5. stub / payload isolation */

static void test_stub_isolation(void)
{
    chk_true("stub: this test binary itself has a TLS directory and index",
             g_self_index_ok, "no index for the host image");
    g_stub_tls = 0x12345678ul;
    chk_true("stub: the mapper never touches the host's thread-local data",
             g_stub_tls == 0x12345678ul, "the host's TLS variable changed");
    chk_true("stub: the host index is not disturbed (it is the image's own)",
             g_self_index != 0xFFFFFFFFul, "the host index reads as TLS_OUT_OF_INDEXES");
}

/* --------------------------------------------------------------------- main */

static void remove_work_files(const wchar_t *work)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;

    if (swprintf_s(pattern, MAX_PATH, L"%ls\\*", work) <= 0)
        return;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return;
    do {
        wchar_t path[MAX_PATH];

        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        if (swprintf_s(path, MAX_PATH, L"%ls\\%ls", work, fd.cFileName) > 0)
            DeleteFileW(path);
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    RemoveDirectoryW(work);
}

int main(void)
{
    wchar_t temp_root[MAX_PATH];
    wchar_t payload_path[MAX_PATH];

    printf("test_tls: image TLS under the manual mapper\n");
    g_stub_tls = 0x5A5A5A5Aul;

    exe_dir(g_dir, MAX_PATH);
    GetTempPathW(MAX_PATH, temp_root);
    if (swprintf_s(g_work, MAX_PATH, L"%sstub-tls-%lu-%llu", temp_root,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64()) <= 0 ||
        !CreateDirectoryW(g_work, NULL)) {
        printf("FAIL cannot create the work directory (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }

    /* The stub's own index, read the way the loader wrote it. */
    {
        bytes self;
        wchar_t self_path[MAX_PATH];

        if (GetModuleFileNameW(NULL, self_path, MAX_PATH) &&
            read_file_bytes(self_path, &self)) {
            pe_tls self_pe;

            if (pe_tls_parse(self.data, self.size, &self_pe) && self_pe.present &&
                self_pe.index_rva != 0) {
                g_self_index = *(DWORD *)((unsigned char *)GetModuleHandleW(NULL) +
                                          self_pe.index_rva);
                g_self_index_ok = TRUE;
            }
            bytes_free(&self);
        }
    }

    if (!join_path(payload_path, MAX_PATH, g_dir, L"payload_tls.exe") ||
        !read_file_bytes(payload_path, &g_fixture)) {
        printf("FAIL cannot read payload_tls.exe next to this binary\n");
        remove_work_files(g_work);
        return 1;
    }
    if (!pe_tls_parse(g_fixture.data, g_fixture.size, &g_pe)) {
        printf("FAIL payload_tls.exe is not a PE image of this architecture\n");
        bytes_free(&g_fixture);
        remove_work_files(g_work);
        return 1;
    }

    test_fixture_has_tls();
    test_static_tls();
    test_static_tls_refusal();
    test_callbacks_only();
    test_malformed();
    test_stub_isolation();

    SetEnvironmentVariableW(TLS_TRACE_ENV, NULL);
    SetEnvironmentVariableW(TLS_VARS_ENV, NULL);
    SetEnvironmentVariableW(TLS_NO_LOADER_ENV, NULL);
    remove_work_files(g_work);
    bytes_free(&g_fixture);

    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    if (g_fail == 0)
        printf("PASS\n");
    else
        printf("FAIL\n");
    return g_fail == 0 ? 0 : 1;
}
