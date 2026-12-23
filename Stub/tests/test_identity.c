/*
 * test_identity.c -- does a virtual process pass the checks a real application
 * makes about itself?
 *
 * payload_identity.exe reports every identity route it can observe (module
 * path, PEB, Ldr, PSAPI, Toolhelp, NtQueryVirtualMemory, the kernel image name,
 * file attributes, a byte-exact self-read and the version resource). This suite
 * packs it with the stub, runs the packed exe, and asserts that every route
 * describes the container payload, not the stub:
 *
 *   inline (flags 0)   the payload runs in the packed-exe process; the APIs
 *                      with a loader-visible answer (module path, PEB image,
 *                      GetModuleHandle(NULL), the module list) must agree.
 *   bit 4 (0x10)       the launcher spawns a child; the payload is that child's
 *                      process image. Every route, including the Ldr main
 *                      entry, must be the payload.
 *   bit 5 (0x20)       the payload spawns one of the container's own EXE
 *                      entries; the attached child must have the same identity.
 *   in-process         cag_stub_run(adopt_main_module) twice in this process:
 *                      identity is complete each time and the loader list is
 *                      restored afterwards, so a second payload starts clean.
 *
 * The byte-exact self-read is the anti-tamper check: CreateFileW(module path)
 * must return the payload bytes the container carries, proved with SHA-256 and
 * the PE header read out of those bytes, not out of the mapped image.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "child_bounded.h"
#include <winternl.h>
#include <psapi.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/vfs.h"
#include "cagent/stub.h"
#include "cagent/loader.h"
#include "cagent/container_read.h"

#define ID_VPATH       L"C:\\payload_identity.exe"
#define ID_VPATH_LEAF  L"payload_identity.exe"
#define ID_EXE_NAME    L"payload_identity.exe"
#define ID_MAX_PATH    1024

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

static void chk_wide(const char *name, const wchar_t *got, const wchar_t *want)
{
    if (got && want && _wcsicmp(got, want) == 0)
        ok(name);
    else
        failf(name, "got <%ls>, expected <%ls>", got ? got : L"(null)",
              want ? want : L"(null)");
}

static void chk_text(const char *name, const char *got, const char *want)
{
    if (got && want && strcmp(got, want) == 0)
        ok(name);
    else
        failf(name, "got <%s>, expected <%s>", got ? got : "(null)",
              want ? want : "(null)");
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

/* ----------------------------------------------------------- file helpers */

typedef struct bytes {
    BYTE *data;
    size_t size;
} bytes;

static void bytes_free(bytes *b)
{
    free(b->data);
    b->data = NULL;
    b->size = 0;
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

static BOOL read_file_bytes(const wchar_t *path, bytes *out)
{
    HANDLE file;
    LARGE_INTEGER size;
    DWORD got = 0;

    out->data = NULL;
    out->size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 256ll * 1024 * 1024) {
        CloseHandle(file);
        return FALSE;
    }
    out->data = (BYTE *)malloc((size_t)size.QuadPart);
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
    out->size = (size_t)size.QuadPart;
    CloseHandle(file);
    return TRUE;
}

static BOOL write_whole_file(const wchar_t *path, const void *data, DWORD size)
{
    HANDLE out;
    DWORD written = 0;
    BOOL okw;

    out = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                      NULL);
    if (out == INVALID_HANDLE_VALUE)
        return FALSE;
    okw = WriteFile(out, data, size, &written, NULL) && written == size;
    CloseHandle(out);
    return okw;
}

static BOOL sha256_bytes(const void *data, size_t size, BYTE out[32])
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BOOL okh = FALSE;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0)
        return FALSE;
    if (BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0) >= 0 &&
        BCryptHashData(hash, (PUCHAR)data, (ULONG)size, 0) >= 0 &&
        BCryptFinishHash(hash, out, 32, 0) >= 0)
        okh = TRUE;
    if (hash)
        BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    return okh;
}

static void hex_lower(const BYTE *data, size_t count, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < count; i++) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 0x0F];
    }
    out[count * 2] = '\0';
}

/* ---------------------------------------------------------- container pack */

typedef struct p_entry {
    uint32_t kind;
    const wchar_t *path;
    const void *data;
    size_t size;
} p_entry;

static void put_u32(BYTE **pp, uint32_t v)
{
    memcpy(*pp, &v, sizeof(v));
    *pp += sizeof(v);
}

static void put_u64(BYTE **pp, uint64_t v)
{
    memcpy(*pp, &v, sizeof(v));
    *pp += sizeof(v);
}

static size_t align8_size(size_t v)
{
    return (v + 7u) & ~(size_t)7u;
}

static BOOL pack_image(const wchar_t *out_path, const wchar_t *stub_path,
                       const p_entry *entries, size_t count, uint32_t flags)
{
    bytes stub;
    uint32_t version = flags ? CAG_CONTAINER_VERSION : CAG_CONTAINER_VERSION_LEGACY;
    size_t meta;
    size_t cursor;
    size_t total;
    BYTE *buf = NULL;
    BYTE *p;
    size_t i;
    BOOL okp = FALSE;

    if (!read_file_bytes(stub_path, &stub))
        return FALSE;

    meta = CAG_CONTAINER_HEADER_SIZE;
    for (i = 0; i < count; i++) {
        meta += 8u + (wcslen(entries[i].path) + 1u) * sizeof(wchar_t) + 16u;
        if (version >= CAG_CONTAINER_VERSION)
            meta += 16u;
    }
    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++)
        cursor = align8_size(cursor + entries[i].size);
    total = cursor - stub.size + CAG_CONTAINER_END_SIZE;

    buf = (BYTE *)calloc(1, stub.size + total);
    if (!buf)
        goto done;
    memcpy(buf, stub.data, stub.size);

    p = buf + stub.size;
    put_u32(&p, CAG_CONTAINER_MAGIC);
    put_u32(&p, version);
    put_u32(&p, (uint32_t)count);
    put_u32(&p, 0u); /* no registry values */
    put_u32(&p, 0u); /* payload index */
    put_u32(&p, flags);

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++) {
        size_t path_bytes = (wcslen(entries[i].path) + 1u) * sizeof(wchar_t);

        put_u32(&p, entries[i].kind);
        put_u32(&p, (uint32_t)path_bytes);
        memcpy(p, entries[i].path, path_bytes);
        p += path_bytes;
        put_u64(&p, (uint64_t)entries[i].size);
        put_u64(&p, (uint64_t)cursor);
        if (version >= CAG_CONTAINER_VERSION) {
            put_u32(&p, 0u);
            put_u32(&p, 0u);
            put_u64(&p, (uint64_t)entries[i].size);
        }
        cursor = align8_size(cursor + entries[i].size);
    }

    cursor = align8_size(stub.size + meta);
    for (i = 0; i < count; i++) {
        memcpy(buf + cursor, entries[i].data, entries[i].size);
        cursor = align8_size(cursor + entries[i].size);
    }

    p = buf + stub.size + total - CAG_CONTAINER_END_SIZE;
    put_u32(&p, CAG_CONTAINER_END_MAGIC);
    put_u64(&p, (uint64_t)total);

    {
        cag_container *check = NULL;

        if (cag_container_open(buf, stub.size + total, &check) == CAG_OK) {
            okp = cag_container_entry_count(check) == count &&
                  cag_container_payload_index(check) == 0;
            cag_container_close(check);
        }
    }
    if (okp && out_path)
        okp = write_whole_file(out_path, buf, (DWORD)(stub.size + total));

done:
    free(buf);
    bytes_free(&stub);
    return okp;
}

/* --------------------------------------------------------------- processes */

typedef struct cmdline {
    wchar_t text[8192];
    size_t len;
    BOOL ok;
} cmdline;

static void cmd_put(cmdline *c, wchar_t ch)
{
    if (!c->ok)
        return;
    if (c->len + 1 >= 8192) {
        c->ok = FALSE;
        return;
    }
    c->text[c->len++] = ch;
    c->text[c->len] = L'\0';
}

static void cmd_raw(cmdline *c, const wchar_t *text)
{
    const wchar_t *p;

    for (p = text; *p && c->ok; p++)
        cmd_put(c, *p);
}

static void cmd_quoted(cmdline *c, const wchar_t *arg)
{
    const wchar_t *p;

    cmd_put(c, L'"');
    for (p = arg; *p && c->ok; p++) {
        size_t backslashes = 0;
        size_t i;

        while (*p == L'\\') {
            backslashes++;
            p++;
        }
        if (!*p) {
            for (i = 0; i < backslashes * 2; i++)
                cmd_put(c, L'\\');
            break;
        } else if (*p == L'"') {
            for (i = 0; i < backslashes * 2 + 1; i++)
                cmd_put(c, L'\\');
            cmd_put(c, L'"');
        } else {
            for (i = 0; i < backslashes; i++)
                cmd_put(c, L'\\');
            cmd_put(c, *p);
        }
    }
    cmd_put(c, L'"');
}

static void cmd_begin(cmdline *c, const wchar_t *exe)
{
    c->len = 0;
    c->ok = TRUE;
    c->text[0] = L'\0';
    cmd_quoted(c, exe);
}

static BOOL append_output(char **buf, size_t *len, size_t *cap, const char *data, size_t n)
{
    if (*len + n + 1 > *cap) {
        size_t new_cap = *cap ? *cap : 4096;
        char *grown;

        while (new_cap < *len + n + 1)
            new_cap *= 2;
        grown = (char *)realloc(*buf, new_cap);
        if (!grown)
            return FALSE;
        *buf = grown;
        *cap = new_cap;
    }
    memcpy(*buf + *len, data, n);
    *len += n;
    (*buf)[*len] = '\0';
    return TRUE;
}

static BOOL run_child(const wchar_t *text, const wchar_t *cwd, char **out_text,
                      DWORD *exit_code, DWORD *pid_out)
{
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE read_end = NULL;
    HANDLE write_end = NULL;
    HANDLE nul;
    wchar_t *mutable_cmd;
    char *buffer = NULL;
    size_t len = 0;
    size_t cap = 0;
    cag_child_bounds bounds;

    if (out_text)
        *out_text = NULL;
    if (exit_code)
        *exit_code = (DWORD)-1;
    if (pid_out)
        *pid_out = 0;

    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&read_end, &write_end, &sa, 0))
        return FALSE;
    if (!SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        return FALSE;
    }
    nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                      OPEN_EXISTING, 0, NULL);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul;
    si.hStdOutput = write_end;
    si.hStdError = write_end;
    memset(&pi, 0, sizeof(pi));

    mutable_cmd = (wchar_t *)malloc((wcslen(text) + 1) * sizeof(wchar_t));
    if (!mutable_cmd) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        if (nul != INVALID_HANDLE_VALUE)
            CloseHandle(nul);
        return FALSE;
    }
    wcscpy(mutable_cmd, text);

    if (!CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, cwd,
                        &si, &pi)) {
        info("  CreateProcess failed (%lu): %ls", (unsigned long)GetLastError(), text);
        free(mutable_cmd);
        CloseHandle(read_end);
        CloseHandle(write_end);
        if (nul != INVALID_HANDLE_VALUE)
            CloseHandle(nul);
        return FALSE;
    }
    free(mutable_cmd);
    CloseHandle(write_end);
    CloseHandle(pi.hThread);
    if (nul != INVALID_HANDLE_VALUE)
        CloseHandle(nul);
    cag_child_bounds_begin(&bounds, pi.hProcess, 120000);

    /* Blocking ReadFile preserves the tail; the watchdog kills the child at
     * the deadline, closing the pipe and making this read return. */
    for (;;) {
        char chunk[4096];
        DWORD got = 0;

        if (!ReadFile(read_end, chunk, sizeof(chunk), &got, NULL) || got == 0)
            break;
        if (!append_output(&buffer, &len, &cap, chunk, got))
            break;
    }
    CloseHandle(read_end);

    if (!cag_child_bounds_end(&bounds, 120000))
        info("  child did not finish inside 120 s: %ls", text);
    if (exit_code)
        GetExitCodeProcess(pi.hProcess, exit_code);
    if (pid_out)
        *pid_out = pi.dwProcessId;
    CloseHandle(pi.hProcess);

    if (out_text)
        *out_text = buffer ? buffer : _strdup("");
    else
        free(buffer);
    return TRUE;
}

/* ------------------------------------------------------------ output parse */

/* The report of one scope: from its ID_SCOPE line to the next ID_SCOPE line. */
static char *scope_section(const char *out, const char *scope)
{
    char key[64];
    const char *p;

    if (!out)
        return NULL;
    sprintf_s(key, sizeof(key), "ID_SCOPE=%s", scope);
    p = strstr(out, key);
    if (!p)
        return NULL;
    return (char *)p;
}

static const char *line_starting(const char *out, const char *key)
{
    const char *p = out;
    size_t klen = strlen(key);

    if (!out)
        return NULL;
    while (*p) {
        if (strncmp(p, key, klen) == 0) {
            const char *end = strchr(p, '\n');

            /* Restrict the search to this scope section. */
            if (end && strstr(p, "\nID_SCOPE=") && strstr(p, "\nID_SCOPE=") < end)
                return NULL;
            return p + klen;
        }
        p = strchr(p, '\n');
        if (!p)
            break;
        p++;
    }
    return NULL;
}

static BOOL value_text(const char *out, const char *key, char *dst, size_t cch)
{
    const char *v = line_starting(out, key);
    size_t n = 0;

    if (!v)
        return FALSE;
    while (v[n] && v[n] != '\r' && v[n] != '\n' && n + 1 < cch) {
        dst[n] = v[n];
        n++;
    }
    dst[n] = '\0';
    return TRUE;
}

/* Copies one already-positioned value up to the end of its line. */
static BOOL copy_line_value(const char *v, char *dst, size_t cch)
{
    size_t n = 0;

    if (!v)
        return FALSE;
    while (v[n] && v[n] != '\r' && v[n] != '\n' && n + 1 < cch) {
        dst[n] = v[n];
        n++;
    }
    dst[n] = '\0';
    return TRUE;
}

static BOOL value_wide(const char *out, const char *key, wchar_t *dst, size_t cch)
{
    char narrow[4096];

    if (!value_text(out, key, narrow, sizeof(narrow)))
        return FALSE;
    return MultiByteToWideChar(CP_ACP, 0, narrow, -1, dst, (int)cch) > 0;
}

static BOOL value_ull(const char *out, const char *key, unsigned long long *dst)
{
    const char *v = line_starting(out, key);
    char *end = NULL;
    unsigned long long n;

    if (!v)
        return FALSE;
    n = _strtoui64(v, &end, 10);
    if (end == v)
        return FALSE;
    *dst = n;
    return TRUE;
}

static BOOL has_text(const char *out, const char *needle)
{
    return out && strstr(out, needle) != NULL;
}

static BOOL ends_with_ci(const wchar_t *text, const wchar_t *tail)
{
    size_t n, m;

    if (!text || !tail)
        return 0;
    n = wcslen(text);
    m = wcslen(tail);
    return m <= n && _wcsicmp(text + n - m, tail) == 0;
}

/* ------------------------------------------------------------- expectations */

typedef struct expect {
    wchar_t virtual_path[ID_MAX_PATH];
    wchar_t pack_path[ID_MAX_PATH];
    wchar_t pack_leaf[MAX_PATH];
    char    payload_sha256[80];
    unsigned long long payload_size;
    unsigned long payload_image_size;
    char    version_fixed[64];
    char    version_product[256];
} expect;

static void expect_init(expect *e, const wchar_t *pack_path)
{
    const wchar_t *slash;

    memset(e, 0, sizeof(*e));
    wcsncpy_s(e->virtual_path, ID_MAX_PATH, ID_VPATH, _TRUNCATE);
    wcsncpy_s(e->pack_path, ID_MAX_PATH, pack_path, _TRUNCATE);
    slash = wcsrchr(pack_path, L'\\');
    wcsncpy_s(e->pack_leaf, MAX_PATH, slash ? slash + 1 : pack_path, _TRUNCATE);
}

/* One field compared as a wide string. */
static void check_field(const char *prefix, const char *label, const char *out,
                        const char *key, const wchar_t *want)
{
    wchar_t got[ID_MAX_PATH];
    char name[200];

    sprintf_s(name, sizeof(name), "%s: %s", prefix, label);
    if (value_wide(out, key, got, ID_MAX_PATH))
        chk_wide(name, got, want);
    else
        failf(name, "no %s line", key);
}

static void check_ull_field(const char *prefix, const char *label, const char *out,
                            const char *key, unsigned long long want)
{
    unsigned long long got = 0;
    char name[200];

    sprintf_s(name, sizeof(name), "%s: %s", prefix, label);
    if (value_ull(out, key, &got))
        chk_long(name, (long)got, (long)want);
    else
        failf(name, "no %s line", key);
}

static void check_hexptr(const char *prefix, const char *label, const char *out,
                         const char *key, const char *want)
{
    char got[64];
    char name[200];

    sprintf_s(name, sizeof(name), "%s: %s", prefix, label);
    if (value_text(out, key, got, sizeof(got)))
        chk_text(name, got, want);
    else
        failf(name, "no %s line", key);
}

/*
 * The full identity matrix. `kernel` gates the process-image routes: every
 * user-mode route must agree on the virtual path, and the kernel's own
 * EPROCESS image name is asserted as the one documented exception (it names
 * the packed exe and nothing in user mode can rewrite it).
 */
static void check_identity_matrix(const char *prefix, const char *out, const expect *e,
                                  BOOL kernel)
{
    char base[64];
    char image_size[32];
    char module_a[ID_MAX_PATH];
    char version_fixed[64];
    char version_product[256];
    char name[200];

    if (!out) {
        failf(prefix, "no payload output");
        return;
    }

    /* the probe's own verdict first: it checks the invariants a real app uses */
    sprintf_s(name, sizeof(name), "%s: the probe's self-check passes", prefix);
    chk_true(name, value_text(out, "ID_SELFCHECK=", base, sizeof(base)) &&
                       strcmp(base, "ok") == 0,
             "ID_SELFCHECK is not ok");

    /* 1. module path by every Win32 route */
    check_field(prefix, "GetModuleFileNameW(NULL) is the virtual path", out,
                "ID_MODULE_W=", e->virtual_path);
    check_field(prefix, "GetModuleFileNameW(GetModuleHandleEx base) is the virtual path",
                out, "ID_GMHE_ADDR_NAME=", e->virtual_path);
    sprintf_s(name, sizeof(name), "%s: GetModuleFileNameA(NULL) is the virtual path",
              prefix);
    if (value_text(out, "ID_MODULE_A=", module_a, sizeof(module_a))) {
        wchar_t wide[ID_MAX_PATH];

        MultiByteToWideChar(CP_ACP, 0, module_a, -1, wide, ID_MAX_PATH);
        chk_wide(name, wide, e->virtual_path);
    } else {
        failf(name, "no ID_MODULE_A line");
    }

    /* 2. the base: runtime, GetModuleHandle(NULL), PEB, Ldr main, PSAPI must all
     * agree, and the module list's first entry must be the payload. */
    if (value_text(out, "ID_RUNTIME_BASE=", base, sizeof(base))) {
        check_hexptr(prefix, "GetModuleHandleW(NULL) equals the runtime base", out,
                     "ID_GMH_NULL=", base);
        check_hexptr(prefix, "PEB->ImageBaseAddress equals the runtime base", out,
                     "ID_PEB_BASE=", base);
        check_hexptr(prefix, "Ldr InLoadOrder[0].DllBase equals the runtime base", out,
                     "ID_LDR_MAIN_BASE=", base);
        check_hexptr(prefix, "Ldr self index is 0", out, "ID_LDR_SELF_INDEX=", "0");
        check_hexptr(prefix, "EnumProcessModules[0] equals the runtime base", out,
                     "ID_ENUM_MAIN_BASE=", base);
        check_hexptr(prefix, "Toolhelp32 module[0] equals the runtime base", out,
                     "ID_TH_MAIN_BASE=", base);
        check_hexptr(prefix, "GetModuleHandleEx(FROM_ADDRESS, &main) is the base", out,
                     "ID_GMHE_ADDR=", base);
        check_hexptr(prefix, "RtlPcToFileHeader(&main) is the base", out,
                     "ID_RTLPC_SELF=", base);
        check_hexptr(prefix, "MemoryBasicInformation.AllocationBase is the base", out,
                     "ID_VM_ALLOC=", base);
    } else {
        failf(prefix, "no ID_RUNTIME_BASE line");
    }

    /* 3. PEB image path and the Ldr names */
    check_field(prefix, "PEB->ProcessParameters->ImagePathName is the virtual path", out,
                "ID_PEB_IMAGE=", e->virtual_path);
    check_field(prefix, "Ldr[0].FullDllName is the virtual path", out,
                "ID_LDR_MAIN_FULL=", e->virtual_path);
    check_field(prefix, "Ldr[0].BaseDllName is the payload file name", out,
                "ID_LDR_MAIN_NAME=", ID_VPATH_LEAF);

    /* 4. sizes */
    if (value_text(out, "ID_IMAGE_SIZE=", image_size, sizeof(image_size))) {
        check_hexptr(prefix, "Ldr[0].SizeOfImage is the payload's SizeOfImage", out,
                     "ID_LDR_MAIN_SIZE=", image_size);
    }
    check_ull_field(prefix, "the PE header says the payload's SizeOfImage", out,
                    "ID_SELF_READ_PE_SIZE=", e->payload_image_size);
    check_ull_field(prefix, "the self-read is the payload's byte count", out,
                    "ID_SELF_SIZE=", e->payload_size);
    {
        char attrs[128];

        if (value_text(out, "ID_FILE_ATTRS_EX=", attrs, sizeof(attrs))) {
            char *bar = strchr(attrs, '|');
            unsigned long long size = bar ? _strtoui64(bar + 1, NULL, 10) : 0;
            char label[200];

            sprintf_s(label, sizeof(label),
                      "%s: GetFileAttributesExW size is the payload's byte count", prefix);
            chk_long(label, (long)size, (long)e->payload_size);
        }
    }
    {
        char attrs[128];

        sprintf_s(name, sizeof(name), "%s: GetFileAttributesW succeeds on the module path",
                  prefix);
        chk_true(name, value_text(out, "ID_FILE_ATTRS=", attrs, sizeof(attrs)) &&
                           strncmp(attrs, "0|", 2) == 0,
                 "GetFileAttributesW failed");
    }

    /* 5. the module path is a real readable file with the payload's bytes */
    {
        char hash[80];

        if (value_text(out, "ID_SELF_SHA256=", hash, sizeof(hash))) {
            sprintf_s(name, sizeof(name),
                      "%s: CreateFileW(module path) bytes are the container payload", prefix);
            chk_text(name, hash, e->payload_sha256);
        } else {
            failf("%s: CreateFileW(module path) bytes are the container payload", prefix,
                  "no hash");
        }
        sprintf_s(name, sizeof(name), "%s: the self-read bytes are an MZ/PE image", prefix);
        chk_true(name, value_text(out, "ID_SELF_PE=", hash, sizeof(hash)) &&
                           strcmp(hash, "1") == 0,
                 "ID_SELF_PE is not 1");
    }
    {
        char open_err[32];

        sprintf_s(name, sizeof(name), "%s: CreateFileW(module path) itself succeeded",
                  prefix);
        chk_true(name, value_text(out, "ID_FILE_OPEN_ERR=", open_err, sizeof(open_err)) &&
                           strcmp(open_err, "0") == 0,
                 "CreateFileW failed");
    }

    /* 6. the version resource is the payload's */
    if (value_text(out, "ID_VERSION_FIXED=", version_fixed, sizeof(version_fixed))) {
        sprintf_s(name, sizeof(name),
                  "%s: the version resource's FileVersion is the payload's", prefix);
        chk_text(name, version_fixed, e->version_fixed);
    } else {
        failf("%s: the version resource's FileVersion is the payload's", prefix,
              "no ID_VERSION_FIXED");
    }
    if (value_text(out, "ID_VERSION_PRODUCT=", version_product, sizeof(version_product))) {
        sprintf_s(name, sizeof(name),
                  "%s: the version resource's ProductName is the payload's", prefix);
        chk_text(name, version_product, e->version_product);
    } else {
        failf("%s: the version resource's ProductName is the payload's", prefix,
              "no ID_VERSION_PRODUCT");
    }

    /* 7. LdrGetDllFullName answers for the main module */
    {
        char value[ID_MAX_PATH * 2];
        wchar_t wide[ID_MAX_PATH];
        const char *v = line_starting(out, "ID_LDR_FULLNAME_NULL=");

        sprintf_s(name, sizeof(name), "%s: LdrGetDllFullName(NULL) is the virtual path",
                  prefix);
        if (v && strncmp(v, "0x00000000|", 11) == 0) {
            value[0] = '\0';
            copy_line_value(v + 11, value, sizeof(value));
            MultiByteToWideChar(CP_ACP, 0, value, -1, wide, ID_MAX_PATH);
            chk_wide(name, wide, e->virtual_path);
        } else {
            failf(name, "missing or failed: %s", v ? v : "(none)");
        }

        v = line_starting(out, "ID_LDR_FULLNAME_SELF=");
        sprintf_s(name, sizeof(name),
                  "%s: LdrGetDllFullName(image base) is the virtual path", prefix);
        if (v && strncmp(v, "0x00000000|", 11) == 0) {
            value[0] = '\0';
            copy_line_value(v + 11, value, sizeof(value));
            MultiByteToWideChar(CP_ACP, 0, value, -1, wide, ID_MAX_PATH);
            chk_wide(name, wide, e->virtual_path);
        } else {
            failf(name, "missing or failed: %s", v ? v : "(none)");
        }
    }

    /* 8. PSAPI and Toolhelp names */
    check_field(prefix, "GetModuleFileNameExW(main module) is the virtual path", out,
                "ID_ENUM_MAIN_NAME=", e->virtual_path);
    check_field(prefix, "K32GetModuleFileNameExW(main module) is the virtual path", out,
                "ID_K32_ENUM_MAIN_NAME=", e->virtual_path);
    check_field(prefix, "Toolhelp32 main module name is the payload file name", out,
                "ID_TH_MAIN_NAME=", ID_VPATH_LEAF);
    check_hexptr(prefix, "the payload appears once in the module list", out,
                 "ID_ENUM_SELF_COUNT=", "1");
    check_hexptr(prefix, "the payload appears once in the Ldr list", out,
                 "ID_LDR_SELF_COUNT=", "1");
    check_hexptr(prefix, "the payload appears once in the Toolhelp list", out,
                 "ID_TH_SELF_COUNT=", "1");

    /* 9. neither the stub name nor a pack path may show up as a module: the
     * loader's only main entry is the payload, and every other entry is a
     * module of the system directory. */
    check_hexptr(prefix, "the stub module is absent from the module list", out,
                 "ID_ENUM_STUB_COUNT=", "0");
    check_hexptr(prefix, "the stub module is absent from the Ldr list", out,
                 "ID_LDR_STUB_COUNT=", "0");
    check_hexptr(prefix, "the packed exe is absent from the module list", out,
                 "ID_ENUM_PACK_COUNT=", "0");
    check_hexptr(prefix, "the packed exe is absent from the Ldr list", out,
                 "ID_LDR_PACK_COUNT=", "0");
    check_hexptr(prefix, "the packed exe is absent from the Toolhelp list", out,
                 "ID_TH_PACK_COUNT=", "0");

    /* 10. the memory-mapped filename must name the payload */
    {
        char status[64];
        char mmf[ID_MAX_PATH];
        sprintf_s(name, sizeof(name),
                  "%s: NtQueryVirtualMemory(MemoryMappedFilenameInformation) succeeds",
                  prefix);
        chk_true(name, value_text(out, "ID_VM_MMF_STATUS=", status, sizeof(status)) &&
                           strncmp(status, "0x0", 3) == 0,
                 "the query failed");
        sprintf_s(name, sizeof(name),
                  "%s: the mapped-file name is the payload's path", prefix);
        if (value_text(out, "ID_VM_MMF=", mmf, sizeof(mmf))) {
            wchar_t wide[ID_MAX_PATH];

            MultiByteToWideChar(CP_ACP, 0, mmf, -1, wide, ID_MAX_PATH);
            chk_true(name, _wcsicmp(wide, e->virtual_path) == 0 ||
                               ends_with_ci(wide, ID_VPATH_LEAF),
                     "the mapped-file name is not the payload path");
        } else {
            failf(name, "no ID_VM_MMF line");
        }
        {
            /* GetMappedFileNameW reports the NT device name, by contract:
             * \Device\HarddiskVolumeN\... . Build the expected one from the
             * volume the virtual drive maps to and compare exactly. */
            wchar_t device[512];
            wchar_t want[ID_MAX_PATH * 2];
            wchar_t got[ID_MAX_PATH * 2];
            DWORD n = QueryDosDeviceW(L"C:", device,
                                      (DWORD)(sizeof(device) / sizeof(device[0])));

            if (n > 0 && n < sizeof(device) / sizeof(device[0]) &&
                value_wide(out, "ID_VM_MMF_DOS=", got, ID_MAX_PATH * 2)) {
                swprintf_s(want, ID_MAX_PATH * 2, L"%ls\\payload_identity.exe", device);
                sprintf_s(name, sizeof(name),
                          "%s: GetMappedFileNameW(image base) is the payload's device path",
                          prefix);
                chk_wide(name, got, want);
            } else {
                failf("%s: GetMappedFileNameW(image base) is the payload's device path",
                      prefix, "no device name");
            }
        }
        check_hexptr(prefix, "MemoryBasicInformation.Type is MEM_IMAGE", out,
                     "ID_VM_TYPE=", "16777216");
    }

    /* 10b. the section layer: CreateFileMapping(SEC_IMAGE) and a plain data
     * section must serve the payload's own image. A packer that maps itself, or
     * a signature check that maps the file instead of reading it, walks here. */
    {
        char value[128];
        char label[200];

        sprintf_s(label, sizeof(label), "%s: a data section of the module path is the payload",
                  prefix);
        chk_true(label, value_text(out, "ID_SECTION_DATA=", value, sizeof(value)) &&
                           strcmp(value, "0|1") == 0,
                 "CreateFileMapping(PAGE_READONLY)/MapViewOfFile did not show MZ");

        sprintf_s(label, sizeof(label),
                  "%s: a SEC_IMAGE section of the module path is the payload image", prefix);
        if (value_text(out, "ID_SECTION_IMG=", value, sizeof(value)) &&
            strncmp(value, "0|1|", 4) == 0) {
            unsigned long long image_size = _strtoui64(value + 4, NULL, 10);

            chk_long(label, (long)image_size, (long)e->payload_image_size);
        } else {
            failf(label, "SEC_IMAGE mapping failed or was not the payload: %s",
                  value[0] ? value : "(missing)");
        }
    }

    /* 11. The process image routes: one canonical answer. Every route a
     * validator can call from inside the process names the virtual payload,
     * and the kernel's EPROCESS name is the one documented exception. */
    if (kernel) {
        /* QueryFullProcessImageNameW must return exactly what
         * GetModuleFileNameW(NULL) returns; the pair disagreeing was the tell
         * this suite used to enshrine. */
        {
            char qfpo[ID_MAX_PATH * 2];
            wchar_t wide[ID_MAX_PATH];
            char *bar = value_text(out, "ID_QFPO=", qfpo, sizeof(qfpo))
                            ? strchr(qfpo, '|') : NULL;

            sprintf_s(name, sizeof(name),
                      "%s: QueryFullProcessImageNameW is the virtual path", prefix);
            if (bar) {
                MultiByteToWideChar(CP_ACP, 0, bar + 1, -1, wide, ID_MAX_PATH);
                chk_wide(name, wide, e->virtual_path);
            } else {
                failf(name, "no ID_QFPO line");
            }
        }
        /* NtQueryInformationProcess(ProcessImageFileName) must be the payload's
         * device path -- the same file GetMappedFileNameW reports. psapi's
         * GetProcessImageFileNameW asks the same class and must agree. */
        {
            char nt[2048];
            char psapi[2048];
            wchar_t wide[2048];
            wchar_t device[512];
            wchar_t want[ID_MAX_PATH * 2];
            DWORD n = QueryDosDeviceW(L"C:", device,
                                      (DWORD)(sizeof(device) / sizeof(device[0])));
            char *bar = value_text(out, "ID_NT_IMAGE=", nt, sizeof(nt))
                            ? strchr(nt, '|') : NULL;
            char *pbar = value_text(out, "ID_PSAPI_IMAGE=", psapi, sizeof(psapi))
                             ? strchr(psapi, '|') : NULL;

            sprintf_s(name, sizeof(name),
                      "%s: NtQueryInformationProcess(ProcessImageFileName) is the "
                      "payload's device path", prefix);
            if (bar && n > 0 && n < sizeof(device) / sizeof(device[0])) {
                MultiByteToWideChar(CP_ACP, 0, bar + 1, -1, wide, 2048);
                swprintf_s(want, ID_MAX_PATH * 2, L"%ls\\payload_identity.exe", device);
                chk_wide(name, wide, want);
            } else {
                failf(name, "no usable ID_NT_IMAGE line");
            }

            sprintf_s(name, sizeof(name),
                      "%s: GetProcessImageFileNameW agrees with the same NT path", prefix);
            if (pbar && n > 0 && n < sizeof(device) / sizeof(device[0])) {
                MultiByteToWideChar(CP_ACP, 0, pbar + 1, -1, wide, 2048);
                swprintf_s(want, ID_MAX_PATH * 2, L"%ls\\payload_identity.exe", device);
                chk_wide(name, wide, want);
            } else {
                failf(name, "no usable ID_PSAPI_IMAGE line");
            }
        }
        /* The exception, pinned: the kernel's own process image name still
         * names the packed exe. Nothing in user mode can rewrite EPROCESS, so
         * this must be the pack leaf and must not be the payload leaf. */
        {
            char sys[ID_MAX_PATH];
            wchar_t wide[ID_MAX_PATH];

            sprintf_s(name, sizeof(name),
                      "%s: the documented kernel exception (EPROCESS) names the "
                      "packed exe", prefix);
            if (value_text(out, "ID_SYS_IMAGE=", sys, sizeof(sys))) {
                MultiByteToWideChar(CP_ACP, 0, sys, -1, wide, ID_MAX_PATH);
                chk_true(name, ends_with_ci(wide, e->pack_leaf) &&
                                   !ends_with_ci(wide, ID_VPATH_LEAF),
                         "the kernel image name is not the packed exe");
            } else {
                failf(name, "no ID_SYS_IMAGE line");
            }
        }
    }
}

/* ---------------------------------------------------------------- fixtures */

typedef struct fixture {
    bytes payload;
    char payload_sha256[80];
    unsigned long payload_image_size;
    char version_fixed[64];
    char version_product[256];
} fixture;

static void fixture_free(fixture *f)
{
    bytes_free(&f->payload);
}

static BOOL read_version_strings(const wchar_t *path, char *fixed, size_t fixed_cch,
                                 char *product, size_t product_cch)
{
    DWORD dummy = 0;
    DWORD size = GetFileVersionInfoSizeW(path, &dummy);
    BYTE *block;
    VS_FIXEDFILEINFO *info = NULL;
    UINT info_len = 0;
    BOOL okv = FALSE;

    if (size == 0)
        return FALSE;
    block = (BYTE *)malloc(size);
    if (!block)
        return FALSE;
    if (GetFileVersionInfoW(path, 0, size, block) &&
        VerQueryValueW(block, L"\\", (LPVOID *)&info, &info_len) && info) {
        sprintf_s(fixed, fixed_cch, "%u.%u.%u.%u",
                  (unsigned)(info->dwFileVersionMS >> 16),
                  (unsigned)(info->dwFileVersionMS & 0xFFFF),
                  (unsigned)(info->dwFileVersionLS >> 16),
                  (unsigned)(info->dwFileVersionLS & 0xFFFF));
        okv = TRUE;
    }
    {
        wchar_t *value = NULL;
        UINT value_len = 0;

        if (VerQueryValueW(block, L"\\StringFileInfo\\040904B0\\ProductName",
                           (LPVOID *)&value, &value_len) && value && value_len)
            WideCharToMultiByte(CP_ACP, 0, value, -1, product, (int)product_cch, NULL,
                                NULL);
        else
            product[0] = '\0';
    }
    free(block);
    return okv;
}

static BOOL fixture_load(fixture *f, const wchar_t *dir)
{
    wchar_t path[MAX_PATH];
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS *nt;
    BYTE digest[32];

    memset(f, 0, sizeof(*f));
    if (!join_path(path, MAX_PATH, dir, ID_EXE_NAME) || !read_file_bytes(path, &f->payload))
        return FALSE;
    if (f->payload.size < sizeof(IMAGE_DOS_HEADER))
        return FALSE;
    dos = (IMAGE_DOS_HEADER *)f->payload.data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > f->payload.size)
        return FALSE;
    nt = (IMAGE_NT_HEADERS *)(f->payload.data + dos->e_lfanew);
    f->payload_image_size = nt->OptionalHeader.SizeOfImage;
    if (!sha256_bytes(f->payload.data, f->payload.size, digest))
        return FALSE;
    hex_lower(digest, 32, f->payload_sha256);
    return read_version_strings(path, f->version_fixed, sizeof(f->version_fixed),
                                f->version_product, sizeof(f->version_product));
}

static void expect_from_fixture(expect *e, const fixture *f, const wchar_t *pack_path)
{
    expect_init(e, pack_path);
    strcpy_s(e->payload_sha256, sizeof(e->payload_sha256), f->payload_sha256);
    e->payload_size = f->payload.size;
    e->payload_image_size = f->payload_image_size;
    strcpy_s(e->version_fixed, sizeof(e->version_fixed), f->version_fixed);
    strcpy_s(e->version_product, sizeof(e->version_product), f->version_product);
}

/* ---------------------------------------------------------------- the tests */

static void test_inline(const wchar_t *work, const wchar_t *stub, const fixture *f)
{
    wchar_t pack[MAX_PATH];
    p_entry entry;
    expect e;
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD pid = 0;

    info("=== inline pack (flas 0): the payload runs in the packed-exe process ===");
    join_path(pack, MAX_PATH, work, L"identity_inline.exe");
    entry.kind = CAG_CONTAINER_KIND_EXE;
    entry.path = ID_VPATH;
    entry.data = f->payload.data;
    entry.size = f->payload.size;
    chk_true("inline: container written",
             pack_image(pack, stub, &entry, 1, 0), "pack_image failed");
    cmd_begin(&cmd, pack);
    if (!run_child(cmd.text, work, &out, &exit_code, &pid)) {
        failf("inline: the packed exe started", "CreateProcess failed");
        free(out);
        return;
    }
    chk_long("inline: payload exit code is 0", (long)exit_code, 0);
    chk_true("inline: ID_SCOPE=single was reported", has_text(out, "ID_SCOPE=single"),
             "no payload report");

    expect_from_fixture(&e, f, pack);
    check_identity_matrix("inline", scope_section(out, "single"), &e, TRUE);
    free(out);
}

static unsigned long announced_child(const char *out)
{
    const char *p = out ? strstr(out, "virtual : child pid ") : NULL;

    return p ? strtoul(p + strlen("virtual : child pid "), NULL, 10) : 0;
}

static void test_bit4(const wchar_t *work, const wchar_t *stub, const fixture *f)
{
    wchar_t pack[MAX_PATH];
    p_entry entry;
    expect e;
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    DWORD launcher_pid = 0;
    unsigned long long payload_pid = 0;
    unsigned long long announced = 0;

    info("=== bit 4 (0x10): the payload is a child process of its own ===");
    join_path(pack, MAX_PATH, work, L"identity_bit4.exe");
    entry.kind = CAG_CONTAINER_KIND_EXE;
    entry.path = ID_VPATH;
    entry.data = f->payload.data;
    entry.size = f->payload.size;
    chk_true("bit4: container written",
             pack_image(pack, stub, &entry, 1, CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE),
             "pack_image failed");
    cmd_begin(&cmd, pack);
    if (!run_child(cmd.text, work, &out, &exit_code, &launcher_pid)) {
        failf("bit4: the packed exe started", "CreateProcess failed");
        free(out);
        return;
    }
    chk_long("bit4: the launcher exits with the payload's code", (long)exit_code, 0);
    chk_true("bit4: the launcher took the run-as-virtual-exe branch",
             has_text(out, "virtual : run-as-virtual-exe"), "no virtual-mode banner");
    chk_true("bit4: the payload ran to completion", has_text(out, "ID_DONE"),
             "no ID_DONE");
    announced = announced_child(out);
    chk_true("bit4: the launcher announced a child process", announced != 0,
             "no child pid line");
    chk_true("bit4: the payload reported its PID", value_ull(out, "ID_PID=", &payload_pid),
             "no ID_PID");
    chk_true("bit4: the payload is the launcher's child",
             payload_pid != 0 && payload_pid == announced, "PIDs differ");
    chk_true("bit4: the payload is not the launcher",
             payload_pid != (unsigned long)launcher_pid, "same PID as the launcher");

    expect_from_fixture(&e, f, pack);
    check_identity_matrix("bit4", scope_section(out, "single"), &e, TRUE);
    free(out);
}

static void test_bit5(const wchar_t *work, const wchar_t *stub, const fixture *f)
{
    wchar_t pack[MAX_PATH];
    p_entry entry;
    expect e;
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;
    unsigned long long parent_pid = 0;
    unsigned long long child_pid = 0;
    unsigned long long reported_child = 0;

    info("=== bit 5 (0x20): a child the payload spawns keeps the identity ===");
    join_path(pack, MAX_PATH, work, L"identity_bit5.exe");
    entry.kind = CAG_CONTAINER_KIND_EXE;
    entry.path = ID_VPATH;
    entry.data = f->payload.data;
    entry.size = f->payload.size;
    chk_true("bit5: container written",
             pack_image(pack, stub, &entry, 1, CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT),
             "pack_image failed");
    cmd_begin(&cmd, pack);
    cmd_raw(&cmd, L" --spawn");
    if (!run_child(cmd.text, work, &out, &exit_code, NULL)) {
        failf("bit5: the packed exe started", "CreateProcess failed");
        free(out);
        return;
    }
    chk_long("bit5: the parent payload exits 0", (long)exit_code, 0);
    chk_true("bit5: the parent reported its identity", has_text(out, "ID_SCOPE=parent"),
             "no parent report");
    chk_true("bit5: the child reported its identity", has_text(out, "ID_SCOPE=child"),
             "no child report (the spawn was not attached)");
    if (!has_text(out, "ID_SCOPE=child")) {
        free(out);
        return;
    }
    chk_true("bit5: the parent reported the spawn result",
             value_ull(out, "ID_CHILD_EXIT=", &reported_child), "no ID_CHILD_EXIT");
    chk_long("bit5: the child exited 0", (long)reported_child, 0);
    chk_true("bit5: the parent reported its PID", value_ull(out, "ID_PID=", &parent_pid),
             "no ID_PID");
    {
        unsigned long long child_reported = 0;
        const char *child = scope_section(out, "child");

        chk_true("bit5: the child reported its PID",
                 value_ull(child, "ID_PID=", &child_reported), "no child ID_PID");
        child_pid = child_reported;
    }
    chk_true("bit5: the child is a different process", child_pid != 0 &&
                                                          child_pid != parent_pid,
             "same PID");

    expect_from_fixture(&e, f, pack);
    check_identity_matrix("bit5-parent", scope_section(out, "parent"), &e, TRUE);
    check_identity_matrix("bit5-child", scope_section(out, "child"), &e, TRUE);
    free(out);
}

/* ------------------------------------------------------- teardown probe */

typedef struct probe_ldr_data {
    ULONG      Length;
    BOOLEAN    Initialized;
    PVOID      SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
} probe_ldr_data;

typedef struct probe_ldr_entry {
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} probe_ldr_entry;

typedef struct probe_peb {
    BYTE Inh[4];
    ULONG_PTR Mutant;
    PVOID ImageBaseAddress;
    probe_ldr_data *Ldr;
} probe_peb;

static probe_ldr_entry *probe_main_entry(void)
{
    probe_peb *peb = (probe_peb *)NtCurrentTeb()->ProcessEnvironmentBlock;

    if (!peb || !peb->Ldr)
        return NULL;
    if (peb->Ldr->InLoadOrderModuleList.Flink == &peb->Ldr->InLoadOrderModuleList)
        return NULL;
    return CONTAINING_RECORD(peb->Ldr->InLoadOrderModuleList.Flink, probe_ldr_entry,
                             InLoadOrderLinks);
}

static BOOL read_text_file(const wchar_t *path, char **out)
{
    bytes b;

    *out = NULL;
    if (!read_file_bytes(path, &b))
        return FALSE;
    *out = (char *)malloc(b.size + 1);
    if (!*out) {
        bytes_free(&b);
        return FALSE;
    }
    memcpy(*out, b.data, b.size);
    (*out)[b.size] = '\0';
    bytes_free(&b);
    return TRUE;
}

static BOOL report_field(char *report, const char *key, char *dst, size_t cch)
{
    return value_text(report, key, dst, cch);
}

/*
 * Runs a native payload through cag_stub_run with adoption requested, twice, in
 * this host process. Both reports must describe the payload, and the loader's
 * main entry must be back on this process's own image after each run -- the
 * "a second payload starts clean" contract.
 */
static int teardown_probe(void)
{
    wchar_t dir[MAX_PATH];
    wchar_t payload_path[MAX_PATH];
    wchar_t report[MAX_PATH];
    wchar_t command[ID_MAX_PATH * 2];
    bytes payload;
    cag_vfs *vfs = NULL;
    probe_ldr_entry *before = probe_main_entry();
    PVOID before_base = before ? before->DllBase : NULL;
    wchar_t before_full[ID_MAX_PATH];
    wchar_t host_path[ID_MAX_PATH];
    int pass;
    int failures = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&payload, 0, sizeof(payload));
    before_full[0] = L'\0';
    if (before && before->FullDllName.Buffer)
        wcsncpy_s(before_full, ID_MAX_PATH, before->FullDllName.Buffer, _TRUNCATE);
    if (!GetModuleFileNameW(NULL, host_path, ID_MAX_PATH))
        host_path[0] = L'\0';

    exe_dir(dir, MAX_PATH);
    if (!join_path(payload_path, MAX_PATH, dir, ID_EXE_NAME) ||
        !read_file_bytes(payload_path, &payload)) {
        printf("FAIL teardown-probe: cannot read %ls\n", payload_path);
        return 1;
    }

    vfs = cag_vfs_create();
    if (!vfs || cag_vfs_add_root_ex(vfs, L"C:", CAG_VFS_ROOT_OVERLAY) != CAG_OK ||
        cag_vfs_add_file(vfs, ID_VPATH, payload.data, payload.size,
                         FILE_ATTRIBUTE_NORMAL) != CAG_OK) {
        printf("FAIL teardown-probe: cannot build the virtual store\n");
        bytes_free(&payload);
        if (vfs)
            cag_vfs_destroy(vfs);
        return 1;
    }

    for (pass = 0; pass < 2; pass++) {
        cag_stub_opts opts;
        cag_result rc;
        int code = -1;
        char *report_text = NULL;
        char base[64];
        char runtime[64];
        char module[ID_MAX_PATH];
        char selfcheck[128];
        probe_ldr_entry *after;

        base[0] = '\0';
        runtime[0] = '\0';
        module[0] = '\0';
        selfcheck[0] = '\0';

        swprintf_s(report, MAX_PATH, L"%ls\\identity-teardown-%lu-%d.txt", dir,
                   (unsigned long)GetCurrentProcessId(), pass);
        DeleteFileW(report);
        swprintf_s(command, ID_MAX_PATH * 2,
                   L"%ls --report %ls", ID_VPATH, report);

        memset(&opts, 0, sizeof(opts));
        opts.vfs = vfs;
        opts.exe_image = payload.data;
        opts.exe_size = payload.size;
        opts.exe_virtual_path = ID_VPATH;
        opts.command_line = command;
        opts.adopt_main_module = TRUE;
        opts.exit_code = &code;

        rc = cag_stub_run(&opts);
        if (rc != CAG_OK || code != 0) {
            printf("FAIL teardown-probe %d: cag_stub_run rc=%d code=%d\n", pass,
                   (int)rc, code);
            failures++;
        }
        if (!read_text_file(report, &report_text)) {
            printf("FAIL teardown-probe %d: no report written (%ls)\n", pass, report);
            failures++;
            continue;
        }
        if (!report_field(report_text, "ID_SELFCHECK=", selfcheck, sizeof(selfcheck)) ||
            strcmp(selfcheck, "ok") != 0) {
            printf("FAIL teardown-probe %d: selfcheck <%s>\n", pass,
                   selfcheck[0] ? selfcheck : "missing");
            failures++;
        }
        {
            wchar_t wide[ID_MAX_PATH];

            if (!report_field(report_text, "ID_MODULE_W=", module, sizeof(module))) {
                module[0] = '\0';
            }
            MultiByteToWideChar(CP_ACP, 0, module, -1, wide, ID_MAX_PATH);
            if (_wcsicmp(wide, ID_VPATH) != 0) {
                printf("FAIL teardown-probe %d: module path <%s>\n", pass, module);
                failures++;
            }
        }
        if (!report_field(report_text, "ID_LDR_MAIN_BASE=", base, sizeof(base)) ||
            !report_field(report_text, "ID_RUNTIME_BASE=", runtime, sizeof(runtime)) ||
            strcmp(base, runtime) != 0) {
            printf("FAIL teardown-probe %d: Ldr base <%s> vs runtime <%s>\n", pass,
                   base, runtime);
            failures++;
        }
        free(report_text);

        after = probe_main_entry();
        if (!after || after->DllBase != before_base) {
            printf("FAIL teardown-probe %d: Ldr main entry not restored (%p -> %p)\n",
                   pass, (void *)before_base, after ? after->DllBase : NULL);
            failures++;
        }
        if (!after || !after->FullDllName.Buffer ||
            _wcsicmp(after->FullDllName.Buffer, before_full) != 0) {
            printf("FAIL teardown-probe %d: Ldr main name not restored\n", pass);
            failures++;
        }
        if (!GetModuleFileNameW(NULL, host_path, ID_MAX_PATH) ||
            _wcsicmp(host_path, before_full) != 0) {
            printf("FAIL teardown-probe %d: GetModuleFileNameW not restored (<%ls>)\n",
                   pass, host_path);
            failures++;
        }
        DeleteFileW(report);
    }

    cag_vfs_destroy(vfs);
    bytes_free(&payload);
    if (failures == 0) {
        printf("ID_PROBE_DONE\n");
        return 0;
    }
    return 1;
}

/* --------------------------------------------------- MinHook release race */

/*
 * MinHook frees a trampoline when its hook is removed, and frees the whole
 * trampoline heap in MH_Uninitialize. A thread that entered a detour but has
 * not called through its trampoline yet then jumps into freed memory. These
 * checks keep a thread hammering GetModuleFileNameW -- which the module hooks
 * detour -- while the hooks are installed and torn down, 24 times.
 *
 * Internal entry points, declared here rather than exposed in a public header:
 * the test links cag_stub directly and exercises the real teardown path.
 */
extern cag_result cag_mh_acquire(void);
extern void       cag_mh_release(void);
extern void  cag_detour_enter(void);
extern void  cag_detour_leave(void);
extern LONG  cag_detour_inflight_count(void);
extern void  cag_mh_set_quiesce_ms(unsigned long ms);
extern int   cag_mh_uninit_skipped(void);
extern int   cag_loader_hooks_active(void);

typedef struct mh_hammer {
    HANDLE start;
    volatile LONG *stop;
    volatile LONG calls;
    volatile LONG failures;
    wchar_t expect[ID_MAX_PATH];
} mh_hammer;

static DWORD WINAPI mh_hammer_thread(void *opaque)
{
    mh_hammer *h = (mh_hammer *)opaque;
    wchar_t path[ID_MAX_PATH];

    if (WaitForSingleObject(h->start, 120000) != WAIT_OBJECT_0)
        return 1;
    while (!*h->stop) {
        DWORD n = GetModuleFileNameW(NULL, path, ID_MAX_PATH);

        if (n == 0 || _wcsicmp(path, h->expect) != 0)
            InterlockedIncrement(&h->failures);
        InterlockedIncrement(&h->calls);
    }
    return 0;
}

static void test_minhook_release_race(void)
{
    wchar_t expect[ID_MAX_PATH];
    int cycles = 24;
    int i;
    int install_failures = 0;
    int thread_failures = 0;
    LONG calls = 0;
    LONG failures = 0;

    info("=== minhook: 24 install/uninstall cycles under a hammering thread ===");
    if (!GetModuleFileNameW(NULL, expect, ID_MAX_PATH)) {
        failf("minhook race: the expected module path", "GetModuleFileNameW failed");
        return;
    }

    for (i = 0; i < cycles; i++) {
        mh_hammer h;
        HANDLE thread;
        volatile LONG stop = 0;
        DWORD waited;

        /* Install while quiet: patching a prologue another thread is executing
         * is not what MinHook promises. The teardown direction is the one a
         * running payload hits, and that is what this loop races. */
        if (cag_loader_install_hooks() != CAG_OK) {
            install_failures++;
            continue;
        }
        memset(&h, 0, sizeof(h));
        wcsncpy_s(h.expect, ID_MAX_PATH, expect, _TRUNCATE);
        h.start = CreateEventW(NULL, TRUE, FALSE, NULL);
        h.stop = &stop;
        thread = CreateThread(NULL, 0, mh_hammer_thread, &h, 0, NULL);
        if (!thread) {
            if (h.start)
                CloseHandle(h.start);
            cag_loader_uninstall_hooks();
            thread_failures++;
            continue;
        }
        SetEvent(h.start);
        Sleep(4); /* let the hammer get inside the detour */
        cag_loader_uninstall_hooks(); /* the race under test */
        stop = 1;
        waited = WaitForSingleObject(thread, 60000);
        if (waited != WAIT_OBJECT_0)
            thread_failures++;
        CloseHandle(thread);
        CloseHandle(h.start);

        calls += h.calls;
        failures += h.failures;
        /* The hooks must really be gone between cycles: the next call is the
         * real API and must still return the same path. */
        {
            wchar_t now[ID_MAX_PATH];

            if (!GetModuleFileNameW(NULL, now, ID_MAX_PATH) ||
                _wcsicmp(now, expect) != 0)
                failures++;
        }
    }

    chk_long("minhook race: every install succeeded", install_failures, 0);
    chk_long("minhook race: every hammering thread exited", thread_failures, 0);
    chk_true("minhook race: the threads made progress",
             calls >= cycles * 10, "the hammer never ran");
    chk_long("minhook race: no call crashed, hung, or returned a wrong path",
             failures, 0);
    chk_true("minhook race: the hooks are uninstalled afterwards",
             !cag_loader_hooks_active(), "module hooks still installed");
}

typedef struct mh_hold {
    HANDLE entered;
    HANDLE release;
    DWORD hold_ms;      /* 0 = wait for the release event */
} mh_hold;

static DWORD WINAPI mh_hold_thread(void *opaque)
{
    mh_hold *h = (mh_hold *)opaque;

    cag_detour_enter();
    SetEvent(h->entered);
    if (h->hold_ms)
        Sleep(h->hold_ms);
    else
        WaitForSingleObject(h->release, 120000);
    cag_detour_leave();
    return 0;
}

static void test_minhook_epoch_wait(void)
{
    mh_hold hold;
    HANDLE holder;
    ULONGLONG started, elapsed;
    int ok;

    info("=== minhook: uninstall waits for an in-flight detour entry ===");
    ok = (cag_loader_install_hooks() == CAG_OK);
    chk_true("epoch: install", ok, "install failed");
    if (!ok)
        return;

    memset(&hold, 0, sizeof(hold));
    hold.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    hold.release = CreateEventW(NULL, TRUE, FALSE, NULL);
    hold.hold_ms = 300; /* the entry leaves while the uninstall is waiting */
    holder = CreateThread(NULL, 0, mh_hold_thread, &hold, 0, NULL);
    chk_true("epoch: the holder thread started", holder != NULL,
             "CreateThread failed");
    if (!holder) {
        CloseHandle(hold.entered);
        CloseHandle(hold.release);
        cag_loader_uninstall_hooks();
        return;
    }

    WaitForSingleObject(hold.entered, 10000);
    started = GetTickCount64();
    cag_loader_uninstall_hooks();
    elapsed = GetTickCount64() - started;
    chk_true("epoch: the uninstall waited for the in-flight entry", elapsed >= 200,
             "the uninstall returned before the detour left");
    chk_true("epoch: the hooks are gone after the drained wait",
             !cag_loader_hooks_active(), "hooks still installed");

    WaitForSingleObject(holder, 60000);
    CloseHandle(hold.entered);
    CloseHandle(hold.release);
    CloseHandle(holder);
}

/*
 * The expired-wait branch. A detour that never leaves must not make the
 * teardown free its trampoline: the uninstall is refused, the detours stay
 * installed (a hooked call still works), and a later attempt after the entry
 * leaves completes normally. Then the same bound at the MinHook release: it
 * must skip MH_Uninitialize and remember that it did.
 */
static void test_minhook_quiesce_timeout(void)
{
    mh_hold hold;
    HANDLE holder;
    ULONGLONG started, elapsed;
    wchar_t path[ID_MAX_PATH];
    int ok;

    info("=== minhook: an expired wait refuses to free the trampolines ===");
    cag_mh_set_quiesce_ms(40);
    ok = (cag_loader_install_hooks() == CAG_OK);
    chk_true("timeout: install", ok, "install failed");
    if (!ok) {
        cag_mh_set_quiesce_ms(2000);
        return;
    }

    memset(&hold, 0, sizeof(hold));
    hold.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    hold.release = CreateEventW(NULL, TRUE, FALSE, NULL);
    holder = CreateThread(NULL, 0, mh_hold_thread, &hold, 0, NULL);
    chk_true("timeout: the holder thread started", holder != NULL,
             "CreateThread failed");
    if (!holder) {
        CloseHandle(hold.entered);
        CloseHandle(hold.release);
        cag_loader_uninstall_hooks();
        cag_mh_set_quiesce_ms(2000);
        return;
    }

    WaitForSingleObject(hold.entered, 10000);
    started = GetTickCount64();
    cag_loader_uninstall_hooks();
    elapsed = GetTickCount64() - started;
    chk_true("timeout: the uninstall returned inside the bound", elapsed < 1000,
             "the uninstall did not honour the bound");
    chk_true("timeout: the uninstall was refused, hooks stay installed",
             cag_loader_hooks_active(), "the hooks were removed under a live detour");
    chk_true("timeout: a hooked call still works after the refusal",
             GetModuleFileNameW(NULL, path, ID_MAX_PATH) > 0 &&
                 _wcsicmp(path, L"") != 0,
             "GetModuleFileNameW failed");

    SetEvent(hold.release);
    WaitForSingleObject(holder, 60000);
    CloseHandle(hold.entered);
    CloseHandle(hold.release);
    CloseHandle(holder);

    cag_loader_uninstall_hooks();
    chk_true("timeout: the retry after the entry left removes the hooks",
             !cag_loader_hooks_active(), "hooks still installed after the retry");

    /* The release half: a held entry at the last release must skip
     * MH_Uninitialize (its trampoline heap stays mapped) and report that. */
    chk_true("release: acquire", cag_mh_acquire() == CAG_OK, "acquire failed");
    cag_detour_enter();
    started = GetTickCount64();
    cag_mh_release();
    elapsed = GetTickCount64() - started;
    chk_true("release: the release waited for the bound", elapsed >= 20,
             "the release did not wait");
    chk_true("release: MinHook was not uninitialised", cag_mh_uninit_skipped(),
             "MH_Uninitialize ran under an in-flight detour");
    cag_detour_leave();
    cag_mh_set_quiesce_ms(2000);
}



extern void cag_identity_abort(const char *what, cag_result rc);

static int abort_probe(void)
{
    cag_identity_abort("deliberate test probe", CAG_ERR_HOOK);
    return 0; /* not reached */
}

static void test_teardown_probe(const wchar_t *self)
{
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;

    info("=== teardown: two adopted payloads in one process, restored between ===");
    cmd_begin(&cmd, self);
    cmd_raw(&cmd, L" --teardown-probe");
    if (!run_child(cmd.text, NULL, &out, &exit_code, NULL)) {
        failf("teardown: the probe started", "CreateProcess failed");
        free(out);
        return;
    }
    chk_long("teardown: the probe's own checks all pass", (long)exit_code, 0);
    chk_true("teardown: the probe completed", has_text(out, "ID_PROBE_DONE"),
             "no ID_PROBE_DONE");
    free(out);
}

static void test_identity_abort(const wchar_t *self)
{
    cmdline cmd;
    char *out = NULL;
    DWORD exit_code = (DWORD)-1;

    info("=== failure: an identity that cannot be installed is fatal ===");
    cmd_begin(&cmd, self);
    cmd_raw(&cmd, L" --identity-abort");
    if (!run_child(cmd.text, NULL, &out, &exit_code, NULL)) {
        failf("abort: the probe started", "CreateProcess failed");
        free(out);
        return;
    }
    chk_long("abort: the process exits with the identity failure code",
             (long)exit_code, 0x1DE2);
    chk_true("abort: the error names the identity step",
             has_text(out, "identity: FATAL: cannot establish the payload identity"),
             "no clear error");
    free(out);
}

/* Remove the per-run work directory and the packed images it holds. Called on
 * every exit path so a failed run cannot leave files (or a locked image) for
 * the next one. */
static void identity_work_cleanup(const wchar_t *work)
{
    static const wchar_t *leaves[] = { L"identity_inline.exe", L"identity_bit4.exe",
                                       L"identity_bit5.exe" };
    size_t i;

    for (i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++) {
        wchar_t path[MAX_PATH];

        if (join_path(path, MAX_PATH, work, leaves[i]))
            DeleteFileW(path);
    }
    RemoveDirectoryW(work);
}

int main(int argc, char **argv)
{
    wchar_t dir[MAX_PATH];
    wchar_t stub[MAX_PATH];
    wchar_t work[MAX_PATH];
    wchar_t self[MAX_PATH];
    fixture f;
    BOOL work_ready = FALSE;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && strcmp(argv[1], "--teardown-probe") == 0)
        return teardown_probe();
    if (argc > 1 && strcmp(argv[1], "--identity-abort") == 0)
        return abort_probe();

    printf("CAgent identity test\n");

    exe_dir(dir, MAX_PATH);
    self[0] = L'\0';
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!join_path(stub, MAX_PATH, dir, L"cagent.exe") ||
        swprintf_s(work, MAX_PATH, L"%ls\\identity-work-%lu-%llu", dir,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64()) <= 0 ||
        !CreateDirectoryW(work, NULL)) {
        printf("FAIL setup: cannot create the work directory (%lu)\n",
               (unsigned long)GetLastError());
        return 1;
    }
    work_ready = TRUE;
    if (!fixture_load(&f, dir)) {
        printf("FAIL setup: cannot load %ls from %ls (%lu)\n", ID_EXE_NAME, dir,
               (unsigned long)GetLastError());
        identity_work_cleanup(work);
        return 1;
    }

    test_inline(work, stub, &f);
    test_bit4(work, stub, &f);
    test_bit5(work, stub, &f);
    test_teardown_probe(self);
    test_identity_abort(self);
    /* Last: the expired-wait branch leaves MinHook initialised for the rest of
     * the process by design, so nothing may depend on MH_Uninitialize after it. */
    test_minhook_release_race();
    test_minhook_epoch_wait();
    test_minhook_quiesce_timeout();

    fixture_free(&f);
    if (work_ready)
        identity_work_cleanup(work);
    printf("\n%d checks, %d failure(s)\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
