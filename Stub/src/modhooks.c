/*
 * modhooks.c -- module-identity hooks and PEB fixups for manually mapped images.
 *
 * A manually mapped image is invisible to the Windows loader: it is not in the
 * PEB module list, so GetModuleHandle/LdrGetDllHandle cannot find it,
 * GetModuleFileName cannot report it and GetModuleHandleEx with
 * GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS fails for addresses inside it (this is
 * exactly the failure documented in LiquidFox/Agent/how_work.md for Tor's
 * crypto subsystem). The detours below answer those queries from a registry of
 * registered manual modules before falling back to the real API.
 *
 * All detours call the MinHook trampoline for anything they do not own, so the
 * behaviour for real modules is unchanged.
 */

#include <windows.h>
#include <winternl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "cagent/cag.h"
#include "cagent/cmdline.h"
#include "cagent/loader.h"
#include "cagent/ldrmod.h"
#include "cag_internal.h"
#include "MinHook.h"

/* ldrmod.c: a failed identity install terminates with this message and code. */
__declspec(noreturn) extern void cag_identity_abort(const char *what, cag_result rc);

#define CAG_MAX_MODULES        64
#define CAG_MODULE_PATH_CHARS  520

/* ------------------------------------------------------------- MinHook life */

static LONG g_mh_refs = 0;

/*
 * In-flight detour epoch.
 *
 * MinHook frees a trampoline in MH_RemoveHook and the whole private heap that
 * holds every trampoline in MH_Uninitialize. A thread that has already entered
 * a detour but has not yet called through its trampoline then jumps into freed
 * memory; the crash is an access violation inside the detour, the same class
 * close_hub.c fixed for NtClose (a NULL or freed trampoline, 0xc0000005).
 *
 * Every detour in this file (and the three in ldrmod.c) brackets its body with
 * cag_detour_enter()/cag_detour_leave(). Teardown retires the current epoch and
 * waits, bounded, until the count reaches zero twice with a millisecond in
 * between: the second observation catches a thread that took the hook's jump
 * but has not executed the counter increment yet. Only after that may a
 * trampoline be freed.
 *
 * If the bound expires (a thread is wedged inside a detour), freeing is the
 * one thing that must not happen. The defined behaviour is to leave the
 * MinHook instance initialised for the rest of the process (its trampolines
 * stay mapped) and refuse the uninstall; the caller sees a false return and
 * logs it. Leaking a few pages once is strictly better than a crash.
 */
#define CAG_DETOUR_QUIESCE_MS 2000u

static volatile LONG   g_detour_inflight;
static volatile LONG64 g_detour_epoch = 1;
static volatile LONG   g_detour_closing;
static volatile LONG   g_mh_never_uninit;
static volatile LONG   g_mh_quiesce_ms = (LONG)CAG_DETOUR_QUIESCE_MS;

void cag_detour_enter(void)
{
    InterlockedIncrement(&g_detour_inflight);
}

void cag_detour_leave(void)
{
    InterlockedDecrement(&g_detour_inflight);
}

LONG cag_detour_inflight_count(void)
{
    return g_detour_inflight;
}

int cag_detours_quiesced(void)
{
    return g_detour_inflight == 0 && !g_detour_closing;
}

int cag_detours_quiesce(DWORD timeout_ms)
{
    ULONGLONG deadline = GetTickCount64() + (timeout_ms ? timeout_ms : 1u);

    /* Retire the epoch first: from here on every entry belongs to a retired
     * generation, and no new one can enter through a hook that has already
     * been disabled (teardown disables before it frees). */
    InterlockedIncrement64(&g_detour_epoch);
    InterlockedExchange(&g_detour_closing, 1);

    for (;;) {
        if (g_detour_inflight == 0) {
            Sleep(1);
            if (g_detour_inflight == 0) {
                InterlockedExchange(&g_detour_closing, 0);
                return 1;
            }
        }
        if (GetTickCount64() >= deadline) {
            InterlockedExchange(&g_detour_closing, 0);
            return 0;
        }
        Sleep(1);
    }
}

/* Test/diagnostic only: shrink the bound and read the "never free again" flag. */
void cag_mh_set_quiesce_ms(unsigned long ms)
{
    g_mh_quiesce_ms = (LONG)(ms ? ms : 1u);
}

int cag_mh_uninit_skipped(void)
{
    return g_mh_never_uninit != 0;
}

cag_result cag_mh_acquire(void)
{
    LONG refs = InterlockedIncrement(&g_mh_refs);

    if (refs == 1) {
        MH_STATUS st = MH_Initialize();

        if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
            InterlockedDecrement(&g_mh_refs);
            cag_log("modhooks: MH_Initialize failed (%d)", (int)st);
            return CAG_ERR_HOOK;
        }
    }
    return CAG_OK;
}

void cag_mh_release(void)
{
    LONG refs = InterlockedDecrement(&g_mh_refs);

    if (refs > 0)
        return;
    if (refs < 0) {
        /* An unbalanced release must not wrap the count. */
        InterlockedIncrement(&g_mh_refs);
        cag_log("modhooks: cag_mh_release without a matching acquire");
        return;
    }
    if (g_mh_never_uninit)
        return;

    /*
     * Every hook is removed before the last release, so this is normally a
     * formality: the wait returns at once. It still has to happen, because a
     * caller that releases while its hooks are live would otherwise free the
     * trampolines under a running detour.
     */
    if (!cag_detours_quiesce((DWORD)g_mh_quiesce_ms)) {
        InterlockedExchange(&g_mh_never_uninit, 1);
        cag_log("modhooks: a detour is still in flight after %ld ms; "
                "MinHook stays initialised so its trampolines remain valid",
                (long)g_mh_quiesce_ms);
        return;
    }
    MH_Uninitialize();
}

/* ------------------------------------------------------------ module registry */

typedef struct {
    HMODULE base;
    size_t  size;
    wchar_t path[CAG_MODULE_PATH_CHARS];
} cag_mod_entry;

static cag_mod_entry g_modules[CAG_MAX_MODULES];
static SRWLOCK       g_modules_lock = SRWLOCK_INIT;

cag_result cag_module_register(HMODULE base, size_t size, const wchar_t *virtual_path)
{
    size_t i, slot = CAG_MAX_MODULES, len;

    if (!base || size == 0 || !virtual_path)
        return CAG_ERR_INVALID_ARG;
    len = wcslen(virtual_path);
    if (len == 0 || len >= CAG_MODULE_PATH_CHARS)
        return CAG_ERR_INVALID_ARG;

    AcquireSRWLockExclusive(&g_modules_lock);
    for (i = 0; i < CAG_MAX_MODULES; i++) {
        if (g_modules[i].base == base) {
            slot = i;
            break;
        }
        if (g_modules[i].base == NULL && slot == CAG_MAX_MODULES)
            slot = i;
    }
    if (slot == CAG_MAX_MODULES) {
        ReleaseSRWLockExclusive(&g_modules_lock);
        cag_log("modhooks: module registry full (%d entries)", CAG_MAX_MODULES);
        return CAG_ERR_OUT_OF_MEMORY;
    }

    g_modules[slot].base = base;
    g_modules[slot].size = size;
    memcpy(g_modules[slot].path, virtual_path, (len + 1) * sizeof(wchar_t));
    ReleaseSRWLockExclusive(&g_modules_lock);
    return CAG_OK;
}

void cag_module_unregister(HMODULE base)
{
    size_t i;

    if (!base)
        return;
    AcquireSRWLockExclusive(&g_modules_lock);
    for (i = 0; i < CAG_MAX_MODULES; i++) {
        if (g_modules[i].base == base) {
            g_modules[i].base = NULL;
            g_modules[i].size = 0;
            g_modules[i].path[0] = L'\0';
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_modules_lock);
}

static const wchar_t *path_basename(const wchar_t *path)
{
    const wchar_t *base = path;

    for (; *path; path++) {
        if (*path == L'\\' || *path == L'/')
            base = path + 1;
    }
    return base;
}

/* Case-insensitive match of a GetModuleHandle-style name against a virtual path. */
static int path_matches(const wchar_t *query, const wchar_t *registered)
{
    const wchar_t *base;

    if (!query || !*query)
        return 0;
    if (wcschr(query, L'\\') || wcschr(query, L'/') || wcschr(query, L':'))
        return _wcsicmp(query, registered) == 0;

    base = path_basename(registered);
    if (_wcsicmp(query, base) == 0)
        return 1;

    if (!wcschr(query, L'.')) {
        /* Windows appends ".dll" when the caller omits the extension. */
        const wchar_t *dot = wcsrchr(base, L'.');

        if (dot) {
            size_t n = (size_t)(dot - base);

            if (wcslen(query) == n && _wcsnicmp(query, base, n) == 0)
                return 1;
        }
    }
    return 0;
}

static HMODULE module_by_name(const wchar_t *name)
{
    HMODULE found = NULL;
    size_t i;

    AcquireSRWLockShared(&g_modules_lock);
    for (i = 0; i < CAG_MAX_MODULES; i++) {
        if (g_modules[i].base && path_matches(name, g_modules[i].path)) {
            found = g_modules[i].base;
            break;
        }
    }
    ReleaseSRWLockShared(&g_modules_lock);
    return found;
}

static HMODULE module_by_address(const void *address)
{
    ULONG_PTR addr = (ULONG_PTR)address;
    HMODULE found = NULL;
    size_t i;

    if (addr == 0)
        return NULL;

    AcquireSRWLockShared(&g_modules_lock);
    for (i = 0; i < CAG_MAX_MODULES; i++) {
        ULONG_PTR start = (ULONG_PTR)g_modules[i].base;

        if (start == 0)
            continue;
        if (addr >= start && addr < start + g_modules[i].size) {
            found = g_modules[i].base;
            break;
        }
    }
    ReleaseSRWLockShared(&g_modules_lock);
    return found;
}

static int module_path_by_base(HMODULE base, wchar_t *out, size_t cch)
{
    size_t i;
    int found = 0;

    if (!base || !out || cch == 0)
        return 0;

    AcquireSRWLockShared(&g_modules_lock);
    for (i = 0; i < CAG_MAX_MODULES; i++) {
        if (g_modules[i].base == base) {
            size_t len = wcslen(g_modules[i].path);

            if (len < cch) {
                memcpy(out, g_modules[i].path, (len + 1) * sizeof(wchar_t));
                found = 1;
            }
            break;
        }
    }
    ReleaseSRWLockShared(&g_modules_lock);
    return found;
}

static int module_is_registered(HMODULE base)
{
    wchar_t tmp[CAG_MODULE_PATH_CHARS];

    return module_path_by_base(base, tmp, CAG_MODULE_PATH_CHARS);
}

/* ------------------------------------------------------------------ PEB - */

typedef struct _CAG_PEB {
    BYTE  InheritedAddressSpace;   /* 0x00 */
    BYTE  ReadImageFileExecOptions;
    BYTE  BeingDebugged;
    BYTE  BitField;
    ULONG_PTR Mutant;              /* 0x08 */
    PVOID ImageBaseAddress;        /* 0x10 on x64, 0x08 on x86 */
    PPEB_LDR_DATA Ldr;
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
} CAG_PEB;

typedef char cag_peb_layout_assert_ib[
#if defined(_WIN64)
    offsetof(CAG_PEB, ImageBaseAddress) == 0x10 ? 1 : -1
#else
    offsetof(CAG_PEB, ImageBaseAddress) == 0x08 ? 1 : -1
#endif
];
typedef char cag_peb_layout_assert_pp[
#if defined(_WIN64)
    offsetof(CAG_PEB, ProcessParameters) == 0x20 ? 1 : -1
#else
    offsetof(CAG_PEB, ProcessParameters) == 0x10 ? 1 : -1
#endif
];

static CAG_PEB *cag_peb(void)
{
    return (CAG_PEB *)NtCurrentTeb()->ProcessEnvironmentBlock;
}

static HMODULE cag_current_image_base(void)
{
    CAG_PEB *peb = cag_peb();

    return peb ? (HMODULE)peb->ImageBaseAddress : NULL;
}

typedef struct {
    int active;
    int ldr_identity;
    PVOID image_base;
    UNICODE_STRING image_path;
    UNICODE_STRING command_line;
    WCHAR *image_path_copy;
    WCHAR *command_line_copy;
} cag_peb_state;

static cag_peb_state g_peb_state;

/*
 * The overridden command line (container kind 8), when one is active. Kept
 * beside the identity state rather than inside it because the two are set at
 * different times: cag_exe_load() sets the identity, the stub replaces the
 * command line afterwards, and a managed payload has an override with no
 * identity at all.
 */
static struct {
    int active;
    UNICODE_STRING saved; /* pp->CommandLine before the override */
    WCHAR *copy;
} g_cmd_override;

static WCHAR *peb_dup_string(const wchar_t *src, size_t *out_bytes)
{
    size_t chars = wcslen(src) + 1;
    size_t bytes;
    WCHAR *copy;

    if (chars > 0x7FFF)
        return NULL;
    bytes = chars * sizeof(WCHAR);
    copy = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, bytes);
    if (!copy)
        return NULL;
    memcpy(copy, src, bytes);
    *out_bytes = bytes;
    return copy;
}

/*
 * The command line a mapped EXE must report: its virtual path, followed by the
 * arguments the packed exe itself was given. Without this a packed exe's own
 * argv was dropped unless the pack carried a kind 8 override -- `packed.exe a b`
 * reached the payload as argv == { virtual_path }.
 */
static WCHAR *identity_command_line(const wchar_t *virtual_path)
{
    const wchar_t *tail = cag_cmdline_args_tail();
    size_t path_chars = wcslen(virtual_path);
    size_t tail_chars = wcslen(tail);
    int quote = wcschr(virtual_path, L' ') != NULL || wcschr(virtual_path, L'\t') != NULL;
    size_t total = path_chars + (quote ? 2u : 0u) +
                   (tail_chars ? tail_chars + 1u : 0u);
    WCHAR *text;
    WCHAR *w;

    if (total + 1u > 0x7FFF) {
        /* Not reachable for a real path; fall back to the bare virtual path. */
        size_t bytes = (path_chars + 1) * sizeof(WCHAR);

        text = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, bytes);
        if (text)
            memcpy(text, virtual_path, bytes);
        return text;
    }

    text = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (total + 1) * sizeof(WCHAR));
    if (!text)
        return NULL;
    w = text;
    if (quote)
        *w++ = L'"';
    memcpy(w, virtual_path, path_chars * sizeof(WCHAR));
    w += path_chars;
    if (quote)
        *w++ = L'"';
    if (tail_chars) {
        *w++ = L' ';
        memcpy(w, tail, tail_chars * sizeof(WCHAR));
        w += tail_chars;
    }
    *w = L'\0';
    return text;
}

/*
 * SizeOfImage and the entry point of the image that is mapped at `base`.
 * cag_peb_set_identity() adopts the loader's main-module entry itself: the
 * loader (loader.c) tells us only the base and the path, and every identity
 * route below has to agree on one size and one entry point.
 */
static int mapped_pe_info(HMODULE base, size_t *size, void **entry)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt;
    size_t off;

    if (!base || !size || !entry)
        return 0;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
        return 0;
    off = (size_t)dos->e_lfanew;
    if (off > 0x10000u || off + sizeof(IMAGE_NT_HEADERS) > 0x10000000u)
        return 0;
    nt = (const IMAGE_NT_HEADERS *)((const BYTE *)base + off);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;
    if (nt->OptionalHeader.SizeOfImage == 0 ||
        nt->OptionalHeader.AddressOfEntryPoint >= nt->OptionalHeader.SizeOfImage)
        return 0;
    *size = nt->OptionalHeader.SizeOfImage;
    *entry = (BYTE *)base + nt->OptionalHeader.AddressOfEntryPoint;
    return 1;
}

cag_result cag_peb_set_identity(HMODULE image_base, const wchar_t *virtual_path)
{
    CAG_PEB *peb;
    PRTL_USER_PROCESS_PARAMETERS pp;
    WCHAR *path_copy, *cmd_copy;
    size_t path_bytes = 0, cmd_bytes = 0;

    if (!image_base || !virtual_path || !*virtual_path)
        return CAG_ERR_INVALID_ARG;
    if (g_peb_state.active)
        return CAG_ERR_ALREADY_EXISTS;

    peb = cag_peb();
    if (!peb || !peb->ProcessParameters)
        return CAG_ERR_LOAD;
    pp = peb->ProcessParameters;

    path_copy = peb_dup_string(virtual_path, &path_bytes);
    /*
     * A kind 8 override was applied before the load (stub.c), and the process
     * may report only one command line: the PEB and the GetCommandLine detours
     * must carry the same text. Use the override when there is one, otherwise
     * the virtual path plus the packed exe's own arguments.
     */
    if (g_cmd_override.active && g_cmd_override.copy)
        cmd_copy = peb_dup_string(g_cmd_override.copy, &cmd_bytes);
    else
        cmd_copy = identity_command_line(virtual_path);
    if (!path_copy || !cmd_copy) {
        if (path_copy)
            HeapFree(GetProcessHeap(), 0, path_copy);
        if (cmd_copy)
            HeapFree(GetProcessHeap(), 0, cmd_copy);
        return CAG_ERR_OUT_OF_MEMORY;
    }
    cmd_bytes = (wcslen(cmd_copy) + 1) * sizeof(WCHAR);

    g_peb_state.image_base = peb->ImageBaseAddress;
    g_peb_state.image_path = pp->ImagePathName;
    /*
     * Save the *true* original command line. With an override active,
     * pp->CommandLine is the override's copy, which cag_peb_clear_command_line()
     * frees -- restoring that pointer would leave the PEB dangling at teardown,
     * which is exactly the defect this saves us from.
     */
    g_peb_state.command_line = g_cmd_override.active ? g_cmd_override.saved
                                                     : pp->CommandLine;
    g_peb_state.image_path_copy = path_copy;
    g_peb_state.command_line_copy = cmd_copy;

    pp->ImagePathName.Buffer = path_copy;
    pp->ImagePathName.Length = (USHORT)(path_bytes - sizeof(WCHAR));
    pp->ImagePathName.MaximumLength = (USHORT)path_bytes;
    pp->CommandLine.Buffer = cmd_copy;
    pp->CommandLine.Length = (USHORT)(cmd_bytes - sizeof(WCHAR));
    pp->CommandLine.MaximumLength = (USHORT)cmd_bytes;
    peb->ImageBaseAddress = image_base;

    g_peb_state.active = 1;
    cag_log("modhooks: PEB identity -> %ls @ 0x%p", virtual_path, (void *)image_base);
    /*
     * The identity is not complete until the loader sees the payload too. Every
     * module walk (EnumProcessModules, Toolhelp32, an anti-tamper scanner) reads
     * PEB->Ldr, and every mapped-file query reads NtQueryVirtualMemory. Both are
     * installed here, for every mapped EXE -- inline and virtual-process child
     * alike -- rather than left to the caller: a caller that forgets (or treats
     * the result as advisory) would leave a process whose GetModuleFileName says
     * one thing and whose module list says another. A failure is fatal, with a
     * message naming the step; there is no degraded mode that is still honest.
     */
    {
        size_t image_size = 0;
        void *image_entry = NULL;

        if (!mapped_pe_info(image_base, &image_size, &image_entry))
            cag_identity_abort("the mapped image has no readable PE headers",
                               CAG_ERR_LOAD);
        if (cag_ldr_adopt_main_module(image_base, image_size, image_entry, virtual_path) !=
            CAG_OK)
            cag_identity_abort("cannot adopt the loader main module", CAG_ERR_LOAD);
        if (cag_ldr_identity_filters_install(image_base, image_size, virtual_path) !=
            CAG_OK)
            cag_identity_abort("cannot install the identity filters", CAG_ERR_HOOK);
        g_peb_state.ldr_identity = 1;
    }
    /*
     * Measured on Windows 11 26100: the PEB fixups alone do NOT change what
     * GetModuleFileNameW(NULL) / GetCommandLineW() report -- kernelbase caches
     * the process image path and command line at start-up. GetModuleHandleW(NULL)
     * does follow PEB->ImageBaseAddress live. That is why the GetModuleFileName
     * and GetCommandLine detours exist; the PEB state is kept because it is the
     * documented identity of the process image and is what direct PEB readers
     * (and the loader itself) see.
     */
    return CAG_OK;
}

void cag_peb_restore_identity(void)
{
    CAG_PEB *peb;
    PRTL_USER_PROCESS_PARAMETERS pp;

    /* The override points pp->CommandLine at its own buffer; drop it first so
     * the restore below puts back the true original, never a freed copy. */
    cag_peb_clear_command_line();

    if (!g_peb_state.active)
        return;

    /*
     * Put the loader entry and the filters back while the payload is still
     * mapped: cag_exe_free() calls this before cag_tlsmap_free(), so the Ldr
     * entry never points at released memory and the next payload in this
     * process starts from the loader's own list.
     */
    if (g_peb_state.ldr_identity) {
        cag_ldr_restore_main_module();
        cag_ldr_identity_filters_uninstall();
        g_peb_state.ldr_identity = 0;
    }

    peb = cag_peb();
    if (peb && peb->ProcessParameters) {
        pp = peb->ProcessParameters;
        pp->ImagePathName = g_peb_state.image_path;
        pp->CommandLine = g_peb_state.command_line;
        peb->ImageBaseAddress = g_peb_state.image_base;
    }
    if (g_peb_state.image_path_copy)
        HeapFree(GetProcessHeap(), 0, g_peb_state.image_path_copy);
    if (g_peb_state.command_line_copy)
        HeapFree(GetProcessHeap(), 0, g_peb_state.command_line_copy);

    memset(&g_peb_state, 0, sizeof(g_peb_state));
    cag_log("modhooks: PEB identity restored");
}

int cag_peb_identity_active(void)
{
    return g_peb_state.active;
}

const wchar_t *cag_peb_reported_command_line(void)
{
    if (g_cmd_override.active && g_cmd_override.copy)
        return g_cmd_override.copy;
    if (g_peb_state.active && g_peb_state.command_line_copy)
        return g_peb_state.command_line_copy;
    return cag_cmdline_original();
}

cag_result cag_peb_set_command_line(const wchar_t *command_line)
{
    CAG_PEB *peb;
    PRTL_USER_PROCESS_PARAMETERS pp;
    WCHAR *copy;
    size_t chars;
    size_t bytes;

    if (!command_line || !*command_line)
        return CAG_ERR_INVALID_ARG;

    /* A second override replaces the first instead of stacking. */
    cag_peb_clear_command_line();

    peb = cag_peb();
    if (!peb || !peb->ProcessParameters)
        return CAG_ERR_LOAD;
    pp = peb->ProcessParameters;

    chars = wcslen(command_line) + 1;
    if (chars > 0x7FFF)
        return CAG_ERR_INVALID_ARG;
    bytes = chars * sizeof(WCHAR);
    copy = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, bytes);
    if (!copy)
        return CAG_ERR_OUT_OF_MEMORY;
    memcpy(copy, command_line, bytes);

    g_cmd_override.saved = pp->CommandLine;
    pp->CommandLine.Buffer = copy;
    pp->CommandLine.Length = (USHORT)(bytes - sizeof(WCHAR));
    pp->CommandLine.MaximumLength = (USHORT)bytes;
    g_cmd_override.copy = copy;
    g_cmd_override.active = 1;

    cag_log("modhooks: command line -> %ls", command_line);
    return CAG_OK;
}

void cag_peb_clear_command_line(void)
{
    CAG_PEB *peb;

    if (!g_cmd_override.active)
        return;

    /*
     * Put a live buffer back into the PEB before the override's copy is freed.
     * With an identity active that buffer is the true original the identity
     * saved (cag_peb_set_identity keeps g_cmd_override.saved when an override
     * was in force at load time); without one it is the override's saved value.
     * Either way pp->CommandLine never points at freed memory -- not even for
     * the window between here and cag_peb_restore_identity().
     */
    peb = cag_peb();
    if (peb && peb->ProcessParameters) {
        peb->ProcessParameters->CommandLine =
            g_peb_state.active ? g_peb_state.command_line : g_cmd_override.saved;
    }
    if (g_cmd_override.copy)
        HeapFree(GetProcessHeap(), 0, g_cmd_override.copy);

    memset(&g_cmd_override, 0, sizeof(g_cmd_override));
    cag_log("modhooks: command line restored");
}

/* --------------------------------------------------------------- detours - */

typedef struct {
    HMODULE (WINAPI *gmh_a)(LPCSTR);
    HMODULE (WINAPI *gmh_w)(LPCWSTR);
    BOOL (WINAPI *gmhe_a)(DWORD, LPCSTR, HMODULE *);
    BOOL (WINAPI *gmhe_w)(DWORD, LPCWSTR, HMODULE *);
    DWORD (WINAPI *gmfn_a)(HMODULE, LPSTR, DWORD);
    DWORD (WINAPI *gmfn_w)(HMODULE, LPWSTR, DWORD);
    LPSTR (WINAPI *gcl_a)(void);
    LPWSTR (WINAPI *gcl_w)(void);
    FARPROC (WINAPI *gpa)(HMODULE, LPCSTR);
    PVOID (NTAPI *pc2fh)(PVOID, PVOID *);
    FARPROC (WINAPI *gpa_k32)(HMODULE, LPCSTR);
} cag_hook_originals;

static cag_hook_originals g_real;
static int    g_hooks_installed;
static LPVOID g_hook_targets[13];
static int    g_hook_target_count;

/* Same-thread guard so logging can never recurse through a hooked API. */
static __declspec(thread) int g_in_hook;

#define HOOK_LOG(...)                                                    \
    do {                                                                 \
        if (!g_in_hook) {                                                \
            g_in_hook = 1;                                               \
            cag_log(__VA_ARGS__);                                        \
            g_in_hook = 0;                                               \
        }                                                                \
    } while (0)

static HMODULE WINAPI det_GetModuleHandleA(LPCSTR name)
{
    HMODULE result;

    cag_detour_enter();
    if (!name) {
        HMODULE base = cag_current_image_base();

        result = (base && module_is_registered(base)) ? base : g_real.gmh_a(NULL);
    } else {
        wchar_t wide[CAG_MODULE_PATH_CHARS];
        int n = MultiByteToWideChar(CP_ACP, 0, name, -1, wide, CAG_MODULE_PATH_CHARS);
        HMODULE found = n > 0 ? module_by_name(wide) : NULL;

        if (found)
            HOOK_LOG("modhooks: GetModuleHandleA(\"%s\") -> manual module 0x%p",
                     name, (void *)found);
        result = found ? found : g_real.gmh_a(name);
    }
    cag_detour_leave();
    return result;
}

static HMODULE WINAPI det_GetModuleHandleW(LPCWSTR name)
{
    HMODULE result;

    cag_detour_enter();
    if (!name) {
        HMODULE base = cag_current_image_base();

        result = (base && module_is_registered(base)) ? base : g_real.gmh_w(NULL);
    } else {
        HMODULE found = module_by_name(name);

        if (found)
            HOOK_LOG("modhooks: GetModuleHandleW(\"%ls\") -> manual module 0x%p",
                     name, (void *)found);
        result = found ? found : g_real.gmh_w(name);
    }
    cag_detour_leave();
    return result;
}

static BOOL WINAPI det_GetModuleHandleExA(DWORD flags, LPCSTR name, HMODULE *out)
{
    BOOL result;

    cag_detour_enter();
    if (!out) {
        SetLastError(ERROR_INVALID_PARAMETER);
        cag_detour_leave();
        return FALSE;
    }

    result = FALSE;
    if ((flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) && name) {
        HMODULE owner = module_by_address((const void *)name);

        if (owner) {
            HOOK_LOG("modhooks: GetModuleHandleExA(FROM_ADDRESS 0x%p) -> manual module 0x%p",
                     (const void *)name, (void *)owner);
            *out = owner;
            result = TRUE;
        }
    } else if (name) {
        wchar_t wide[CAG_MODULE_PATH_CHARS];
        int n = MultiByteToWideChar(CP_ACP, 0, name, -1, wide, CAG_MODULE_PATH_CHARS);

        if (n > 0) {
            HMODULE found = module_by_name(wide);

            if (found) {
                *out = found;
                result = TRUE;
            }
        }
    }

    if (!result)
        result = g_real.gmhe_a(flags, name, out);
    cag_detour_leave();
    return result;
}

static BOOL WINAPI det_GetModuleHandleExW(DWORD flags, LPCWSTR name, HMODULE *out)
{
    BOOL result;

    cag_detour_enter();
    if (!out) {
        SetLastError(ERROR_INVALID_PARAMETER);
        cag_detour_leave();
        return FALSE;
    }

    result = FALSE;
    if ((flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) && name) {
        HMODULE owner = module_by_address((const void *)name);

        if (owner) {
            HOOK_LOG("modhooks: GetModuleHandleExW(FROM_ADDRESS 0x%p) -> manual module 0x%p",
                     (const void *)name, (void *)owner);
            *out = owner;
            result = TRUE;
        }
    } else if (name) {
        HMODULE found = module_by_name(name);

        if (found) {
            *out = found;
            result = TRUE;
        }
    }

    if (!result)
        result = g_real.gmhe_w(flags, name, out);
    cag_detour_leave();
    return result;
}

static DWORD copy_ansi_path(const wchar_t *path, LPSTR buffer, DWORD nSize)
{
    char narrow[CAG_MODULE_PATH_CHARS * 2];
    int n = WideCharToMultiByte(CP_ACP, 0, path, -1, narrow, (int)sizeof(narrow), NULL, NULL);
    size_t len;

    if (n <= 0)
        return 0;

    len = (size_t)n - 1;
    if (len < nSize) {
        memcpy(buffer, narrow, len + 1);
        return (DWORD)len;
    }
    memcpy(buffer, narrow, nSize);
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return nSize;
}

static DWORD copy_wide_path(const wchar_t *path, LPWSTR buffer, DWORD nSize)
{
    size_t len = wcslen(path);

    if (len < nSize) {
        memcpy(buffer, path, (len + 1) * sizeof(wchar_t));
        return (DWORD)len;
    }
    memcpy(buffer, path, (size_t)nSize * sizeof(wchar_t));
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return nSize;
}

static DWORD WINAPI det_GetModuleFileNameA(HMODULE module, LPSTR buffer, DWORD nSize)
{
    wchar_t path[CAG_MODULE_PATH_CHARS];
    HMODULE lookup = module ? module : cag_current_image_base();
    DWORD result;

    if (!buffer || nSize == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    cag_detour_enter();
    if (lookup && module_path_by_base(lookup, path, CAG_MODULE_PATH_CHARS)) {
        HOOK_LOG("modhooks: GetModuleFileNameA(0x%p) -> %ls", (void *)module, path);
        result = copy_ansi_path(path, buffer, nSize);
    } else {
        result = g_real.gmfn_a(module, buffer, nSize);
    }
    cag_detour_leave();
    return result;
}

static DWORD WINAPI det_GetModuleFileNameW(HMODULE module, LPWSTR buffer, DWORD nSize)
{
    wchar_t path[CAG_MODULE_PATH_CHARS];
    HMODULE lookup = module ? module : cag_current_image_base();
    DWORD result;

    if (!buffer || nSize == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    cag_detour_enter();
    if (lookup && module_path_by_base(lookup, path, CAG_MODULE_PATH_CHARS)) {
        HOOK_LOG("modhooks: GetModuleFileNameW(0x%p) -> %ls", (void *)module, path);
        result = copy_wide_path(path, buffer, nSize);
    } else {
        result = g_real.gmfn_w(module, buffer, nSize);
    }
    cag_detour_leave();
    return result;
}

/*
 * kernelbase!GetCommandLineW serves the command line buffer it cached at
 * process start, so rewriting PEB->ProcessParameters->CommandLine alone does not
 * change what the payload sees. The detours return, in order: the overridden
 * command line (container kind 8) while one is set, the identity's command line
 * while a mapped EXE owns the PEB, and the real buffer otherwise.
 */
static __declspec(thread) char g_cmdline_ansi[CAG_MODULE_PATH_CHARS * 2];

static LPWSTR WINAPI det_GetCommandLineW(void)
{
    LPWSTR result;

    cag_detour_enter();
    if (g_cmd_override.active && g_cmd_override.copy)
        result = g_cmd_override.copy;
    else if (g_peb_state.active && g_peb_state.command_line_copy)
        result = g_peb_state.command_line_copy;
    else
        result = g_real.gcl_w();
    cag_detour_leave();
    return result;
}

static LPSTR WINAPI det_GetCommandLineA(void)
{
    const wchar_t *text = NULL;
    LPSTR result = NULL;

    cag_detour_enter();
    if (g_cmd_override.active && g_cmd_override.copy)
        text = g_cmd_override.copy;
    else if (g_peb_state.active && g_peb_state.command_line_copy)
        text = g_peb_state.command_line_copy;

    if (text) {
        if (WideCharToMultiByte(CP_ACP, 0, text, -1, g_cmdline_ansi,
                                (int)sizeof(g_cmdline_ansi), NULL, NULL) > 0)
            result = g_cmdline_ansi;
    }
    if (!result)
        result = g_real.gcl_a();
    cag_detour_leave();
    return result;
}

/*
 * The Windows loader refuses GetProcAddress() on a module that is not in the
 * PEB module list (it fails with ERROR_MOD_NOT_FOUND even though the mapped
 * image has a perfectly good export directory). Payloads call the plain Win32
 * API, so answer for our manual modules here and pass everything else through.
 */
static FARPROC WINAPI det_GetProcAddress(HMODULE module, LPCSTR name)
{
    void *proc = NULL;
    FARPROC result;

    cag_detour_enter();
    if (module && name) {
        proc = cag_dll_get_proc_internal(module, name);
        if (proc)
            HOOK_LOG("modhooks: GetProcAddress(0x%p, \"%s\") -> manual export 0x%p",
                     (void *)module, name, proc);
    }
    if (proc) {
        result = (FARPROC)proc;
    } else if (g_real.gpa) {
        /* Either trampoline is the real API: kernel32's export is a jump stub
         * into a private kernelbase implementation, kernelbase's export is the
         * public one. Both end in the same behaviour. */
        result = g_real.gpa(module, name);
    } else {
        result = g_real.gpa_k32(module, name);
    }
    cag_detour_leave();
    return result;
}

/*
 * RtlPcToFileHeader answers "which image contains this address" by walking the
 * PEB loader lists, and a manually mapped image is not in them, so it returns
 * NULL for any address inside one. Answering from the module registry keeps the
 * query honest for payloads and CRT code that ask -- on x86 the CRT's
 * exception handler uses it to locate its own image and scope table, and
 * anything that turns an address into a module (logging, crash reporters,
 * self-checks) hits the same NULL.
 *
 * This is not enough to make x86 SEH work inside a mapped image: ntdll's own
 * handler validation (SafeSEH and the module-base index that only the loader
 * maintains) never reaches this export, so a handler that lives in a mapped
 * image is still rejected and the exception ends up unhandled. x64 closes that
 * gap by registering .pdata with RtlAddFunctionTable (tlsmap.c); x86 has no
 * equivalent in user mode, so a 32-bit payload must not raise exceptions that
 * have to be caught by its own __try blocks.
 */
static PVOID NTAPI det_RtlPcToFileHeader(PVOID pc, PVOID *base)
{
    HMODULE owner = module_by_address(pc);
    PVOID result;

    cag_detour_enter();
    if (owner) {
        if (base)
            *base = owner;
        result = owner;
    } else if (g_real.pc2fh) {
        result = g_real.pc2fh(pc, base);
    } else {
        result = NULL;
    }
    cag_detour_leave();
    return result;
}

/* ------------------------------------------------------------ hook plumbing */

#define CAG_TARGET_CAPACITY(a) ((int)(sizeof(a) / sizeof((a)[0])))

static MH_STATUS hook_one(const wchar_t *module, const char *name,
                          LPVOID detour, LPVOID *original, LPVOID *targets, int *count,
                          int capacity)
{
    HMODULE mod = GetModuleHandleW(module);
    FARPROC target;
    MH_STATUS st;

    if (!mod)
        mod = LoadLibraryW(module);
    if (!mod)
        return MH_ERROR_MODULE_NOT_FOUND;

    target = GetProcAddress(mod, name);
    if (!target)
        return MH_ERROR_FUNCTION_NOT_FOUND;

    st = MH_CreateHook((LPVOID)target, detour, original);
    if (st == MH_OK && targets && count) {
        if (*count < capacity)
            targets[(*count)++] = (LPVOID)target;
    }
    return st;
}

/*
 * Try the primary module first (kernelbase, where the real implementations live
 * on Windows 10/11), then the fallback module (kernel32, whose exports are
 * stubs that jump into kernelbase).
 */
static MH_STATUS hook_api(const wchar_t *primary, const wchar_t *fallback,
                          const char *name, LPVOID detour, LPVOID *original,
                          LPVOID *targets, int *count, int capacity)
{
    MH_STATUS st = hook_one(primary, name, detour, original, targets, count, capacity);

    if (st != MH_OK && fallback) {
        int saved = count ? *count : 0;
        MH_STATUS st2 = hook_one(fallback, name, detour, original, targets, count, capacity);

        if (st2 == MH_OK) {
            cag_log("modhooks: %s hooked via %ls (primary %ls: %d)",
                    name, fallback, primary, (int)st);
            return st2;
        }
        if (count)
            *count = saved;
    }
    return st;
}

cag_result cag_loader_install_hooks(void)
{
    MH_STATUS st;
    int i;

    if (g_hooks_installed)
        return CAG_OK;
    if (cag_mh_acquire() != CAG_OK)
        return CAG_ERR_HOOK;

    g_hook_target_count = 0;

    st = hook_api(L"kernelbase.dll", L"kernel32.dll", "GetModuleHandleA",
                  (LPVOID)det_GetModuleHandleA, (LPVOID *)&g_real.gmh_a,
                  g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    st = hook_api(L"kernelbase.dll", L"kernel32.dll", "GetModuleHandleW",
                  (LPVOID)det_GetModuleHandleW, (LPVOID *)&g_real.gmh_w,
                  g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    st = hook_api(L"kernelbase.dll", L"kernel32.dll", "GetModuleHandleExA",
                  (LPVOID)det_GetModuleHandleExA, (LPVOID *)&g_real.gmhe_a,
                  g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    st = hook_api(L"kernelbase.dll", L"kernel32.dll", "GetModuleHandleExW",
                  (LPVOID)det_GetModuleHandleExW, (LPVOID *)&g_real.gmhe_w,
                  g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    st = hook_api(L"kernelbase.dll", L"kernel32.dll", "GetModuleFileNameA",
                  (LPVOID)det_GetModuleFileNameA, (LPVOID *)&g_real.gmfn_a,
                  g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    st = hook_api(L"kernelbase.dll", L"kernel32.dll", "GetModuleFileNameW",
                  (LPVOID)det_GetModuleFileNameW, (LPVOID *)&g_real.gmfn_w,
                  g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    st = hook_api(L"kernelbase.dll", L"kernel32.dll", "GetCommandLineA",
                  (LPVOID)det_GetCommandLineA, (LPVOID *)&g_real.gcl_a,
                  g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    st = hook_api(L"kernelbase.dll", L"kernel32.dll", "GetCommandLineW",
                  (LPVOID)det_GetCommandLineW, (LPVOID *)&g_real.gcl_w,
                  g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    st = hook_one(L"ntdll.dll", "RtlPcToFileHeader", (LPVOID)det_RtlPcToFileHeader,
                  (LPVOID *)&g_real.pc2fh, g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    st = hook_api(L"kernelbase.dll", L"kernel32.dll", "GetProcAddress",
                  (LPVOID)det_GetProcAddress, (LPVOID *)&g_real.gpa,
                  g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK)
        goto fail;

    /* kernel32!GetProcAddress is not a plain forwarder: its stub jumps past
     * kernelbase's exported entry point into a private implementation, so the
     * kernelbase hook alone does not see calls made through kernel32. Hook the
     * stub as well; both detours share one original. */
    st = hook_one(L"kernel32.dll", "GetProcAddress", (LPVOID)det_GetProcAddress,
                  (LPVOID *)&g_real.gpa_k32, g_hook_targets, &g_hook_target_count,
                  CAG_TARGET_CAPACITY(g_hook_targets));
    if (st != MH_OK && st != MH_ERROR_ALREADY_CREATED)
        goto fail;

    for (i = 0; i < g_hook_target_count; i++) {
        st = MH_EnableHook(g_hook_targets[i]);
        if (st != MH_OK && st != MH_ERROR_ENABLED) {
            cag_log("modhooks: MH_EnableHook(%d) failed (%d)", i, (int)st);
            goto fail;
        }
    }

    g_hooks_installed = 1;
    cag_log("modhooks: module-identity hooks installed (GetModuleHandleA/W, "
            "GetModuleHandleExA/W, GetModuleFileNameA/W, GetCommandLineA/W, "
            "GetProcAddress)");
    return CAG_OK;

fail:
    for (i = 0; i < g_hook_target_count; i++)
        MH_RemoveHook(g_hook_targets[i]);
    g_hook_target_count = 0;
    cag_mh_release();
    return CAG_ERR_HOOK;
}

int cag_loader_hooks_active(void)
{
    return g_hooks_installed;
}

void cag_loader_uninstall_hooks(void)
{
    int i;

    if (!g_hooks_installed)
        return;

    /*
     * Disable first: MH_DisableHook restores every prologue, so from here on no
     * new caller can enter a detour (MinHook freezes the other threads and
     * waits for any IP inside the patched region to leave). Only then wait for
     * the detours that are still running to return. Disabling before freeing is
     * what closes the window between "the epoch looked empty" and "a thread
     * jumped in anyway".
     */
    for (i = 0; i < g_hook_target_count; i++)
        MH_DisableHook(g_hook_targets[i]);

    if (!cag_detours_quiesce((DWORD)g_mh_quiesce_ms)) {
        cag_log("modhooks: refusing to remove the module-identity hooks: a detour "
                "is still in flight after %ld ms", (long)g_mh_quiesce_ms);
        return;
    }

    for (i = 0; i < g_hook_target_count; i++)
        MH_RemoveHook(g_hook_targets[i]);
    g_hook_target_count = 0;
    g_hooks_installed = 0;
    cag_mh_release();
    cag_log("modhooks: module-identity hooks removed");
}

/* ------------------------------------------------------- ExitProcess hooks - */

/*
 * The payload's CRT ends main() with ExitProcess(rc). Running the mapped entry
 * point on a dedicated thread and detouring ExitProcess lets the exit end only
 * that thread, so the host survives and the exit code becomes the thread's exit
 * code, which cag_exe_run() collects.
 *
 * Ending the thread must go through RtlExitUserThread, not NtTerminateThread:
 * only the user-mode exit path runs LdrShutdownThread, which is what delivers
 * DLL_THREAD_DETACH (and the payload's TLS callbacks) for the payload thread.
 * NtTerminateThread on the current thread removes it without any user-mode
 * notification, so a payload that frees per-thread state in its TLS callback
 * would never see the detach.
 */

static int    g_exit_hooks_installed;
static LPVOID g_exit_targets[4];
static int    g_exit_target_count;
static volatile LONG g_exit_armed_tid;

static void (WINAPI *g_real_ExitProcess)(UINT);
static VOID (NTAPI *g_real_RtlExitUserProcess)(NTSTATUS);
static VOID (NTAPI *g_real_RtlExitUserThread)(NTSTATUS);

extern NTSTATUS NTAPI NtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus);

/* ntdll pseudo handle for the calling thread. */
#define CAG_CURRENT_THREAD ((HANDLE)(LONG_PTR)-2)

static int exit_is_armed_for_current_thread(void)
{
    LONG tid = g_exit_armed_tid;

    return tid != 0 && (DWORD)tid == GetCurrentThreadId();
}

/* End the current thread through the loader-visible exit path. */
static void exit_current_thread(NTSTATUS status)
{
    if (g_real_RtlExitUserThread)
        g_real_RtlExitUserThread(status);
    /* Only reached if RtlExitUserThread is unavailable or failed. */
    NtTerminateThread(CAG_CURRENT_THREAD, status);
}

static void WINAPI det_ExitProcess(UINT exit_code)
{
    cag_detour_enter();
    if (exit_is_armed_for_current_thread()) {
        cag_log("modhooks: ExitProcess(%u) intercepted on payload thread; "
                "terminating that thread only", exit_code);
        fflush(NULL);
        cag_detour_leave(); /* the thread ends here; do not strand the epoch */
        exit_current_thread((NTSTATUS)exit_code);
    }
    g_real_ExitProcess(exit_code);
    cag_detour_leave(); /* not reached: ExitProcess does not return */
}

static VOID NTAPI det_RtlExitUserProcess(NTSTATUS exit_status)
{
    cag_detour_enter();
    if (exit_is_armed_for_current_thread()) {
        cag_log("modhooks: RtlExitUserProcess(0x%lX) intercepted on payload thread; "
                "terminating that thread only", (unsigned long)exit_status);
        fflush(NULL);
        cag_detour_leave();
        exit_current_thread(exit_status);
    }
    g_real_RtlExitUserProcess(exit_status);
    cag_detour_leave(); /* not reached: RtlExitUserProcess does not return */
}

cag_result cag_exit_hooks_install(void)
{
    MH_STATUS st;
    int i;

    if (g_exit_hooks_installed)
        return CAG_OK;
    if (cag_mh_acquire() != CAG_OK)
        return CAG_ERR_HOOK;

    g_exit_target_count = 0;

    st = hook_api(L"kernel32.dll", L"kernelbase.dll", "ExitProcess",
                  (LPVOID)det_ExitProcess, (LPVOID *)&g_real_ExitProcess,
                  g_exit_targets, &g_exit_target_count,
                  CAG_TARGET_CAPACITY(g_exit_targets));
    if (st != MH_OK) {
        cag_log("modhooks: cannot hook ExitProcess (%d)", (int)st);
        cag_mh_release();
        return CAG_ERR_HOOK;
    }

    st = hook_api(L"ntdll.dll", NULL, "RtlExitUserProcess",
                  (LPVOID)det_RtlExitUserProcess, (LPVOID *)&g_real_RtlExitUserProcess,
                  g_exit_targets, &g_exit_target_count,
                  CAG_TARGET_CAPACITY(g_exit_targets));
    if (st != MH_OK)
        cag_log("modhooks: RtlExitUserProcess hook unavailable (%d); "
                "relying on the ExitProcess detour", (int)st);

    /*
     * The thread exit path. Not an import: it is resolved by name so the
     * security gate's import list is unchanged. Without it the detour falls
     * back to NtTerminateThread, which skips DLL_THREAD_DETACH.
     */
    {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

        if (ntdll)
            g_real_RtlExitUserThread = (VOID (NTAPI *)(NTSTATUS))(void *)
                GetProcAddress(ntdll, "RtlExitUserThread");
    }
    if (!g_real_RtlExitUserThread)
        cag_log("modhooks: RtlExitUserThread is not exported; payload thread exit "
                "will not deliver DLL_THREAD_DETACH");

    for (i = 0; i < g_exit_target_count; i++) {
        st = MH_EnableHook(g_exit_targets[i]);
        if (st != MH_OK && st != MH_ERROR_ENABLED) {
            cag_log("modhooks: cannot enable exit hook %d (%d)", i, (int)st);
            while (i >= 0) {
                MH_RemoveHook(g_exit_targets[i]);
                i--;
            }
            g_exit_target_count = 0;
            cag_mh_release();
            return CAG_ERR_HOOK;
        }
    }

    g_exit_hooks_installed = 1;
    cag_log("modhooks: ExitProcess hooks installed");
    return CAG_OK;
}

void cag_exit_hooks_arm(DWORD thread_id)
{
    InterlockedExchange(&g_exit_armed_tid, (LONG)thread_id);
}

void cag_exit_hooks_disarm(void)
{
    InterlockedExchange(&g_exit_armed_tid, 0);
}
