/*
 * ldrmod.c -- adopt the manually mapped payload as the process's main module in
 * PEB->Ldr, and filter every loader query that a module or image walk uses.
 *
 * Canonical identity: the virtual path the packer recorded (e.g.
 * C:\payload.exe) is the one answer. GetModuleFileNameW, GetModuleHandle(NULL),
 * the PEB ImagePathName, the Ldr entry, LdrGetDllFullName,
 * NtQueryVirtualMemory(MemoryMappedFilenameInformation), GetModuleFileNameExW,
 * QueryFullProcessImageNameW, GetProcessImageFileNameW and
 * NtQueryInformationProcess(ProcessImageFileName/ProcessImageFileNameWin32) all
 * report it. The only route that cannot be rewritten is the kernel's own
 * EPROCESS image name (see the NtQueryInformationProcess section below).
 *
 * Why rewrite instead of insert: LDR_DATA_TABLE_ENTRY is a loader-private,
 * version-sensitive structure that lives in the loader's heap and is walked by
 * ntdll at process exit. Adding an entry the loader did not create risks a
 * crash in LdrShutdownProcess; rewriting the existing first entry (the packed
 * exe's, which is always first in InLoadOrder) keeps the list shape, the
 * back-links and the loader's own bookkeeping intact. Every field is validated
 * before it is written, and the original values are kept so the rewrite can be
 * undone when the payload has finished.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cagent/cag.h"
#include "cagent/ldrmod.h"
#include "cagent/debuglog.h"
#include "cag_internal.h"
#include "MinHook.h"

/*
 * winternl.h's public PEB_LDR_DATA exposes InMemoryOrderModuleList only and
 * hides the load-order list behind Reserved bytes. The load-order list is the
 * one whose first entry is the process image, so the real prefix is declared
 * here: Length, Initialized, SsHandle, then the three list heads in order.
 * Natural alignment puts InLoadOrderModuleList at 0x10 on x64 and 0x0C on x86,
 * which is where the loader really puts it.
 */
typedef struct cag_peb_ldr_data {
    ULONG      Length;
    BOOLEAN    Initialized;
    PVOID      SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
} cag_peb_ldr_data;

/* The leading part of LDR_DATA_TABLE_ENTRY; identical for x86 and x64. */
typedef struct cag_ldr_entry {
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} cag_ldr_entry;

typedef struct {
    int             active;
    cag_ldr_entry  *entry;
    PVOID           dll_base;
    PVOID           entry_point;
    ULONG           size_of_image;
    HMODULE         adopted_base;
    ULONG           adopted_size;
    PVOID           adopted_entry;
    UNICODE_STRING  saved_full;
    UNICODE_STRING  saved_base;
    WCHAR          *full_copy;
    WCHAR          *base_copy;
} cag_ldr_state;

static cag_ldr_state g_ldr;

/*
 * A failed identity install is not a warning. Anything that could not be made
 * true leaves the process reporting the stub as its own image, and every
 * self-check a real application performs (module list, Ldr, mapped-file name)
 * then sees a lie. There is no safe degraded mode: terminate with a distinct
 * exit code and a message that names the step.
 */
#define CAG_IDENTITY_FAILURE_EXIT 0x1DE2u

__declspec(noreturn) void cag_identity_abort(const char *what, cag_result rc)
{
    cag_log("identity: FATAL: cannot establish the payload identity: %s (error %d)",
            what ? what : "unknown step", (int)rc);
    cag_dbglog_write(L"identity: FATAL: cannot establish the payload identity: %hs "
                     L"(error %d); terminating", what ? what : "unknown step", (int)rc);
    fprintf(stderr,
            "identity: FATAL: cannot establish the payload identity: %s (error %d); "
            "the process would report the stub as its own image\n",
            what ? what : "unknown step", (int)rc);
    fflush(NULL);
    TerminateProcess(GetCurrentProcess(), CAG_IDENTITY_FAILURE_EXIT);
    ExitProcess(CAG_IDENTITY_FAILURE_EXIT);
}

typedef NTSTATUS (NTAPI *cag_ldr_lock_fn)(ULONG flags, ULONG *disposition,
                                          ULONG_PTR *cookie);
/* LdrUnlockLoaderLock takes the flags as well as the cookie: it is
 * (ULONG Flags, ULONG_PTR Cookie), not (Cookie). Calling it with one argument
 * puts the cookie in Flags and leaves the real cookie register undefined,
 * which the loader rejects with STATUS_INVALID_PARAMETER_2. */
typedef NTSTATUS (NTAPI *cag_ldr_unlock_fn)(ULONG flags, ULONG_PTR cookie);

static void ldr_lock(ULONG_PTR *cookie)
{
    static cag_ldr_lock_fn lock_fn;
    static int looked_up;
    ULONG disposition = 0;

    *cookie = 0;
    if (!looked_up) {
        lock_fn = (cag_ldr_lock_fn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                          "LdrLockLoaderLock");
        looked_up = 1;
    }
    if (lock_fn)
        lock_fn(0, &disposition, cookie);
}

static void ldr_unlock(ULONG_PTR cookie)
{
    static cag_ldr_unlock_fn unlock_fn;
    static int looked_up;

    if (!cookie)
        return;
    if (!looked_up) {
        unlock_fn = (cag_ldr_unlock_fn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                              "LdrUnlockLoaderLock");
        looked_up = 1;
    }
    if (unlock_fn)
        unlock_fn(0, cookie);
}

static BOOL name_copy(const wchar_t *text, WCHAR **owned, UNICODE_STRING *out)
{
    size_t chars = wcslen(text);
    size_t bytes = (chars + 1) * sizeof(WCHAR);
    WCHAR *copy;

    memset(out, 0, sizeof(*out));
    *owned = NULL;
    if (chars == 0 || bytes > 0xFFF0u)
        return FALSE;
    copy = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, bytes);
    if (!copy)
        return FALSE;
    memcpy(copy, text, bytes);
    out->Buffer = copy;
    out->Length = (USHORT)(chars * sizeof(WCHAR));
    out->MaximumLength = (USHORT)bytes;
    *owned = copy;
    return TRUE;
}

cag_result cag_ldr_adopt_main_module(HMODULE payload_base, size_t payload_size,
                                     void *payload_entry, const wchar_t *virtual_path)
{
    PEB *peb;
    cag_peb_ldr_data *ldr;
    cag_ldr_entry *first;
    UNICODE_STRING full;
    UNICODE_STRING base;
    WCHAR *full_copy = NULL;
    WCHAR *base_copy = NULL;
    const wchar_t *leaf;
    ULONG_PTR cookie = 0;

    if (!payload_base || payload_size == 0 || payload_size > 0xFFFFFFFFu ||
        !virtual_path || !virtual_path[0])
        return CAG_ERR_INVALID_ARG;
    if (g_ldr.active) {
        if (g_ldr.adopted_base == payload_base && g_ldr.adopted_size == (ULONG)payload_size &&
            g_ldr.adopted_entry == payload_entry && g_ldr.full_copy &&
            _wcsicmp(g_ldr.full_copy, virtual_path) == 0)
            return CAG_OK;
        cag_log("ldrmod: active identity %ls @ %p size 0x%lX entry %p; requested %ls @ %p "
                "size 0x%zX entry %p",
                g_ldr.full_copy ? g_ldr.full_copy : L"(none)", (void *)g_ldr.adopted_base,
                (unsigned long)g_ldr.adopted_size, g_ldr.adopted_entry, virtual_path,
                (void *)payload_base, payload_size, payload_entry);
        cag_identity_abort("a different main-module identity is already adopted",
                           CAG_ERR_ALREADY_EXISTS);
    }

    leaf = virtual_path;
    {
        const wchar_t *p;

        for (p = virtual_path; *p; p++) {
            if ((*p == L'\\' || *p == L'/') && p[1])
                leaf = p + 1;
        }
    }

    if (!name_copy(virtual_path, &full_copy, &full) ||
        !name_copy(leaf, &base_copy, &base)) {
        if (full_copy)
            HeapFree(GetProcessHeap(), 0, full_copy);
        if (base_copy)
            HeapFree(GetProcessHeap(), 0, base_copy);
        cag_identity_abort("out of memory preparing the main-module names",
                           CAG_ERR_OUT_OF_MEMORY);
    }

    peb = (PEB *)NtCurrentTeb()->ProcessEnvironmentBlock;
    if (!peb || !peb->Ldr) {
        HeapFree(GetProcessHeap(), 0, full_copy);
        HeapFree(GetProcessHeap(), 0, base_copy);
        cag_identity_abort("the PEB has no loader data", CAG_ERR_LOAD);
    }
    ldr = (cag_peb_ldr_data *)peb->Ldr;

    ldr_lock(&cookie);
    first = (cag_ldr_entry *)ldr->InLoadOrderModuleList.Flink;
    if (!first || (LIST_ENTRY *)first == &ldr->InLoadOrderModuleList ||
        !first->DllBase || first->DllBase == (PVOID)payload_base ||
        first->SizeOfImage == 0) {
        ldr_unlock(cookie);
        HeapFree(GetProcessHeap(), 0, full_copy);
        HeapFree(GetProcessHeap(), 0, base_copy);
        cag_identity_abort("the loader list has no main-module entry to adopt",
                           CAG_ERR_NOT_FOUND);
    }

    g_ldr.entry = first;
    g_ldr.dll_base = first->DllBase;
    g_ldr.entry_point = first->EntryPoint;
    g_ldr.size_of_image = first->SizeOfImage;
    g_ldr.adopted_base = payload_base;
    g_ldr.adopted_size = (ULONG)payload_size;
    g_ldr.adopted_entry = payload_entry;
    g_ldr.saved_full = first->FullDllName;
    g_ldr.saved_base = first->BaseDllName;
    g_ldr.full_copy = full_copy;
    g_ldr.base_copy = base_copy;

    first->DllBase = (PVOID)payload_base;
    first->EntryPoint = payload_entry;
    first->SizeOfImage = (ULONG)payload_size;
    first->FullDllName = full;
    first->BaseDllName = base;
    g_ldr.active = 1;
    ldr_unlock(cookie);

    cag_dbglog_write(L"ldrmod: main module adopted: %ls @ 0x%p (SizeOfImage 0x%zX)",
                     virtual_path, (void *)payload_base, payload_size);
    return CAG_OK;
}

void cag_ldr_restore_main_module(void)
{
    ULONG_PTR cookie = 0;

    if (!g_ldr.active)
        return;

    ldr_lock(&cookie);
    if (g_ldr.entry) {
        g_ldr.entry->DllBase = g_ldr.dll_base;
        g_ldr.entry->EntryPoint = g_ldr.entry_point;
        g_ldr.entry->SizeOfImage = g_ldr.size_of_image;
        g_ldr.entry->FullDllName = g_ldr.saved_full;
        g_ldr.entry->BaseDllName = g_ldr.saved_base;
    }
    ldr_unlock(cookie);

    if (g_ldr.full_copy)
        HeapFree(GetProcessHeap(), 0, g_ldr.full_copy);
    if (g_ldr.base_copy)
        HeapFree(GetProcessHeap(), 0, g_ldr.base_copy);
    memset(&g_ldr, 0, sizeof(g_ldr));
    cag_dbglog_write(L"ldrmod: main module entry restored");
}

/* ------------------------------------------------------------- NtQueryVirtualMemory */

typedef NTSTATUS (NTAPI *cag_nt_query_vm_fn)(HANDLE, PVOID, ULONG, PVOID, SIZE_T,
                                             PSIZE_T);
typedef NTSTATUS (NTAPI *cag_nt_query_info_fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);

#define CAG_MemoryBasicInformation          0
#define CAG_MemoryMappedFilenameInformation 2
#define CAG_ProcessImageFileName            27
#define CAG_ProcessImageFileNameWin32       43
#define CAG_STATUS_INFO_LENGTH_MISMATCH     ((NTSTATUS)0xC0000004L)

static cag_nt_query_vm_fn   g_real_query_vm;
static void                *g_vm_target;
static cag_nt_query_info_fn g_real_query_info;
static void                *g_query_info_target;
static PVOID                g_payload_base;
static SIZE_T               g_payload_size;
static wchar_t             *g_identity_nt_path;

/*
 * The NT name a real image section reports, derived from the one path the
 * payload is allowed to see. K32GetMappedFileNameW reports this device form by
 * contract; a caller that reverses the volume mapping (or GetModuleFileNameExW,
 * which does so internally) gets the virtual path back -- never the stub's.
 *
 * A drive letter is resolved with QueryDosDeviceW ("C:" -> "\Device\
 * HarddiskVolumeN"); a path that cannot be resolved keeps the NT DOS form
 * ("\??\..."), which the object manager accepts and which is still the virtual
 * path, never the stub's.
 */
static wchar_t *nt_path_for_virtual(const wchar_t *virtual_path)
{
    wchar_t device[512];
    const wchar_t *prefix = L"\\??\\";
    const wchar_t *tail = virtual_path;
    size_t prefix_chars, tail_chars;
    wchar_t *out;

    if (!virtual_path || !virtual_path[0])
        return NULL;

    if (virtual_path[0] && virtual_path[1] == L':' &&
        (virtual_path[2] == L'\\' || virtual_path[2] == L'/')) {
        wchar_t drive[3];
        DWORD n;

        drive[0] = virtual_path[0];
        drive[1] = L':';
        drive[2] = L'\0';
        n = QueryDosDeviceW(drive, device, (DWORD)(sizeof(device) / sizeof(device[0])));
        if (n > 0 && n < sizeof(device) / sizeof(device[0])) {
            prefix = device;
            tail = virtual_path + 2; /* keeps the leading backslash */
        }
    } else if (virtual_path[0] == L'\\' && virtual_path[1] == L'\\') {
        prefix = L"\\??\\UNC\\";
        tail = virtual_path + 2;
    }

    prefix_chars = wcslen(prefix);
    tail_chars = wcslen(tail);
    if (prefix_chars + tail_chars + 1 > 0x7FF0)
        return NULL;
    out = (wchar_t *)HeapAlloc(GetProcessHeap(), 0,
                               (prefix_chars + tail_chars + 1) * sizeof(wchar_t));
    if (!out)
        return NULL;
    memcpy(out, prefix, prefix_chars * sizeof(wchar_t));
    memcpy(out + prefix_chars, tail, (tail_chars + 1) * sizeof(wchar_t));
    return out;
}

static int payload_range_contains(PVOID address)
{
    return g_payload_base && g_payload_size &&
           (ULONG_PTR)address >= (ULONG_PTR)g_payload_base &&
           (ULONG_PTR)address < (ULONG_PTR)g_payload_base + g_payload_size;
}

/*
 * True when the handle names this process. The pseudo-handles are the common
 * case; GetModuleFileNameExW and a caller that opened its own process pass a
 * real handle, and a real image section answers for those too.
 */
static int query_is_current_process(HANDLE process)
{
    if (process == GetCurrentProcess() || process == (HANDLE)(LONG_PTR)-1)
        return 1;
    return process && GetProcessId(process) == GetCurrentProcessId();
}

/*
 * A payload mapped by tlsmap is private memory; VirtualQuery on it therefore
 * reports MEM_PRIVATE/MEM_MAPPED with an AllocationBase that is not the image.
 * Every module walk and every anti-tamper check that asks "is this an image?"
 * reads this. For addresses inside the payload, report the real thing:
 * MEM_IMAGE, AllocationBase == the payload base. RegionSize is clamped so the
 * range never claims memory outside the image, which keeps the ordinary
 * VirtualQuery-until-AllocationBase-changes loops terminating.
 *
 * MemoryMappedFilenameInformation is the other half: K32GetMappedFileNameW and
 * GetModuleFileNameExW ask it, and private memory has no mapped-file name (the
 * real call fails with STATUS_INVALID_ADDRESS_COMPONENT). Answer with the
 * payload's NT path so the reverse mapping yields the virtual path.
 */
static NTSTATUS NTAPI query_vm_body(HANDLE process, PVOID address,
                                    ULONG info_class, PVOID info,
                                    SIZE_T length, PSIZE_T returned)
{
    NTSTATUS status;

    /* Range first: it is a pointer comparison, while the handle test can call
     * GetProcessId. NtQueryVirtualMemory is called constantly by loaders. */
    if (g_payload_base && info && payload_range_contains(address) &&
        query_is_current_process(process)) {
        if (info_class == CAG_MemoryMappedFilenameInformation) {
            UNICODE_STRING *name = (UNICODE_STRING *)info;
            size_t chars, bytes;

            if (!g_identity_nt_path)
                return (NTSTATUS)0xC000000DL; /* STATUS_INVALID_PARAMETER */
            chars = wcslen(g_identity_nt_path);
            bytes = (chars + 1) * sizeof(wchar_t);
            if (length < sizeof(UNICODE_STRING) + bytes) {
                if (returned)
                    *returned = sizeof(UNICODE_STRING) + bytes;
                return CAG_STATUS_INFO_LENGTH_MISMATCH;
            }
            name->Length = (USHORT)(chars * sizeof(wchar_t));
            name->MaximumLength = (USHORT)bytes;
            name->Buffer = (PWCHAR)((BYTE *)info + sizeof(UNICODE_STRING));
            memcpy(name->Buffer, g_identity_nt_path, bytes);
            if (returned)
                *returned = sizeof(UNICODE_STRING) + bytes;
            return (NTSTATUS)0;
        }
    }

    status = g_real_query_vm(process, address, info_class, info, length, returned);
    if (!g_payload_base || status < 0 ||
        info_class != CAG_MemoryBasicInformation ||
        !info || length < sizeof(MEMORY_BASIC_INFORMATION) ||
        !query_is_current_process(process) || !payload_range_contains(address))
        return status;

    {
        MEMORY_BASIC_INFORMATION *mbi = (MEMORY_BASIC_INFORMATION *)info;
        ULONG_PTR offset = (ULONG_PTR)address - (ULONG_PTR)g_payload_base;

        mbi->Type = MEM_IMAGE;
        mbi->AllocationBase = g_payload_base;
        if (mbi->RegionSize > g_payload_size - offset)
            mbi->RegionSize = g_payload_size - offset;
    }
    return status;
}

static NTSTATUS NTAPI det_NtQueryVirtualMemory(HANDLE process, PVOID address,
                                               ULONG info_class, PVOID info,
                                               SIZE_T length, PSIZE_T returned)
{
    NTSTATUS status;

    cag_detour_enter();
    status = query_vm_body(process, address, info_class, info, length, returned);
    cag_detour_leave();
    return status;
}

typedef NTSTATUS (NTAPI *cag_ldr_full_name_fn)(HMODULE, PUNICODE_STRING);

static cag_ldr_full_name_fn g_real_full_name;
static void                *g_full_name_target;
static wchar_t             *g_identity_path;

static NTSTATUS NTAPI ldr_full_name_body(HMODULE module, PUNICODE_STRING full_name)
{
    if (g_identity_path && full_name && (!module || module == (HMODULE)g_payload_base)) {
        size_t chars = wcslen(g_identity_path);
        size_t bytes = (chars + 1) * sizeof(wchar_t);

        if (full_name->Buffer && full_name->MaximumLength >= bytes) {
            memcpy(full_name->Buffer, g_identity_path, bytes);
            full_name->Length = (USHORT)(chars * sizeof(wchar_t));
            full_name->MaximumLength = (USHORT)bytes;
            return (NTSTATUS)0;
        }
        if (!full_name->Buffer) {
            /* A caller that asks for the length only. */
            full_name->Length = (USHORT)(chars * sizeof(wchar_t));
            full_name->MaximumLength = (USHORT)bytes;
            return (NTSTATUS)0;
        }
        return (NTSTATUS)0xC0000023L; /* STATUS_BUFFER_TOO_SMALL */
    }
    if (g_real_full_name)
        return g_real_full_name(module, full_name);
    return (NTSTATUS)0xC0000135L; /* STATUS_DLL_NOT_FOUND */
}

static NTSTATUS NTAPI det_LdrGetDllFullName(HMODULE module, PUNICODE_STRING full_name)
{
    NTSTATUS status;

    cag_detour_enter();
    status = ldr_full_name_body(module, full_name);
    cag_detour_leave();
    return status;
}

/* ------------------------------------------------------- NtQueryInformationProcess */

/* Copy `text` into the caller's UNICODE_STRING-in-buffer result. Returns 1 when
 * answered, 0 when the class is not ours, -1 for STATUS_INFO_LENGTH_MISMATCH. */
static int answer_process_image_name(const wchar_t *text, PVOID info, ULONG length,
                                     PULONG returned)
{
    size_t chars, bytes;
    UNICODE_STRING *name;

    if (!text)
        return 0;
    chars = wcslen(text);
    bytes = (chars + 1) * sizeof(wchar_t);
    if (bytes > 0xFFF0u)
        return 0;
    if (returned)
        *returned = (ULONG)(sizeof(UNICODE_STRING) + bytes);
    if (!info || length < sizeof(UNICODE_STRING) + bytes)
        return -1;
    name = (UNICODE_STRING *)info;
    name->Length = (USHORT)(chars * sizeof(wchar_t));
    name->MaximumLength = (USHORT)bytes;
    name->Buffer = (PWCHAR)((BYTE *)info + sizeof(UNICODE_STRING));
    memcpy(name->Buffer, text, bytes);
    return 1;
}

/*
 * The process image name. Both forms are hooked:
 *
 *   ProcessImageFileName (27)       NT form: \Device\HarddiskVolumeN\path
 *   ProcessImageFileNameWin32 (43)  Win32 form: C:\path
 *
 * Measured on Windows 11 26100/26200: kernelbase!QueryFullProcessImageNameW
 * asks for class 43, and psapi!GetProcessImageFileNameW asks for class 27, so
 * answering these two makes both agree with GetModuleFileNameW(NULL), the PEB
 * ImagePathName, the Ldr entry, LdrGetDllFullName, GetModuleFileNameExW and
 * NtQueryVirtualMemory(MemoryMappedFilenameInformation) -- one canonical
 * answer: the virtual path the packer recorded and the payload believes it is.
 *
 * The one route that stays behind is the kernel's own record, EPROCESS
 * ImageFileName. A query issued against a handle to this process from another
 * process, by a driver, or through a hand-written `syscall` stub that bypasses
 * the ntdll export reaches the kernel without passing through this detour, and
 * NtQuerySystemInformation(SystemProcessInformation) returns that field for the
 * process table. Nothing in user mode can rewrite it; a validator that sees the
 * pack name there is reading the one honest kernel answer, not a contradiction
 * we left behind.
 */
static NTSTATUS NTAPI query_information_process_body(HANDLE process, ULONG info_class,
                                                     PVOID info, ULONG length,
                                                     PULONG returned)
{
    int answered;

    if (g_identity_path && (info_class == CAG_ProcessImageFileName ||
                            info_class == CAG_ProcessImageFileNameWin32) &&
        query_is_current_process(process)) {
        answered = answer_process_image_name(
            info_class == CAG_ProcessImageFileNameWin32 ? g_identity_path
                                                        : g_identity_nt_path,
            info, length, returned);
        if (answered > 0)
            return (NTSTATUS)0;
        if (answered < 0)
            return CAG_STATUS_INFO_LENGTH_MISMATCH;
    }

    if (!g_real_query_info)
        return (NTSTATUS)0xC000000DL; /* STATUS_INVALID_PARAMETER */
    return g_real_query_info(process, info_class, info, length, returned);
}

static NTSTATUS NTAPI det_NtQueryInformationProcess(HANDLE process, ULONG info_class,
                                                    PVOID info, ULONG length,
                                                    PULONG returned)
{
    NTSTATUS status;

    cag_detour_enter();
    status = query_information_process_body(process, info_class, info, length, returned);
    cag_detour_leave();
    return status;
}

/* --------------------------------------------------------------- hook plumbing */

static void identity_filters_free_state(void)
{
    if (g_identity_path) {
        free(g_identity_path);
        g_identity_path = NULL;
    }
    if (g_identity_nt_path) {
        HeapFree(GetProcessHeap(), 0, g_identity_nt_path);
        g_identity_nt_path = NULL;
    }
    g_payload_base = NULL;
    g_payload_size = 0;
}

cag_result cag_ldr_identity_filters_install(HMODULE payload_base, size_t payload_size,
                                            const wchar_t *virtual_path)
{
    MH_STATUS st;
    HMODULE ntdll;
    FARPROC target;

    if (!payload_base || payload_size == 0 || !virtual_path || !virtual_path[0])
        return CAG_ERR_INVALID_ARG;
    if (g_vm_target || g_full_name_target || g_query_info_target) {
        if (g_payload_base == (PVOID)payload_base && g_payload_size == payload_size &&
            g_identity_path && _wcsicmp(g_identity_path, virtual_path) == 0)
            return CAG_OK;
        cag_identity_abort("different identity filters are already installed",
                           CAG_ERR_ALREADY_EXISTS);
    }
    if (cag_mh_acquire() != CAG_OK) {
        cag_identity_abort("MinHook could not initialise", CAG_ERR_HOOK);
    }

    g_identity_path = _wcsdup(virtual_path);
    g_identity_nt_path = nt_path_for_virtual(virtual_path);
    if (!g_identity_path || !g_identity_nt_path ||
        wcslen(virtual_path) >= 0x7FFF) {
        identity_filters_free_state();
        cag_mh_release();
        cag_identity_abort("out of memory preparing the identity names",
                           CAG_ERR_OUT_OF_MEMORY);
    }
    g_payload_base = (PVOID)payload_base;
    g_payload_size = payload_size;

    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        identity_filters_free_state();
        cag_mh_release();
        cag_identity_abort("ntdll is not loaded", CAG_ERR_HOOK);
    }

    target = GetProcAddress(ntdll, "NtQueryVirtualMemory");
    if (!target) {
        identity_filters_free_state();
        cag_mh_release();
        cag_identity_abort("NtQueryVirtualMemory is not exported", CAG_ERR_HOOK);
    }
    st = MH_CreateHook((LPVOID)target, (LPVOID)det_NtQueryVirtualMemory,
                       (LPVOID *)&g_real_query_vm);
    if (st != MH_OK) {
        identity_filters_free_state();
        cag_mh_release();
        cag_identity_abort("cannot hook NtQueryVirtualMemory", CAG_ERR_HOOK);
    }
    g_vm_target = (void *)target;

    /* Required, not optional: without it LdrGetDllFullName(NULL) and
     * LdrGetDllFullName(image base) report the stub (or fail), and a real
     * application that asks the loader for its own name sees the lie. */
    target = GetProcAddress(ntdll, "LdrGetDllFullName");
    if (!target) {
        MH_RemoveHook(g_vm_target);
        g_vm_target = NULL;
        g_real_query_vm = NULL;
        identity_filters_free_state();
        cag_mh_release();
        cag_identity_abort("LdrGetDllFullName is not exported", CAG_ERR_HOOK);
    }
    st = MH_CreateHook((LPVOID)target, (LPVOID)det_LdrGetDllFullName,
                       (LPVOID *)&g_real_full_name);
    if (st != MH_OK) {
        MH_RemoveHook(g_vm_target);
        g_vm_target = NULL;
        g_real_query_vm = NULL;
        identity_filters_free_state();
        cag_mh_release();
        cag_identity_abort("cannot hook LdrGetDllFullName", CAG_ERR_HOOK);
    }
    g_full_name_target = (void *)target;

    /* The process image name. Both the Win32 (43) and NT (27) forms are
     * answered, so QueryFullProcessImageNameW, GetProcessImageFileNameW and
     * every other caller of either class agree with GetModuleFileNameW. */
    target = GetProcAddress(ntdll, "NtQueryInformationProcess");
    if (!target) {
        MH_RemoveHook(g_full_name_target);
        g_full_name_target = NULL;
        g_real_full_name = NULL;
        MH_RemoveHook(g_vm_target);
        g_vm_target = NULL;
        g_real_query_vm = NULL;
        identity_filters_free_state();
        cag_mh_release();
        cag_identity_abort("NtQueryInformationProcess is not exported", CAG_ERR_HOOK);
    }
    st = MH_CreateHook((LPVOID)target, (LPVOID)det_NtQueryInformationProcess,
                       (LPVOID *)&g_real_query_info);
    if (st != MH_OK) {
        MH_RemoveHook(g_full_name_target);
        g_full_name_target = NULL;
        g_real_full_name = NULL;
        MH_RemoveHook(g_vm_target);
        g_vm_target = NULL;
        g_real_query_vm = NULL;
        identity_filters_free_state();
        cag_mh_release();
        cag_identity_abort("cannot hook NtQueryInformationProcess", CAG_ERR_HOOK);
    }
    g_query_info_target = (void *)target;

    if (MH_EnableHook(g_vm_target) != MH_OK || MH_EnableHook(g_full_name_target) != MH_OK ||
        MH_EnableHook(g_query_info_target) != MH_OK) {
        MH_DisableHook(g_query_info_target);
        MH_RemoveHook(g_query_info_target);
        g_query_info_target = NULL;
        g_real_query_info = NULL;
        MH_DisableHook(g_full_name_target);
        MH_RemoveHook(g_full_name_target);
        g_full_name_target = NULL;
        g_real_full_name = NULL;
        MH_DisableHook(g_vm_target);
        MH_RemoveHook(g_vm_target);
        g_vm_target = NULL;
        g_real_query_vm = NULL;
        identity_filters_free_state();
        cag_mh_release();
        cag_identity_abort("cannot enable the identity filters", CAG_ERR_HOOK);
    }

    cag_dbglog_write(L"ldrmod: identity filters installed (NtQueryVirtualMemory "
                     L"MemoryBasicInformation+MemoryMappedFilenameInformation, "
                     L"LdrGetDllFullName, NtQueryInformationProcess "
                     L"ProcessImageFileName+ProcessImageFileNameWin32)");
    return CAG_OK;
}

void cag_ldr_identity_filters_uninstall(void)
{
    /* Nothing installed: do not touch the shared MinHook refcount. */
    if (!g_full_name_target && !g_vm_target && !g_query_info_target &&
        !g_identity_path && !g_identity_nt_path)
        return;

    /*
     * Disable before waiting: MH_DisableHook restores the prologues, so no new
     * caller can enter a detour, and only then does the epoch wait for the
     * entries that are still running. MH_RemoveHook frees the trampoline the
     * detour calls through, so it must happen after the drain. If the bound
     * expires the filters stay installed but disabled: they answer nothing
     * through the trampoline in that state, and freeing under a running call is
     * the one thing that would take the process down.
     */
    if (g_query_info_target)
        MH_DisableHook(g_query_info_target);
    if (g_full_name_target)
        MH_DisableHook(g_full_name_target);
    if (g_vm_target)
        MH_DisableHook(g_vm_target);

    if (!cag_detours_quiesce(2000u)) {
        cag_log("ldrmod: refusing to remove the identity filters: a detour is "
                "still in flight");
        return;
    }

    if (g_query_info_target) {
        MH_RemoveHook(g_query_info_target);
        g_query_info_target = NULL;
        g_real_query_info = NULL;
    }
    if (g_full_name_target) {
        MH_RemoveHook(g_full_name_target);
        g_full_name_target = NULL;
        g_real_full_name = NULL;
    }
    if (g_vm_target) {
        MH_RemoveHook(g_vm_target);
        g_vm_target = NULL;
        g_real_query_vm = NULL;
    }
    identity_filters_free_state();
    cag_mh_release();
    cag_dbglog_write(L"ldrmod: identity filters removed");
}
