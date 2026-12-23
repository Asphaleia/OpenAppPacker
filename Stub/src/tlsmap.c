/*
 * tlsmap.c -- buffer-based manual PE mapper for the stub loader.
 *
 * The loader started life in this project's own earlier standalone TLS-hook
 * mapper (LoadPE / ExecutePEEntryPoint / FreePE); no third-party code is
 * involved. Design choices, all deliberate:
 *
 *   1. No file I/O, no console prompts, no hardcoded paths: the image comes
 *      from a caller-owned buffer and all state lives in a cag_tlsmap
 *      instance, so the module is re-entrant instead of using file-scope
 *      globals for the PE buffer.
 *   2. TLS callbacks run exactly once at load (DLL_PROCESS_ATTACH) and once at
 *      free (DLL_PROCESS_DETACH). Running the process-attach callbacks twice
 *      (once at load and again at entry) breaks images whose TLS callbacks are
 *      not idempotent.
 *   3. Section permissions are applied from the section characteristics after
 *      relocations/imports are written, rather than leaving the whole image
 *      PAGE_EXECUTE_READWRITE.
 *   4. Every RVA taken from the headers is bounds-checked against SizeOfImage /
 *      SizeOfHeaders before it is dereferenced; the relocation and import
 *      directories are not trusted.
 *   5. Relocation types other than IMAGE_REL_BASED_DIR64 (x64) / HIGHLOW (x86)
 *      and IMAGE_REL_BASED_ABSOLUTE are rejected instead of silently skipped.
 *   6. Errors free everything that was allocated; no allocation is leaked on a
 *      failure path.
 *   7. The entry point is called on the caller's thread (never ExitProcess-
 *      aware); the thread/ExitProcess handling lives in loader.c so this unit
 *      stays a pure mapper.
 *   8. Image TLS: callbacks are delivered for all four reasons, in array order,
 *      with the mapped base as the module handle, and DLL_THREAD_ATTACH /
 *      DLL_THREAD_DETACH reach every thread of the process. An image that
 *      carries thread-local DATA gets a real static TLS index from ntdll's own
 *      LdrpHandleTlsData on the adopted loader entry; see "TLS" below.
 */

#include <windows.h>
#include <intrin.h>
#include <winternl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cagent/cag.h"
#include "cagent/tlsmap.h"

#define CAG_TLSMAP_MAX_PATH 520

/* Per-image TLS template ceiling (raw data + zero fill, per thread). */
#define CAG_TLS_MAX_BLOCK (64u * 1024u * 1024u)

/* Images that can receive DLL_THREAD_ATTACH/DETACH at the same time. */
#define CAG_TLS_MAX_LIVE_MAPS 16

/* Static TLS indexes are small and dense; anything above this is a misread. */
#define CAG_TLS_MAX_INDEX 1024u

#if defined(_WIN64)
#define CAG_HOST_MACHINE IMAGE_FILE_MACHINE_AMD64
#else
#define CAG_HOST_MACHINE IMAGE_FILE_MACHINE_I386
#endif

typedef struct cag_tlsmap {
    unsigned char *base;          /* mapped image base                        */
    size_t         image_size;    /* SizeOfImage                              */
    int            is_dll;

    int            tls_present;   /* image has a validated TLS directory      */
    int            tls_attached;  /* DLL_PROCESS_ATTACH callbacks were run    */
    int            tls_registered;/* in the live-map list                     */
    PIMAGE_TLS_CALLBACK *tls_callbacks;
    DWORD          tls_callback_count;

    /*
     * Static TLS (a TLS directory that carries thread-local DATA). The index
     * comes from ntdll's own LdrpHandleTlsData, called on the adopted
     * LDR_DATA_TABLE_ENTRY once that entry points at this image. attach is
     * deferred to the payload thread for exactly that reason: TLS data must be
     * live before a PROCESS_ATTACH callback can read a thread_local.
     */
    int            tls_data;            /* directory carries a template        */
    int            tls_static;          /* loader TLS entry installed          */
    int            tls_defer_attach;    /* PROCESS_ATTACH waits for call_entry */
    void          *tls_ldr_entry;       /* private LDR copy handed to ntdll     */
    const unsigned char *tls_template;  /* StartAddressOfRawData                */
    size_t         tls_template_size;
#if defined(_WIN64)
    int            unwind_registered;
    PRUNTIME_FUNCTION unwind_table;
    DWORD          unwind_count;
#endif
    wchar_t        virtual_path[CAG_TLSMAP_MAX_PATH];
} cag_tlsmap;

/* ------------------------------------------------------------------ helpers */

static int rva_range_ok(size_t image_size, DWORD rva, size_t len)
{
    size_t start = (size_t)rva;

    if (start > image_size)
        return 0;
    if (len > image_size - start)
        return 0;
    return 1;
}

static PIMAGE_NT_HEADERS tlsmap_nt(const cag_tlsmap *map)
{
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)map->base;

    return (PIMAGE_NT_HEADERS)(map->base + dos->e_lfanew);
}

static int pe_validate(const unsigned char *image, size_t size, PIMAGE_NT_HEADERS *out_nt)
{
    PIMAGE_DOS_HEADER dos;
    PIMAGE_NT_HEADERS nt;
    PIMAGE_SECTION_HEADER sec;
    WORD i;

    if (!image || size < sizeof(IMAGE_DOS_HEADER))
        return 0;

    dos = (PIMAGE_DOS_HEADER)image;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return 0;
    if (dos->e_lfanew < 0)
        return 0;
    if ((size_t)dos->e_lfanew > size ||
        size - (size_t)dos->e_lfanew < sizeof(IMAGE_NT_HEADERS))
        return 0;

    nt = (PIMAGE_NT_HEADERS)(image + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC)
        return 0;                                   /* wrong bitness            */
    if (nt->FileHeader.Machine != CAG_HOST_MACHINE)
        return 0;                                   /* wrong architecture       */
    if (nt->FileHeader.NumberOfSections == 0)
        return 0;
    if (nt->OptionalHeader.SizeOfImage == 0)
        return 0;
    if (nt->OptionalHeader.SizeOfHeaders > size)
        return 0;
    if (nt->OptionalHeader.SizeOfHeaders > nt->OptionalHeader.SizeOfImage)
        return 0;
    if (nt->OptionalHeader.SizeOfImage > 0x40000000u) /* 1 GiB sanity ceiling   */
        return 0;

    sec = IMAGE_FIRST_SECTION(nt);
    {
        size_t sec_off = (size_t)((const unsigned char *)sec - image);

        if (sec_off > size)
            return 0;
        if ((size_t)nt->FileHeader.NumberOfSections >
            (size - sec_off) / sizeof(IMAGE_SECTION_HEADER))
            return 0;
    }

    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        const IMAGE_SECTION_HEADER *s = &sec[i];
        size_t span = s->Misc.VirtualSize;

        if (s->SizeOfRawData != 0) {
            if ((size_t)s->PointerToRawData > size)
                return 0;
            if (s->SizeOfRawData > size - s->PointerToRawData)
                return 0;
        }
        if (s->VirtualAddress >= nt->OptionalHeader.SizeOfImage)
            return 0;
        if (span < s->SizeOfRawData)
            span = s->SizeOfRawData;
        if (span > nt->OptionalHeader.SizeOfImage - s->VirtualAddress)
            return 0;
    }

    *out_nt = nt;
    return 1;
}

/* --------------------------------------------------------------- relocation */

static cag_result apply_relocations(cag_tlsmap *map, ULONG_PTR delta)
{
    PIMAGE_NT_HEADERS nt = tlsmap_nt(map);
    IMAGE_DATA_DIRECTORY dir;
    size_t offset = 0;

    if (delta == 0)
        return CAG_OK;

    dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        cag_log("tlsmap: image has no base relocations and cannot be mapped away "
                "from its preferred ImageBase");
        return CAG_ERR_LOAD;
    }
    if (!rva_range_ok(map->image_size, dir.VirtualAddress, dir.Size)) {
        cag_log("tlsmap: relocation directory outside image");
        return CAG_ERR_LOAD;
    }

    while (offset < dir.Size) {
        PIMAGE_BASE_RELOCATION block;
        const WORD *entries;
        DWORD count, i;

        if (dir.Size - offset < sizeof(IMAGE_BASE_RELOCATION))
            break;

        block = (PIMAGE_BASE_RELOCATION)(map->base + dir.VirtualAddress + offset);
        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) {
            cag_log("tlsmap: malformed relocation block (size %lu)", block->SizeOfBlock);
            return CAG_ERR_LOAD;
        }
        if (block->SizeOfBlock > dir.Size - offset) {
            cag_log("tlsmap: relocation block overruns directory");
            return CAG_ERR_LOAD;
        }

        count = (block->SizeOfBlock - (DWORD)sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        entries = (const WORD *)(block + 1);

        for (i = 0; i < count; i++) {
            WORD type = (WORD)(entries[i] >> 12);
            WORD off  = (WORD)(entries[i] & 0x0FFF);

            if (type == IMAGE_REL_BASED_ABSOLUTE)
                continue;                            /* padding entry            */

#if defined(_WIN64)
            if (type != IMAGE_REL_BASED_DIR64) {
                cag_log("tlsmap: unsupported relocation type %u on x64", type);
                return CAG_ERR_LOAD;
            }
            if (!rva_range_ok(map->image_size, block->VirtualAddress + off, sizeof(DWORD64))) {
                cag_log("tlsmap: relocation target outside image");
                return CAG_ERR_LOAD;
            }
            *(DWORD64 *)(map->base + block->VirtualAddress + off) += (DWORD64)delta;
#else
            if (type != IMAGE_REL_BASED_HIGHLOW) {
                cag_log("tlsmap: unsupported relocation type %u on x86", type);
                return CAG_ERR_LOAD;
            }
            if (!rva_range_ok(map->image_size, block->VirtualAddress + off, sizeof(DWORD))) {
                cag_log("tlsmap: relocation target outside image");
                return CAG_ERR_LOAD;
            }
            *(DWORD *)(map->base + block->VirtualAddress + off) += (DWORD)delta;
#endif
        }

        offset += block->SizeOfBlock;
    }

    return CAG_OK;
}

/* ------------------------------------------------------------------ imports */

static cag_result resolve_imports(cag_tlsmap *map)
{
    PIMAGE_NT_HEADERS nt = tlsmap_nt(map);
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    PIMAGE_IMPORT_DESCRIPTOR desc;
    size_t desc_span;

    if (dir.VirtualAddress == 0)
        return CAG_OK;
    if (dir.Size == 0)
        return CAG_OK;                               /* no imports              */
    if (!rva_range_ok(map->image_size, dir.VirtualAddress, dir.Size)) {
        cag_log("tlsmap: import directory outside image");
        return CAG_ERR_LOAD;
    }

    desc = (PIMAGE_IMPORT_DESCRIPTOR)(map->base + dir.VirtualAddress);
    desc_span = dir.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);

    for (size_t i = 0; i < desc_span && desc[i].Name != 0; i++) {
        const char *dll_name;
        HMODULE module;
        PIMAGE_THUNK_DATA orig, thunk;

        if (!rva_range_ok(map->image_size, desc[i].Name, 1)) {
            cag_log("tlsmap: import descriptor %zu has an out-of-image name", i);
            return CAG_ERR_LOAD;
        }
        dll_name = (const char *)(map->base + desc[i].Name);

        module = GetModuleHandleA(dll_name);
        if (!module)
            module = LoadLibraryA(dll_name);
        if (!module) {
            cag_log("tlsmap: cannot resolve dependency '%s' (error %lu)",
                    dll_name, GetLastError());
            return CAG_ERR_LOAD;
        }

        if (!rva_range_ok(map->image_size, desc[i].FirstThunk, sizeof(IMAGE_THUNK_DATA))) {
            cag_log("tlsmap: import descriptor for '%s' has a bad FirstThunk", dll_name);
            return CAG_ERR_LOAD;
        }
        thunk = (PIMAGE_THUNK_DATA)(map->base + desc[i].FirstThunk);
        if (desc[i].OriginalFirstThunk != 0) {
            if (!rva_range_ok(map->image_size, desc[i].OriginalFirstThunk,
                              sizeof(IMAGE_THUNK_DATA))) {
                cag_log("tlsmap: import descriptor for '%s' has a bad OriginalFirstThunk",
                        dll_name);
                return CAG_ERR_LOAD;
            }
            orig = (PIMAGE_THUNK_DATA)(map->base + desc[i].OriginalFirstThunk);
        } else {
            orig = thunk;                            /* bound/no-name imports    */
        }

        for (;;) {
            FARPROC fn;
            const char *import_name;

            if (!rva_range_ok(map->image_size,
                              (DWORD)((unsigned char *)thunk - map->base),
                              sizeof(IMAGE_THUNK_DATA)) ||
                !rva_range_ok(map->image_size,
                              (DWORD)((unsigned char *)orig - map->base),
                              sizeof(IMAGE_THUNK_DATA))) {
                cag_log("tlsmap: import thunk table for '%s' overruns the image", dll_name);
                return CAG_ERR_LOAD;
            }
            if (orig->u1.AddressOfData == 0)
                break;

            if (IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal)) {
                WORD ordinal = (WORD)IMAGE_ORDINAL(orig->u1.Ordinal);
                fn = GetProcAddress(module, MAKEINTRESOURCEA(ordinal));
                import_name = NULL;
                if (!fn) {
                    cag_log("tlsmap: '%s' ordinal %u not found", dll_name, ordinal);
                    return CAG_ERR_LOAD;
                }
            } else {
                PIMAGE_IMPORT_BY_NAME ibn;

                if (!rva_range_ok(map->image_size,
                                  (DWORD)(ULONG_PTR)orig->u1.AddressOfData,
                                  sizeof(IMAGE_IMPORT_BY_NAME))) {
                    cag_log("tlsmap: import name outside image for '%s'", dll_name);
                    return CAG_ERR_LOAD;
                }
                ibn = (PIMAGE_IMPORT_BY_NAME)(map->base + orig->u1.AddressOfData);
                import_name = (const char *)ibn->Name;
                fn = GetProcAddress(module, import_name);
                if (!fn) {
                    cag_log("tlsmap: '%s'!%s not found", dll_name, import_name);
                    return CAG_ERR_LOAD;
                }
            }

            thunk->u1.Function = (ULONG_PTR)fn;
            thunk++;
            orig++;
        }
    }

    return CAG_OK;
}

/* --------------------------------------------------------------- protections */

static DWORD section_protection(DWORD characteristics)
{
    int exec  = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    int read  = (characteristics & IMAGE_SCN_MEM_READ) != 0;
    int write = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;

    if (exec && write) return PAGE_EXECUTE_READWRITE;
    if (exec)          return read ? PAGE_EXECUTE_READ : PAGE_EXECUTE;
    if (write)         return PAGE_READWRITE;
    if (read)          return PAGE_READONLY;
    return PAGE_NOACCESS;
}

static cag_result apply_protections(cag_tlsmap *map)
{
    PIMAGE_NT_HEADERS nt = tlsmap_nt(map);
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
    DWORD old = 0;
    WORD i;

    if (!VirtualProtect(map->base, nt->OptionalHeader.SizeOfHeaders,
                        PAGE_READONLY, &old)) {
        cag_log("tlsmap: cannot protect headers (error %lu)", GetLastError());
        return CAG_ERR_LOAD;
    }

    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t len = sec[i].Misc.VirtualSize;

        if (len < sec[i].SizeOfRawData)
            len = sec[i].SizeOfRawData;
        if (len == 0)
            continue;
        if (len > map->image_size - sec[i].VirtualAddress)
            len = map->image_size - sec[i].VirtualAddress;

        if (!VirtualProtect(map->base + sec[i].VirtualAddress, len,
                            section_protection(sec[i].Characteristics), &old)) {
            cag_log("tlsmap: cannot protect section %u (error %lu)",
                    i, GetLastError());
            return CAG_ERR_LOAD;
        }
    }

    FlushInstructionCache(GetCurrentProcess(), map->base, map->image_size);
    return CAG_OK;
}

/* ------------------------------------------------------------------- TLS */
/*
 * Two kinds of image TLS have to be distinguished:
 *
 *   1. A TLS directory that carries only CALLBACKS (AddressOfCallBacks set,
 *      no template). Nothing has to be placed per thread: the callbacks are
 *      the whole contract, and this unit runs them for all four reasons.
 *
 *   2. A TLS directory that carries DATA (Start/EndAddressOfRawData and/or
 *      SizeOfZeroFill). The compiler's __declspec(thread) access reads
 *      TEB->ThreadLocalStoragePointer[index], so the image needs a real static
 *      TLS index before any of its code runs.
 *
 * What does NOT work, measured on Windows 11 26100 (x64 and x86):
 *
 *   - TlsAlloc indexes are a different namespace. With the process image at
 *     index 0 and KERNELBASE at 1, a TlsAlloc index of 1 put the payload's
 *     block in KERNELBASE's slot: the payload read KERNELBASE's data
 *     (0x80000000) and KERNELBASE's own thread_local broke.
 *   - TlsSetValue fills only the calling thread's TlsSlots; threads created
 *     later have no block, and the compiler does not read TlsSlots anyway.
 *   - FLS callbacks do not run on thread attach on this build.
 *   - Replacing TEB->ThreadLocalStoragePointer with a user array is rejected
 *     at thread teardown with STATUS_HEAP_CORRUPTION: the array is sized and
 *     owned by the loader.
 *
 * What works: the routine the loader itself uses after it has built an
 * LDR_DATA_TABLE_ENTRY for a module, LdrpHandleTlsData. The stub already
 * adopts the payload into the loader list (ldrmod.c, "main module adopted"),
 * so at entry time there is a real, well-formed data table entry whose
 * DllBase is this image. LdrpHandleTlsData(Entry):
 *
 *   - finds the TLS directory through Entry->DllBase,
 *   - allocates a static TLS index with the loader's own allocator and writes
 *     it to IMAGE_TLS_DIRECTORY.AddressOfIndex,
 *   - allocates and fills this thread's block from the template, and
 *   - inserts the module in the loader's TLS list, which LdrpInitializeThread
 *     walks for every thread created afterwards.
 *
 * It is not exported, so it is located at runtime by scanning ntdll's .text
 * for the one function that compares a LoadReason field with 9
 * (LoadReasonPatchImage), loads Entry->DllBase and reads the TLS directory
 * through RtlImageDirectoryEntryToData. The companion LdrpReleaseTlsEntry is
 * found by its prologue plus the btr/RtlFreeHeap pair that clears the
 * loader's index bitmap. Nothing is linked and no import is added.
 *
 * Fail-safe rules, because this is loader-private code:
 *
 *   - If either routine cannot be located, a data-carrying directory is
 *     refused at load time, before anything is mapped, with a diagnostic that
 *     names the image, the TLS fields and the missing routine.
 *   - After the call the result is verified against this thread's TEB slot
 *     (index in range, block present, first bytes equal to the template). A
 *     routine that returns success but does nothing is a refusal, not a
 *     half-working load.
 *   - The loader's TLS entry is removed with LdrpReleaseTlsEntry when the
 *     mapping is freed; if that fails the mapping is deliberately leaked
 *     rather than leaving the loader with a TLS entry that points into freed
 *     memory.
 *
 * Thread notifications: ntdll sends DLL_THREAD_ATTACH/DETACH only for modules
 * in the loader's lists. This unit registers a callback through .CRT$XLB in
 * every binary that links it, so it runs in each new thread before that
 * thread's start routine and after it returns. The adopted entry also makes
 * ntdll deliver the payload's own callbacks to threads created after
 * adoption, which is why the same events can be observed twice in the trace.
 *
 * Cross-checked against common manual-mapping implementations:
 *
 *   - MemoryModule.c ExecuteTLS only walks AddressOfCallBacks and calls it
 *     with DLL_PROCESS_ATTACH; it has no index or data-block support. That is
 *     the callbacks-only contract, not a static-TLS answer.
 *   - perfect-loader's loader.cpp accepts a heap-walked candidate loader entry
 *     only when TlsIndex is 0, i.e. it deliberately routes modules with TLS
 *     elsewhere instead of installing an index.
 *   - A packed stub's TLS directory is read to enumerate callbacks; no index
 *     is installed for a mapped image.
 *
 * The Stub's third_party/memorymodule fork (TlsAlloc + TlsSetValue) is the one
 * implementation that claims to handle data, and it contradicts the measurement
 * in the first bullet above: its index lands in another module's TEB slot. It
 * is not used for this path.
 */

/* LDR_DATA_TABLE_ENTRY offsets that are stable for x86 and x64 Windows 10/11. */
#if defined(_WIN64)
#define CAG_LDR_DLLBASE_OFF   0x30u
#define CAG_LDR_SIZEOFIMAGE_OFF 0x40u
#define CAG_LDR_LOADREASON_OFF 0x10cu
#define CAG_LDR_TLSINDEX_OFF  0x6eu
#else
#define CAG_LDR_DLLBASE_OFF   0x18u
#define CAG_LDR_SIZEOFIMAGE_OFF 0x20u
#define CAG_LDR_LOADREASON_OFF 0x94u
#define CAG_LDR_TLSINDEX_OFF  0x3au
#endif

typedef struct cag_peb_ldr {
    ULONG      Length;
    BOOLEAN    Initialized;
    PVOID      SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
} cag_peb_ldr;

typedef struct cag_ldr_prefix {
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} cag_ldr_prefix;

/* The two ntdll routines, and where they were found. */
typedef struct cag_loader_tls {
    int            state;          /* 0 = not looked up, 1 = ready, -1 = no  */
    unsigned char *ntdll;
    void          *handle;         /* LdrpHandleTlsData                     */
    void          *release;        /* LdrpReleaseTlsEntry                   */
    DWORD          handle_rva;
    DWORD          release_rva;
    char           reason[160];    /* why state == -1                       */
} cag_loader_tls;

static cag_loader_tls g_loader_tls;
static SRWLOCK        g_loader_tls_lock = SRWLOCK_INIT;

/*
 * The last TLS-specific refusal. The suite asserts on this string so a refusal
 * cannot regress into a generic "unsupported image" without failing a test.
 */
static char g_tls_refusal[768];

const char *cag_tlsmap_tls_refusal(void)
{
    return g_tls_refusal;
}

static cag_result tls_refuse(cag_tlsmap *map, const char *fmt, ...)
{
    char detail[600];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(detail, sizeof(detail), fmt, ap);
    va_end(ap);
    snprintf(g_tls_refusal, sizeof(g_tls_refusal), "%ls: %s",
             map->virtual_path, detail);
    cag_log("tlsmap: %s", g_tls_refusal);
    return CAG_ERR_LOAD;
}

#if defined(_WIN64)
typedef NTSTATUS (NTAPI *cag_ldrp_tls_fnptr)(void *entry);
typedef NTSTATUS (NTAPI *cag_ldrp_release_fn)(void *entry, unsigned char lock_held);
#else
typedef NTSTATUS (__fastcall *cag_ldrp_tls_fnptr)(void *entry);
typedef NTSTATUS (__fastcall *cag_ldrp_release_fn)(void *entry, unsigned char lock_held);
#endif

static void **current_tls_array(void)
{
#if defined(_WIN64)
    return (void **)(ULONG_PTR)__readgsqword(0x58);
#else
    return (void **)(ULONG_PTR)__readfsdword(0x2C);
#endif
}

static int module_text_range(unsigned char *base, unsigned char **text, size_t *text_size)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS *nt;
    IMAGE_SECTION_HEADER *sec;
    WORD i;

    if (!base || dos->e_magic != IMAGE_DOS_SIGNATURE)
        return 0;
    if (dos->e_lfanew <= 0 || dos->e_lfanew > 0x100000)
        return 0;
    nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC)
        return 0;
    if (nt->FileHeader.NumberOfSections == 0 ||
        nt->FileHeader.NumberOfSections > 96)
        return 0;

    sec = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t len = sec[i].Misc.VirtualSize;

        if (len < sec[i].SizeOfRawData)
            len = sec[i].SizeOfRawData;
        if (len < 0x1000)
            continue;
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE))
            continue;
        *text = base + sec[i].VirtualAddress;
        *text_size = len;
        return 1;
    }
    return 0;
}

/*
 * The start of the function that contains 'anchor': ntdll pads between
 * functions with 0xCC, so the first byte after the last padding run is the
 * entry point. Bounded to 0x300 bytes so a stray anchor cannot walk away.
 */
static const unsigned char *function_start_before(const unsigned char *text,
                                                  const unsigned char *anchor)
{
    const unsigned char *floor = anchor - 0x300 < text ? text : anchor - 0x300;
    const unsigned char *p = anchor;

    while (p > floor) {
        if (p[-1] == 0xCC) {
            const unsigned char *end = p;
            const unsigned char *q = p;

            while (q > floor && q[-1] == 0xCC)
                q--;
            if ((size_t)(end - q) >= 2)
                return end;
            p = q;
        } else {
            p--;
        }
    }
    return NULL;
}

/* A direct call from [from, to) whose target is 'target' (within slack). */
static int calls_within(const unsigned char *from, const unsigned char *to,
                        const unsigned char *text_end,
                        const unsigned char *target, size_t slack)
{
    const unsigned char *p;

    for (p = from; p + 5 <= to && p + 5 <= text_end; p++) {
        if (p[0] == 0xE8) {
            int32_t rel;
            const unsigned char *tgt;

            memcpy(&rel, p + 1, sizeof(rel));
            tgt = p + 5 + (ptrdiff_t)rel;
            if (tgt >= text_end)
                continue;
            if (slack == 0) {
                if (tgt == target)
                    return 1;
            } else if (tgt >= target - slack && tgt <= target + slack) {
                return 1;
            }
        }
    }
    return 0;
}

/*
 * LdrpHandleTlsData: the only ntdll function that (a) rejects
 * Entry->LoadReason == LoadReasonPatchImage, (b) loads Entry->DllBase and
 * (c) reads the TLS directory. The cmp/jump pair is the anchor; everything
 * else is checked before the address is used.
 */
static const unsigned char *find_handle_tls(const unsigned char *text, size_t text_size,
                                            const unsigned char *rtl_dir_entry)
{
    const unsigned char *end = text + text_size;
    const unsigned char *p;

    for (p = text; p + 9 <= end; p++) {
        int32_t disp;
        const unsigned char *fn;
        const unsigned char *body_end;
        int saw_mov_dl = 0;
        const unsigned char *q;

        if (p[0] != 0x83 || (p[1] & 0xF8) != 0xB8)
            continue;                         /* cmp dword ptr [reg+disp32], imm8 */
        memcpy(&disp, p + 2, sizeof(disp));
        if (disp < 0x40 || disp > 0x400)
            continue;                         /* a struct field, not a constant */
        if (p[6] != 9)
            continue;                         /* LoadReason == LoadReasonPatchImage */
        if (!((p[7] == 0x74) || (p[7] == 0x0F && p[8] == 0x84)))
            continue;                         /* jumps to the success exit */

        fn = function_start_before(text, p);
        if (!fn || p - fn > 0x200)
            continue;

        /* The TLS directory read itself follows the LoadReason check. */
        body_end = p + 0x60 < end ? p + 0x60 : end;
        for (q = p; q + 1 < body_end; q++)
            if (q[0] == 0xB2 && q[1] == 0x01) /* mov dl,1 = MappedAsImage */
                saw_mov_dl = 1;
        if (!saw_mov_dl)
            continue;

        {
            int saw_dllbase = 0;

            for (q = p; q + 3 < body_end; q++) {
#if defined(_WIN64)
                if (q[0] == 0x48 && q[1] == 0x8B &&
                    (q[2] & 0xF8) == 0x48 && q[3] == 0x30) {
                    saw_dllbase = 1;      /* mov r64, [r64+0x30] = DllBase */
                    break;
                }
#else
                if (q[0] == 0x8B && (q[1] & 0xF8) == 0x48 && q[2] == 0x18) {
                    saw_dllbase = 1;      /* mov r32, [r32+0x18] = DllBase */
                    break;
                }
#endif
            }
            if (!saw_dllbase)
                continue;
        }

#if defined(_WIN64)
        if (!calls_within(p, p + 0x60, end, rtl_dir_entry, 0))
            continue;
#else
        if (!calls_within(p, p + 0x60, end, rtl_dir_entry, 0x200))
            continue;
#endif
        return fn;
    }
    return NULL;
}

/*
 * LdrpReleaseTlsEntry(Entry, LockHeld): unlinks the loader's TLS entry and
 * clears its index bit. Identified by the prologue and the body, which is the
 * only short function that both clears a bit with btr and frees with
 * RtlFreeHeap.
 */
static const unsigned char *find_release_tls(const unsigned char *text, size_t text_size,
                                             const unsigned char *rtl_free_heap)
{
    static const unsigned char pro64[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20,
        0x48, 0x8B, 0xFA, 0x48, 0x8B, 0xD9, 0x48, 0x85, 0xD2
    };
    static const unsigned char pro32[] = {
        0x8B, 0xFF, 0x53, 0x56, 0x57, 0x8B, 0xFA, 0x8B, 0xF1
    };
#if defined(_WIN64)
    const unsigned char *pro = pro64;
    const size_t pro_len = sizeof(pro64);
#else
    const unsigned char *pro = pro32;
    const size_t pro_len = sizeof(pro32);
#endif
    const unsigned char *end = text + text_size;
    const unsigned char *p;

    for (p = text; p + pro_len + 0x40 <= end; p++) {
        const unsigned char *q;
        int saw_btr = 0;

        if (memcmp(p, pro, pro_len) != 0)
            continue;
        for (q = p; q + 1 < p + 0x80; q++)
            if (q[0] == 0x0F && q[1] == 0xB3) { /* btr r/m32, r32 */
                saw_btr = 1;
                break;
            }
        if (!saw_btr)
            continue;
        if (!calls_within(p, p + 0x100, end, rtl_free_heap, 0))
            continue;
        return p;
    }
    return NULL;
}

static int env_flag_set(const char *name)
{
    char value[8];
    DWORD n = GetEnvironmentVariableA(name, value, (DWORD)sizeof(value));

    return n > 0 && n < sizeof(value) && value[0] != '0';
}

/*
 * Resolve both routines once. Returns 1 when they are usable. The reason for a
 * failure is kept in g_loader_tls.reason and repeated in the refusal.
 */
static int locate_loader_tls(void)
{
    unsigned char *ntdll;
    unsigned char *text = NULL;
    size_t text_size = 0;
    const unsigned char *handle;
    const unsigned char *release;
    FARPROC rtl_dir, rtl_free;

    /* Test/diagnostic override: it must take effect even if the routines were
     * located earlier in the same process, or the refusal path is untestable. */
    if (env_flag_set("CAG_TLS_NO_LOADER")) {
        strcpy(g_loader_tls.reason, "CAG_TLS_NO_LOADER is set (test override)");
        return 0;
    }

    AcquireSRWLockExclusive(&g_loader_tls_lock);
    if (g_loader_tls.state != 0) {
        int ready = g_loader_tls.state > 0;
        ReleaseSRWLockExclusive(&g_loader_tls_lock);
        return ready;
    }

    ntdll = (unsigned char *)GetModuleHandleW(L"ntdll.dll");
    g_loader_tls.ntdll = ntdll;
    if (!ntdll) {
        strcpy(g_loader_tls.reason, "ntdll.dll is not loaded");
        goto fail;
    }
    if (!module_text_range(ntdll, &text, &text_size)) {
        strcpy(g_loader_tls.reason, "cannot read ntdll's .text section");
        goto fail;
    }
    rtl_dir = GetProcAddress((HMODULE)ntdll, "RtlImageDirectoryEntryToData");
    rtl_free = GetProcAddress((HMODULE)ntdll, "RtlFreeHeap");
    if (!rtl_dir || !rtl_free) {
        strcpy(g_loader_tls.reason,
               "RtlImageDirectoryEntryToData/RtlFreeHeap are not exported");
        goto fail;
    }

    handle = find_handle_tls(text, text_size, (const unsigned char *)rtl_dir);
    if (!handle) {
        strcpy(g_loader_tls.reason, "LdrpHandleTlsData not found in ntdll .text");
        goto fail;
    }
    release = find_release_tls(text, text_size, (const unsigned char *)rtl_free);
    if (!release) {
        strcpy(g_loader_tls.reason, "LdrpReleaseTlsEntry not found in ntdll .text");
        goto fail;
    }

    g_loader_tls.handle = (void *)handle;
    g_loader_tls.release = (void *)release;
    g_loader_tls.handle_rva = (DWORD)(handle - ntdll);
    g_loader_tls.release_rva = (DWORD)(release - ntdll);
    g_loader_tls.state = 1;
    cag_log("tlsmap: loader TLS routines located: LdrpHandleTlsData at rva 0x%lX, "
            "LdrpReleaseTlsEntry at rva 0x%lX (ntdll 0x%p)",
            (unsigned long)g_loader_tls.handle_rva,
            (unsigned long)g_loader_tls.release_rva, (void *)ntdll);
    ReleaseSRWLockExclusive(&g_loader_tls_lock);
    return 1;

fail:
    g_loader_tls.state = -1;
    cag_log("tlsmap: loader TLS is unavailable: %s (ntdll 0x%p)", g_loader_tls.reason,
            (void *)ntdll);
    ReleaseSRWLockExclusive(&g_loader_tls_lock);
    return 0;
}

static cag_ldr_prefix *find_adopted_entry(const cag_tlsmap *map)
{
    PEB *peb = (PEB *)NtCurrentTeb()->ProcessEnvironmentBlock;
    cag_peb_ldr *ldr;
    LIST_ENTRY *head;
    LIST_ENTRY *cur;
    int guard = 0;

    if (!peb || !peb->Ldr || !map || !map->base)
        return NULL;
    ldr = (cag_peb_ldr *)peb->Ldr;
    head = &ldr->InLoadOrderModuleList;
    cur = head->Flink;
    while (cur && cur != head && guard++ < 4096) {
        cag_ldr_prefix *entry = (cag_ldr_prefix *)cur;

        if (entry->DllBase == (PVOID)map->base)
            return entry;
        cur = cur->Flink;
    }
    return NULL;
}

static int va_in_writable_section(const cag_tlsmap *map, ULONG_PTR va)
{
    PIMAGE_NT_HEADERS nt = tlsmap_nt(map);
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
    ULONG_PTR base = (ULONG_PTR)map->base;
    WORD i;

    if (va < base)
        return 0;
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t start = sec[i].VirtualAddress;
        size_t len = sec[i].Misc.VirtualSize;

        if (len < sec[i].SizeOfRawData)
            len = sec[i].SizeOfRawData;
        if (va - base >= start && va - base < start + len)
            return (sec[i].Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    }
    return 0;
}

/*
 * Hand the adopted data table entry to the loader's own TLS installer and
 * verify the result on this thread. Called on the thread that is about to run
 * the payload, because LdrpHandleTlsData installs the block for the caller.
 *
 * The routine is called with a private copy of the loader entry, not the loader's
 * own one. LdrpAllocateTlsEntry records the Entry pointer in its TLS entry and
 * LdrpReleaseTlsEntry finds an entry by that pointer; the adopted main-module
 * entry already has its own TLS entry (the stub's thread_locals), so handing the
 * real pointer to both would make LdrpFindTlsEntry return the stub's entry first
 * and the release would unlink the host's TLS instead of the payload's.
 */
static cag_result tls_install_static(cag_tlsmap *map)
{
    PIMAGE_NT_HEADERS nt = tlsmap_nt(map);
    IMAGE_TLS_DIRECTORY *tls = (IMAGE_TLS_DIRECTORY *)(map->base +
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
    cag_ldr_prefix *real_entry = find_adopted_entry(map);
    cag_ldr_prefix *entry;
    DWORD saved_field;
    DWORD index;
    void **slots;
    size_t compare_len;
    NTSTATUS status;

    if (!real_entry) {
        cag_log("tlsmap: %ls: no adopted LDR_DATA_TABLE_ENTRY for 0x%p; the loader "
                "TLS index cannot be installed (is this a DLL image?)",
                map->virtual_path, (void *)map->base);
        return CAG_ERR_LOAD;
    }
    if (!g_loader_tls.state) {
        if (!locate_loader_tls()) {
            cag_log("tlsmap: %ls: %s", map->virtual_path, g_loader_tls.reason);
            return CAG_ERR_LOAD;
        }
    }

    entry = (cag_ldr_prefix *)calloc(1, 0x200);
    if (!entry) {
        cag_log("tlsmap: %ls: out of memory for the loader TLS entry",
                map->virtual_path);
        return CAG_ERR_OUT_OF_MEMORY;
    }
    memcpy(entry, real_entry, sizeof(*entry));
    entry->DllBase = (PVOID)map->base;
    entry->SizeOfImage = (ULONG)map->image_size;
    *(unsigned long *)((unsigned char *)entry + CAG_LDR_LOADREASON_OFF) = 0;
    *(unsigned short *)((unsigned char *)entry + CAG_LDR_TLSINDEX_OFF) = 0;

    saved_field = *(DWORD *)(ULONG_PTR)tls->AddressOfIndex;

    /* A value the installer cannot leave behind proves whether it ran. */
    *(DWORD *)(ULONG_PTR)tls->AddressOfIndex = 0xFFFFFFFFu;

    status = ((cag_ldrp_tls_fnptr)g_loader_tls.handle)(entry);
    map->tls_ldr_entry = entry;

    if (status < 0) {
        cag_log("tlsmap: %ls: LdrpHandleTlsData(0x%p) failed with 0x%08lX",
                map->virtual_path, (void *)entry, (unsigned long)status);
        *(DWORD *)(ULONG_PTR)tls->AddressOfIndex = saved_field;
        free(entry);
        map->tls_ldr_entry = NULL;
        return CAG_ERR_LOAD;
    }

    index = *(DWORD *)(ULONG_PTR)tls->AddressOfIndex;
    if (index == 0xFFFFFFFFu || index >= CAG_TLS_MAX_INDEX) {
        cag_log("tlsmap: %ls: LdrpHandleTlsData returned success but did not write a "
                "TLS index (AddressOfIndex still 0x%08lX); refusing to run the image",
                map->virtual_path, (unsigned long)index);
        goto fail_release;
    }

    slots = current_tls_array();
    if (!slots || !slots[index]) {
        cag_log("tlsmap: %ls: TLS index %lu was assigned but this thread has no block "
                "at TEB->ThreadLocalStoragePointer[%lu]",
                map->virtual_path, (unsigned long)index, (unsigned long)index);
        goto fail_release;
    }

    compare_len = map->tls_template_size;
    if (compare_len > 64)
        compare_len = 64;
    if (compare_len && map->tls_template &&
        memcmp(slots[index], map->tls_template, compare_len) != 0) {
        cag_log("tlsmap: %ls: TLS index %lu block 0x%p does not contain the image's "
                "template (first bytes differ); refusing to run it",
                map->virtual_path, (unsigned long)index, slots[index]);
        goto fail_release;
    }

    map->tls_static = 1;
    cag_log("tlsmap: %ls: static TLS index %lu installed through LdrpHandleTlsData "
            "(template 0x%zX bytes + 0x%zX zero fill)",
            map->virtual_path, (unsigned long)index, map->tls_template_size,
            (size_t)tls->SizeOfZeroFill);
    return CAG_OK;

fail_release:
    if (g_loader_tls.release)
        ((cag_ldrp_release_fn)g_loader_tls.release)(entry, 0);
    *(DWORD *)(ULONG_PTR)tls->AddressOfIndex = saved_field;
    free(entry);
    map->tls_ldr_entry = NULL;
    return CAG_ERR_LOAD;
}

/* Remove the loader's TLS entry. Returns 0 if it could not be removed. */
static int tls_uninstall_static(cag_tlsmap *map)
{
    NTSTATUS status;

    if (!map->tls_static || !map->tls_ldr_entry)
        return 1;
    if (!g_loader_tls.release) {
        cag_log("tlsmap: %ls: cannot remove the loader TLS entry (routine lost)",
                map->virtual_path);
        return 0;
    }

    status = ((cag_ldrp_release_fn)g_loader_tls.release)(map->tls_ldr_entry, 0);
    if (status < 0) {
        cag_log("tlsmap: %ls: LdrpReleaseTlsEntry failed with 0x%08lX",
                map->virtual_path, (unsigned long)status);
        return 0;
    }
    free(map->tls_ldr_entry);
    map->tls_ldr_entry = NULL;
    map->tls_static = 0;
    return 1;
}

/*
 * The images a thread may have to be attached to. Static storage: the callback
 * can run before the CRT of whatever binary links this unit is initialized, so
 * nothing here may depend on CRT initialization (SRWLOCK_INIT is a static
 * initializer, which is fine).
 */
static cag_tlsmap *g_tls_maps[CAG_TLS_MAX_LIVE_MAPS];
static SRWLOCK     g_tls_maps_lock = SRWLOCK_INIT;

static int rva_in_executable_section(const cag_tlsmap *map, ULONG_PTR rva)
{
    PIMAGE_NT_HEADERS nt = tlsmap_nt(map);
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
    WORD i;

    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t start = sec[i].VirtualAddress;
        size_t len = sec[i].Misc.VirtualSize;

        if (len < sec[i].SizeOfRawData)
            len = sec[i].SizeOfRawData;
        if (rva >= start && rva < start + len)
            return (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    }
    return 0;
}

static int va_range_ok(const cag_tlsmap *map, ULONG_PTR va, size_t len)
{
    ULONG_PTR base = (ULONG_PTR)map->base;

    if (va < base)
        return 0;
    if (va - base > map->image_size)
        return 0;
    if (len > map->image_size - (size_t)(va - base))
        return 0;
    return 1;
}

/*
 * Validate the TLS directory and decide whether the image can run.
 *
 * Refused (CAG_ERR_LOAD, before anything is mapped for it):
 *   - a TLS directory outside the image,
 *   - a template that ends before it starts or leaves the image,
 *   - a zero fill that overflows the per-thread ceiling,
 *   - a data-carrying directory without a writable AddressOfIndex,
 *   - a data-carrying directory when ntdll's TLS routines cannot be located,
 *   - a callback table or callback outside the image's executable sections,
 *   - a table that is not NULL-terminated inside the image.
 * Accepted: no TLS directory at all, a callbacks-only directory, and a
 * data-carrying directory once the loader's TLS installer is available.
 */
static cag_result tls_validate(cag_tlsmap *map)
{
    PIMAGE_NT_HEADERS nt = tlsmap_nt(map);
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    PIMAGE_TLS_DIRECTORY tls;
    ULONG_PTR start, end, table;
    size_t raw, zero;
    DWORD count;

    if (dir.VirtualAddress == 0)
        return CAG_OK;                              /* no TLS: nothing to do   */

    g_tls_refusal[0] = '\0';

    if (!rva_range_ok(map->image_size, dir.VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY))) {
        cag_log("tlsmap: %ls: TLS directory (rva 0x%lX) is outside the image",
                map->virtual_path, (unsigned long)dir.VirtualAddress);
        return CAG_ERR_LOAD;
    }
    tls = (PIMAGE_TLS_DIRECTORY)(map->base + dir.VirtualAddress);

    start = (ULONG_PTR)tls->StartAddressOfRawData;
    end = (ULONG_PTR)tls->EndAddressOfRawData;
    if (end < start) {
        cag_log("tlsmap: %ls: TLS template ends before it starts (0x%p..0x%p)",
                map->virtual_path, (void *)start, (void *)end);
        return CAG_ERR_LOAD;
    }
    raw = (size_t)(end - start);
    zero = (size_t)tls->SizeOfZeroFill;
    if (raw > CAG_TLS_MAX_BLOCK || zero > CAG_TLS_MAX_BLOCK - raw) {
        cag_log("tlsmap: %ls: TLS template 0x%zX + zero fill 0x%zX exceeds the %lu MiB "
                "per-thread limit", map->virtual_path, raw, zero,
                (unsigned long)(CAG_TLS_MAX_BLOCK / (1024u * 1024u)));
        return CAG_ERR_LOAD;
    }
    if (raw != 0 || zero != 0) {
        if (raw != 0 && !va_range_ok(map, start, raw)) {
            return tls_refuse(map, "the TLS template 0x%p..0x%p is outside the mapped "
                              "image (base 0x%p, size 0x%zX)",
                              (void *)start, (void *)end, (void *)map->base,
                              map->image_size);
        }
        if (tls->AddressOfIndex == 0 ||
            !va_range_ok(map, (ULONG_PTR)tls->AddressOfIndex, sizeof(DWORD))) {
            return tls_refuse(map, "the image has 0x%zX bytes of thread-local data but "
                              "AddressOfIndex is 0x%p, not inside the image "
                              "(base 0x%p, size 0x%zX)",
                              raw, (void *)tls->AddressOfIndex, (void *)map->base,
                              map->image_size);
        }
        if (!va_in_writable_section(map, (ULONG_PTR)tls->AddressOfIndex)) {
            return tls_refuse(map, "AddressOfIndex 0x%p is not in a writable section; "
                              "the loader cannot store the TLS index there",
                              (void *)tls->AddressOfIndex);
        }
        if (!locate_loader_tls()) {
            return tls_refuse(map, "the image has 0x%zX bytes of thread-local data "
                              "(+0x%zX zero fill) but no static TLS index can be "
                              "installed: %s. This build needs ntdll's "
                              "LdrpHandleTlsData and LdrpReleaseTlsEntry; run on a "
                              "supported Windows 10/11 build or rebuild the payload "
                              "without __declspec(thread).",
                              raw, zero, g_loader_tls.reason);
        }
        map->tls_data = 1;
        map->tls_defer_attach = 1;      /* TLS must exist before PROCESS_ATTACH */
        map->tls_template = (const unsigned char *)start;
        map->tls_template_size = raw;
        cag_log("tlsmap: %ls: thread-local data 0x%zX bytes (+0x%zX zero fill) will get "
                "a static TLS index from LdrpHandleTlsData",
                map->virtual_path, raw, zero);
    }

    if (tls->AddressOfCallBacks != 0) {
        table = (ULONG_PTR)tls->AddressOfCallBacks;
        if (!va_range_ok(map, table, sizeof(void *))) {
            cag_log("tlsmap: %ls: TLS callback table 0x%p is outside the image "
                    "(base 0x%p, size 0x%zX)", map->virtual_path, (void *)table,
                    (void *)map->base, map->image_size);
            return CAG_ERR_LOAD;
        }
        /*
         * Walk the table with the slot count derived from the bytes that are
         * actually inside the image, so the bound is the same shape on x86 and
         * x64 and cannot be defeated by pointer arithmetic wrapping.
         */
        {
            size_t table_off = (size_t)(table - (ULONG_PTR)map->base);
            size_t max_slots = (map->image_size - table_off) / sizeof(void *);

            if (max_slots == 0) {
                cag_log("tlsmap: %ls: TLS callback table 0x%p leaves no complete "
                        "%zu-byte entry inside the image", map->virtual_path,
                        (void *)table, sizeof(void *));
                return CAG_ERR_LOAD;
            }
            for (count = 0; count < (DWORD)max_slots; count++) {
                ULONG_PTR slot = table + (ULONG_PTR)count * sizeof(void *);
                PIMAGE_TLS_CALLBACK callback = *(PIMAGE_TLS_CALLBACK *)slot;

                if (!callback)
                    break;
                if (!va_range_ok(map, (ULONG_PTR)callback, 1) ||
                    !rva_in_executable_section(map,
                        (ULONG_PTR)callback - (ULONG_PTR)map->base)) {
                    cag_log("tlsmap: %ls: TLS callback 0x%p is not inside an executable "
                            "section of the image", map->virtual_path, (void *)callback);
                    return CAG_ERR_LOAD;
                }
            }
            if (count == (DWORD)max_slots) {
                cag_log("tlsmap: %ls: TLS callback table 0x%p is not NULL-terminated "
                        "inside the image (%lu full entries, no terminator)",
                        map->virtual_path, (void *)table, (unsigned long)max_slots);
                return CAG_ERR_LOAD;
            }
        }
        map->tls_callbacks = (PIMAGE_TLS_CALLBACK *)table;
        map->tls_callback_count = count;
    }

    map->tls_present = 1;
    return CAG_OK;
}

static void run_tls_callbacks(cag_tlsmap *map, DWORD reason)
{
    DWORD i;

    if (!map->tls_present || !map->tls_callbacks)
        return;
    /* Array order for all four reasons (measured; see the block comment). */
    for (i = 0; i < map->tls_callback_count; i++) {
        PIMAGE_TLS_CALLBACK callback = map->tls_callbacks[i];

        if (callback)
            callback(map->base, reason, NULL);
    }
}

static int tls_register(cag_tlsmap *map)
{
    unsigned i;
    int slot = -1;

    if (!map->tls_present || !map->tls_callbacks)
        return 1;                        /* nothing a thread could need       */

    AcquireSRWLockExclusive(&g_tls_maps_lock);
    for (i = 0; i < CAG_TLS_MAX_LIVE_MAPS; i++) {
        if (g_tls_maps[i] == NULL) {
            g_tls_maps[i] = map;
            slot = (int)i;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_tls_maps_lock);

    if (slot < 0) {
        cag_log("tlsmap: TLS notification table is full (%d images)",
                CAG_TLS_MAX_LIVE_MAPS);
        return 0;
    }
    map->tls_registered = 1;
    return 1;
}

static void tls_unregister(cag_tlsmap *map)
{
    unsigned i;

    if (!map->tls_registered)
        return;
    AcquireSRWLockExclusive(&g_tls_maps_lock);
    for (i = 0; i < CAG_TLS_MAX_LIVE_MAPS; i++) {
        if (g_tls_maps[i] == map) {
            g_tls_maps[i] = NULL;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_tls_maps_lock);
    map->tls_registered = 0;
}

/*
 * The stub's own TLS callback (.CRT$XLB). It never calls cag_log: the registry
 * is empty until the first image is mapped, so the only invocations that could
 * happen before this binary's CRT is initialized do nothing.
 */
static void NTAPI cag_tls_thread_notify(PVOID module, DWORD reason, PVOID reserved)
{
    unsigned i;

    (void)module;
    (void)reserved;
    if (reason != DLL_THREAD_ATTACH && reason != DLL_THREAD_DETACH)
        return;                                  /* PROCESS_* need no notify  */

    AcquireSRWLockShared(&g_tls_maps_lock);
    for (i = 0; i < CAG_TLS_MAX_LIVE_MAPS; i++) {
        cag_tlsmap *map = g_tls_maps[i];

        if (!map || !map->tls_present || !map->tls_callbacks)
            continue;
        run_tls_callbacks(map,
                          reason == DLL_THREAD_ATTACH ? DLL_THREAD_ATTACH
                                                      : DLL_THREAD_DETACH);
    }
    ReleaseSRWLockShared(&g_tls_maps_lock);
}

#pragma section(".CRT$XLB", long, read)
__declspec(allocate(".CRT$XLB")) static PIMAGE_TLS_CALLBACK g_tls_notify = cag_tls_thread_notify;

/* ------------------------------------------------------------ unwind info */

/*
 * A manual image is unknown to RtlLookupFunctionEntry, so SEH / C++ exceptions
 * raised inside it cannot unwind without registering its .pdata. This is not
 * needed to run a payload, but it makes the mapped module behave like a real
 * one for exception handling.
 *
 * x86 has no .pdata: 32-bit SEH uses the per-thread FS:[0] EXCEPTION_REGISTRATION
 * chain, which the CRT of the mapped image installs itself, so there is nothing
 * to register here.
 */
static void register_unwind_info(cag_tlsmap *map)
{
#if defined(_WIN64)
    PIMAGE_NT_HEADERS nt = tlsmap_nt(map);
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];

    if (dir.VirtualAddress == 0 || dir.Size < sizeof(RUNTIME_FUNCTION))
        return;
    if (!rva_range_ok(map->image_size, dir.VirtualAddress, dir.Size)) {
        cag_log("tlsmap: exception directory outside image; skipping unwind registration");
        return;
    }

    map->unwind_table = (PRUNTIME_FUNCTION)(map->base + dir.VirtualAddress);
    map->unwind_count = dir.Size / (DWORD)sizeof(RUNTIME_FUNCTION);
    if (RtlAddFunctionTable(map->unwind_table, map->unwind_count,
                            (DWORD64)(ULONG_PTR)map->base)) {
        map->unwind_registered = 1;
    } else {
        map->unwind_table = NULL;
        map->unwind_count = 0;
        cag_log("tlsmap: RtlAddFunctionTable failed; exceptions inside the "
                "mapped image will not unwind");
    }
#else
    (void)map;
#endif
}

/* --------------------------------------------------------------------- API */

cag_result cag_tlsmap_load(const void *image, size_t size,
                           const wchar_t *virtual_path, cag_tlsmap **out)
{
    cag_tlsmap *map = NULL;
    PIMAGE_NT_HEADERS nt = NULL;
    PIMAGE_NT_HEADERS loaded_nt;
    PIMAGE_SECTION_HEADER sec;
    ULONG_PTR preferred, delta;
    void *base = NULL;
    cag_result rc;
    WORD i;

    if (out)
        *out = NULL;
    if (!image || !out || size == 0)
        return CAG_ERR_INVALID_ARG;
    if (!pe_validate((const unsigned char *)image, size, &nt)) {
        cag_log("tlsmap: buffer is not a valid %s PE image",
#if defined(_WIN64)
                "x64"
#else
                "x86"
#endif
                );
        return CAG_ERR_LOAD;
    }

    map = (cag_tlsmap *)calloc(1, sizeof(*map));
    if (!map)
        return CAG_ERR_OUT_OF_MEMORY;

    map->image_size = nt->OptionalHeader.SizeOfImage;
    map->is_dll = (nt->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
    if (virtual_path && *virtual_path) {
        wcsncpy(map->virtual_path, virtual_path, CAG_TLSMAP_MAX_PATH - 1);
        map->virtual_path[CAG_TLSMAP_MAX_PATH - 1] = L'\0';
    } else {
        wcscpy(map->virtual_path, L"<manual-image>");
    }

    /*
     * Prefer the declared ImageBase so images without relocations work and so
     * relocation-free references stay valid; fall back to an arbitrary base
     * (relocations handle the delta).
     */
    preferred = (ULONG_PTR)nt->OptionalHeader.ImageBase;
    base = VirtualAlloc((LPVOID)preferred, map->image_size,
                        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) {
        base = VirtualAlloc(NULL, map->image_size,
                            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    if (!base) {
        cag_log("tlsmap: VirtualAlloc(0x%zX) failed (error %lu)",
                map->image_size, GetLastError());
        free(map);
        return CAG_ERR_OUT_OF_MEMORY;
    }
    map->base = (unsigned char *)base;
    delta = (ULONG_PTR)base - preferred;

    /* headers + sections */
    memcpy(map->base, image, nt->OptionalHeader.SizeOfHeaders);
    loaded_nt = tlsmap_nt(map);
    loaded_nt->OptionalHeader.ImageBase = (ULONG_PTR)base;

    sec = IMAGE_FIRST_SECTION(loaded_nt);
    for (i = 0; i < loaded_nt->FileHeader.NumberOfSections; i++) {
        size_t copy;

        if (sec[i].SizeOfRawData == 0)
            continue;
        copy = sec[i].SizeOfRawData;
        if (copy > map->image_size - sec[i].VirtualAddress)
            copy = map->image_size - sec[i].VirtualAddress;
        memcpy(map->base + sec[i].VirtualAddress,
               (const unsigned char *)image + sec[i].PointerToRawData,
               copy);
    }

    cag_log("tlsmap: mapped %ls at 0x%p (SizeOfImage 0x%zX, delta 0x%zX%s)",
            map->virtual_path, (void *)map->base, map->image_size, (size_t)delta,
            map->is_dll ? ", DLL" : "");

    rc = apply_relocations(map, delta);
    if (rc != CAG_OK)
        goto fail;

    rc = resolve_imports(map);
    if (rc != CAG_OK)
        goto fail;

    /* TLS: validate the directory before anything runs. A data-carrying
     * directory keeps its PROCESS_ATTACH deferred until the loader entry exists
     * and the index is installed (cag_tlsmap_call_entry). */
    rc = tls_validate(map);
    if (rc != CAG_OK)
        goto fail;

    rc = apply_protections(map);
    if (rc != CAG_OK)
        goto fail;

    register_unwind_info(map);

    /* Registered before the callbacks run: a callback is allowed to create a
     * thread, and that thread must already see this image's TLS data. */
    if (!tls_register(map)) {
        rc = CAG_ERR_OUT_OF_MEMORY;
        goto fail;
    }

    if (!map->tls_defer_attach) {
        run_tls_callbacks(map, DLL_PROCESS_ATTACH);
        map->tls_attached = 1;
    }

    *out = map;
    return CAG_OK;

fail:
    tls_unregister(map);
    if (map->tls_static)
        tls_uninstall_static(map);
    VirtualFree(map->base, 0, MEM_RELEASE);
    free(map);
    return rc;
}

void *cag_tlsmap_base(const cag_tlsmap *map)
{
    return map ? map->base : NULL;
}

size_t cag_tlsmap_size(const cag_tlsmap *map)
{
    return map ? map->image_size : 0;
}

int cag_tlsmap_is_dll(const cag_tlsmap *map)
{
    return map ? map->is_dll : 0;
}

void *cag_tlsmap_entry(const cag_tlsmap *map)
{
    PIMAGE_NT_HEADERS nt;

    if (!map)
        return NULL;
    nt = tlsmap_nt(map);
    if (nt->OptionalHeader.AddressOfEntryPoint == 0)
        return NULL;
    if (nt->OptionalHeader.AddressOfEntryPoint >= map->image_size)
        return NULL;
    return map->base + nt->OptionalHeader.AddressOfEntryPoint;
}

int cag_tlsmap_call_entry(cag_tlsmap *map, int argc, char **argv)
{
    PIMAGE_NT_HEADERS nt;
    void *entry;

    if (!map)
        return -1;

    /*
     * A data-carrying image gets its static TLS index here, on the thread that
     * is about to execute it, because LdrpHandleTlsData installs the block for
     * the caller. The loader entry exists by now: cag_exe_load adopts the
     * payload before cag_exe_run is allowed to call this.
     */
    if (map->tls_data && !map->tls_static) {
        if (tls_install_static(map) != CAG_OK)
            return -1;
    }
    if (map->tls_defer_attach && !map->tls_attached) {
        /* PROCESS_ATTACH sees the initializer exactly as it would under the
         * real loader: TLS data is already installed when the callback runs. */
        run_tls_callbacks(map, DLL_PROCESS_ATTACH);
        map->tls_attached = 1;
    }

    nt = tlsmap_nt(map);
    entry = cag_tlsmap_entry(map);
    if (!entry)
        return 0;

    if (map->is_dll) {
        typedef BOOL (WINAPI *dll_main_fn)(HINSTANCE, DWORD, LPVOID);

        return ((dll_main_fn)entry)((HINSTANCE)map->base, DLL_PROCESS_ATTACH, NULL) ? 0 : -1;
    }

    if (nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI) {
        typedef int (WINAPI *win_main_fn)(HINSTANCE, HINSTANCE, LPSTR, int);

        /* For a CRT-backed image the arguments are ignored by WinMainCRTStartup. */
        return ((win_main_fn)entry)((HINSTANCE)map->base, NULL, GetCommandLineA(),
                                    SW_SHOWDEFAULT);
    }

    {
        typedef int (*main_fn)(int, char **);

        return ((main_fn)entry)(argc, argv);
    }
}

void cag_tlsmap_free(cag_tlsmap *map)
{
    int release_ok = 1;

    if (!map)
        return;
    if (!map->base) {
        free(map);
        return;
    }

    /*
     * Out of the notification list first: from here on no new thread attaches
     * to this image, so no thread can start executing inside it. Threads that
     * are still running are, as with FreeLibrary, the caller's problem.
     */
    tls_unregister(map);

    /* PROCESS_DETACH runs while the thread's TLS block is still installed, the
     * same order the loader uses for a real DLL. */
    if (map->tls_attached) {
        run_tls_callbacks(map, DLL_PROCESS_DETACH);
        map->tls_attached = 0;
    }

    /*
     * If the loader TLS entry cannot be unlinked, freeing the image would leave
     * ntdll with a TLS entry that points into freed memory: any thread created
     * afterwards would copy a template from unmapped pages. Leaking the image
     * is the safe answer, and it is loud.
     */
    if (map->tls_static) {
        release_ok = tls_uninstall_static(map);
        if (!release_ok)
            cag_log("tlsmap: %ls: loader TLS entry could not be removed; leaking the "
                    "0x%zX-byte mapping at 0x%p instead of leaving a dangling TLS entry",
                    map->virtual_path, map->image_size, (void *)map->base);
    }

#if defined(_WIN64)
    if (map->unwind_registered) {
        RtlDeleteFunctionTable(map->unwind_table);
        map->unwind_registered = 0;
        map->unwind_table = NULL;
    }
#endif

    if (release_ok) {
        if (!VirtualFree(map->base, 0, MEM_RELEASE))
            cag_log("tlsmap: VirtualFree(0x%p) failed (error %lu)",
                    (void *)map->base, GetLastError());
    }
    free(map);
}
