/*
 * test_section.c -- SEC_IMAGE section substitution, end to end.
 *
 * A native DLL is staged into a temp directory, read into memory, and the
 * directory is deleted.  The bytes go into the virtual store at
 * Z:\payload_dll_native.dll.  The engine is installed with
 * CAG_DISABLE_LOADLIB_HOOK=1, so LoadLibraryW reaches the *real* loader with
 * no MemoryModule and no module-identity hooks in the way.
 *
 * Everything below that point is native loader behaviour driven by the
 * substituted section: NtCreateSection(SEC_IMAGE) gets an anonymous
 * SizeOfImage section, NtMapViewOfSection gets the PE expanded into image
 * layout, and NtQuerySection(SectionImageInformation) answers from the PE
 * headers.  The loader relocates, resolves imports, runs the TLS callback,
 * calls DllMain and links the module into the PEB list.
 *
 * The PEB assertion is the important one: GetModuleHandleW() only finds the
 * module because the loader put it there (the module hooks are not installed
 * and the LoadLibrary detour is off).
 *
 * Phase B repeats the load with the image's preferred base deliberately
 * reserved, so the view lands elsewhere and the image has to be relocated the
 * way the kernel relocates a real image section.  Phase C drives the section
 * APIs directly (this loader never queries the section): SEC_IMAGE creation,
 * both information classes answered from the PE, a partial view at an offset,
 * and the table entry going away with the real handle.
 *
 * Phase C2 loads the same DLL out of a *compressed* virtual file: the entry is
 * added as a zlib stream, and the section substitution has to inflate it once
 * on the first read before the loader can map it.  That is the proof that
 * payload compression does not break SEC_IMAGE.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>

#include "cagent/cag.h"
#include "cagent/vfs.h"
#include "cagent/engine.h"
#include "cagent/close_hub.h"
/* The stub tree carries no deflater (deflate.c is pack-time only); the C2
 * case below frames the fixture with stored DEFLATE blocks built
 * here and only needs the stub's inflate/adler code. */
#include "cagent/inflate.h"

#define V_DLL        L"Z:\\payload_dll_native.dll"
#define V_DLL_NAME   L"payload_dll_native.dll"
#define V_DLL_RELOC  L"Z:\\payload_dll_native_reloc.dll"
#define V_DLL_RELOC_NAME L"payload_dll_native_reloc.dll"
#define V_DLL_PACK   L"Z:\\payload_dll_native_packed.dll"
#define V_DLL_PACK_NAME L"payload_dll_native_packed.dll"
#define V_DATA       L"Z:\\blob.bin"
#define FIXTURE      L"payload_dll_native.dll"

static int g_failures;
static LONG g_av;

static void check(BOOL ok, const char *fmt, ...)
{
    va_list ap;

    if (ok) {
        fputs("PASS: ", stdout);
    } else {
        g_failures++;
        fputs("FAIL: ", stdout);
    }
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

static void info(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

/*
 * First-chance diagnostics. The loader catches its own faults and reports a
 * status, so a vectored handler is the only way to see them. Access violations
 * during the loads are counted: a substituted image must not make the loader
 * fault (the image is either at its preferred base or already relocated).
 */
static LONG CALLBACK first_chance(EXCEPTION_POINTERS *ep)
{
    static LONG printed;
    void *frames[24];
    USHORT n, i;

    if (!ep || !ep->ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH;

    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION)
        InterlockedIncrement(&g_av);

    if (InterlockedIncrement(&printed) > 8)
        return EXCEPTION_CONTINUE_SEARCH;

    fprintf(stderr, "first-chance: code=0x%08lx at %p info0=%p info1=%p\n",
            (unsigned long)ep->ExceptionRecord->ExceptionCode,
            ep->ExceptionRecord->ExceptionAddress,
            (void *)ep->ExceptionRecord->ExceptionInformation[0],
            (void *)ep->ExceptionRecord->ExceptionInformation[1]);
    n = CaptureStackBackTrace(0, 24, frames, NULL);
    for (i = 0; i < n; i++) {
        HMODULE mod = NULL;
        char name[MAX_PATH];
        ULONG_PTR base = 0;

        name[0] = '\0';
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)frames[i], &mod) &&
            mod) {
            GetModuleFileNameA(mod, name, sizeof(name));
            base = (ULONG_PTR)mod;
        }
        fprintf(stderr, "  #%02u %p %s+0x%llx\n", i, frames[i],
                name[0] ? name : "<unknown>",
                (unsigned long long)(base ? (ULONG_PTR)frames[i] - base : 0));
    }
    fflush(stderr);
    return EXCEPTION_CONTINUE_SEARCH;
}

/* An unhandled fault would otherwise only show up as a process exit code. */
static LONG WINAPI crash_filter(EXCEPTION_POINTERS *ep)
{
    HMODULE mod = NULL;
    char name[MAX_PATH];

    name[0] = '\0';
    if (ep && ep->ExceptionRecord) {
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)ep->ExceptionRecord->ExceptionAddress, &mod) &&
            mod)
            GetModuleFileNameA(mod, name, sizeof(name));
        printf("EXCEPTION code=0x%08lx address=%p module=%s\n",
               (unsigned long)ep->ExceptionRecord->ExceptionCode,
               ep->ExceptionRecord->ExceptionAddress, name[0] ? name : "<unknown>");
        fflush(stdout);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

/* ------------------------------------------------------------------ files */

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
    return swprintf_s(out, cch, L"%s%s", dir, name) > 0;
}

static unsigned char *read_whole_file(const wchar_t *path, size_t *out_size)
{
    HANDLE file;
    LARGE_INTEGER size;
    unsigned char *data;
    DWORD read = 0;

    *out_size = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        info("  cannot open %ls (error %lu)", path, (unsigned long)GetLastError());
        return NULL;
    }
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 64 * 1024 * 1024) {
        info("  cannot size %ls", path);
        CloseHandle(file);
        return NULL;
    }
    data = (unsigned char *)malloc((size_t)size.QuadPart);
    if (!data) {
        CloseHandle(file);
        return NULL;
    }
    if (!ReadFile(file, data, (DWORD)size.QuadPart, &read, NULL) || read != (DWORD)size.QuadPart) {
        info("  short read on %ls", path);
        free(data);
        CloseHandle(file);
        return NULL;
    }
    CloseHandle(file);
    *out_size = (size_t)size.QuadPart;
    return data;
}

static BOOL copy_file(const wchar_t *src, const wchar_t *dst)
{
    size_t size = 0;
    unsigned char *data = read_whole_file(src, &size);
    HANDLE out;
    DWORD written = 0;
    BOOL ok;

    if (!data)
        return FALSE;
    out = CreateFileW(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE) {
        free(data);
        return FALSE;
    }
    ok = WriteFile(out, data, (DWORD)size, &written, NULL) && written == (DWORD)size;
    CloseHandle(out);
    free(data);
    return ok;
}

static BOOL dir_exists(const wchar_t *path)
{
    DWORD attrs = GetFileAttributesW(path);

    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY);
}

/* ---------------------------------------------------------------- sections */

/* ------------------------------------------------- PE32 / PE32+ accessors */
/*
 * The fixtures are built for the architecture under test, so on Win32 the
 * payload is a PE32 image.  Reading it through IMAGE_NT_HEADERS64 makes
 * ImageBase an 8-byte load at the PE32 BaseOfData offset and yields values
 * like 0x100000000000e000 (BaseOfData 0xe000 | ImageBase 0x10000000 << 32)
 * that no loader can ever produce.  Every optional-header field below is
 * therefore read through the layout selected by OptionalHeader.Magic.
 */
typedef struct test_pe {
    const IMAGE_NT_HEADERS32 *nt32; /* set when Magic == 0x10b */
    const IMAGE_NT_HEADERS64 *nt64; /* set when Magic == 0x20b */
} test_pe;

#define TEST_PE_OPT_OFFSET FIELD_OFFSET(IMAGE_NT_HEADERS32, OptionalHeader)

static BOOL test_pe_init(const void *image, test_pe *pe)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)image;
    const BYTE *nt;
    USHORT magic;

    memset(pe, 0, sizeof(*pe));
    if (!image || dos->e_magic != IMAGE_DOS_SIGNATURE)
        return FALSE;
    if (dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000000)
        return FALSE;

    nt = (const BYTE *)image + dos->e_lfanew;
    if (*(const ULONG *)nt != IMAGE_NT_SIGNATURE)
        return FALSE;

    magic = *(const USHORT *)(nt + TEST_PE_OPT_OFFSET);
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        pe->nt32 = (const IMAGE_NT_HEADERS32 *)nt;
    else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        pe->nt64 = (const IMAGE_NT_HEADERS64 *)nt;
    else
        return FALSE;
    return TRUE;
}

static const IMAGE_FILE_HEADER *test_pe_file_header(const test_pe *pe)
{
    return pe->nt32 ? &pe->nt32->FileHeader : &pe->nt64->FileHeader;
}

static USHORT test_pe_magic(const test_pe *pe)
{
    return pe->nt32 ? pe->nt32->OptionalHeader.Magic : pe->nt64->OptionalHeader.Magic;
}

static ULONG64 test_pe_image_base(const test_pe *pe)
{
    return pe->nt32 ? (ULONG64)pe->nt32->OptionalHeader.ImageBase
                    : (ULONG64)pe->nt64->OptionalHeader.ImageBase;
}

static ULONG test_pe_entry_point(const test_pe *pe)
{
    return pe->nt32 ? pe->nt32->OptionalHeader.AddressOfEntryPoint
                    : pe->nt64->OptionalHeader.AddressOfEntryPoint;
}

static ULONG test_pe_size_of_image(const test_pe *pe)
{
    return pe->nt32 ? pe->nt32->OptionalHeader.SizeOfImage
                    : pe->nt64->OptionalHeader.SizeOfImage;
}

static ULONG test_pe_section_alignment(const test_pe *pe)
{
    return pe->nt32 ? pe->nt32->OptionalHeader.SectionAlignment
                    : pe->nt64->OptionalHeader.SectionAlignment;
}

static USHORT test_pe_subsystem(const test_pe *pe)
{
    return pe->nt32 ? pe->nt32->OptionalHeader.Subsystem : pe->nt64->OptionalHeader.Subsystem;
}

static USHORT test_pe_dll_characteristics(const test_pe *pe)
{
    return pe->nt32 ? pe->nt32->OptionalHeader.DllCharacteristics
                    : pe->nt64->OptionalHeader.DllCharacteristics;
}

/* IMAGE_FIRST_SECTION is header-layout neutral: the section table always
 * starts right after the optional header, whose size the file header gives. */
static const IMAGE_SECTION_HEADER *test_pe_sections(const test_pe *pe)
{
    const BYTE *nt = pe->nt32 ? (const BYTE *)pe->nt32 : (const BYTE *)pe->nt64;

    return (const IMAGE_SECTION_HEADER *)(nt + TEST_PE_OPT_OFFSET +
                                          test_pe_file_header(pe)->SizeOfOptionalHeader);
}

/* The mapped view must start with a real PE header (headers were copied). */
static void report_image_layout(HMODULE mod, const char *label)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)mod;
    test_pe pe;
    MEMORY_BASIC_INFORMATION mbi;

    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        check(FALSE, "%s: mapped image starts with an MZ header", label);
        return;
    }
    if (!test_pe_init(mod, &pe)) {
        check(FALSE, "%s: mapped image has a PE signature", label);
        return;
    }
    info("  %s: base %p, preferred 0x%llx, SizeOfImage 0x%lx, sections %lu", label,
         (void *)mod, (unsigned long long)test_pe_image_base(&pe),
         (unsigned long)test_pe_size_of_image(&pe),
         (unsigned long)test_pe_file_header(&pe)->NumberOfSections);
    check(test_pe_size_of_image(&pe) != 0 &&
              test_pe_file_header(&pe)->NumberOfSections != 0,
          "%s: loader reads a complete PE header out of the mapped view", label);

    if (VirtualQuery((LPCVOID)mod, &mbi, sizeof(mbi)))
        info("  %s: protection 0x%lx (MEM_IMAGE=%d MEM_MAPPED=%d)", label,
             (unsigned long)mbi.Protect, mbi.Type == MEM_IMAGE, mbi.Type == MEM_MAPPED);
}

typedef int (*fn_add)(int, int);
typedef int (*fn_get)(void);

/* ---------------------------------------------------- direct section probe */
/*
 * The loader on this Windows build never calls NtQuerySection for a DLL load
 * (it reads the headers out of the view instead), so the image-information
 * answer is exercised directly here: SEC_IMAGE on a virtual file, both
 * information classes, and a partial (offset) mapping.
 */

typedef NTSTATUS(NTAPI *pfn_NtCreateSection)(PHANDLE, ACCESS_MASK, PVOID, PLARGE_INTEGER,
                                             ULONG, ULONG, HANDLE);
typedef NTSTATUS(NTAPI *pfn_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS(NTAPI *pfn_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T,
                                                PLARGE_INTEGER, PSIZE_T, ULONG, ULONG,
                                                ULONG);
typedef NTSTATUS(NTAPI *pfn_NtUnmapViewOfSection)(HANDLE, PVOID);

typedef struct test_section_basic_information {
    PVOID BaseAddress;
    ULONG Attributes;
    LARGE_INTEGER Size;
} test_section_basic_information;

typedef struct test_section_image_information {
    PVOID TransferAddress;
    ULONG ZeroBits;
    SIZE_T MaximumStackSize;
    SIZE_T CommittedStackSize;
    ULONG SubSystemType;
    USHORT SubSystemMinorVersion;
    USHORT SubSystemMajorVersion;
    ULONG GpValue;
    USHORT ImageCharacteristics;
    USHORT DllCharacteristics;
    USHORT Machine;
    BOOLEAN ImageContainsCode;
    UCHAR ImageFlags;
    ULONG LoaderFlags;
    ULONG ImageFileSize;
    ULONG CheckSum;
} test_section_image_information;

static const IMAGE_SECTION_HEADER *section_for_rva(const test_pe *pe, ULONG rva)
{
    const IMAGE_SECTION_HEADER *sec = test_pe_sections(pe);
    USHORT i;

    for (i = 0; i < test_pe_file_header(pe)->NumberOfSections; i++, sec++) {
        ULONG span = sec->Misc.VirtualSize > sec->SizeOfRawData ? sec->Misc.VirtualSize
                                                               : sec->SizeOfRawData;
        if (rva >= sec->VirtualAddress && rva - sec->VirtualAddress < span)
            return (const IMAGE_SECTION_HEADER *)sec;
    }
    return NULL;
}

static void direct_section_probe(const unsigned char *bytes, ULONG image_size,
                                 ULONG64 preferred)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pfn_NtCreateSection p_create = (pfn_NtCreateSection)(void *)GetProcAddress(ntdll,
                                                                              "NtCreateSection");
    pfn_NtQuerySection p_query = (pfn_NtQuerySection)(void *)GetProcAddress(ntdll,
                                                                          "NtQuerySection");
    pfn_NtMapViewOfSection p_map = (pfn_NtMapViewOfSection)(void *)GetProcAddress(
        ntdll, "NtMapViewOfSection");
    pfn_NtUnmapViewOfSection p_unmap = (pfn_NtUnmapViewOfSection)(void *)GetProcAddress(
        ntdll, "NtUnmapViewOfSection");
    test_pe pe;
    const IMAGE_SECTION_HEADER *sec;
    test_section_image_information sii;
    test_section_basic_information sbi;
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE section = NULL;
    PVOID view = NULL;
    SIZE_T view_size = 0x1000;
    SIZE_T returned = 0;
    LARGE_INTEGER offset;
    NTSTATUS st;

    if (!p_create || !p_query || !p_map || !p_unmap) {
        check(FALSE, "C: ntdll section entry points resolved");
        return;
    }
    if (!test_pe_init(bytes, &pe)) {
        check(FALSE, "C: fixture is a parseable PE image");
        return;
    }

    sec = section_for_rva(&pe, test_pe_section_alignment(&pe));
    check(sec != NULL, "C: fixture has a first section to map");
    if (!sec)
        return;

    file = CreateFileW(V_DLL, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    check(file != INVALID_HANDLE_VALUE, "C: CreateFileW on the virtual file (error %lu)",
          (unsigned long)GetLastError());
    if (file == INVALID_HANDLE_VALUE)
        return;

    st = p_create(&section, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE, file);
    check(st == 0 && section != NULL,
          "C: NtCreateSection(SEC_IMAGE) on the virtual file succeeded (status 0x%08lx)",
          (unsigned long)st);
    if (st != 0 || !section) {
        CloseHandle(file);
        return;
    }

    memset(&sii, 0, sizeof(sii));
    returned = 0;
    st = p_query(section, 1 /* SectionImageInformation */, &sii, sizeof(sii), &returned);
    check(st == 0 && returned == sizeof(sii),
          "C: NtQuerySection(SectionImageInformation) answered (status 0x%08lx, %llu bytes)",
          (unsigned long)st, (unsigned long long)returned);
    check(sii.Machine == test_pe_file_header(&pe)->Machine,
          "C: image info machine 0x%04x matches the PE", sii.Machine);
    check((ULONG64)(ULONG_PTR)sii.TransferAddress ==
              preferred + test_pe_entry_point(&pe),
          "C: image info entry point 0x%llx == preferred base + RVA",
          (unsigned long long)(ULONG_PTR)sii.TransferAddress);
    check(sii.ImageContainsCode == TRUE && (sii.ImageFlags & 0x2) == 0,
          "C: image info reports native code (contains code=%d, ILOnly=%d)",
          sii.ImageContainsCode, (sii.ImageFlags & 0x2) ? 1 : 0);
    check(sii.ImageCharacteristics == test_pe_file_header(&pe)->Characteristics &&
              sii.DllCharacteristics == test_pe_dll_characteristics(&pe) &&
              sii.SubSystemType == test_pe_subsystem(&pe),
          "C: image info characteristics/subsystem match the PE");

    memset(&sbi, 0, sizeof(sbi));
    returned = 0;
    st = p_query(section, 0 /* SectionBasicInformation */, &sbi, sizeof(sbi), &returned);
    check(st == 0 && (sbi.Attributes & SEC_IMAGE) != 0 &&
              sbi.Size.QuadPart == image_size &&
              sbi.BaseAddress == NULL,
          "C: basic info before a view: image section, no base (attrs 0x%lx, size 0x%llx, base %p)",
          (unsigned long)sbi.Attributes, (unsigned long long)sbi.Size.QuadPart,
          sbi.BaseAddress);

    /* A partial view: only the first section, at its own RVA. */
    offset.QuadPart = sec->VirtualAddress;
    st = p_map(section, GetCurrentProcess(), &view, 0, 0, &offset, &view_size,
               2 /* ViewUnmap */, 0, PAGE_READONLY);
    if (st != 0) {
        info("  C: offset 0x%lx rejected (status 0x%08lx); retrying at 64 KiB granularity",
             (unsigned long)sec->VirtualAddress, (unsigned long)st);
        view = NULL;
        view_size = 0x1000;
        offset.QuadPart = 0x10000;
        sec = section_for_rva(&pe, 0x10000);
        if (sec)
            st = p_map(section, GetCurrentProcess(), &view, 0, 0, &offset, &view_size,
                       2 /* ViewUnmap */, 0, PAGE_READONLY);
    }
    check(st == 0 && view != NULL,
          "C: NtMapViewOfSection at offset 0x%llx mapped (status 0x%08lx, %llu bytes)",
          (unsigned long long)offset.QuadPart, (unsigned long)st,
          (unsigned long long)view_size);
    if (st == 0 && view && sec) {
        ULONG view_start = (ULONG)offset.QuadPart;
        ULONG sec_start = sec->VirtualAddress;
        ULONG sec_end = sec_start + (sec->Misc.VirtualSize < sec->SizeOfRawData
                                         ? sec->Misc.VirtualSize
                                         : sec->SizeOfRawData);
        ULONG lo = view_start > sec_start ? view_start : sec_start;
        ULONG hi = view_start + (ULONG)view_size;
        ULONG count;

        if (hi > sec_end)
            hi = sec_end;
        count = hi > lo ? hi - lo : 0;
        if (!count) {
            check(FALSE, "C: offset view overlaps the section's raw data");
        } else {
            check(memcmp((const BYTE *)view + (lo - view_start),
                         bytes + sec->PointerToRawData + (lo - sec_start), count) == 0,
                  "C: offset view holds the PE section data (%lu bytes at RVA 0x%llx)",
                  (unsigned long)count, (unsigned long long)offset.QuadPart);
        }

        /* The mapped base is the answer, not the preferred base. The view is
         * partial (it starts at image offset view_start), so the image itself
         * starts view_start bytes below it. */
        memset(&sbi, 0, sizeof(sbi));
        returned = 0;
        st = p_query(section, 0, &sbi, sizeof(sbi), &returned);
        check(st == 0 &&
                  (ULONG64)(ULONG_PTR)sbi.BaseAddress ==
                      (ULONG64)(ULONG_PTR)view - view_start,
              "C: basic info after the view reports the real base 0x%llx (view 0x%llx - offset 0x%lx)",
              (unsigned long long)(ULONG64)(ULONG_PTR)sbi.BaseAddress,
              (unsigned long long)(ULONG64)(ULONG_PTR)view, (unsigned long)view_start);

        memset(&sii, 0, sizeof(sii));
        returned = 0;
        st = p_query(section, 1, &sii, sizeof(sii), &returned);
        check(st == 0 &&
                  (ULONG64)(ULONG_PTR)sii.TransferAddress ==
                      ((ULONG64)(ULONG_PTR)view - view_start) + test_pe_entry_point(&pe),
              "C: image info entry point follows the real base (0x%llx)",
              (unsigned long long)(ULONG64)(ULONG_PTR)sii.TransferAddress);

        p_unmap(GetCurrentProcess(), view);
    }

    /* Closing the real handle must drop the section-table entry. */
    CloseHandle(section);
    returned = 0;
    memset(&sii, 0, sizeof(sii));
    st = p_query(section, 1, &sii, sizeof(sii), &returned);
    check(st != 0, "C: NtQuerySection on the closed section fails (status 0x%08lx)",
          (unsigned long)st);
    CloseHandle(file);
}

/*
 * Phase B2: the relocated section. The image's preferred base is reserved
 * first, so the map cannot land there and the substituted image is relocated
 * exactly as it is when a payload's preferred base is taken. A real image
 * section reports where the image is, not where the file was linked; both
 * SectionBasicInformation.BaseAddress and SectionImageInformation.TransferAddress
 * must follow the moved view.
 */
static void relocated_section_probe(ULONG image_size, ULONG64 preferred, ULONG entry_rva)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pfn_NtCreateSection p_create = (pfn_NtCreateSection)(void *)GetProcAddress(ntdll,
                                                                              "NtCreateSection");
    pfn_NtQuerySection p_query = (pfn_NtQuerySection)(void *)GetProcAddress(ntdll,
                                                                          "NtQuerySection");
    pfn_NtMapViewOfSection p_map = (pfn_NtMapViewOfSection)(void *)GetProcAddress(
        ntdll, "NtMapViewOfSection");
    pfn_NtUnmapViewOfSection p_unmap = (pfn_NtUnmapViewOfSection)(void *)GetProcAddress(
        ntdll, "NtUnmapViewOfSection");
    test_section_image_information sii;
    test_section_basic_information sbi;
    HANDLE file;
    HANDLE section = NULL;
    void *reserved;
    void *view = NULL;
    SIZE_T view_size = 0;
    SIZE_T returned = 0;
    LARGE_INTEGER offset;
    LARGE_INTEGER maxsize;
    NTSTATUS st;

    if (!p_create || !p_query || !p_map || !p_unmap) {
        check(FALSE, "B2: ntdll section entry points resolved");
        return;
    }

    file = CreateFileW(V_DLL_RELOC, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    check(file != INVALID_HANDLE_VALUE, "B2: CreateFileW(%ls) (error %lu)", V_DLL_RELOC,
          (unsigned long)GetLastError());
    if (file == INVALID_HANDLE_VALUE)
        return;

    reserved = VirtualAlloc((PVOID)(ULONG_PTR)preferred, image_size, MEM_RESERVE,
                            PAGE_NOACCESS);
    check(reserved == (PVOID)(ULONG_PTR)preferred || reserved == NULL,
          "B2: the preferred base 0x%llx is occupied (reserve %p)",
          (unsigned long long)preferred, reserved);

    offset.QuadPart = 0;
    maxsize.QuadPart = 0;
    st = p_create(&section, SECTION_ALL_ACCESS, NULL, &maxsize, PAGE_READONLY, SEC_IMAGE,
                  file);
    check(st == 0 && section != NULL,
          "B2: NtCreateSection(SEC_IMAGE) with the preferred base taken (status 0x%08lx)",
          (unsigned long)st);
    if (st != 0 || !section)
        goto done;

    st = p_map(section, GetCurrentProcess(), &view, 0, 0, &offset, &view_size,
               2 /* ViewUnmap */, 0, PAGE_READONLY);
    check(st == 0 && view != NULL,
          "B2: the view was mapped (status 0x%08lx, base %p)", (unsigned long)st, view);
    if (st != 0 || !view)
        goto done;

    check((ULONG64)(ULONG_PTR)view != preferred,
          "B2: the forced relocation moved the image off the preferred base (%p)",
          view);

    memset(&sbi, 0, sizeof(sbi));
    returned = 0;
    st = p_query(section, 0, &sbi, sizeof(sbi), &returned);
    check(st == 0 && (ULONG64)(ULONG_PTR)sbi.BaseAddress == (ULONG64)(ULONG_PTR)view,
          "B2: SectionBasicInformation.BaseAddress is the relocated base 0x%llx "
          "(view %p, preferred 0x%llx)",
          (unsigned long long)(ULONG64)(ULONG_PTR)sbi.BaseAddress, view,
          (unsigned long long)preferred);

    memset(&sii, 0, sizeof(sii));
    returned = 0;
    st = p_query(section, 1, &sii, sizeof(sii), &returned);
    check(st == 0 &&
              (ULONG64)(ULONG_PTR)sii.TransferAddress ==
                  (ULONG64)(ULONG_PTR)view + entry_rva,
          "B2: SectionImageInformation.TransferAddress is entry RVA applied to the "
          "relocated base (0x%llx)",
          (unsigned long long)(ULONG64)(ULONG_PTR)sii.TransferAddress);

    /* The reported base must really hold the image, not just be a number. */
    check(*(const WORD *)sbi.BaseAddress == IMAGE_DOS_SIGNATURE &&
              ((const IMAGE_DOS_HEADER *)sbi.BaseAddress)->e_lfanew > 0 &&
              *(const DWORD *)((const BYTE *)sbi.BaseAddress +
                               ((const IMAGE_DOS_HEADER *)sbi.BaseAddress)->e_lfanew) ==
                  IMAGE_NT_SIGNATURE,
          "B2: the reported base holds the PE image (MZ/PE at %p)",
          sbi.BaseAddress);

done:
    if (view)
        p_unmap(GetCurrentProcess(), view);
    if (section)
        CloseHandle(section);
    if (reserved)
        VirtualFree(reserved, 0, MEM_RELEASE);
    CloseHandle(file);
}


/*
 * Everything the real loader had to do for `mod`: exports found in the mapped
 * image, code execution (relocations + imports), TLS callback, TLS variable,
 * DllMain, and PEB membership.
 */
static void exercise_module(HMODULE mod, const wchar_t *base_name, const wchar_t *full_path,
                            const char *label)
{
    fn_add add = (fn_add)(void *)GetProcAddress(mod, "cag_native_add");
    fn_get tls_ran = (fn_get)(void *)GetProcAddress(mod, "cag_native_tls_ran");
    fn_get dllmain_ran = (fn_get)(void *)GetProcAddress(mod, "cag_native_dllmain_ran");
    fn_get tls_first = (fn_get)(void *)GetProcAddress(mod, "cag_native_tls_before_dllmain");
    fn_get tls_value = (fn_get)(void *)GetProcAddress(mod, "cag_native_tls_value");
    wchar_t module_path[MAX_PATH];

    check(add != NULL && tls_ran && dllmain_ran && tls_first && tls_value,
          "%s: GetProcAddress finds all five exports in the mapped image", label);
    if (add)
        check(add(2, 3) == 5, "%s: cag_native_add(2,3) == 5 (code runs, imports resolved)",
              label);
    if (tls_ran)
        check(tls_ran() == 1, "%s: TLS callback ran", label);
    if (dllmain_ran)
        check(dllmain_ran() == 1, "%s: DllMain ran", label);
    if (tls_first)
        check(tls_first() == 1, "%s: TLS callback ran before DllMain (loader order)", label);
    if (tls_value)
        check(tls_value() == 0x5A5A, "%s: TLS variable initialised by the loader (0x%x)",
              label, tls_value());

    /* The PEB check: no module-identity hooks are installed, so only the real
     * loader can have put this module in the loader list. */
    check(GetModuleHandleW(base_name) == mod,
          "%s: GetModuleHandleW(\"%ls\") == module %p (PEB list, native)", label, base_name,
          (void *)mod);
    check(GetModuleHandleW(full_path) == mod,
          "%s: GetModuleHandleW(full virtual path) == module", label);

    module_path[0] = L'\0';
    if (GetModuleFileNameW(mod, module_path,
                           (DWORD)(sizeof(module_path) / sizeof(module_path[0]))) > 0)
        check(_wcsicmp(module_path, full_path) == 0,
              "%s: GetModuleFileNameW reports the virtual path (%ls)", label, module_path);
    else
        check(FALSE, "%s: GetModuleFileNameW returned nothing (error %lu)", label,
              (unsigned long)GetLastError());
}

/*
 * A zlib stream built from stored (uncompressed) DEFLATE blocks.
 *
 * The stub tree deliberately carries no encoder: deflate.c is pack-time code.
 * test_section's C2 case only needs *a* valid zlib stream
 * so the section reader takes its inflate path, so the test frames the DLL
 * itself and uses the stub's own cag_adler32(). The framing -- 0x78 0x01, a
 * 5-byte header per stored block, big-endian Adler-32 -- is the same one a real
 * encoder emits; only the block type differs.
 */
static unsigned char *zlib_store_stream(const unsigned char *data, size_t size, size_t *out_size)
{
    size_t blocks = size / 65535u + 1u;
    size_t total = 2u + blocks * 5u + size + 4u;
    unsigned char *out = (unsigned char *)malloc(total);
    size_t at = 0;
    size_t off = 0;
    uint32_t adler;

    if (!out)
        return NULL;
    out[at++] = 0x78;
    out[at++] = 0x01;
    do {
        size_t n = size - off;
        BOOL final;

        if (n > 65535u)
            n = 65535u;
        final = (off + n == size);
        out[at++] = (unsigned char)(final ? 1 : 0);
        out[at++] = (unsigned char)(n & 0xFFu);
        out[at++] = (unsigned char)((n >> 8) & 0xFFu);
        out[at++] = (unsigned char)(~n & 0xFFu);
        out[at++] = (unsigned char)((~n >> 8) & 0xFFu);
        if (n)
            memcpy(out + at, data + off, n);
        at += n;
        off += n;
    } while (off < size);
    adler = cag_adler32(data, size);
    out[at++] = (unsigned char)((adler >> 24) & 0xFFu);
    out[at++] = (unsigned char)((adler >> 16) & 0xFFu);
    out[at++] = (unsigned char)((adler >> 8) & 0xFFu);
    out[at++] = (unsigned char)(adler & 0xFFu);
    *out_size = at;
    return out;
}

static void remove_staged_dir(const wchar_t *dir)
{
    wchar_t pattern[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;

    if (swprintf_s(pattern, MAX_PATH, L"%ls\\*", dir) <= 0)
        return;
    find = FindFirstFileW(pattern, &fd);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            wchar_t path[MAX_PATH];

            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                continue;
            if (swprintf_s(path, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName) > 0)
                DeleteFileW(path);
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }
    RemoveDirectoryW(dir);
}

int main(void)
{
    wchar_t bin_dir[MAX_PATH];
    wchar_t temp_root[MAX_PATH];
    wchar_t temp_dir[MAX_PATH];
    wchar_t src[MAX_PATH];
    wchar_t dst[MAX_PATH];
    unsigned char *bytes = NULL;
    size_t size = 0;
    unsigned char blob[5000];
    unsigned char *mapped = NULL;
    cag_vfs *vfs = NULL;
    HMODULE mod = NULL;
    HMODULE missing = NULL;
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE mapping = NULL;
    void *reserved = NULL;
    ULONG64 preferred = 0;
    ULONG image_size = 0;
    ULONG entry_rva = 0;
    LONG av_before;
    size_t i;
    BOOL ok = TRUE;

    printf("CAgent SEC_IMAGE section substitution test\n");
    fflush(stdout);
    SetUnhandledExceptionFilter(crash_filter);
    AddVectoredExceptionHandler(1, first_chance);

    /* 0. the virtual namespace must be empty before anything is installed. */
    check(GetFileAttributesW(V_DLL) == INVALID_FILE_ATTRIBUTES,
          "precondition: %ls does not exist", V_DLL);

    exe_dir(bin_dir, MAX_PATH);
    if (GetTempPathW((DWORD)(sizeof(temp_root) / sizeof(temp_root[0])), temp_root) == 0) {
        printf("FAIL: GetTempPathW\n");
        return 1;
    }
    if (swprintf_s(temp_dir, MAX_PATH, L"%scagent-sec-%lu-%llu", temp_root,
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64()) <= 0) {
        printf("FAIL: temp dir name\n");
        return 1;
    }
    if (!CreateDirectoryW(temp_dir, NULL)) {
        printf("FAIL: CreateDirectoryW(%ls) error %lu\n", temp_dir,
               (unsigned long)GetLastError());
        return 1;
    }
    info("temp dir: %ls", temp_dir);

    /* 1. stage, 2. read, 3. delete: the bytes are the only copy left. */
    if (!join_path(src, MAX_PATH, bin_dir, FIXTURE) ||
        !join_path(dst, MAX_PATH, temp_dir, FIXTURE)) {
        printf("FAIL: path construction\n");
        remove_staged_dir(temp_dir);
        return 1;
    }
    if (!copy_file(src, dst)) {
        printf("FAIL: copy %ls -> %ls\n", src, dst);
        remove_staged_dir(temp_dir);
        return 1;
    }
    bytes = read_whole_file(dst, &size);
    if (!bytes) {
        printf("FAIL: read %ls\n", dst);
        remove_staged_dir(temp_dir);
        return 1;
    }
    info("  staged %ls (%llu bytes)", FIXTURE, (unsigned long long)size);
    if (!DeleteFileW(dst)) {
        printf("FAIL: DeleteFileW(%ls) error %lu\n", dst, (unsigned long)GetLastError());
        remove_staged_dir(temp_dir);
        return 1;
    }
    if (!RemoveDirectoryW(temp_dir)) {
        printf("FAIL: RemoveDirectoryW(%ls) error %lu\n", temp_dir,
               (unsigned long)GetLastError());
        remove_staged_dir(temp_dir);
        return 1;
    }
    check(!dir_exists(temp_dir), "staged copy deleted before the DLL is loaded");
    check(GetFileAttributesW(dst) == INVALID_FILE_ATTRIBUTES,
          "no copy of %ls remains on disk", FIXTURE);

    /* The image's own preferred base, used to force the relocation path. */
    {
        test_pe pe;

        if (!test_pe_init(bytes, &pe)) {
            printf("FAIL: fixture %ls is not a parseable PE image\n", FIXTURE);
            free(bytes);
            return 1;
        }
        preferred = test_pe_image_base(&pe);
        image_size = test_pe_size_of_image(&pe);
        entry_rva = test_pe_entry_point(&pe);
        info("  fixture: PE%s image, preferred base 0x%llx, SizeOfImage 0x%lx",
             test_pe_magic(&pe) == IMAGE_NT_OPTIONAL_HDR32_MAGIC ? "32" : "32+",
             (unsigned long long)preferred, (unsigned long)image_size);
    }

    /* 4. the virtual world, built from those bytes only. */
    for (i = 0; i < sizeof(blob); i++)
        blob[i] = (unsigned char)((i * 37u + 11u) & 0xFFu);

    vfs = cag_vfs_create();
    check(vfs != NULL, "cag_vfs_create");
    if (!vfs) {
        free(bytes);
        return 1;
    }
    ok = cag_vfs_add_file(vfs, V_DLL, bytes, size, FILE_ATTRIBUTE_NORMAL) == CAG_OK &&
         cag_vfs_add_file(vfs, V_DLL_RELOC, bytes, size, FILE_ATTRIBUTE_NORMAL) == CAG_OK &&
         cag_vfs_add_file(vfs, V_DATA, blob, sizeof(blob), FILE_ATTRIBUTE_NORMAL) == CAG_OK;
    check(ok, "virtual file system populated (native DLL, reloc copy, data blob)");
    if (!ok) {
        free(bytes);
        cag_vfs_destroy(vfs);
        return 1;
    }

    /* 5. no LoadLibrary detour: virtual paths must reach the real loader. */
    check(SetEnvironmentVariableW(L"CAG_DISABLE_LOADLIB_HOOK", L"1") != 0,
          "CAG_DISABLE_LOADLIB_HOOK=1 set");
    check(cag_engine_install(vfs, NULL, NULL) == CAG_OK,
          "cag_engine_install (no DLL loader callback at all)");

    /* The path is visible through the hooks, but nothing like it is on disk. */
    check(GetFileAttributesW(V_DLL) != INVALID_FILE_ATTRIBUTES,
          "virtual path resolves through the file detours");
    check(!dir_exists(temp_dir), "temp directory is still gone while the engine is live");

    /* A missing virtual file must fail through the real loader path. */
    missing = LoadLibraryW(L"Z:\\not_present.dll");
    check(missing == NULL, "LoadLibraryW(missing virtual dll) fails (error %lu)",
          (unsigned long)GetLastError());
    if (missing)
        FreeLibrary(missing);

    /* 6. direct section API: SEC_IMAGE creation, image info, offset mapping,
     * and the table entry going away with the real handle. */
    info("--- C: direct NtCreateSection/NtQuerySection/NtMapViewOfSection probe ---");
    direct_section_probe(bytes, image_size, preferred);

    /* 6a0. the same section with the preferred base forced occupied. */
    info("--- B2: direct SEC_IMAGE section with a forced relocation ---");
    relocated_section_probe(image_size, preferred, entry_rva);

    /* 6a. the load itself, at the image's preferred base. */
    info("--- A: LoadLibraryW(%ls) with the LoadLibrary hook disabled ---", V_DLL);
    av_before = g_av;
    mod = LoadLibraryW(V_DLL);
    check(mod != NULL, "A: LoadLibraryW(%ls) returned a module (error %lu)", V_DLL,
          (unsigned long)GetLastError());
    if (mod) {
        report_image_layout(mod, "A");
        check((ULONG64)(ULONG_PTR)mod == preferred,
              "A: view landed at the preferred base 0x%llx", (unsigned long long)preferred);
        exercise_module(mod, V_DLL_NAME, V_DLL, "A");
        check(FreeLibrary(mod) != 0, "A: FreeLibrary");
        mod = NULL;
        check(GetModuleHandleW(V_DLL_NAME) == NULL,
              "A: module is gone from the PEB list after FreeLibrary");
    }
    check(g_av == av_before, "A: loader raised no access violation (count %ld)",
          (long)(g_av - av_before));

    /* 6a2. the same image, stored compressed: the section substitution read
     * path has to inflate the entry (once) before the loader maps it. */
    info("--- C2: LoadLibraryW(%ls), a zlib-compressed virtual file ---", V_DLL_PACK);
    {
        void *stream = NULL;
        size_t stream_size = 0;
        cag_result zrc;

        stream = zlib_store_stream(bytes, size, &stream_size);
        zrc = stream ? CAG_OK : CAG_ERR_OUT_OF_MEMORY;
        check(zrc == CAG_OK && stream != NULL, "C2: fixture framed as a zlib stream (%llu -> %llu bytes)",
              (unsigned long long)size, (unsigned long long)stream_size);
        if (zrc == CAG_OK && stream) {
            check(stream_size > size,
                  "C2: stored-block framing is larger than the DLL (inflate path, not a copy)");
            check(cag_vfs_add_file_sealed(vfs, V_DLL_PACK, stream, stream_size, size,
                                          FILE_ATTRIBUTE_NORMAL) == CAG_OK,
                  "C2: compressed DLL added to the virtual store");
            free(stream);
            stream = NULL;

            av_before = g_av;
            mod = LoadLibraryW(V_DLL_PACK);
            check(mod != NULL, "C2: LoadLibraryW(%ls) returned a module (error %lu)",
                  V_DLL_PACK, (unsigned long)GetLastError());
            if (mod) {
                report_image_layout(mod, "C2");
                check((ULONG64)(ULONG_PTR)mod == preferred,
                      "C2: view landed at the preferred base 0x%llx",
                      (unsigned long long)preferred);
                exercise_module(mod, V_DLL_PACK_NAME, V_DLL_PACK, "C2");
                check(FreeLibrary(mod) != 0, "C2: FreeLibrary");
                mod = NULL;
                check(GetModuleHandleW(V_DLL_PACK_NAME) == NULL,
                      "C2: module is gone from the PEB list after FreeLibrary");
            }
            check(g_av == av_before, "C2: loader raised no access violation (count %ld)",
                  (long)(g_av - av_before));
        }
        free(stream);
    }

    /* 6b. same image, preferred base taken: the view must move and the image
     * must still be a valid, relocated module. */
    info("--- B: preferred base reserved, forcing a relocated view ---");
    reserved = VirtualAlloc((PVOID)(ULONG_PTR)preferred, image_size, MEM_RESERVE, PAGE_NOACCESS);
    check(reserved == (PVOID)(ULONG_PTR)preferred,
          "B: reserved the preferred base 0x%llx (%lu bytes)", (unsigned long long)preferred,
          (unsigned long)image_size);
    av_before = g_av;
    mod = LoadLibraryW(V_DLL_RELOC);
    check(mod != NULL, "B: LoadLibraryW(%ls) returned a module (error %lu)", V_DLL_RELOC,
          (unsigned long)GetLastError());
    if (mod) {
        report_image_layout(mod, "B");
        check((ULONG64)(ULONG_PTR)mod != preferred,
              "B: view landed away from the preferred base (%p)", (void *)mod);
        exercise_module(mod, V_DLL_RELOC_NAME, V_DLL_RELOC, "B");
        check(FreeLibrary(mod) != 0, "B: FreeLibrary");
        mod = NULL;
        check(GetModuleHandleW(V_DLL_RELOC_NAME) == NULL,
              "B: module is gone from the PEB list after FreeLibrary");
    }
    check(g_av == av_before, "B: loader raised no access violation (count %ld)",
          (long)(g_av - av_before));
    if (reserved) {
        VirtualFree(reserved, 0, MEM_RELEASE);
        reserved = NULL;
    }

    /* 7. a non-image mapping still works (flat data section path). */
    info("--- CreateFileMappingW/MapViewOfFile on a virtual data file ---");
    file = CreateFileW(V_DATA, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    check(file != INVALID_HANDLE_VALUE, "CreateFileW(%ls) (error %lu)", V_DATA,
          (unsigned long)GetLastError());
    if (file != INVALID_HANDLE_VALUE) {
        mapping = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
        check(mapping != NULL, "CreateFileMappingW (error %lu)", (unsigned long)GetLastError());
        if (mapping) {
            mapped = (unsigned char *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
            check(mapped != NULL, "MapViewOfFile (error %lu)", (unsigned long)GetLastError());
            if (mapped)
                check(memcmp(mapped, blob, sizeof(blob)) == 0,
                      "mapped view holds the exact %llu virtual bytes",
                      (unsigned long long)sizeof(blob));
            if (mapped)
                UnmapViewOfFile(mapped);
            CloseHandle(mapping);
        }
        CloseHandle(file);
    }

    /* 8. tear down. */
    cag_engine_uninstall();
    check(!cag_close_hub_installed(), "shared NtClose detour removed");
    check(cag_engine_vfs() == NULL, "engine uninstalled");
    check(GetFileAttributesW(V_DLL) == INVALID_FILE_ATTRIBUTES,
          "virtual namespace gone after uninstall");
    SetEnvironmentVariableW(L"CAG_DISABLE_LOADLIB_HOOK", NULL);

    free(bytes);
    cag_vfs_destroy(vfs);

    if (g_failures == 0) {
        printf("\nALL PASS\n");
        return 0;
    }
    printf("\nFAILED: %d check(s)\n", g_failures);
    return 1;
}
