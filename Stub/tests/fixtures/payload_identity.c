/*
 * payload_identity.c -- a payload that validates its own identity.
 *
 * It is packed into a container and mapped by the stub. Everything a real
 * application (installer, launcher, DRM/anti-tamper, crash reporter, updater,
 * packer self-check) can learn about its own image is printed as one stable
 * KEY=VALUE line, so a test can compare what the process *says* it is with
 * what the pack actually contains:
 *
 *   ID_SCOPE            single | parent | child
 *   ID_PID              this process's PID
 *   ID_RUNTIME_BASE     &__ImageBase: where this code actually runs
 *   ID_IMAGE_SIZE       SizeOfImage from the PE header at runtime
 *   ID_IMAGE_ENTRY      runtime base + AddressOfEntryPoint
 *
 *   ID_MODULE_W         GetModuleFileNameW(NULL)
 *   ID_MODULE_A         GetModuleFileNameA(NULL)
 *   ID_GMH_NULL         GetModuleHandleW(NULL)
 *   ID_GMHE_ADDR        GetModuleHandleExW(FROM_ADDRESS, &main)
 *   ID_GMHE_ADDR_NAME   GetModuleFileNameW(that handle)
 *   ID_RTLPC_SELF       RtlPcToFileHeader(&main)
 *
 *   ID_PEB_BASE         PEB->ImageBaseAddress
 *   ID_PEB_IMAGE        PEB->ProcessParameters->ImagePathName
 *   ID_PEB_CMDLINE      PEB->ProcessParameters->CommandLine
 *
 *   ID_LDR_MAIN_BASE    InLoadOrderModuleList[0].DllBase
 *   ID_LDR_MAIN_SIZE    InLoadOrderModuleList[0].SizeOfImage
 *   ID_LDR_MAIN_ENTRY   InLoadOrderModuleList[0].EntryPoint
 *   ID_LDR_MAIN_FULL    InLoadOrderModuleList[0].FullDllName
 *   ID_LDR_MAIN_NAME    InLoadOrderModuleList[0].BaseDllName
 *   ID_LDR_COUNT        entries in InLoadOrderModuleList
 *   ID_LDR_SELF_INDEX   index whose DllBase == ID_RUNTIME_BASE (-1 if absent)
 *   ID_LDR_SELF_COUNT   number of entries whose DllBase == ID_RUNTIME_BASE
 *   ID_LDR_STUB_COUNT   number of entries named cagent.exe
 *   ID_LDR_PACK_COUNT   number of entries that name a file which is neither
 *                       the payload nor a module of the system directory: a
 *                       pack/stub path that leaked into the module list
 *   ID_LDR_ENTRY<i>    <base>|<size>|<full name>   (first six)
 *   ID_LDR_FULLNAME_NULL  LdrGetDllFullName(NULL) status|name
 *   ID_LDR_FULLNAME_SELF  LdrGetDllFullName(ID_RUNTIME_BASE) status|name
 *
 *   ID_QFPO             QueryFullProcessImageNameW: error|path
 *   ID_NT_IMAGE         NtQueryInformationProcess(ProcessImageFileName): st|path
 *   ID_PSAPI_IMAGE      GetProcessImageFileNameW (psapi): error|path
 *   ID_SYS_IMAGE        the kernel's EPROCESS image name for this PID, read
 *                       through NtQuerySystemInformation. The one route a
 *                       packer cannot rewrite; it still names the pack.
 *   ID_VM_MMF_STATUS    NtQueryVirtualMemory(MemoryMappedFilenameInformation)
 *   ID_VM_MMF           the raw mapped-file name it returned
 *   ID_VM_MMF_DOS       GetMappedFileNameW on the image base
 *   ID_VM_TYPE          MemoryBasicInformation.Type at the image base
 *   ID_VM_ALLOC         MemoryBasicInformation.AllocationBase
 *   ID_VM_SIZE          MemoryBasicInformation.RegionSize
 *
 *   ID_ENUM_COUNT       EnumProcessModules count
 *   ID_ENUM_MAIN_BASE   module[0] base
 *   ID_ENUM_MAIN_NAME   GetModuleFileNameExW(module[0])
 *   ID_ENUM_SELF_INDEX  index whose base == ID_RUNTIME_BASE (-1 if absent)
 *   ID_ENUM_SELF_COUNT  number of modules whose base == ID_RUNTIME_BASE
 *   ID_ENUM_STUB_COUNT  number of modules named cagent.exe
 *   ID_ENUM_PACK_COUNT  number of modules that name the kernel image
 *   ID_ENUM_ENTRY<i>    <base>|<name>
 *   ID_K32_ENUM_COUNT / ID_K32_ENUM_MAIN_NAME   same through K32EnumProcessModules
 *   ID_TH_COUNT / ID_TH_MAIN_BASE / ID_TH_MAIN_NAME / ID_TH_SELF_COUNT /
 *   ID_TH_PACK_COUNT
 *                       Toolhelp32 module snapshot
 *
 *   ID_FILE_ATTRS       GetFileAttributesW: error|attrs
 *   ID_FILE_ATTRS_EX    GetFileAttributesExW: attributes|size
 *   ID_FILE_SIZE        GetFileSizeEx through CreateFileW
 *   ID_FILE_OPEN_ERR    CreateFileW(own module path) error, 0 when it opened
 *   ID_SELF_SIZE        bytes read from the module path
 *   ID_SELF_SHA256      SHA-256 of those bytes
 *   ID_SELF_HEAD        first 32 bytes, hex
 *   ID_SELF_TAIL        last 32 bytes, hex
 *   ID_SELF_MZ          1 when the bytes begin with 'MZ'
 *   ID_SELF_PE          1 when the bytes carry a PE signature at e_lfanew
 *   ID_SELF_READ_PE_SIZE  SizeOfImage from the PE header in the read bytes
 *
 *   ID_VERSION_SIZE     GetFileVersionInfoSizeW(module path)
 *   ID_VERSION_FIXED    FileVersion as a.b.c.d from the resource
 *   ID_VERSION_PRODUCT  ProductName from the resource
 *
 *   ID_SECTION_IMG      CreateFileMapping(SEC_IMAGE) on the module path:
 *                       error|MZ|SizeOfImage (what a self-mapping packer sees)
 *   ID_SECTION_DATA     CreateFileMapping(PAGE_READONLY): error|MZ (what a
 *                       signature/hash check that maps the file sees)
 *
 *   ID_SELFCHECK        ok, or "fail:K1,K2,..." for every identity invariant
 *                       this probe can check against itself
 *   ID_CHILD_PID / ID_CHILD_EXIT   --spawn mode only
 *   ID_DONE
 *
 * Modes:
 *   (no argument)     report only
 *   --report <path>   also write the same lines to <path>
 *   --spawn           report as "parent", then run this same module as a child
 *                     with --child, inheriting stdio, and report its exit code
 *   --child           report as "child"
 *
 * It exits 0 so the packer's exit-code propagation does not interfere with the
 * identity assertions.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

#define ID_PATH_CHARS 1024
#define ID_MAX_MODULES 24

/*
 * winternl.h's public PEB_LDR_DATA and LDR_DATA_TABLE_ENTRY stop after the
 * fields the SDK authors chose to publish (no load-order list head, no
 * SizeOfImage). The loader's real prefix is stable and identical on x86/x64,
 * and ldrmod.c uses the same one to rewrite the entry, so the probe reads it
 * directly: a check that only looked at the published subset could not see the
 * module list at all.
 */
typedef struct id_ldr_data {
    ULONG      Length;
    BOOLEAN    Initialized;
    PVOID      SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
} id_ldr_data;

typedef struct id_ldr_entry {
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} id_ldr_entry;

typedef struct id_peb {
    BYTE  InheritedAddressSpace;
    BYTE  ReadImageFileExecOptions;
    BYTE  BeingDebugged;
    BYTE  BitField;
    ULONG_PTR Mutant;
    PVOID ImageBaseAddress;
    id_ldr_data *Ldr;
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
} id_peb;

typedef char id_peb_assert_ib[
#if defined(_WIN64)
    offsetof(id_peb, ImageBaseAddress) == 0x10 ? 1 : -1
#else
    offsetof(id_peb, ImageBaseAddress) == 0x08 ? 1 : -1
#endif
];

typedef NTSTATUS (NTAPI *id_nt_query_vm)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef PVOID (NTAPI *id_rtl_pc_to_file)(PVOID, PVOID *);
typedef NTSTATUS (NTAPI *id_ldr_get_full_name)(HMODULE, PUNICODE_STRING);

extern IMAGE_DOS_HEADER __ImageBase;
extern int main(int, char **);

static FILE *g_report;
static wchar_t g_self_path[ID_PATH_CHARS];
static wchar_t g_qfpo_path[ID_PATH_CHARS];
static wchar_t g_nt_image_path[ID_PATH_CHARS];
static wchar_t g_psapi_image_path[ID_PATH_CHARS];
static wchar_t g_system_dir[ID_PATH_CHARS];
static char g_self_narrow[ID_PATH_CHARS];
static char g_failures[512];
static int  g_failure_count;

/* ------------------------------------------------------------- reporting */

static void emit(const char *fmt, ...)
{
    char line[4096];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= sizeof(line))
        n = (int)sizeof(line) - 1;
    fwrite(line, 1, (size_t)n, stdout);
    fputc('\n', stdout);
    fflush(stdout);
    if (g_report) {
        fwrite(line, 1, (size_t)n, g_report);
        fputc('\n', g_report);
        fflush(g_report);
    }
}

static void note_failure(const char *key)
{
    size_t used = strlen(g_failures);

    g_failure_count++;
    if (used + strlen(key) + 2 < sizeof(g_failures)) {
        if (used)
            g_failures[used++] = ',';
        strcpy(g_failures + used, key);
    }
}

static void invariant(const char *key, int ok)
{
    if (!ok)
        note_failure(key);
}

static const char *verdict(void)
{
    static char text[sizeof(g_failures) + 16];

    if (g_failure_count == 0)
        return "ok";
    sprintf_s(text, sizeof(text), "fail:%s", g_failures);
    return text;
}

/* --------------------------------------------------------------- helpers */

static const wchar_t *path_leaf(const wchar_t *path)
{
    const wchar_t *leaf = path;

    for (; *path; path++) {
        if (*path == L'\\' || *path == L'/')
            leaf = path + 1;
    }
    return leaf;
}

static int ends_with_ci(const wchar_t *text, const wchar_t *tail)
{
    size_t n, m;

    if (!text || !tail)
        return 0;
    n = wcslen(text);
    m = wcslen(tail);
    if (m > n)
        return 0;
    return _wcsicmp(text + n - m, tail) == 0;
}

static int path_is_self(const wchar_t *path)
{
    return path && g_self_path[0] && _wcsicmp(path, g_self_path) == 0;
}

static void hex_bytes(const BYTE *data, size_t count, char *out, size_t cch)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    if (cch == 0)
        return;
    if (count * 2 + 1 > cch)
        count = (cch - 1) / 2;
    for (i = 0; i < count; i++) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 0x0F];
    }
    out[count * 2] = '\0';
}

static BOOL sha256_file(const wchar_t *path, BYTE *digest, ULONGLONG *size_out,
                        BYTE *head, size_t head_cap, BYTE *tail, size_t tail_cap,
                        unsigned long *open_error)
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    HANDLE file;
    BYTE chunk[65536];
    DWORD got = 0;
    ULONGLONG total = 0;
    size_t head_used = 0;
    BYTE rolling[65536];
    size_t rolling_used = 0;
    BOOL ok = FALSE;

    if (open_error)
        *open_error = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        if (open_error)
            *open_error = GetLastError();
        return FALSE;
    }
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0)
        goto done;
    if (BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0) < 0)
        goto done;

    for (;;) {
        if (!ReadFile(file, chunk, sizeof(chunk), &got, NULL))
            goto done;
        if (got == 0)
            break;
        if (BCryptHashData(hash, chunk, got, 0) < 0)
            goto done;
        total += got;
        if (head && head_used < head_cap) {
            size_t take = head_cap - head_used;

            if (take > got)
                take = got;
            memcpy(head + head_used, chunk, take);
            head_used += take;
        }
        if (tail && tail_cap) {
            /* Keep the last tail_cap bytes seen. */
            if ((size_t)got >= tail_cap) {
                memcpy(rolling, chunk + got - tail_cap, tail_cap);
                rolling_used = tail_cap;
            } else {
                size_t keep = tail_cap - got;

                if (rolling_used < keep)
                    keep = rolling_used;
                if (keep)
                    memmove(rolling, rolling + rolling_used - keep, keep);
                memcpy(rolling + keep, chunk, got);
                rolling_used = keep + got;
            }
        }
    }
    if (BCryptFinishHash(hash, digest, 32, 0) < 0)
        goto done;
    if (tail && rolling_used)
        memcpy(tail, rolling, rolling_used < tail_cap ? rolling_used : tail_cap);
    if (size_out)
        *size_out = total;
    ok = TRUE;

done:
    if (hash)
        BCryptDestroyHash(hash);
    if (alg)
        BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(file);
    return ok;
}

/*
 * A packer or anti-tamper check can map its own file instead of reading it:
 * CreateFileMapping(SEC_IMAGE) is what the loader itself does, and a plain
 * data section is what a signature/hash check uses. Both must see the
 * container payload; this reports what the section layer actually serves.
 */
static void report_sections(const wchar_t *path)
{
    HANDLE file;
    HANDLE mapping;
    const BYTE *view;
    DWORD err;

    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        emit("ID_SECTION_IMG=<open:%lu>", (unsigned long)GetLastError());
        emit("ID_SECTION_DATA=<open:%lu>", (unsigned long)GetLastError());
        return;
    }

    mapping = CreateFileMappingW(file, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    if (!mapping) {
        emit("ID_SECTION_IMG=<error:%lu>", (unsigned long)GetLastError());
    } else {
        view = (const BYTE *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        if (!view) {
            emit("ID_SECTION_IMG=<map:%lu>", (unsigned long)GetLastError());
        } else {
            const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)view;
            const IMAGE_NT_HEADERS *nt = NULL;

            if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0)
                nt = (const IMAGE_NT_HEADERS *)(view + dos->e_lfanew);
            emit("ID_SECTION_IMG=0|%d|%lu", dos->e_magic == IMAGE_DOS_SIGNATURE ? 1 : 0,
                 (unsigned long)((nt && nt->Signature == IMAGE_NT_SIGNATURE)
                                     ? nt->OptionalHeader.SizeOfImage
                                     : 0));
            UnmapViewOfFile(view);
        }
        CloseHandle(mapping);
    }

    mapping = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    err = GetLastError();
    if (!mapping) {
        emit("ID_SECTION_DATA=<error:%lu>", (unsigned long)err);
    } else {
        view = (const BYTE *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        if (!view) {
            emit("ID_SECTION_DATA=<map:%lu>", (unsigned long)GetLastError());
        } else {
            emit("ID_SECTION_DATA=0|%d", view[0] == 'M' && view[1] == 'Z');
            UnmapViewOfFile((LPVOID)view);
        }
        CloseHandle(mapping);
    }
    CloseHandle(file);
}

/* Reads the version block through the same module path the payload sees. */
static void report_version(const wchar_t *path)
{
    DWORD dummy = 0;
    DWORD size = GetFileVersionInfoSizeW(path, &dummy);
    BYTE *block;
    VS_FIXEDFILEINFO *fixed = NULL;
    UINT fixed_len = 0;
    char product[256];

    product[0] = '\0';
    emit("ID_VERSION_SIZE=%lu", (unsigned long)size);
    if (size == 0) {
        emit("ID_VERSION_FIXED=<none>");
        emit("ID_VERSION_PRODUCT=<none>");
        return;
    }
    block = (BYTE *)malloc(size);
    if (!block) {
        emit("ID_VERSION_FIXED=<oom>");
        emit("ID_VERSION_PRODUCT=<oom>");
        return;
    }
    if (!GetFileVersionInfoW(path, 0, size, block) ||
        !VerQueryValueW(block, L"\\", (LPVOID *)&fixed, &fixed_len) ||
        !fixed || fixed_len < sizeof(VS_FIXEDFILEINFO)) {
        emit("ID_VERSION_FIXED=<query-failed>");
    } else {
        emit("ID_VERSION_FIXED=%u.%u.%u.%u",
             (unsigned)(fixed->dwFileVersionMS >> 16),
             (unsigned)(fixed->dwFileVersionMS & 0xFFFF),
             (unsigned)(fixed->dwFileVersionLS >> 16),
             (unsigned)(fixed->dwFileVersionLS & 0xFFFF));
    }
    {
        wchar_t *value = NULL;
        UINT value_len = 0;

        if (VerQueryValueW(block, L"\\StringFileInfo\\040904B0\\ProductName",
                           (LPVOID *)&value, &value_len) &&
            value && value_len) {
            WideCharToMultiByte(CP_ACP, 0, value, -1, product, sizeof(product), NULL, NULL);
            emit("ID_VERSION_PRODUCT=%s", product);
        } else {
            emit("ID_VERSION_PRODUCT=<none>");
        }
    }
    free(block);
}

/* ------------------------------------------------------------ PEB / Ldr */

static id_peb *current_peb(void)
{
    return (id_peb *)NtCurrentTeb()->ProcessEnvironmentBlock;
}

static BOOL query_image_name(wchar_t *out, size_t cch)
{
    DWORD len = (DWORD)cch;

    out[0] = L'\0';
    if (cch == 0)
        return FALSE;
    return QueryFullProcessImageNameW(GetCurrentProcess(), 0, out, &len) != 0;
}

/* Is `path` inside the system directory (where every real module lives)? */
static int path_is_under_system(const wchar_t *path)
{
    size_t n;

    if (!path || !g_system_dir[0])
        return 0;
    n = wcslen(g_system_dir);
    if (_wcsnicmp(path, g_system_dir, n) != 0)
        return 0;
    return path[n] == L'\\' || path[n] == L'/';
}

/*
 * A module entry that names a file outside the payload and outside the system
 * directory is a leak: the pack's own image path, a stub path, or any other
 * file the process should not have been loaded from. The identity fix makes
 * every user-mode route report the virtual path, so "same as the kernel image"
 * can no longer identify the pack; the file system can.
 */
static int names_foreign_image(const wchar_t *name)
{
    if (!name || !name[0])
        return 0;
    if (path_is_self(name))
        return 0;
    return !path_is_under_system(name);
}

/*
 * The kernel's own image name for this process, from EPROCESS through
 * NtQuerySystemInformation(SystemProcessInformation). It is a leaf name and it
 * is the packed exe: the identity rewrite lives in the loader structures and
 * the ntdll query paths, not in the kernel's process object. Reported as the
 * documented exception so a test can assert it names the pack and nothing else
 * does.
 */
typedef struct id_spi_entry {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
} id_spi_entry;

static void report_system_image(void)
{
    typedef NTSTATUS (NTAPI *id_nt_query_sys)(ULONG, PVOID, ULONG, PULONG);
    id_nt_query_sys query = (id_nt_query_sys)(void *)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    DWORD pid = GetCurrentProcessId();
    ULONG size = 256 * 1024;
    ULONG needed = 0;
    wchar_t found[ID_PATH_CHARS];
    int attempt;
    int have = 0;

    found[0] = L'\0';
    if (!query) {
        emit("ID_SYS_IMAGE=<unavailable>");
        return;
    }

    for (attempt = 0; attempt < 4 && !have; attempt++) {
        BYTE *buffer = (BYTE *)malloc(size);

        if (!buffer)
            break;
        memset(buffer, 0, size);
        needed = 0;
        if (query(5 /* SystemProcessInformation */, buffer, size, &needed) >= 0) {
            BYTE *at = buffer;

            for (;;) {
                id_spi_entry *e = (id_spi_entry *)at;
                ULONG next = e->NextEntryOffset;

                if ((DWORD)(ULONG_PTR)e->UniqueProcessId == pid &&
                    e->ImageName.Buffer && e->ImageName.Length) {
                    int chars = e->ImageName.Length / (int)sizeof(wchar_t);

                    if (chars > ID_PATH_CHARS - 1)
                        chars = ID_PATH_CHARS - 1;
                    memcpy(found, e->ImageName.Buffer, (size_t)chars * sizeof(wchar_t));
                    found[chars] = L'\0';
                    have = 1;
                    break;
                }
                if (next == 0 || next < sizeof(id_spi_entry))
                    break;
                at += next;
            }
        }
        free(buffer);
        if (!have && needed > size)
            size = needed + 65536;
        else if (!have)
            break;
    }

    if (have)
        emit("ID_SYS_IMAGE=%ls", found);
    else
        emit("ID_SYS_IMAGE=<unavailable>");
}

static void report_ldr(void)
{
    id_ldr_data *ldr = current_peb() ? current_peb()->Ldr : NULL;
    PLIST_ENTRY head;
    PLIST_ENTRY item;
    int index;
    int i;
    int self_count = 0;
    int stub_count = 0;
    int pack_count = 0;

    if (!ldr) {
        emit("ID_LDR_COUNT=0");
        return;
    }
    head = &ldr->InLoadOrderModuleList;
    index = 0;
    for (item = head->Flink; item && item != head; item = item->Flink)
        index++;
    emit("ID_LDR_COUNT=%d", index);

    for (item = head->Flink, i = 0; item && item != head && i < ID_MAX_MODULES;
         item = item->Flink, i++) {
        id_ldr_entry *e = CONTAINING_RECORD(item, id_ldr_entry,
                                                    InLoadOrderLinks);

        emit("ID_LDR_ENTRY%d=%p|%lu|%ls", i, e->DllBase,
             (unsigned long)e->SizeOfImage,
             e->FullDllName.Buffer ? e->FullDllName.Buffer : L"");
    }
    for (item = head->Flink; item && item != head; item = item->Flink) {
        id_ldr_entry *e = CONTAINING_RECORD(item, id_ldr_entry,
                                                    InLoadOrderLinks);
        const wchar_t *full = e->FullDllName.Buffer ? e->FullDllName.Buffer : L"";
        const wchar_t *name = e->BaseDllName.Buffer ? e->BaseDllName.Buffer : L"";

        if (e->DllBase == (PVOID)&__ImageBase)
            self_count++;
        if (ends_with_ci(full, L"cagent.exe") || ends_with_ci(name, L"cagent.exe"))
            stub_count++;
        if (names_foreign_image(full))
            pack_count++;
    }
    emit("ID_LDR_SELF_COUNT=%d", self_count);
    emit("ID_LDR_STUB_COUNT=%d", stub_count);
    emit("ID_LDR_PACK_COUNT=%d", pack_count);
}

/* ------------------------------------------------------------- the probe */

static void report_identity(const char *scope)
{
    id_peb *peb = current_peb();
    id_ldr_data *ldr = peb ? peb->Ldr : NULL;
    id_ldr_entry *main_entry = NULL;
    int ldr_count = 0;
    int self_index = -1;
    int i;
    HMODULE gmh_null;
    HMODULE gmhe_addr = NULL;
    wchar_t gmhe_name[ID_PATH_CHARS];
    char nt_image[2048];
    NTSTATUS nt_image_status = (NTSTATUS)0x80000000;
    id_nt_query_vm query_vm;
    id_rtl_pc_to_file rtl_pc;
    id_ldr_get_full_name ldr_full;
    BYTE mmf_buffer[2048];
    NTSTATUS mmf_status = (NTSTATUS)0x80000000;
    wchar_t *mmf_name = NULL;
    wchar_t mapped_dos[ID_PATH_CHARS];
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T mbi_returned = 0;
    DWORD attrs;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    unsigned long open_error = 0;
    ULONGLONG self_size = 0;
    BYTE digest[32];
    BYTE head[4096];
    BYTE tail[32];
    BOOL self_ok;
    HMODULE modules[ID_MAX_MODULES * 4];
    DWORD module_bytes = 0;
    HMODULE k32_modules[ID_MAX_MODULES * 4];
    DWORD k32_bytes = 0;
    typedef BOOL (WINAPI *id_k32_enum)(HANDLE, HMODULE *, DWORD, LPDWORD);
    id_k32_enum k32_enum = NULL;
    HANDLE th;
    MODULEENTRY32W th_entry;
    int th_count = 0;
    int th_self_count = 0;
    int th_pack_count = 0;
    wchar_t th_main_name[ID_PATH_CHARS];
    HMODULE th_main_base = NULL;
    int enum_count = 0;
    int enum_self_count = 0;
    int enum_stub_count = 0;
    int enum_pack_count = 0;
    int enum_self_index = -1;
    wchar_t enum_main_name[ID_PATH_CHARS];
    HMODULE enum_main_base = NULL;
    wchar_t k32_main_name[ID_PATH_CHARS];
    ULONGLONG header_size = 0;
    char hash_hex[80];
    char head_hex[80];
    char tail_hex[80];
    IMAGE_DOS_HEADER *dos = &__ImageBase;
    IMAGE_NT_HEADERS *nt = NULL;

    memset(gmhe_name, 0, sizeof(gmhe_name));
    memset(mapped_dos, 0, sizeof(mapped_dos));
    memset(nt_image, 0, sizeof(nt_image));
    memset(&mbi, 0, sizeof(mbi));
    memset(&fad, 0, sizeof(fad));
    memset(&th_entry, 0, sizeof(th_entry));
    memset(enum_main_name, 0, sizeof(enum_main_name));
    memset(k32_main_name, 0, sizeof(k32_main_name));
    memset(th_main_name, 0, sizeof(th_main_name));
    memset(digest, 0, sizeof(digest));
    memset(head, 0, sizeof(head));
    memset(tail, 0, sizeof(tail));

    if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0)
        nt = (IMAGE_NT_HEADERS *)((BYTE *)dos + dos->e_lfanew);

    emit("ID_SCOPE=%s", scope);
    emit("ID_PID=%lu", (unsigned long)GetCurrentProcessId());
    emit("ID_RUNTIME_BASE=%p", (void *)&__ImageBase);
    emit("ID_IMAGE_SIZE=%lu",
         nt ? (unsigned long)nt->OptionalHeader.SizeOfImage : 0UL);
    emit("ID_IMAGE_ENTRY=%p",
         nt ? (void *)((BYTE *)&__ImageBase + nt->OptionalHeader.AddressOfEntryPoint)
            : NULL);

    /* 1. The path routes. */
    memset(g_self_path, 0, sizeof(g_self_path));
    if (GetModuleFileNameW(NULL, g_self_path, ID_PATH_CHARS) == 0)
        wcscpy_s(g_self_path, ID_PATH_CHARS, L"<error>");
    emit("ID_MODULE_W=%ls", g_self_path);
    {
        char narrow[ID_PATH_CHARS];

        narrow[0] = '\0';
        if (GetModuleFileNameA(NULL, narrow, ID_PATH_CHARS))
            emit("ID_MODULE_A=%s", narrow);
        else
            emit("ID_MODULE_A=<error:%lu>", (unsigned long)GetLastError());
    }
    WideCharToMultiByte(CP_ACP, 0, g_self_path, -1, g_self_narrow,
                        (int)sizeof(g_self_narrow), NULL, NULL);

    gmh_null = GetModuleHandleW(NULL);
    emit("ID_GMH_NULL=%p", (void *)gmh_null);
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                           (LPCWSTR)(const void *)&main, &gmhe_addr)) {
        emit("ID_GMHE_ADDR=%p", (void *)gmhe_addr);
        if (GetModuleFileNameW(gmhe_addr, gmhe_name, ID_PATH_CHARS))
            emit("ID_GMHE_ADDR_NAME=%ls", gmhe_name);
        else
            emit("ID_GMHE_ADDR_NAME=<error:%lu>", (unsigned long)GetLastError());
    } else {
        emit("ID_GMHE_ADDR=<error:%lu>", (unsigned long)GetLastError());
        emit("ID_GMHE_ADDR_NAME=<error>");
    }

    rtl_pc = (id_rtl_pc_to_file)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                      "RtlPcToFileHeader");
    if (rtl_pc) {
        PVOID owner = rtl_pc((PVOID)(const void *)&main, NULL);

        emit("ID_RTLPC_SELF=%p", owner);
    } else {
        emit("ID_RTLPC_SELF=<unavailable>");
    }

    /* 2. The PEB. */
    emit("ID_PEB_BASE=%p", peb ? peb->ImageBaseAddress : NULL);
    emit("ID_PEB_IMAGE=%ls",
         (peb && peb->ProcessParameters && peb->ProcessParameters->ImagePathName.Buffer)
             ? peb->ProcessParameters->ImagePathName.Buffer
             : L"<none>");
    emit("ID_PEB_CMDLINE=%ls",
         (peb && peb->ProcessParameters && peb->ProcessParameters->CommandLine.Buffer)
             ? peb->ProcessParameters->CommandLine.Buffer
             : L"<none>");

    /* The kernel's idea of the image, read from EPROCESS: the one route user
     * mode cannot rewrite. Reported so the test can pin it as the documented
     * exception instead of pretending no disagreement exists. */
    report_system_image();

    /* 3. The loader list. */
    if (ldr) {
        PLIST_ENTRY head_list = &ldr->InLoadOrderModuleList;
        PLIST_ENTRY item;

        for (item = head_list->Flink; item && item != head_list; item = item->Flink)
            ldr_count++;
        main_entry = ldr_count ? CONTAINING_RECORD(head_list->Flink, id_ldr_entry,
                                                   InLoadOrderLinks)
                               : NULL;
        for (item = head_list->Flink, i = 0; item && item != head_list;
             item = item->Flink, i++) {
            id_ldr_entry *e = CONTAINING_RECORD(item, id_ldr_entry,
                                                        InLoadOrderLinks);

            if (e->DllBase == (PVOID)&__ImageBase && self_index < 0)
                self_index = i;
        }
    }
    if (main_entry) {
        emit("ID_LDR_MAIN_BASE=%p", main_entry->DllBase);
        emit("ID_LDR_MAIN_SIZE=%lu", (unsigned long)main_entry->SizeOfImage);
        emit("ID_LDR_MAIN_ENTRY=%p", main_entry->EntryPoint);
        emit("ID_LDR_MAIN_FULL=%ls",
             main_entry->FullDllName.Buffer ? main_entry->FullDllName.Buffer : L"");
        emit("ID_LDR_MAIN_NAME=%ls",
             main_entry->BaseDllName.Buffer ? main_entry->BaseDllName.Buffer : L"");
    } else {
        emit("ID_LDR_MAIN_BASE=<none>");
        emit("ID_LDR_MAIN_SIZE=0");
        emit("ID_LDR_MAIN_ENTRY=<none>");
        emit("ID_LDR_MAIN_FULL=<none>");
        emit("ID_LDR_MAIN_NAME=<none>");
    }
    emit("ID_LDR_SELF_INDEX=%d", self_index);
    report_ldr();

    ldr_full = (id_ldr_get_full_name)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                           "LdrGetDllFullName");
    if (ldr_full) {
        UNICODE_STRING name;
        wchar_t buffer[ID_PATH_CHARS];
        NTSTATUS status;

        memset(&name, 0, sizeof(name));
        name.Buffer = buffer;
        name.MaximumLength = sizeof(buffer);
        status = ldr_full(NULL, &name);
        buffer[(name.Length / sizeof(wchar_t)) < ID_PATH_CHARS
                   ? name.Length / sizeof(wchar_t) : ID_PATH_CHARS - 1] = L'\0';
        emit("ID_LDR_FULLNAME_NULL=0x%08lX|%ls", (unsigned long)status, buffer);

        memset(&name, 0, sizeof(name));
        name.Buffer = buffer;
        name.MaximumLength = sizeof(buffer);
        buffer[0] = L'\0';
        status = ldr_full((HMODULE)(void *)&__ImageBase, &name);
        buffer[(name.Length / sizeof(wchar_t)) < ID_PATH_CHARS
                   ? name.Length / sizeof(wchar_t) : ID_PATH_CHARS - 1] = L'\0';
        emit("ID_LDR_FULLNAME_SELF=0x%08lX|%ls", (unsigned long)status, buffer);
    } else {
        emit("ID_LDR_FULLNAME_NULL=<unavailable>");
        emit("ID_LDR_FULLNAME_SELF=<unavailable>");
    }

    /* 4. The kernel / process-level routes. */
    if (query_image_name(g_qfpo_path, ID_PATH_CHARS))
        emit("ID_QFPO=0|%ls", g_qfpo_path);
    else
        emit("ID_QFPO=%lu|<error>", (unsigned long)GetLastError());

    {
        unsigned char buffer[2048];
        UNICODE_STRING *name = (UNICODE_STRING *)buffer;
        ULONG needed = 0;

        memset(buffer, 0, sizeof(buffer));
        g_nt_image_path[0] = L'\0';
        nt_image_status = NtQueryInformationProcess(GetCurrentProcess(), 27, buffer,
                                                    sizeof(buffer), &needed);
        if (nt_image_status >= 0 && name->Buffer && name->Length) {
            int chars = name->Length / (int)sizeof(wchar_t);
            int wide_chars;

            if (chars > (int)sizeof(nt_image) - 1)
                chars = (int)sizeof(nt_image) - 1;
            WideCharToMultiByte(CP_ACP, 0, name->Buffer, chars, nt_image, sizeof(nt_image),
                                NULL, NULL);
            nt_image[chars] = '\0';
            wide_chars = chars < ID_PATH_CHARS ? chars : ID_PATH_CHARS - 1;
            memcpy(g_nt_image_path, name->Buffer, (size_t)wide_chars * sizeof(wchar_t));
            g_nt_image_path[wide_chars] = L'\0';
            emit("ID_NT_IMAGE=0x%08lX|%s", (unsigned long)nt_image_status, nt_image);
        } else {
            emit("ID_NT_IMAGE=0x%08lX|<none>", (unsigned long)nt_image_status);
        }
    }

    query_vm = (id_nt_query_vm)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                      "NtQueryVirtualMemory");
    {
        wchar_t psapi_path[ID_PATH_CHARS];

        psapi_path[0] = L'\0';
        g_psapi_image_path[0] = L'\0';
        if (GetProcessImageFileNameW(GetCurrentProcess(), psapi_path, ID_PATH_CHARS) > 0) {
            wcsncpy_s(g_psapi_image_path, ID_PATH_CHARS, psapi_path, _TRUNCATE);
            emit("ID_PSAPI_IMAGE=0|%ls", psapi_path);
        } else {
            emit("ID_PSAPI_IMAGE=%lu|<error>", (unsigned long)GetLastError());
        }
    }
    mmf_name = NULL;
    if (query_vm) {
        UNICODE_STRING *name = (UNICODE_STRING *)mmf_buffer;
        SIZE_T returned = 0;

        memset(mmf_buffer, 0, sizeof(mmf_buffer));
        mmf_status = query_vm(GetCurrentProcess(), (PVOID)&__ImageBase, 2 /*MemoryMappedFilenameInformation*/,
                              mmf_buffer, sizeof(mmf_buffer), &returned);
        if (mmf_status >= 0 && name->Buffer && name->Length) {
            mmf_name = name->Buffer;
            /* The buffer the kernel fills is inside mmf_buffer for our own
             * hook; make sure the string is bounded before printing it. */
            {
                static wchar_t safe[ID_PATH_CHARS];
                int chars = name->Length / (int)sizeof(wchar_t);

                if (chars < 0)
                    chars = 0;
                if (chars > ID_PATH_CHARS - 1)
                    chars = ID_PATH_CHARS - 1;
                memcpy(safe, name->Buffer, (size_t)chars * sizeof(wchar_t));
                safe[chars] = L'\0';
                mmf_name = safe;
            }
        }
        emit("ID_VM_MMF_STATUS=0x%08lX", (unsigned long)mmf_status);
        emit("ID_VM_MMF=%ls", mmf_name ? mmf_name : L"<none>");
    } else {
        emit("ID_VM_MMF_STATUS=<unavailable>");
        emit("ID_VM_MMF=<unavailable>");
    }
    if (K32GetMappedFileNameW(GetCurrentProcess(), (LPVOID)&__ImageBase, mapped_dos,
                              ID_PATH_CHARS) > 0)
        emit("ID_VM_MMF_DOS=%ls", mapped_dos);
    else
        emit("ID_VM_MMF_DOS=<error:%lu>", (unsigned long)GetLastError());

    if (query_vm &&
        query_vm(GetCurrentProcess(), (PVOID)&__ImageBase, 0 /*MemoryBasicInformation*/,
                 &mbi, sizeof(mbi), &mbi_returned) >= 0) {
        emit("ID_VM_TYPE=%lu", (unsigned long)mbi.Type);
        emit("ID_VM_ALLOC=%p", mbi.AllocationBase);
        emit("ID_VM_SIZE=%llu", (unsigned long long)mbi.RegionSize);
    } else {
        emit("ID_VM_TYPE=<error>");
        emit("ID_VM_ALLOC=<error>");
        emit("ID_VM_SIZE=0");
    }

    /* 5. File attributes and the byte-exact self-read. */
    attrs = GetFileAttributesW(g_self_path);
    if (attrs == INVALID_FILE_ATTRIBUTES)
        emit("ID_FILE_ATTRS=%lu|<error>", (unsigned long)GetLastError());
    else
        emit("ID_FILE_ATTRS=0|0x%08lX", (unsigned long)attrs);
    if (GetFileAttributesExW(g_self_path, GetFileExInfoStandard, &fad))
        emit("ID_FILE_ATTRS_EX=0x%08lX|%llu", (unsigned long)fad.dwFileAttributes,
             (unsigned long long)(((ULONGLONG)fad.nFileSizeHigh << 32) |
                                  fad.nFileSizeLow));
    else
        emit("ID_FILE_ATTRS_EX=<error:%lu>", (unsigned long)GetLastError());

    self_ok = sha256_file(g_self_path, digest, &self_size, head, sizeof(head),
                          tail, sizeof(tail), &open_error);
    emit("ID_FILE_OPEN_ERR=%lu", open_error);
    emit("ID_SELF_SIZE=%llu", (unsigned long long)self_size);
    if (self_ok) {
        hex_bytes(digest, 32, hash_hex, sizeof(hash_hex));
        hex_bytes(head, 32, head_hex, sizeof(head_hex));
        hex_bytes(tail, 32, tail_hex, sizeof(tail_hex));
        emit("ID_SELF_SHA256=%s", hash_hex);
        emit("ID_SELF_HEAD=%s", head_hex);
        emit("ID_SELF_TAIL=%s", tail_hex);
        emit("ID_SELF_MZ=%d", head[0] == 'M' && head[1] == 'Z');
        {
            unsigned long pe_off = (unsigned long)head[0x3C] |
                                   ((unsigned long)head[0x3D] << 8) |
                                   ((unsigned long)head[0x3E] << 16) |
                                   ((unsigned long)head[0x3F] << 24);

            emit("ID_SELF_PE=%d", pe_off > 0 && pe_off + 4 <= sizeof(head) &&
                                  head[pe_off] == 'P' && head[pe_off + 1] == 'E' &&
                                  head[pe_off + 2] == 0 && head[pe_off + 3] == 0);
        }
        {
            /* SizeOfImage from the *read* bytes, not from the mapped image:
             * that is what an anti-tamper check compares. */
            unsigned long pe_off = (unsigned long)head[0x3C] |
                                   ((unsigned long)head[0x3D] << 8) |
                                   ((unsigned long)head[0x3E] << 16) |
                                   ((unsigned long)head[0x3F] << 24);
            ULONGLONG image_size = 0;
            HANDLE file = CreateFileW(g_self_path, GENERIC_READ,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

            if (file != INVALID_HANDLE_VALUE) {
                BYTE header[4096];
                DWORD got = 0;

                if (ReadFile(file, header, sizeof(header), &got, NULL) && got >= 0x40) {
                    unsigned long off = (unsigned long)header[0x3C] |
                                        ((unsigned long)header[0x3D] << 8) |
                                        ((unsigned long)header[0x3E] << 16) |
                                        ((unsigned long)header[0x3F] << 24);

                    if (off + 0x60 <= got) {
                        image_size = *(unsigned long *)(header + off + 0x50);
                    }
                }
                CloseHandle(file);
            }
            (void)pe_off;
            emit("ID_SELF_READ_PE_SIZE=%llu", image_size);
        }
    } else {
        emit("ID_SELF_SHA256=<error>");
        emit("ID_SELF_HEAD=<error>");
        emit("ID_SELF_TAIL=<error>");
        emit("ID_SELF_MZ=0");
        emit("ID_SELF_PE=0");
        emit("ID_SELF_READ_PE_SIZE=0");
    }

    report_version(g_self_path);
    report_sections(g_self_path);

    /* 6. EnumProcessModules + K32EnumProcessModules + Toolhelp32. */
    if (EnumProcessModules(GetCurrentProcess(), modules, sizeof(modules), &module_bytes)) {
        enum_count = (int)(module_bytes / sizeof(HMODULE));
        for (i = 0; i < enum_count && i < ID_MAX_MODULES; i++) {
            wchar_t name[ID_PATH_CHARS];

            name[0] = L'\0';
            GetModuleFileNameExW(GetCurrentProcess(), modules[i], name, ID_PATH_CHARS);
            emit("ID_ENUM_ENTRY%d=%p|%ls", i, (void *)modules[i], name);
            if (modules[i] == (HMODULE)(void *)&__ImageBase) {
                enum_self_count++;
                if (enum_self_index < 0)
                    enum_self_index = i;
            }
            if (ends_with_ci(name, L"cagent.exe"))
                enum_stub_count++;
            if (names_foreign_image(name))
                enum_pack_count++;
            if (i == 0) {
                enum_main_base = modules[0];
                wcsncpy_s(enum_main_name, ID_PATH_CHARS, name, _TRUNCATE);
            }
        }
        emit("ID_ENUM_COUNT=%d", enum_count);
        emit("ID_ENUM_MAIN_BASE=%p", (void *)enum_main_base);
        emit("ID_ENUM_MAIN_NAME=%ls", enum_main_name);
        emit("ID_ENUM_SELF_INDEX=%d", enum_self_index);
        emit("ID_ENUM_SELF_COUNT=%d", enum_self_count);
        emit("ID_ENUM_STUB_COUNT=%d", enum_stub_count);
        emit("ID_ENUM_PACK_COUNT=%d", enum_pack_count);
    } else {
        emit("ID_ENUM_COUNT=<error:%lu>", (unsigned long)GetLastError());
        emit("ID_ENUM_MAIN_BASE=<error>");
        emit("ID_ENUM_MAIN_NAME=<error>");
        emit("ID_ENUM_SELF_INDEX=-1");
        emit("ID_ENUM_SELF_COUNT=0");
        emit("ID_ENUM_STUB_COUNT=0");
        emit("ID_ENUM_PACK_COUNT=0");
    }

    k32_enum = (id_k32_enum)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                                   "K32EnumProcessModules");
    if (k32_enum &&
        k32_enum(GetCurrentProcess(), k32_modules, sizeof(k32_modules), &k32_bytes)) {
        emit("ID_K32_ENUM_COUNT=%lu", (unsigned long)(k32_bytes / sizeof(HMODULE)));
        k32_main_name[0] = L'\0';
        if (k32_bytes >= sizeof(HMODULE))
            K32GetModuleFileNameExW(GetCurrentProcess(), k32_modules[0], k32_main_name,
                                    ID_PATH_CHARS);
        emit("ID_K32_ENUM_MAIN_NAME=%ls", k32_main_name);
    } else {
        emit("ID_K32_ENUM_COUNT=0");
        emit("ID_K32_ENUM_MAIN_NAME=<unavailable>");
    }

    th = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                  GetCurrentProcessId());
    if (th != INVALID_HANDLE_VALUE) {
        th_entry.dwSize = sizeof(th_entry);
        if (Module32FirstW(th, &th_entry)) {
            do {
                if (th_count == 0) {
                    th_main_base = (HMODULE)th_entry.modBaseAddr;
                    wcsncpy_s(th_main_name, ID_PATH_CHARS, th_entry.szModule, _TRUNCATE);
                }
                if ((HMODULE)th_entry.modBaseAddr == (HMODULE)(void *)&__ImageBase)
                    th_self_count++;
                if (names_foreign_image(th_entry.szExePath))
                    th_pack_count++;
                th_count++;
            } while (Module32NextW(th, &th_entry));
        }
        CloseHandle(th);
        emit("ID_TH_COUNT=%d", th_count);
        emit("ID_TH_MAIN_BASE=%p", (void *)th_main_base);
        emit("ID_TH_MAIN_NAME=%ls", th_main_name);
        emit("ID_TH_SELF_COUNT=%d", th_self_count);
        emit("ID_TH_PACK_COUNT=%d", th_pack_count);
    } else {
        emit("ID_TH_COUNT=<error:%lu>", (unsigned long)GetLastError());
        emit("ID_TH_MAIN_BASE=<error>");
        emit("ID_TH_MAIN_NAME=<error>");
        emit("ID_TH_SELF_COUNT=0");
        emit("ID_TH_PACK_COUNT=0");
    }

    /* 7. The probe's own consistency verdict. */
    invariant("module_w", _wcsicmp(g_self_path, L"<error>") != 0);
    invariant("peb_image", path_is_self((peb && peb->ProcessParameters)
                                            ? peb->ProcessParameters->ImagePathName.Buffer
                                            : NULL));
    invariant("gmh_null", gmh_null == (HMODULE)(void *)&__ImageBase);
    invariant("peb_base", peb && peb->ImageBaseAddress == (PVOID)&__ImageBase);
    invariant("ldr_count", ldr_count > 0);
    invariant("ldr_main_base",
              main_entry && main_entry->DllBase == (PVOID)&__ImageBase);
    invariant("ldr_main_full",
              main_entry && main_entry->FullDllName.Buffer &&
                  path_is_self(main_entry->FullDllName.Buffer));
    invariant("ldr_main_size",
              main_entry && nt &&
                  main_entry->SizeOfImage == nt->OptionalHeader.SizeOfImage);
    invariant("ldr_self_once", self_index == 0);
    invariant("file_attrs", attrs != INVALID_FILE_ATTRIBUTES);
    invariant("file_size", self_ok && self_size > 0);
    invariant("file_attrs_size",
              GetFileAttributesExW(g_self_path, GetFileExInfoStandard, &fad) &&
                  (((ULONGLONG)fad.nFileSizeHigh << 32) | fad.nFileSizeLow) == self_size);
    invariant("self_pe", self_ok && head[0] == 'M' && head[1] == 'Z');
    invariant("version", GetFileVersionInfoSizeW(g_self_path, NULL) > 0);
    invariant("enum_main",
              enum_count > 0 && enum_main_base == (HMODULE)(void *)&__ImageBase);
    invariant("enum_name", path_is_self(enum_main_name));
    invariant("enum_self_once", enum_self_count == 1 && enum_self_index == 0);
    invariant("th_main",
              th_count > 0 && th_main_base == (HMODULE)(void *)&__ImageBase);
    invariant("th_self_once", th_self_count == 1);
    /*
     * The identity is one answer, not two. QueryFullProcessImageNameW and the
     * NT image-name class must name the same file GetModuleFileNameW does;
     * before the fix they named the pack while everything else named the
     * payload, which is a two-line tell for any validator.
     */
    invariant("qfpo_agrees",
              g_qfpo_path[0] && _wcsicmp(g_qfpo_path, g_self_path) == 0);
    invariant("nt_image_agrees",
              g_nt_image_path[0] &&
                  _wcsicmp(path_leaf(g_nt_image_path), path_leaf(g_self_path)) == 0);
    invariant("psapi_image_agrees",
              g_psapi_image_path[0] &&
                  _wcsicmp(g_psapi_image_path, g_nt_image_path) == 0);

    emit("ID_SELFCHECK=%s", verdict());
}

/* ------------------------------------------------------------------ spawn */

static int spawn_child(void)
{
    wchar_t module[ID_PATH_CHARS];
    wchar_t command[ID_PATH_CHARS + 32];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD exit_code = (DWORD)-1;
    DWORD pid = 0;
    BOOL started;

    module[0] = L'\0';
    if (!GetModuleFileNameW(NULL, module, ID_PATH_CHARS)) {
        emit("ID_CHILD_PID=0");
        emit("ID_CHILD_EXIT=-1");
        emit("ID_CHILD_ERROR=%lu", (unsigned long)GetLastError());
        return 1;
    }
    swprintf_s(command, ID_PATH_CHARS + 32, L"\"%ls\" --child", module);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (out && out != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = out;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }
    memset(&pi, 0, sizeof(pi));
    started = CreateProcessW(module, command, NULL, NULL,
                             si.dwFlags == STARTF_USESTDHANDLES, 0, NULL, NULL, &si,
                             &pi);
    if (!started) {
        emit("ID_CHILD_PID=0");
        emit("ID_CHILD_EXIT=-1");
        emit("ID_CHILD_ERROR=%lu", (unsigned long)GetLastError());
        return 1;
    }
    pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    if (WaitForSingleObject(pi.hProcess, 60000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, (DWORD)-1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    emit("ID_CHILD_PID=%lu", (unsigned long)pid);
    emit("ID_CHILD_EXIT=%ld", (long)exit_code);
    return exit_code == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------- main */

int main(int argc, char **argv)
{
    const char *scope = "single";
    static wchar_t report_wide[ID_PATH_CHARS];
    const wchar_t *report_path = NULL;
    BOOL spawn = FALSE;
    int i;
    int code = 0;

    setvbuf(stdout, NULL, _IONBF, 0);

    /* Every real module lives under the system directory; a module entry that
     * names a file elsewhere is a pack/stub path leaking through. */
    if (GetSystemDirectoryW(g_system_dir,
                            (UINT)(sizeof(g_system_dir) / sizeof(g_system_dir[0]))) == 0)
        g_system_dir[0] = L'\0';

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--spawn") == 0) {
            scope = "parent";
            spawn = TRUE;
        } else if (strcmp(argv[i], "--child") == 0) {
            scope = "child";
        } else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) {
            report_wide[0] = L'\0';
            MultiByteToWideChar(CP_ACP, 0, argv[i + 1], -1, report_wide, ID_PATH_CHARS);
            report_path = report_wide;
            i++;
        }
    }

    if (report_path && report_path[0]) {
        g_report = _wfopen(report_path, L"wb");
        if (!g_report)
            printf("ID_REPORT_ERROR=%lu\n", (unsigned long)GetLastError());
    }

    report_identity(scope);
    if (spawn)
        code = spawn_child();
    emit("ID_DONE");

    if (g_report)
        fclose(g_report);
    return code;
}
