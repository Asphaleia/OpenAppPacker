/*
 * payload_integrity_ext.c -- an integrity checker that validates its own image,
 * and a second virtual file, from inside a packed process.
 *
 * This is the part an anti-tamper check does after it decides to trust a
 * process: it opens the image as a file, asks for its identity, reads it,
 * maps it, asks the section about itself, and compares the mapped bytes with
 * the bytes it read through the file handle. Everything here is the real API
 * against the virtual store; nothing is short-circuited.
 *
 * Per target it prints one block:
 *
 *   IEXT_BEGIN <role>
 *   IEXT PATH=<module or file path>
 *   IEXT OPEN=1                     CreateFileW succeeded (0 + err= otherwise)
 *   IEXT TYPE=2                     GetFileType (FILE_TYPE_DISK)
 *   IEXT SIZE=<n>                   GetFileSizeEx
 *   IEXT ATTR/ VOL/ IDX/ FSIZE      GetFileInformationByHandle: attributes,
 *                                   volume serial, 64-bit file index, size
 *   IEXT FID/ VSER                  GetFileInformationByHandleEx(FileIdInfo)
 *   IEXT IDX2/ VOL2/ SIZE2          the same questions on a second open
 *   IEXT SHAFILE=<hex>              SHA-256 of the bytes ReadFile returned
 *   IEXT MAPOK/ MAPREGION/ MAPBYTES/ SHAMAP   CreateFileMapping+MapViewOfFile:
 *                                   region size from VirtualQuery, bytes hashed,
 *                                   SHA-256 of the mapped view
 *   IEXT AGREE=1                    SHAFILE == SHAMAP
 *   IEXT DATASEC=1/ SECSIZE=<n>     NtCreateSection on the same handle and
 *                                   NtQuerySection(SectionBasicInformation).Size
 *   IEXT SIZEAGREE=1                SECSIZE == round_up(SIZE), MAPREGION too
 *   IEXT PARTIALSEC/ PARTIALSIZE/ PARTIALHASH
 *                                   a section with an explicit smaller
 *                                   MaximumSize: its queried size, and the
 *                                   SHA-256 of the first 4096 mapped bytes
 *   IEXT PE/ PESIZEOFIMAGE=<n>      PE header parse of the same bytes
 *   IEXT IMGSEC/ IMGSTATUS/ IMGSIZE/ IMGFILESIZE/ IMGATTR
 *                                   NtCreateSection(SEC_IMAGE) + both section
 *                                   information classes
 *   IEXT VERIFY=0x... GLE=<n>       WinVerifyTrust on the path
 *   IEXT CATLEN/ CAT=<hex>          CryptCATAdminCalcHashFromFileHandle on the
 *                                   same open handle
 *   IEXT END
 *
 * Modes:
 *   (no arguments)            check GetModuleFileNameW(NULL) and
 *                             Z:\integrity_data.bin
 *   --data <path>             use another path for the second block
 *   --spawn                   run both blocks, then spawn this same image with
 *                             "--child" so the test sees a second process
 *                             (container bit 5: the child shares the store)
 *   --child                   run the blocks only
 *
 * Exit codes: 0 every internal consistency check agreed; 40 open; 41 type;
 * 42 file/mapped hash mismatch; 43 section size mismatch; 44 image section
 * mismatch; 45 the signature API could not read the file; 46 partial section
 * mismatch; 47 spawn failed.
 */

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <bcrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define IEXT_EXIT_OK            0
#define IEXT_EXIT_OPEN          40
#define IEXT_EXIT_TYPE          41
#define IEXT_EXIT_HASH          42
#define IEXT_EXIT_SECTION       43
#define IEXT_EXIT_IMAGE         44
#define IEXT_EXIT_VERIFY        45
#define IEXT_EXIT_PARTIAL       46
#define IEXT_EXIT_SPAWN         47

#define IEXT_PARTIAL_BYTES      4096u
#define IEXT_DEFAULT_DATA       L"Z:\\integrity_data.bin"

typedef NTSTATUS(NTAPI *PFN_NtCreateSection)(PHANDLE, ACCESS_MASK, PVOID, PLARGE_INTEGER,
                                             ULONG, ULONG, HANDLE);
typedef NTSTATUS(NTAPI *PFN_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef LONG(WINAPI *PFN_WinVerifyTrust)(HWND, GUID *, LPVOID);
typedef BOOL(WINAPI *PFN_CryptCATAdminCalcHashFromFileHandle)(HANDLE, DWORD *, BYTE *, DWORD);

/* The kernel's SECTION_BASIC_INFORMATION / SECTION_IMAGE_INFORMATION layouts.
 * Neither SDK header declares them. */
typedef struct iext_section_basic {
    PVOID BaseAddress;
    ULONG Attributes;
    LARGE_INTEGER Size;
} iext_section_basic;

typedef struct iext_section_image {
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
} iext_section_image;

#ifndef SEC_IMAGE
#define SEC_IMAGE 0x01000000
#endif
#ifndef SECTION_ALL_ACCESS
#define SECTION_ALL_ACCESS 0x000F001FL
#endif

static PFN_NtCreateSection g_nt_create_section;
static PFN_NtQuerySection g_nt_query_section;

static int g_fail = IEXT_EXIT_OK;

static unsigned long long round_up_page(unsigned long long v)
{
    return (v + 0xFFFull) & ~0xFFFull;
}

static BOOL sha256(const void *data, size_t size, char out_hex[65])
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BYTE digest[32];
    static const char digits[] = "0123456789abcdef";
    NTSTATUS status;
    int i;

    status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (status < 0)
        return FALSE;
    status = BCryptHash(alg, NULL, 0, (PUCHAR)data, (ULONG)size, digest, sizeof(digest));
    BCryptCloseAlgorithmProvider(alg, 0);
    if (status < 0)
        return FALSE;
    for (i = 0; i < 32; i++) {
        out_hex[i * 2] = digits[digest[i] >> 4];
        out_hex[i * 2 + 1] = digits[digest[i] & 0x0F];
    }
    out_hex[64] = '\0';
    return TRUE;
}

static unsigned long pe_size_of_image(const BYTE *data, size_t size)
{
    unsigned long nt_off, opt_off, value = 0;
    unsigned short magic;

    if (!data || size < 0x40 || data[0] != 'M' || data[1] != 'Z')
        return 0;
    memcpy(&nt_off, data + 0x3C, 4);
    if (nt_off < 0x40 || (size_t)nt_off + 24 > size)
        return 0;
    if (memcmp(data + nt_off, "PE\0\0", 4) != 0)
        return 0;
    opt_off = nt_off + 24;
    if ((size_t)opt_off + 0x40 > size)
        return 0;
    memcpy(&magic, data + opt_off, 2);
    if (magic != 0x10B && magic != 0x20B)
        return 0;
    memcpy(&value, data + opt_off + 56, 4);
    return value;
}

/* --------------------------------------------------------------- the block */

static int check_target(const wchar_t *role, const wchar_t *path, BOOL is_image_candidate)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE file2 = INVALID_HANDLE_VALUE;
    HANDLE mapping = NULL;
    HANDLE data_section = NULL;
    HANDLE partial_section = NULL;
    HANDLE image_section = NULL;
    BYTE *bytes = NULL;
    size_t size = 0;
    DWORD got = 0;
    LARGE_INTEGER size_q, size2_q;
    BY_HANDLE_FILE_INFORMATION legacy, legacy2;
    FILE_ID_INFO fidi;
    unsigned long long index1, index2, fid1 = 0, vser = 0;
    char sha_file[65], sha_map[65], sha_partial[65], sha_prefix[65];
    const BYTE *view;
    MEMORY_BASIC_INFORMATION mbi;
    iext_section_basic basic;
    iext_section_image image;
    SIZE_T returned = 0;
    LARGE_INTEGER max_size;
    NTSTATUS status;
    unsigned long long partial_want;
    int code = IEXT_EXIT_OK;
    LONG trust = (LONG)0x80004005;
    DWORD trust_gle = 0;
    DWORD cat_len = 0;
    BYTE cat_hash[64];
    char cat_hex[129];
    HMODULE wintrust;
    PFN_WinVerifyTrust verify;
    PFN_CryptCATAdminCalcHashFromFileHandle cat_calc;
    unsigned long long pe_image = 0;

    sha_file[0] = sha_map[0] = sha_partial[0] = sha_prefix[0] = '\0';
    cat_hex[0] = '\0';
    memset(&legacy, 0, sizeof(legacy));
    memset(&legacy2, 0, sizeof(legacy2));
    memset(&fidi, 0, sizeof(fidi));
    memset(&basic, 0, sizeof(basic));
    memset(&image, 0, sizeof(image));
    memset(&mbi, 0, sizeof(mbi));

    printf("IEXT_BEGIN %ls\n", role);
    printf("IEXT PID=%lu\n", (unsigned long)GetCurrentProcessId());
    printf("IEXT PATH=%ls\n", path);

    /* 1. the image as a file, twice (identity has to survive a re-open) */
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        printf("IEXT OPEN=0 OPENERR=%lu\n", (unsigned long)GetLastError());
        printf("IEXT END\n");
        return IEXT_EXIT_OPEN;
    }
    printf("IEXT OPEN=1\n");
    printf("IEXT TYPE=%lu\n", (unsigned long)GetFileType(file));

    size_q.QuadPart = 0;
    if (!GetFileSizeEx(file, &size_q))
        size_q.QuadPart = -1;
    printf("IEXT SIZE=%lld\n", (long long)size_q.QuadPart);

    if (GetFileInformationByHandle(file, &legacy)) {
        index1 = ((unsigned long long)legacy.nFileIndexHigh << 32) | legacy.nFileIndexLow;
        printf("IEXT ATTR=0x%08lx\n", (unsigned long)legacy.dwFileAttributes);
        printf("IEXT VOL=0x%08lx\n", (unsigned long)legacy.dwVolumeSerialNumber);
        printf("IEXT IDX=0x%016llx\n", index1);
        printf("IEXT FSIZE=%llu\n",
               (unsigned long long)(((unsigned long long)legacy.nFileSizeHigh << 32) |
                                    legacy.nFileSizeLow));
    } else {
        index1 = 0;
        printf("IEXT ATTR=0xffffffff\n");
        printf("IEXT VOL=0xffffffff\n");
        printf("IEXT IDX=0xffffffffffffffff\n");
        printf("IEXT FSIZE=0xffffffffffffffff\n");
    }

    memset(&fidi, 0, sizeof(fidi));
    if (GetFileInformationByHandleEx(file, FileIdInfo, &fidi, sizeof(fidi))) {
        fid1 = 0;
        memcpy(&fid1, fidi.FileId.Identifier, sizeof(fid1));
        vser = fidi.VolumeSerialNumber;
    }
    printf("IEXT FID=0x%016llx\n", fid1);
    printf("IEXT VSER=0x%016llx\n", vser);

    file2 = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file2 != INVALID_HANDLE_VALUE && GetFileInformationByHandle(file2, &legacy2)) {
        index2 = ((unsigned long long)legacy2.nFileIndexHigh << 32) | legacy2.nFileIndexLow;
        printf("IEXT IDX2=0x%016llx\n", index2);
        printf("IEXT VOL2=0x%08lx\n", (unsigned long)legacy2.dwVolumeSerialNumber);
        size2_q.QuadPart = 0;
        GetFileSizeEx(file2, &size2_q);
        printf("IEXT SIZE2=%lld\n", (long long)size2_q.QuadPart);
        CloseHandle(file2);
        file2 = INVALID_HANDLE_VALUE;
    } else {
        printf("IEXT IDX2=0\n");
        printf("IEXT VOL2=0\n");
        printf("IEXT SIZE2=-1\n");
        if (file2 != INVALID_HANDLE_VALUE)
            CloseHandle(file2);
    }

    /* 2. the bytes through ReadFile */
    if (size_q.QuadPart > 0 && size_q.QuadPart < 128 * 1024 * 1024) {
        size = (size_t)size_q.QuadPart;
        bytes = (BYTE *)malloc(size);
        if (bytes && (!ReadFile(file, bytes, (DWORD)size, &got, NULL) || got != (DWORD)size)) {
            free(bytes);
            bytes = NULL;
        }
    }
    if (!bytes) {
        printf("IEXT SHAFILE=\n");
        code = IEXT_EXIT_OPEN;
    } else {
        sha256(bytes, size, sha_file);
        printf("IEXT SHAFILE=%s\n", sha_file);
        pe_image = pe_size_of_image(bytes, size);
        printf("IEXT PE=%d\n", pe_image ? 1 : 0);
        printf("IEXT PESIZEOFIMAGE=%llu\n", (unsigned long long)pe_image);
        if (size >= IEXT_PARTIAL_BYTES) {
            sha256(bytes, IEXT_PARTIAL_BYTES, sha_prefix);
            printf("IEXT PREFIXHASH=%s\n", sha_prefix);
        } else {
            printf("IEXT PREFIXHASH=\n");
        }
    }

    /* 3. the mapped view, hashed as an integrity checker hashes it */
    mapping = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    printf("IEXT MAPOK=%d\n", mapping ? 1 : 0);
    view = NULL;
    if (mapping) {
        view = (const BYTE *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        if (!view) {
            CloseHandle(mapping);
            mapping = NULL;
        }
    }
    if (view) {
        if (VirtualQuery(view, &mbi, sizeof(mbi)))
            printf("IEXT MAPREGION=%llu\n", (unsigned long long)mbi.RegionSize);
        else
            printf("IEXT MAPREGION=0\n");
        if (bytes) {
            sha256(view, size, sha_map);
            printf("IEXT MAPBYTES=%llu\n", (unsigned long long)size);
            printf("IEXT SHAMAP=%s\n", sha_map);
            printf("IEXT AGREE=%d\n", strcmp(sha_file, sha_map) == 0 ? 1 : 0);
            if (strcmp(sha_file, sha_map) != 0 && code == IEXT_EXIT_OK)
                code = IEXT_EXIT_HASH;
        } else {
            printf("IEXT MAPBYTES=0\n");
            printf("IEXT SHAMAP=\n");
            printf("IEXT AGREE=0\n");
        }
        UnmapViewOfFile(view);
    } else {
        printf("IEXT MAPREGION=0\n");
        printf("IEXT MAPBYTES=0\n");
        printf("IEXT SHAMAP=\n");
        printf("IEXT AGREE=0\n");
    }
    if (mapping)
        CloseHandle(mapping);

    /* 4. a section built from the same handle, and its declared size */
    if (g_nt_create_section && g_nt_query_section) {
        status = g_nt_create_section(&data_section, SECTION_ALL_ACCESS, NULL, NULL,
                                     PAGE_READONLY, SEC_COMMIT, file);
        printf("IEXT DATASEC=%d DATASECERR=0x%08lx\n", status == 0 ? 1 : 0,
               (unsigned long)status);
        if (status == 0) {
            memset(&basic, 0, sizeof(basic));
            returned = 0;
            status = g_nt_query_section(data_section, 0 /* SectionBasicInformation */, &basic,
                                        sizeof(basic), &returned);
            printf("IEXT SECSIZE=%llu\n", (unsigned long long)basic.Size.QuadPart);
            printf("IEXT SECATTR=0x%08lx\n", (unsigned long)basic.Attributes);
            {
                /* A real file section reports the file's exact extent; the
                 * mapped view is the page-rounded region. */
                unsigned long long want = (unsigned long long)size_q.QuadPart;

                printf("IEXT SIZEAGREE=%d\n",
                       (status == 0 && (unsigned long long)basic.Size.QuadPart == want &&
                        (unsigned long long)mbi.RegionSize == round_up_page(want))
                           ? 1
                           : 0);
                if (status != 0 || (unsigned long long)basic.Size.QuadPart != want)
                    code = IEXT_EXIT_SECTION;
            }
            CloseHandle(data_section);
            data_section = NULL;
        } else {
            printf("IEXT SECSIZE=0\n");
            printf("IEXT SECATTR=0\n");
            printf("IEXT SIZEAGREE=0\n");
            code = IEXT_EXIT_SECTION;
        }

        /* 5. an explicit smaller maximum size: a checker that maps only the
         * headers asks this way, and the section must not grow past it. */
        partial_want = size_q.QuadPart > 0 &&
                               (unsigned long long)size_q.QuadPart < IEXT_PARTIAL_BYTES
                           ? (unsigned long long)size_q.QuadPart
                           : IEXT_PARTIAL_BYTES;
        max_size.QuadPart = (LONGLONG)partial_want;
        status = g_nt_create_section(&partial_section, SECTION_ALL_ACCESS, NULL, &max_size,
                                     PAGE_READONLY, SEC_COMMIT, file);
        printf("IEXT PARTIALSEC=%d PARTIALSECERR=0x%08lx\n", status == 0 ? 1 : 0,
               (unsigned long)status);
        if (status == 0) {
            memset(&basic, 0, sizeof(basic));
            returned = 0;
            status = g_nt_query_section(partial_section, 0 /* SectionBasicInformation */,
                                        &basic, sizeof(basic), &returned);
            printf("IEXT PARTIALSIZE=%llu\n", (unsigned long long)basic.Size.QuadPart);
            {
                const BYTE *pview = (const BYTE *)MapViewOfFile(partial_section, FILE_MAP_READ,
                                                               0, 0, 0);

                if (pview) {
                    MEMORY_BASIC_INFORMATION pmbi;

                    sha256(pview, (size_t)partial_want, sha_partial);
                    printf("IEXT PARTIALHASH=%s\n", sha_partial);
                    if (VirtualQuery(pview, &pmbi, sizeof(pmbi)))
                        printf("IEXT PARTIALREGION=%llu\n",
                               (unsigned long long)pmbi.RegionSize);
                    else
                        printf("IEXT PARTIALREGION=0\n");
                    UnmapViewOfFile(pview);
                } else {
                    printf("IEXT PARTIALHASH=\n");
                    printf("IEXT PARTIALREGION=0\n");
                    code = IEXT_EXIT_PARTIAL;
                }
            }
            if (status != 0 ||
                (unsigned long long)basic.Size.QuadPart != partial_want ||
                (sha_prefix[0] && strcmp(sha_prefix, sha_partial) != 0))
                code = IEXT_EXIT_PARTIAL;
            CloseHandle(partial_section);
            partial_section = NULL;
        } else {
            printf("IEXT PARTIALSIZE=0\n");
            printf("IEXT PARTIALHASH=\n");
            printf("IEXT PARTIALREGION=0\n");
            code = IEXT_EXIT_PARTIAL;
        }

        /* 5b. a MaximumSize above the file's size: the kernel refuses it
         * (STATUS_SECTION_TOO_BIG); a substitution must not invent a bigger
         * section than the file behind it. */
        {
            HANDLE big_section = NULL;

            max_size.QuadPart = (LONGLONG)(size_q.QuadPart + 0x2000);
            status = g_nt_create_section(&big_section, SECTION_ALL_ACCESS, NULL, &max_size,
                                         PAGE_READONLY, SEC_COMMIT, file);
            printf("IEXT BIGSEC=%d BIGSTATUS=0x%08lx\n", status == 0 ? 1 : 0,
                   (unsigned long)status);
            if (big_section)
                CloseHandle(big_section);
            if (status == 0)
                code = IEXT_EXIT_SECTION;
        }

        /* 6. the image section, when the bytes really are a native PE */
        if (is_image_candidate && pe_image) {
            image_section = NULL;
            status = g_nt_create_section(&image_section, SECTION_ALL_ACCESS, NULL, NULL,
                                         PAGE_READONLY, SEC_IMAGE, file);
            printf("IEXT IMGSEC=%d\n", status == 0 ? 1 : 0);
            printf("IEXT IMGSTATUS=0x%08lx\n", (unsigned long)status);
            if (status == 0) {
                memset(&basic, 0, sizeof(basic));
                returned = 0;
                g_nt_query_section(image_section, 0, &basic, sizeof(basic), &returned);
                memset(&image, 0, sizeof(image));
                returned = 0;
                g_nt_query_section(image_section, 1, &image, sizeof(image), &returned);
                printf("IEXT IMGSIZE=%llu\n", (unsigned long long)basic.Size.QuadPart);
                printf("IEXT IMGATTR=0x%08lx\n", (unsigned long)basic.Attributes);
                printf("IEXT IMGFILESIZE=%lu\n", (unsigned long)image.ImageFileSize);
                if ((unsigned long long)basic.Size.QuadPart != pe_image ||
                    image.ImageFileSize != (unsigned long)size_q.QuadPart)
                    code = IEXT_EXIT_IMAGE;
                CloseHandle(image_section);
                image_section = NULL;
            } else {
                printf("IEXT IMGSIZE=0\n");
                printf("IEXT IMGATTR=0\n");
                printf("IEXT IMGFILESIZE=0\n");
                code = IEXT_EXIT_IMAGE;
            }
        } else {
            status = g_nt_create_section(&image_section, SECTION_ALL_ACCESS, NULL, NULL,
                                         PAGE_READONLY, SEC_IMAGE, file);
            printf("IEXT IMGSEC=%d\n", status == 0 ? 1 : 0);
            printf("IEXT IMGSTATUS=0x%08lx\n", (unsigned long)status);
            printf("IEXT IMGSIZE=0\n");
            printf("IEXT IMGATTR=0\n");
            printf("IEXT IMGFILESIZE=0\n");
            if (image_section)
                CloseHandle(image_section);
        }
    } else {
        printf("IEXT DATASEC=0 DATASECERR=0x%08lx\n", (unsigned long)0xC0000002L);
        printf("IEXT SECSIZE=0\nIEXT SECATTR=0\nIEXT SIZEAGREE=0\n");
        printf("IEXT PARTIALSEC=0 PARTIALSECERR=0x%08lx\n", (unsigned long)0xC0000002L);
        printf("IEXT PARTIALSIZE=0\nIEXT PARTIALHASH=\nIEXT PARTIALREGION=0\n");
        printf("IEXT BIGSEC=0 BIGSTATUS=0x%08lx\n", (unsigned long)0xC0000002L);
        printf("IEXT IMGSEC=0\nIEXT IMGSTATUS=0x%08lx\nIEXT IMGSIZE=0\nIEXT IMGATTR=0\n",
               (unsigned long)0xC0000002L);
        printf("IEXT IMGFILESIZE=0\n");
        code = IEXT_EXIT_SECTION;
    }

    /* 7. the signature question, answered by Windows */
    wintrust = LoadLibraryW(L"wintrust.dll");
    verify = wintrust ? (PFN_WinVerifyTrust)(void *)GetProcAddress(wintrust, "WinVerifyTrust")
                      : NULL;
    if (verify) {
        WINTRUST_DATA wd;
        WINTRUST_FILE_INFO fi;
        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

        memset(&fi, 0, sizeof(fi));
        fi.cbStruct = sizeof(fi);
        fi.pcwszFilePath = path;
        memset(&wd, 0, sizeof(wd));
        wd.cbStruct = sizeof(wd);
        wd.dwUIChoice = WTD_UI_NONE;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.pFile = &fi;
        wd.dwStateAction = WTD_STATEACTION_VERIFY;
        SetLastError(0);
        trust = verify(NULL, &action, &wd);
        trust_gle = GetLastError();
        wd.dwStateAction = WTD_STATEACTION_CLOSE;
        verify(NULL, &action, &wd);
    }
    printf("IEXT VERIFY=0x%08lx GLE=%lu\n", (unsigned long)trust,
           (unsigned long)trust_gle);
    if ((unsigned long)trust == 0x80092003UL /* CRYPT_E_FILE_ERROR */ ||
        (unsigned long)trust == 0x80070002UL || (unsigned long)trust == 0x80070003UL ||
        (unsigned long)trust == 0x80070005UL || !verify) {
        if (code == IEXT_EXIT_OK)
            code = IEXT_EXIT_VERIFY;
    }

    /* 8. the Authenticode page hash over the same handle */
    cat_calc = wintrust ? (PFN_CryptCATAdminCalcHashFromFileHandle)(void *)GetProcAddress(
                              wintrust, "CryptCATAdminCalcHashFromFileHandle")
                        : NULL;
    memset(cat_hash, 0, sizeof(cat_hash));
    if (cat_calc) {
        DWORD len = 0;

        SetLastError(0);
        if (cat_calc(file, &len, NULL, 0) || GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            if (len > 0 && len <= sizeof(cat_hash) && cat_calc(file, &len, cat_hash, 0)) {
                static const char digits[] = "0123456789abcdef";
                DWORD i;

                cat_len = len;
                for (i = 0; i < len; i++) {
                    cat_hex[i * 2] = digits[cat_hash[i] >> 4];
                    cat_hex[i * 2 + 1] = digits[cat_hash[i] & 0x0F];
                }
                cat_hex[len * 2] = '\0';
            }
        }
    }
    printf("IEXT CATLEN=%lu\n", (unsigned long)cat_len);
    printf("IEXT CAT=%s\n", cat_hex);

    printf("IEXT END\n");
    fflush(stdout);

    if (bytes)
        free(bytes);
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);
    return code;
}

/* ---------------------------------------------------------------- spawning */

static BOOL spawn_child(const wchar_t *self, const wchar_t *data_path)
{
    wchar_t cmd[4096];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    wchar_t *mutable_cmd;
    DWORD code = (DWORD)-1;
    BOOL ok;

    if (swprintf_s(cmd, 4096, L"\"%ls\" --child --data \"%ls\"", self, data_path) <= 0)
        return FALSE;

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (out && out != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = out;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }

    mutable_cmd = _wcsdup(cmd);
    if (!mutable_cmd)
        return FALSE;
    memset(&pi, 0, sizeof(pi));
    ok = CreateProcessW(self, mutable_cmd, NULL, NULL, si.dwFlags == STARTF_USESTDHANDLES, 0,
                        NULL, NULL, &si, &pi);
    free(mutable_cmd);
    if (!ok) {
        printf("IEXT_SPAWN ok=0 err=%lu\n", (unsigned long)GetLastError());
        fflush(stdout);
        return FALSE;
    }
    CloseHandle(pi.hThread);
    if (WaitForSingleObject(pi.hProcess, 120000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, (DWORD)-1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    printf("IEXT_SPAWN ok=1 pid=%lu exit=%lu\n", (unsigned long)pi.dwProcessId,
           (unsigned long)code);
    fflush(stdout);
    return code == IEXT_EXIT_OK;
}

/* -------------------------------------------------------------------- main */

static void to_wide(const char *text, wchar_t *out, size_t cch)
{
    out[0] = L'\0';
    if (!text || !text[0])
        return;
    MultiByteToWideChar(CP_ACP, 0, text, -1, out, (int)cch);
}

int main(int argc, char **argv)
{
    wchar_t module_path[MAX_PATH * 4];
    wchar_t data_path[MAX_PATH * 2];
    wchar_t data_arg[MAX_PATH * 2];
    BOOL spawn = FALSE;
    BOOL have_data_arg = FALSE;
    DWORD path_len;
    int i;
    int code;

    setvbuf(stdout, NULL, _IONBF, 0);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--spawn") == 0) {
            spawn = TRUE;
        } else if (strcmp(argv[i], "--data") == 0 && i + 1 < argc) {
            to_wide(argv[++i], data_arg, MAX_PATH * 2);
            have_data_arg = TRUE;
        }
    }

    if (!have_data_arg)
        wcscpy_s(data_arg, MAX_PATH * 2, IEXT_DEFAULT_DATA);
    wcscpy_s(data_path, MAX_PATH * 2, data_arg);

    path_len = GetModuleFileNameW(NULL, module_path,
                                  (DWORD)(sizeof(module_path) / sizeof(module_path[0])));
    if (path_len == 0 || path_len >= sizeof(module_path) / sizeof(module_path[0])) {
        printf("IEXT_ERROR module-path\n");
        return IEXT_EXIT_OPEN;
    }
    printf("IEXT_MODULE %ls\n", module_path);

    g_nt_create_section = (PFN_NtCreateSection)(void *)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtCreateSection");
    g_nt_query_section = (PFN_NtQuerySection)(void *)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQuerySection");

    code = check_target(L"self", module_path, TRUE);
    {
        int data_code = check_target(L"data", data_path, FALSE);

        if (data_code != IEXT_EXIT_OK && code == IEXT_EXIT_OK)
            code = data_code;
    }

    if (spawn) {
        if (!spawn_child(module_path, data_path))
            code = IEXT_EXIT_SPAWN;
    }

    printf("IEXT_DONE code=%d\n", code);
    return code;
}
