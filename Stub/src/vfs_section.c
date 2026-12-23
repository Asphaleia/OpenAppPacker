/*
 * vfs_section.c -- section substitution for virtual files.
 *
 * Some consumers never call ReadFile: they memory-map the file
 * (CreateFileMapping -> NtCreateSection, MapViewOfFile -> NtMapViewOfSection).
 * A virtual file is an event-handle token, not a file object, so the kernel
 * cannot section it. For those calls the VFS creates an anonymous
 * pagefile-backed section of the right size and fills it with the file bytes
 * before returning the handle; the caller then maps it like any other section.
 *
 * SEC_IMAGE is the interesting case. The kernel refuses to build an image
 * section out of a pagefile section, so the substitution is done here: the PE
 * is parsed from the store, an anonymous data section of SizeOfImage is
 * created, and the image is expanded from file layout to image layout when it
 * is mapped. The returned handle is a real kernel section handle, and
 * NtQuerySection answers SectionImageInformation from the PE headers, so the
 * real loader (LdrpLoadDll -> imports -> TLS -> DllMain -> PEB list) drives
 * the load with native semantics.
 *
 * Base relocations need one caveat. For a real image section the *kernel*
 * relocates the image when it cannot map it at the preferred base; ntdll's
 * loader assumes that has already happened and never relocates a mapped image
 * itself (verified: with the preferred base taken, the loader writes TLS and
 * imports at the unrelocated preferred addresses and faults). A substituted
 * data section gets no kernel help, so this module applies the base
 * relocations itself, and only when the view really landed away from the
 * preferred base. Nothing else relocates the image, so it cannot happen twice.
 *
 * IL-only images (.NET assemblies) keep the flat fallback: an expanded native
 * image is not what the CLR's own PE loader expects, so a SEC_IMAGE request
 * for an IL-only file is still refused with STATUS_INVALID_IMAGE_FORMAT and
 * the CLR maps the file flat. That is what makes the managed path work.
 *
 * Everything else passes through untouched: only handles created here are
 * recognised.
 */

#include <windows.h>
#include <winternl.h>
#include <stdlib.h>
#include <string.h>

#include "cagent/vfs.h"
#include "cagent/close_hub.h"
#include "cagent/cag_alloc.h"
#include "vfs_internal.h"

/* ntdll's section calls are not declared by every SDK's winternl.h. */
NTSTATUS NTAPI NtMapViewOfSection(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T,
                                  PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE, PVOID);

#ifndef SEC_COMMIT
#define SEC_COMMIT 0x08000000
#endif
#ifndef SEC_FILE
#define SEC_FILE 0x00800000
#endif
#ifndef SECTION_ALL_ACCESS
#define SECTION_ALL_ACCESS 0x000F001FL
#endif
#ifndef ViewUnmap
#define ViewUnmap 2
#endif
#ifndef STATUS_SECTION_TOO_BIG
#define STATUS_SECTION_TOO_BIG ((NTSTATUS)0xC0000040L)
#endif
#ifndef STATUS_INVALID_IMAGE_NOT_MZ
#define STATUS_INVALID_IMAGE_NOT_MZ ((NTSTATUS)0xC000012FL)
#endif

#define CAG_SECTION_MAX_FILE (256u * 1024u * 1024u)
#define CAG_PE_MAX_SECTIONS  96

/* ---------------------------------------------------------------- PE model */

typedef struct cag_pe_section {
    ULONG virtual_address;
    ULONG virtual_size;
    ULONG raw_pointer;
    ULONG raw_size;
    ULONG characteristics;
} cag_pe_section;

typedef struct cag_image_info {
    BOOL     valid;
    BOOL     il_only;          /* COM descriptor present and ILONLY set */
    BOOL     has_com_descriptor;
    ULONG64  image_base;
    ULONG    entry_point;
    ULONG    size_of_image;
    ULONG    size_of_headers;
    ULONG    section_alignment;
    ULONG    file_alignment;
    ULONG    checksum;
    ULONG    loader_flags;
    ULONG    subsystem;
    USHORT   subsystem_major;
    USHORT   subsystem_minor;
    USHORT   machine;
    USHORT   characteristics;
    USHORT   dll_characteristics;
    ULONG64  stack_reserve;
    ULONG64  stack_commit;
    ULONG64  heap_reserve;
    ULONG64  heap_commit;
    ULONG    reloc_rva;
    ULONG    reloc_size;
    BOOL     image_contains_code;
    ULONG    number_of_sections;
    cag_pe_section sections[CAG_PE_MAX_SECTIONS];
} cag_image_info;

/* --------------------------------------------------------------- the table */

typedef struct cag_section {
    struct cag_section *next;
    HANDLE   handle;            /* the real kernel section handle */
    cag_vfs *vfs;
    ULONG64  id;                /* identity for the view table: a handle value
                                 * is reused by the kernel after a close, so it
                                 * cannot name a section's views */
    ULONG64  size;              /* section size, bytes (page rounded) */
    ULONG64  file_extent;       /* what a file-backed section reports as its
                                 * size: the file's extent, or the caller's
                                 * smaller MaximumSize (not page rounded) */
    BOOL     image;
    cag_image_info img;         /* valid when image */
    unsigned char *file;        /* image file bytes, owned (image only) */
    size_t   file_size;
} cag_section;

/* A view we expanded. The kernel keeps the section alive through the view even
 * after the handle closes. image_base is where the image starts (the view base
 * minus the view's image offset), which is what NtQuerySection must report: a
 * real image section answers with the first mapped view, never the preferred
 * base the file was linked at. */
typedef struct cag_section_view {
    struct cag_section_view *next;
    ULONG64 id;                 /* the owning section's id */
    PVOID  base;                /* the view's first byte (for unmapping) */
    PVOID  image_base;          /* base - view offset: the image's real base */
    DWORD  pid;
} cag_section_view;

static INIT_ONCE         g_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION  g_lock;
static cag_section      *g_sections;
static cag_section_view *g_views;
static ULONG64           g_next_section_id = 1;
static cag_section_ntapi g_nt;

static BOOL CALLBACK section_init(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_lock);
    return TRUE;
}

void cag_section_set_ntapi(const cag_section_ntapi *api)
{
    InitOnceExecuteOnce(&g_once, section_init, NULL, NULL);
    EnterCriticalSection(&g_lock);
    if (api)
        g_nt = *api;
    else
        memset(&g_nt, 0, sizeof(g_nt));
    LeaveCriticalSection(&g_lock);
}

/* ------------------------------------------------------------- PE parsing */

static ULONG rd16(const unsigned char *p)
{
    USHORT v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static ULONG rd32(const unsigned char *p)
{
    ULONG v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static ULONG64 rd64(const unsigned char *p)
{
    ULONG64 v;
    memcpy(&v, p, sizeof(v));
    return v;
}

/* Map an RVA to a file offset. RVAs inside the headers map 1:1 (that is how
 * every directory that points into the headers works). */
static BOOL pe_rva_offset(const cag_image_info *img, size_t size,
                          ULONG rva, size_t need, size_t *out)
{
    ULONG i;

    if (rva < img->size_of_headers && (size_t)rva + need <= size) {
        *out = rva;
        return TRUE;
    }
    for (i = 0; i < img->number_of_sections; i++) {
        const cag_pe_section *s = &img->sections[i];
        ULONG span = s->virtual_size > s->raw_size ? s->virtual_size : s->raw_size;
        ULONG delta;
        size_t off;

        if (rva < s->virtual_address || rva - s->virtual_address >= span)
            continue;
        delta = rva - s->virtual_address;
        off = (size_t)s->raw_pointer + delta;
        if (delta >= s->raw_size || off + need > size)
            return FALSE;
        *out = off;
        return TRUE;
    }
    return FALSE;
}

static BOOL pe_parse(const unsigned char *data, size_t size, cag_image_info *out)
{
    size_t nt_off, opt_off, sec_off;
    ULONG  opt_size, num_sections, i;
    USHORT magic;

    memset(out, 0, sizeof(*out));
    if (!data || size < 0x40)
        return FALSE;
    if (data[0] != 'M' || data[1] != 'Z')
        return FALSE;

    nt_off = (size_t)rd32(data + 0x3C);
    if (nt_off < 0x40 || nt_off > size || size - nt_off < 24)
        return FALSE;
    if (memcmp(data + nt_off, "PE\0\0", 4) != 0)
        return FALSE;

    out->machine = (USHORT)rd16(data + nt_off + 4);
    num_sections = rd16(data + nt_off + 6);
    opt_size = rd16(data + nt_off + 20);
    out->characteristics = (USHORT)rd16(data + nt_off + 22);

    opt_off = nt_off + 24;
    if (opt_size < 96 || opt_off > size || size - opt_off < opt_size)
        return FALSE;
    magic = (USHORT)rd16(data + opt_off);
    if (magic != 0x10B && magic != 0x20B)
        return FALSE;
    if (num_sections == 0 || num_sections > CAG_PE_MAX_SECTIONS)
        return FALSE;

    sec_off = opt_off + opt_size;
    if (sec_off > size || (size_t)num_sections * 40 > size - sec_off)
        return FALSE;

    out->entry_point = rd32(data + opt_off + 16);
    out->section_alignment = rd32(data + opt_off + 32);
    out->file_alignment = rd32(data + opt_off + 36);
    out->size_of_image = rd32(data + opt_off + 56);
    out->size_of_headers = rd32(data + opt_off + 60);
    out->checksum = rd32(data + opt_off + 64);
    out->subsystem = rd16(data + opt_off + 68);
    out->dll_characteristics = (USHORT)rd16(data + opt_off + 70);

    if (magic == 0x20B) {
        out->image_base = rd64(data + opt_off + 24);
        out->stack_reserve = rd64(data + opt_off + 72);
        out->stack_commit = rd64(data + opt_off + 80);
        out->heap_reserve = rd64(data + opt_off + 88);
        out->heap_commit = rd64(data + opt_off + 96);
        out->loader_flags = rd32(data + opt_off + 104);
    } else {
        out->image_base = rd32(data + opt_off + 28);
        out->stack_reserve = rd32(data + opt_off + 72);
        out->stack_commit = rd32(data + opt_off + 76);
        out->heap_reserve = rd32(data + opt_off + 80);
        out->heap_commit = rd32(data + opt_off + 84);
        out->loader_flags = rd32(data + opt_off + 88);
    }

    /* An image section must be page aligned and describable by its headers. */
    if (out->size_of_image == 0 || out->size_of_image > CAG_SECTION_MAX_FILE)
        return FALSE;
    if (out->size_of_headers > out->size_of_image || out->section_alignment < 0x200)
        return FALSE;
    if (out->image_base == 0)
        return FALSE;

    out->number_of_sections = num_sections;
    out->image_contains_code = out->entry_point != 0;
    for (i = 0; i < num_sections; i++) {
        const unsigned char *p = data + sec_off + (size_t)i * 40;
        cag_pe_section *s = &out->sections[i];

        s->virtual_size = rd32(p + 8);
        s->virtual_address = rd32(p + 12);
        s->raw_size = rd32(p + 16);
        s->raw_pointer = rd32(p + 20);
        s->characteristics = rd32(p + 36);

        if (s->virtual_address >= out->size_of_image)
            return FALSE;
        if (s->characteristics & 0x20000000 /* IMAGE_SCN_MEM_EXECUTE */)
            out->image_contains_code = TRUE;
    }

    /* COM descriptor: index 14. ILONLY decides the flat fallback. */
    {
        ULONG dd_off = (ULONG)opt_off + (magic == 0x20B ? 112 : 96);
        ULONG nrva = magic == 0x20B ? rd32(data + opt_off + 108) : rd32(data + opt_off + 92);

        if (nrva > 5 && dd_off + 6 * 8 <= opt_off + opt_size) {
            /* Base relocations: only needed when the view is not at the
             * preferred base (the kernel does this for real image sections). */
            out->reloc_rva = rd32(data + dd_off + 5 * 8);
            out->reloc_size = rd32(data + dd_off + 5 * 8 + 4);
        }

        if (nrva > 14 && dd_off + 15 * 8 <= opt_off + opt_size) {
            ULONG com_rva = rd32(data + dd_off + 14 * 8);

            if (com_rva) {
                size_t off = 0;

                out->has_com_descriptor = TRUE;
                if (pe_rva_offset(out, size, com_rva, 20, &off)) {
                    if (rd32(data + off + 16) & 0x1) /* COMIMAGE_FLAGS_ILONLY */
                        out->il_only = TRUE;
                } else {
                    /* Cannot read the flags: assume IL-only so the caller gets
                     * the documented fallback instead of a broken image. */
                    out->il_only = TRUE;
                }
            }
        }
    }

    out->valid = TRUE;
    return TRUE;
}

/* --------------------------------------------------------------- creation */

NTSTATUS cag_section_create_for_token(cag_vfs *vfs, HANDLE token, BOOL image,
                                      ULONG64 maximum_size, ULONG page_protection,
                                      ACCESS_MASK desired_access, HANDLE *out)
{
    unsigned char *content = NULL;
    ULONG64 file_size = 0;
    ULONG64 visible_size = 0;
    ULONG64 section_size;
    HANDLE handle = NULL;
    NTSTATUS status;
    cag_section *rec;
    LARGE_INTEGER max_size;
    cag_image_info info = {0};
    BOOL have_image = FALSE;

    (void)page_protection;
    (void)desired_access;

    if (!vfs || !token || !out)
        return STATUS_INVALID_PARAMETER;
    *out = NULL;

    InitOnceExecuteOnce(&g_once, section_init, NULL, NULL);
    EnterCriticalSection(&g_lock);
    if (!g_nt.create) {
        LeaveCriticalSection(&g_lock);
        return STATUS_NOT_IMPLEMENTED;
    }
    LeaveCriticalSection(&g_lock);

    /* Snapshot the file while the store lock is held; the section itself is
     * built outside it so a fault in the memory manager cannot deadlock the
     * VFS. */
    cag_vfs_lock(vfs);
    {
        cag_vfile *vf = cag_handle_lookup_locked(vfs, token);

        if (!vf || !vf->node) {
            cag_vfs_unlock(vfs);
            return STATUS_INVALID_HANDLE;
        }
        file_size = vf->node->provider.ops->get_size(&vf->node->provider);
        if (file_size > CAG_SECTION_MAX_FILE) {
            cag_vfs_unlock(vfs);
            return STATUS_SECTION_TOO_BIG;
        }
        if (file_size) {
            ULONG done = 0;

            content = (unsigned char *)cag_malloc((size_t)file_size);
            if (!content ||
                !vf->node->provider.ops->read(&vf->node->provider, 0, content,
                                              (ULONG)file_size, &done) ||
                done != (ULONG)file_size) {
                free(content);
                content = NULL;
            }
        }
    }
    cag_vfs_unlock(vfs);

    if (file_size && !content)
        return STATUS_INSUFFICIENT_RESOURCES;

    if (image) {
        /*
         * Image substitution: an anonymous section of SizeOfImage, filled in
         * image layout at map time. IL-only images and anything that is not a
         * loadable native PE keep the flat fallback (the CLR depends on it).
         */
        if (!pe_parse(content, (size_t)file_size, &info) || info.il_only) {
            /*
             * Keep the kernel's own vocabulary: a file that does not even
             * start with MZ is STATUS_INVALID_IMAGE_NOT_MZ, while a PE the
             * kernel will not section as an image (a broken PE, or an IL-only
             * assembly, which the CLR maps flat) is
             * STATUS_INVALID_IMAGE_FORMAT.
             */
            BOOL mz = content && file_size >= 2 && content[0] == 'M' && content[1] == 'Z';
            NTSTATUS refuse = (mz || info.il_only) ? STATUS_INVALID_IMAGE_FORMAT
                                                   : STATUS_INVALID_IMAGE_NOT_MZ;

            free(content);
            return refuse;
        }
        have_image = TRUE;
        section_size = ((ULONG64)info.size_of_image + 0xFFF) & ~(ULONG64)0xFFF;
        visible_size = info.size_of_image;
        max_size.QuadPart = (LONGLONG)section_size;

        status = g_nt.create(&handle, SECTION_ALL_ACCESS, NULL, &max_size,
                             PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
        if (!CAG_NT_SUCCESS(status)) {
            free(content);
            return status;
        }
        /* Content is kept: the image is expanded at map time. */
    } else {
        /*
         * A section over a file cannot be bigger than the file: the kernel
         * refuses a MaximumSize above the file's size with
         * STATUS_SECTION_TOO_BIG, and a smaller MaximumSize limits the
         * section to that prefix. Both matter to callers that map only the
         * headers, and to anything that asks NtQuerySection how big the
         * section is.
         */
        if (maximum_size > file_size) {
            free(content);
            return STATUS_SECTION_TOO_BIG;
        }
        visible_size = maximum_size ? maximum_size : file_size;
        if (visible_size == 0) {
            free(content);
            return STATUS_INVALID_PARAMETER;
        }

        section_size = (visible_size + 0xFFF) & ~(ULONG64)0xFFF;
        max_size.QuadPart = (LONGLONG)section_size;

        status = g_nt.create(&handle, SECTION_ALL_ACCESS, NULL, &max_size, PAGE_READWRITE,
                             SEC_COMMIT, NULL);
        if (!CAG_NT_SUCCESS(status)) {
            free(content);
            return status;
        }

        if (file_size) {
            /* g_nt.map is the trampoline while the hooks are live: calling the
             * hooked entry point here would land in our own detour. */
            PVOID view = NULL;
            SIZE_T view_size = (SIZE_T)section_size;

            status = g_nt.map(handle, GetCurrentProcess(), &view, 0, 0, NULL, &view_size,
                              ViewUnmap, 0, PAGE_READWRITE);
            if (!CAG_NT_SUCCESS(status) || !view) {
                CloseHandle(handle);
                free(content);
                return CAG_NT_SUCCESS(status) ? STATUS_INVALID_PARAMETER : status;
            }
            memcpy(view, content, (size_t)visible_size);
            g_nt.unmap(GetCurrentProcess(), view);
        }
        free(content);
        content = NULL;
    }

    rec = (cag_section *)cag_calloc(1, sizeof(*rec));
    if (!rec) {
        CloseHandle(handle);
        free(content);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    rec->handle = handle;
    rec->vfs = vfs;
    rec->size = section_size;
    rec->file_extent = visible_size;
    rec->image = have_image;
    if (have_image) {
        rec->img = info;
        rec->file = content;
        rec->file_size = (size_t)file_size;
    }

    EnterCriticalSection(&g_lock);
    rec->id = g_next_section_id++;
    rec->next = g_sections;
    g_sections = rec;
    LeaveCriticalSection(&g_lock);

    *out = handle;
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- lookups */

static cag_section *find_locked(HANDLE handle)
{
    cag_section *s;

    for (s = g_sections; s; s = s->next) {
        if (s->handle == handle)
            return s;
    }
    return NULL;
}

/* ------------------------------------------------------------- image layout */

/* Copy [image_off, image_off+len) from the file bytes into the view window
 * that starts at `view_off`. Both sides are expressed in image offsets. */
static void image_copy(BYTE *view, ULONG64 view_off, SIZE_T view_len, ULONG64 image_off,
                       const unsigned char *file, ULONG64 file_off, ULONG64 len)
{
    ULONG64 lo, hi;

    if (!len || !view_len)
        return;
    lo = image_off > view_off ? image_off : view_off;
    hi = image_off + len;
    if (hi > view_off + (ULONG64)view_len)
        hi = view_off + (ULONG64)view_len;
    if (lo >= hi)
        return;
    memcpy(view + (SIZE_T)(lo - view_off), file + (size_t)(file_off + (lo - image_off)),
           (size_t)(hi - lo));
}

/*
 * Expand the PE from file layout into image layout. Gaps and uninitialised
 * tails are zero (SEC_COMMIT gives us zero pages, but a second mapping of the
 * same section would see dirty pages, so the covered image range is cleared
 * explicitly). No relocation is applied here: the caller passes the view to
 * relocate_image(), because ntdll's loader does not relocate a mapped image
 * (see the file header).
 */
static void expand_image(BYTE *view, SIZE_T view_len, ULONG64 view_off,
                         const cag_image_info *img, const unsigned char *file,
                         size_t file_size)
{
    ULONG i;
    ULONG64 headers;

    if (!view || !view_len || view_off >= img->size_of_image)
        return;

    {
        SIZE_T n = (SIZE_T)(img->size_of_image - view_off);

        if (n > view_len)
            n = view_len;
        memset(view, 0, n);
    }

    headers = img->size_of_headers;
    if (headers > (ULONG64)file_size)
        headers = file_size;
    image_copy(view, view_off, view_len, 0, file, 0, headers);

    for (i = 0; i < img->number_of_sections; i++) {
        const cag_pe_section *s = &img->sections[i];
        ULONG64 n;

        if (!s->raw_size || s->raw_pointer >= file_size)
            continue;
        if (s->virtual_address >= img->size_of_image)
            continue;
        n = s->raw_size;
        if (s->virtual_size && n > s->virtual_size)
            n = s->virtual_size;
        if (n > (ULONG64)img->size_of_image - s->virtual_address)
            n = (ULONG64)img->size_of_image - s->virtual_address;
        if (n > (ULONG64)file_size - s->raw_pointer)
            n = (ULONG64)file_size - s->raw_pointer;
        image_copy(view, view_off, view_len, s->virtual_address, file, s->raw_pointer, n);
    }
}

/*
 * Read [image_off, image_off+len) out of the PE (headers or section raw data)
 * without going through the view, so relocation blocks can be walked even when
 * only part of the image is mapped.
 */
static BOOL image_read(const cag_image_info *img, const unsigned char *file, size_t file_size,
                       ULONG64 image_off, void *dst, size_t len)
{
    ULONG i;

    if (image_off + len <= img->size_of_headers && image_off + len <= file_size) {
        memcpy(dst, file + (size_t)image_off, len);
        return TRUE;
    }
    for (i = 0; i < img->number_of_sections; i++) {
        const cag_pe_section *s = &img->sections[i];
        ULONG64 span = s->raw_size;
        ULONG64 delta;

        if (image_off < s->virtual_address)
            continue;
        delta = image_off - s->virtual_address;
        if (delta + len > span || delta >= s->virtual_size)
            continue;
        if (s->raw_pointer + delta + len > file_size)
            return FALSE;
        memcpy(dst, file + s->raw_pointer + (size_t)delta, len);
        return TRUE;
    }
    return FALSE;
}

/*
 * Apply base relocations for a view that is not at the preferred base.
 *
 * A real image section is relocated by the kernel while it is mapped, so
 * ntdll's loader never relocates a mapped image: it expects absolute values
 * (TLS AddressOfIndex, import thunks, ...) to already point at the view. A
 * substituted data section gets no such help, so the work is done here, and
 * only when the view really landed elsewhere. The loader is not going to do it
 * again, so this cannot double-relocate.
 */
static void relocate_image(BYTE *view, SIZE_T view_len, ULONG64 view_off,
                           const cag_image_info *img, const unsigned char *file,
                           size_t file_size, ULONG64 actual_base)
{
    ULONG64 delta;
    ULONG64 pos, end;
    ULONG applied = 0;
    ULONG unsupported = 0;

    if (!img->reloc_rva || img->reloc_size < 8 || actual_base == img->image_base)
        return;

    delta = actual_base - img->image_base;
    pos = img->reloc_rva;
    end = (ULONG64)img->reloc_rva + img->reloc_size;

    while (pos + 8 <= end) {
        ULONG header[2];
        ULONG page_rva, block_size;
        ULONG64 entry;

        if (!image_read(img, file, file_size, pos, header, sizeof(header)))
            break;
        page_rva = header[0];
        block_size = header[1];
        if (block_size < 8 || pos + block_size > end)
            break;

        for (entry = pos + 8; entry + 2 <= pos + block_size; entry += 2) {
            USHORT fixup;
            USHORT type;
            ULONG offset;
            ULONG64 target;

            if (!image_read(img, file, file_size, entry, &fixup, sizeof(fixup)))
                break;
            type = (USHORT)(fixup >> 12);
            offset = fixup & 0x0FFFu;
            if (type == 0) /* IMAGE_REL_BASED_ABSOLUTE: padding */
                continue;

            target = (ULONG64)page_rva + offset;
            if (target >= img->size_of_image)
                continue;
            if (target < view_off || target + 8 > view_off + view_len)
                continue;

            switch (type) {
            case 3: /* IMAGE_REL_BASED_HIGHLOW */
                if (target + 4 <= view_off + view_len) {
                    ULONG v;
                    memcpy(&v, view + (SIZE_T)(target - view_off), sizeof(v));
                    v = (ULONG)(v + (ULONG)delta);
                    memcpy(view + (SIZE_T)(target - view_off), &v, sizeof(v));
                    applied++;
                }
                break;
            case 10: /* IMAGE_REL_BASED_DIR64 */
                {
                    ULONG64 v;
                    memcpy(&v, view + (SIZE_T)(target - view_off), sizeof(v));
                    v += delta;
                    memcpy(view + (SIZE_T)(target - view_off), &v, sizeof(v));
                    applied++;
                }
                break;
            default:
                unsupported++;
                break;
            }
        }
        pos += block_size;
    }

    cag_log("vfs: image relocated from preferred 0x%llx to 0x%llx (%lu fixups%s)",
            (unsigned long long)img->image_base, (unsigned long long)actual_base,
            (unsigned long)applied, unsupported ? ", some unsupported" : "");
}

/* --------------------------------------------------------------- mapping */

BOOL cag_section_map_view(HANDLE section, HANDLE process, PVOID *base, ULONG_PTR zero_bits,
                          SIZE_T commit_size, PLARGE_INTEGER offset, PSIZE_T view_size,
                          ULONG inherit, ULONG allocation_type, ULONG protect,
                          NTSTATUS *status)
{
    cag_image_info img = {0};
    const unsigned char *file = NULL;
    size_t file_size = 0;
    BOOL found = FALSE;
    BOOL is_current;
    ULONG64 view_off = 0;
    ULONG64 section_id = 0;
    SIZE_T mapped;
    NTSTATUS st;

    if (!section || !status)
        return FALSE;

    InitOnceExecuteOnce(&g_once, section_init, NULL, NULL);
    EnterCriticalSection(&g_lock);
    {
        cag_section *s = find_locked(section);

        if (s && s->image) {
            img = s->img;
            file = s->file;
            file_size = s->file_size;
            section_id = s->id;
            found = TRUE;
        }
    }
    LeaveCriticalSection(&g_lock);

    if (!found)
        return FALSE;

    if (!g_nt.map || !g_nt.unmap) {
        *status = STATUS_NOT_IMPLEMENTED;
        return TRUE;
    }

    if (offset && offset->QuadPart > 0)
        view_off = (ULONG64)offset->QuadPart;

    is_current = process == GetCurrentProcess() ||
                 GetProcessId(process) == GetCurrentProcessId();

    /* Image-section semantics: the kernel honours the image's preferred base
     * when it can and picks another address otherwise. Do the same: hint the
     * preferred base and fall back to "anywhere" when it is occupied; the
     * image is then relocated below, exactly as the kernel would have done.
     * A partial view starts at image base + offset, which the kernel only
     * accepts at allocation-granularity boundaries. */
    if (base && *base == NULL && img.image_base != 0 && (view_off & 0xFFFFu) == 0)
        *base = (PVOID)(ULONG_PTR)(img.image_base + view_off);

    /* The loader passes SEC_FILE for an image section; the kernel rejects that
     * flag on a pagefile-backed data section, so it is masked off here. */
    st = g_nt.map(section, process, base, zero_bits, commit_size, offset, view_size, inherit,
                  allocation_type & ~(ULONG)SEC_FILE, PAGE_EXECUTE_READWRITE);
    if (st == STATUS_CONFLICTING_ADDRESSES && base && *base != NULL) {
        *base = NULL;
        if (view_size)
            *view_size = 0;
        st = g_nt.map(section, process, base, zero_bits, commit_size, offset, view_size,
                      inherit, allocation_type & ~(ULONG)SEC_FILE,
                      PAGE_EXECUTE_READWRITE);
    }
    if (!CAG_NT_SUCCESS(st)) {
        cag_log("vfs: image section map failed: status 0x%08lx (zero_bits=0x%llx commit=%llu "
                "inherit=%lu alloc=%lu off=%lld)",
                (unsigned long)st, (unsigned long long)zero_bits,
                (unsigned long long)commit_size, (unsigned long)inherit,
                (unsigned long)allocation_type, offset ? (long long)offset->QuadPart : 0ll);
        *status = st;
        return TRUE;
    }

    mapped = (view_size && *view_size) ? *view_size : 0;

    if (is_current && base && *base) {
        expand_image((BYTE *)*base, mapped, view_off, &img, file, file_size);
        /* The view base corresponds to image offset view_off, so the address
         * the whole image would have been mapped at is base - view_off. */
        relocate_image((BYTE *)*base, mapped, view_off, &img, file, file_size,
                       (ULONG64)(ULONG_PTR)*base - view_off);

        {
            cag_section_view *v = (cag_section_view *)cag_calloc(1, sizeof(*v));

            if (v) {
                v->id = section_id;
                v->base = *base;
                /* A partial view starts at image offset view_off, so the
                 * image itself begins view_off bytes below the view. */
                v->image_base = (PVOID)((BYTE *)*base - view_off);
                v->pid = GetCurrentProcessId();
                EnterCriticalSection(&g_lock);
                v->next = g_views;
                g_views = v;
                LeaveCriticalSection(&g_lock);
            }
        }
        cag_log("vfs: image section mapped at %p (%llu bytes, offset 0x%llx, "
                "requested protect 0x%lx)",
                *base, (unsigned long long)mapped, (unsigned long long)view_off,
                (unsigned long)protect);
    } else if (!is_current) {
        cag_log("vfs: image section mapped into another process; layout not expanded");
    }

    *status = STATUS_SUCCESS;
    return TRUE;
}

/* ----------------------------------------------------------------- query */

/*
 * Where the image of `id` currently sits in this process. A real image section
 * reports its first mapped view, not the preferred base the file was linked
 * at: after a relocation those two differ, and a validator that compares the
 * section's answer with the address its own entry point runs at sees the lie.
 * Views are prepended, so the last matching entry is the first mapped one.
 * NULL means no view has been mapped (the kernel reports NULL then).
 *
 * A view in another process is not tracked: the address is only valid in the
 * address space that mapped it, and we do not read another process's memory.
 */
static PVOID first_view_base_locked(ULONG64 id)
{
    cag_section_view *v;
    PVOID base = NULL;

    for (v = g_views; v; v = v->next) {
        if (v->id == id)
            base = v->image_base;
    }
    return base;
}

BOOL cag_section_query(HANDLE section, ULONG info_class, PVOID info, SIZE_T length,
                       PSIZE_T returned, NTSTATUS *status)
{
    cag_image_info img = {0};
    ULONG64 file_size = 0;
    ULONG64 file_extent = 0;
    BOOL found = FALSE;
    BOOL is_image = FALSE;
    PVOID view_base = NULL;
    NTSTATUS(NTAPI *query)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
    ULONG needed;

    if (!section || !status)
        return FALSE;

    InitOnceExecuteOnce(&g_once, section_init, NULL, NULL);
    EnterCriticalSection(&g_lock);
    {
        cag_section *s = find_locked(section);

        if (s) {
            if (s->image) {
                img = s->img;
                file_size = (ULONG64)s->file_size;
                view_base = first_view_base_locked(s->id);
                is_image = TRUE;
            }
            file_extent = s->file_extent;
            found = TRUE;
        }
        query = g_nt.query;
    }
    LeaveCriticalSection(&g_lock);

    if (!found)
        return FALSE;

    if (info_class == CAG_SectionBasicInformation) {
        cag_section_basic_information out;

        if (!is_image) {
            /*
             * A section over a file reports the file's exact extent (or the
             * caller's smaller MaximumSize), not the page-rounded size of the
             * anonymous section we had to create, and it reports SEC_FILE.
             * The kernel's own record on our section is right about everything
             * else (the base address is its to know), so take it and correct
             * those two fields.
             */
            NTSTATUS st;

            if (!query)
                return FALSE;
            st = query(section, info_class, info, length, returned);
            if (!CAG_NT_SUCCESS(st)) {
                *status = st;
                return TRUE;
            }
            if (!info || length < sizeof(out)) {
                *status = STATUS_INFO_LENGTH_MISMATCH;
                return TRUE;
            }
            ((cag_section_basic_information *)info)->Size.QuadPart = (LONGLONG)file_extent;
            ((cag_section_basic_information *)info)->Attributes = SEC_FILE;
            *status = STATUS_SUCCESS;
            return TRUE;
        }

        needed = (ULONG)sizeof(out);
        if (returned)
            *returned = needed;
        if (!info || length < needed) {
            *status = STATUS_INFO_LENGTH_MISMATCH;
            return TRUE;
        }
        memset(&out, 0, sizeof(out));
        /*
         * The first mapped view, or NULL before one. Never img.image_base:
         * that is the address the file was *linked* at, and once the view has
         * been relocated (tlsmap, or the kernel picking another address) it
         * names memory the image does not occupy.
         */
        out.BaseAddress = view_base;
        out.Attributes = SEC_IMAGE | SEC_FILE;
        out.Size.QuadPart = (LONGLONG)img.size_of_image;
        memcpy(info, &out, sizeof(out));
        *status = STATUS_SUCCESS;
        return TRUE;
    }

    if (info_class == CAG_SectionImageInformation) {
        cag_section_image_information out;
        /*
         * The entry point must be the one the loader will call: the real
         * base plus the RVA. Before a view exists there is no real base and
         * the preferred one is the only address the section knows, which is
         * also what the kernel reports for an unmapped image section.
         */
        ULONG64 image_base = view_base ? (ULONG64)(ULONG_PTR)view_base : img.image_base;

        needed = (ULONG)sizeof(out);
        if (returned)
            *returned = needed;
        if (!info || length < needed) {
            *status = STATUS_INFO_LENGTH_MISMATCH;
            return TRUE;
        }
        memset(&out, 0, sizeof(out));
        out.TransferAddress = (PVOID)(ULONG_PTR)(image_base + img.entry_point);
        out.ZeroBits = 0;
        out.MaximumStackSize = (SIZE_T)img.stack_reserve;
        out.CommittedStackSize = (SIZE_T)img.stack_commit;
        out.SubSystemType = img.subsystem;
        out.SubSystemMinorVersion = img.subsystem_minor;
        out.SubSystemMajorVersion = img.subsystem_major;
        out.GpValue = 0;
        out.ImageCharacteristics = img.characteristics;
        out.DllCharacteristics = img.dll_characteristics;
        out.Machine = img.machine;
        out.ImageContainsCode = img.image_contains_code ? TRUE : FALSE;
        out.ImageFlags = 0;
        out.LoaderFlags = img.loader_flags;
        out.ImageFileSize = (ULONG)(file_size > 0xFFFFFFFFull ? 0xFFFFFFFFu : file_size);
        out.CheckSum = img.checksum;
        memcpy(info, &out, sizeof(out));
        *status = STATUS_SUCCESS;
        return TRUE;
    }

    /* Anything else has no answer for a substituted image: let the kernel say
     * what it thinks of a plain data section. */
    return FALSE;
}

void cag_section_unmap_view(HANDLE process, PVOID base)
{
    cag_section_view **pp;
    DWORD pid;

    if (!base)
        return;
    if (process && GetProcessId(process) != GetCurrentProcessId())
        return;

    pid = GetCurrentProcessId();
    InitOnceExecuteOnce(&g_once, section_init, NULL, NULL);
    EnterCriticalSection(&g_lock);
    for (pp = &g_views; *pp; pp = &(*pp)->next) {
        if ((*pp)->base == base && (*pp)->pid == pid) {
            cag_section_view *v = *pp;

            *pp = v->next;
            LeaveCriticalSection(&g_lock);
            free(v);
            return;
        }
    }
    LeaveCriticalSection(&g_lock);
}

/* ---------------------------------------------------------------- cleanup */

/* Remove the record for a section handle that is being closed. */
BOOL cag_section_close(HANDLE handle)
{
    cag_section *s, **pp;

    if (!handle)
        return FALSE;
    InitOnceExecuteOnce(&g_once, section_init, NULL, NULL);
    EnterCriticalSection(&g_lock);
    for (pp = &g_sections; *pp; pp = &(*pp)->next) {
        if ((*pp)->handle == handle) {
            s = *pp;
            *pp = s->next;
            LeaveCriticalSection(&g_lock);
            free(s->file);
            free(s);
            return TRUE;
        }
    }
    LeaveCriticalSection(&g_lock);
    return FALSE;
}

/* Drop every section created for a store that is going away. The kernel
 * handles are closed so nothing leaks when a caller forgets to unmap. */
void cag_section_forget_vfs(cag_vfs *vfs)
{
    cag_section *s, *next;
    cag_section_view *v, *vnext;
    HANDLE doomed[64];
    size_t count = 0;
    size_t i;

    InitOnceExecuteOnce(&g_once, section_init, NULL, NULL);
    EnterCriticalSection(&g_lock);
    for (s = g_sections; s; s = next) {
        next = s->next;
        if (s->vfs == vfs) {
            cag_section **pp;

            if (count < 64)
                doomed[count++] = s->handle;
            for (pp = &g_sections; *pp; pp = &(*pp)->next) {
                if (*pp == s) {
                    *pp = s->next;
                    break;
                }
            }
            free(s->file);
            free(s);
        }
    }
    for (v = g_views; v; v = vnext) {
        vnext = v->next;
        free(v);
    }
    g_views = NULL;
    LeaveCriticalSection(&g_lock);

    for (i = 0; i < count; i++)
        cag_close_hub_close_original(doomed[i]);
}
