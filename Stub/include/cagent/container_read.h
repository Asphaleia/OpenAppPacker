#ifndef CAG_CONTAINER_READ_H
#define CAG_CONTAINER_READ_H

/*
 * CAgent packer container -- READER half.
 *
 * Split out of include/cagent/container.h: everything
 * the stub needs to read a container is here. The writer declarations
 * (cag_container_builder_*, cag_container_build, cag_container_compression,
 * CAG_CONTAINER_COMPRESS_MIN) are pack-time code and are deliberately absent:
 * anything compiled against this header cannot even name the builder, so the
 * packer cannot leak into a stub link by accident. The on-disk layout below is
 * kept verbatim from the original header and is the contract both sides share.
 *
 * A packed executable is an ordinary cagent.exe stub with one container
 * appended as a PE overlay (data after the last section; the Windows loader
 * ignores it). The stub locates the container from the end of its own file,
 * unpacks the entries into the in-memory VFS / registry and runs the payload.
 * Nothing is ever extracted to disk.
 *
 * Layout (all integers little-endian, all paths UTF-16LE with one trailing
 * NUL counted in their byte length):
 *
 *   header (24 bytes)
 *     u32 magic          'CAGP' (0x50474143)
 *     u32 version        1
 *     u32 entry_count    1 .. CAG_CONTAINER_MAX_ENTRIES
 *     u32 reg_count      0 .. CAG_CONTAINER_MAX_VALUES
 *     u32 payload_index  index of the kind==EXE entry to run
 *     u32 flags          CAG_CONTAINER_FLAG_* (0 in a container written by an
 *                        older packer, where the word was reserved)
 *
 *   entry_count file entries
 *     u32     kind       CAG_CONTAINER_KIND_EXE / _DLL / _DATA / _SPLASH /
 *                        _DELETE_FILE / _DELETE_KEY / _DELETE_VALUE /
 *                        _COMMAND_LINE / _CACHE_DIR
 *     u32     path_len   bytes, even, >= 2, includes the trailing NUL
 *     wchar_t path[path_len / 2]
 *     u64     size       payload byte count: the file's *logical* size, i.e.
 *                        what the payload reads, whether or not the stored
 *                        bytes are compressed
 *     u64     offset     absolute offset from the start of the packed file
 *     u32     flags      version 2 entries only: CAG_CONTAINER_ENTRY_FLAG_*
 *     u32     reserved   version 2 entries only: zero
 *     u64     stored_size version 2 entries only: bytes at `offset` (the zlib
 *                        stream when compressed, otherwise equal to `size`)
 *
 *   reg_count registry values
 *     u32     key_len    bytes, even, >= 2, includes the trailing NUL
 *     wchar_t key[key_len / 2]
 *     u32     name_len   bytes, even; 0 means the default (unnamed) value
 *     wchar_t value_name[name_len / 2]
 *     u32     type       REG_SZ / REG_EXPAND_SZ / REG_DWORD / REG_BINARY ...
 *     u32     size       raw data byte count (REG_SZ includes its NUL)
 *     u8      data[size]
 *
 *   splash data block (at most one entry of kind _SPLASH, whose data block
 *   starts with this header followed by the encoded image; the entry's path
 *   is a label such as "splash.png", never a virtual path)
 *     u32     magic      'CSHL' (0x4C485343)
 *     u32     version    1
 *     u32     timeout_ms auto-hide delay; 0 means "until the payload exits"
 *     u32     flags      CAG_CONTAINER_SPLASH_HIDE_ON_WINDOW
 *
 *   Virtual-delete entries (kinds 5-7) never carry file bytes:
 *     _DELETE_FILE   path is the virtual path to hide; the data block holds
 *                    the optional real path (see the '=' form of --vdelete) as
 *                    UTF-16LE characters, no terminator, size == 0 when absent
 *     _DELETE_KEY    path is the registry key to hide; size must be 0
 *     _DELETE_VALUE  path is the registry key; the data block holds the value
 *                    name as UTF-16LE characters, size == 0 for the key's
 *                    default value
 *   The extra text of a delete entry is validated to be an even-sized run of
 *   non-NUL wide characters no longer than a path; a delete entry is never
 *   compressed.
 *
 *   Command-line entry (kind 8), at most one per container:
 *     path           a short label, "cmdline"; never a virtual path
 *     size/offset    the data block holds the overridden command line as
 *                    UTF-16LE characters with NO terminating NUL, validated
 *                    the same way as a delete entry's text (even-sized,
 *                    non-empty, no embedded NUL, at most 32767 characters)
 *     meta           the entry is never compressed and its flags word is 0
 *   When present, the stub launches the payload with this text instead of the
 *   payload's own command line, after expanding the documented command-line
 *   tokens. A container without the entry behaves exactly as it
 *   did before the kind existed.
 *
 *   Cache-directory entry (kind 9), at most one per container:
 *     path           the directory the inflated-entry cache writes to, as a
 *                    NUL-terminated UTF-16LE string -- validated exactly like
 *                    every other entry path (non-empty, even byte length, one
 *                    trailing NUL, no embedded NUL, at most 32766 characters)
 *     size           0
 *     stored_size    0: the directory is the path field, there is no data block
 *     flags          0: the entry is never compressed
 *   It is written only when the header carries CAG_CONTAINER_FLAG_CACHE_UNCOMPRESSED
 *   and the project named a directory; with the flag set and no entry, the
 *   stub uses its default (%LOCALAPPDATA%\OpenAppPacker\cache). A container
 *   without the entry behaves exactly as it did before the kind existed, and a
 *   kind-9 entry whose directory the stub cannot use falls back to that
 *   default rather than failing the launch.
 *
 *   file data blocks (8-byte aligned), addressed by entry.offset
 *
 *   end marker (12 bytes)
 *     u32 magic          'CAGE' (0x45474143)
 *     u64 total_length   header..end marker inclusive
 *
 * Validation rules enforced by the reader: the end marker must sit at the
 * very end of the file; total_length must place the header inside the file;
 * every on-disk length/offset/size must lie inside the container metadata/data
 * regions; every path must be NUL-terminated exactly once; a compressed entry
 * must be an ordinary file entry whose stored bytes begin with a zlib header
 * (CM == 8, CINFO <= 7, FDICT clear, FCHECK valid -- exactly the prefix
 * cag_inflate_zlib() accepts) and whose declared logical size is non-zero and
 * at most CAG_CONTAINER_MAX_ENTRY_SIZE. A truncated or foreign file therefore
 * cannot produce a half-valid container.
 *
 * A flag and its bytes must agree: an entry marked compressed whose stored
 * bytes do not start with a zlib header makes the whole container invalid
 * (CAG_ERR_IO). It is never "demoted" to an uncompressed entry, because the
 * bytes are then a stream whose framing would be handed to the payload as file
 * content, and because a flipped flag bit in a real pack would silently change
 * what the payload reads instead of reporting the damage.
 *
 * cag_container_open() reports CAG_ERR_NOT_FOUND only when the image carries no
 * container at all. An image that begins with CAG_CONTAINER_MAGIC ('CAGP') but
 * has no usable end marker is reported as CAG_ERR_IO: it is a damaged pack, not
 * a foreign file.
 *
 * Versioning: readers accept version 1 and version 2. Version 2 is version 1
 * with the three per-entry fields above appended, so an entry with flags == 0
 * decodes exactly as before and every version 1 container still loads (the
 * reader fills in flags = 0, stored_size = size). The writer emits version 1
 * while no entry is compressed and no header flag is set, which keeps an
 * uncompressed default pack byte-for-byte identical to what earlier versions of
 * the packer produced, and switches to version 2 when at least one entry
 * carries the compressed flag or the header carries a CAG_CONTAINER_FLAG_* bit.
 *
 * The reader never copies payload bytes: entries point into the image the
 * caller passed in, which must outlive the container object. That image may be
 * a mapped file: a single MapViewOfFile(..., 0, 0, 0) is still one contiguous
 * byte range, so every accessor keeps returning a pointer into it. Whoever
 * mapped the image owns the mapping and must not unmap it while the container
 * object or any pointer derived from it (entry data, a path, the splash image)
 * is still in use.
 *
 * The image must be mappable as ONE view, which is why this build carries a
 * per-architecture ceiling (CAG_CONTAINER_MAX_IMAGE_SIZE below): the reader
 * addresses entries with base + (size_t)offset, and on a 32-bit target size_t
 * is 32 bits. Every entry offset is validated to be inside the image, so the
 * ceiling is what makes those casts safe on Win32; no offset can wrap.
 */

#include "cag.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CAG_CONTAINER_MAGIC       0x50474143u /* 'CAGP' */
#define CAG_CONTAINER_END_MAGIC   0x45474143u /* 'CAGE' */
#define CAG_CONTAINER_VERSION     2u /* current writer output */
#define CAG_CONTAINER_VERSION_LEGACY 1u /* still read: entries have no flags */

/* Per-entry flags (version 2). No other bit is defined; an unknown bit makes
 * the container invalid rather than being silently ignored. */
#define CAG_CONTAINER_ENTRY_FLAG_COMPRESSED 0x00000001u

/*
 * Header flags (the word at offset 20). The word was reserved in earlier
 * containers, so every container written before this flag existed carries
 * zero and the behaviour is off -- which is exactly the default.
 *
 * CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES: the stub redirects every file open
 * with write / delete / append intent into the in-process store (copy on
 * write from the real file), so the payload's writes, creates, deletes,
 * renames and directory operations never reach the real disk. The same bit
 * also redirects every write-class registry operation (value writes, key
 * creates, deletes, renames) into that store, so the real hive is untouched
 * too.
 * A packer that sets it emits container version 2.
 *
 * CAG_CONTAINER_FLAG_DEBUG_LOG: the stub writes a bounded, timestamped log to
 * %TEMP%\openapppacker-<pid>.log for the whole run -- startup, the resolved
 * container entries, hook installation results and every redirected /
 * virtualised / hidden decision (path, operation, result). See
 * include/cagent/debuglog.h. The log stops at 4 MiB.
 * A packer that sets it emits container version 2.
 *
 * CAG_CONTAINER_FLAG_HIDE_VIRTUAL_FILES: while a standard file dialog
 * (comdlg32 GetOpenFileName/GetSaveFileName, or an IFileOpenDialog /
 * IFileSaveDialog object created through CoCreateInstance) is enumerating a
 * directory, names that exist only in the store -- embedded files anchored in
 * a real directory, files created by write redirection, store-only
 * directories -- are omitted from that dialog's listing. The payload's own
 * enumerations are unchanged.
 * A packer that sets it emits container version 2.
 *
 * CAG_CONTAINER_FLAG_CACHE_UNCOMPRESSED: a compressed entry is inflated once
 * per user into a directory and reused on later runs instead of being
 * inflated again. The directory is the one a kind 9 entry carries; with no
 * such entry it is %LOCALAPPDATA%\OpenAppPacker\cache, exactly as before. The
 * stub validates the carried directory (absolute drive path, no device path,
 * no traversal, creatable and writable) and falls back to that default with a
 * debug-log line when it cannot use it. The cache is validated (size +
 * SHA-256), capped at 256 MiB LRU, and any cache failure falls back to the
 * ordinary in-memory inflation, so it can never fail a launch.
 *
 * A packer that sets it emits container version 2.
 *
 * CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE: "run packed exe in virtual
 * environment". The stub the OS started becomes a launcher only: it hands the
 * whole packed image and its expanded command line to a suspended copy of
 * itself (a pagefile-backed section, named in the child's environment) and
 * waits for it. The child builds its own VFS and registry, installs the same
 * detours, maps the payload with tlsmap and rewrites the Ldr main-module entry
 * so the payload is the process image the payload observes -- its own PID,
 * GetModuleFileName, GetCommandLine and module list -- while the kernel image
 * path stays the packed exe's. Selected at pack time, never detected at run
 * time.
 * A packer that sets it emits container version 2.
 *
 * CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT: "share the virtual environment with
 * child processes" (stage 1: a copy at spawn). While the payload runs, a child
 * it creates whose image is one of the container's own EXE entries is created
 * as another copy of this stub with the packed image and a snapshot of the
 * store handed over in the same one-shot section bit 4 uses, so the child sees
 * the same virtual files and registry values as of the moment it was created.
 * A child's own writes stay in the child; a write the parent makes after the
 * spawn is not visible to it. Every child that is not an embedded EXE -- and
 * every case where the hand-off cannot be built -- is created by the original
 * CreateProcess, untouched. With the bit clear no spawn detour is installed at
 * all.
 * A packer that sets it emits container version 2.
 *
 * Readers ignore bits they do not know: a container written by a newer packer
 * still loads, with only the behaviour this build understands. The writer
 * refuses to emit an unknown bit.
 */
#define CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES    0x00000001u
#define CAG_CONTAINER_FLAG_DEBUG_LOG            0x00000002u
#define CAG_CONTAINER_FLAG_HIDE_VIRTUAL_FILES   0x00000004u /* bit 2 */
#define CAG_CONTAINER_FLAG_CACHE_UNCOMPRESSED   0x00000008u /* bit 3 */
#define CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE   0x00000010u /* bit 4 */
#define CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT    0x00000020u /* bit 5 */

/* Every flag bit this build defines. */
#define CAG_CONTAINER_FLAGS_KNOWN \
    (CAG_CONTAINER_FLAG_VIRTUALIZE_WRITES | CAG_CONTAINER_FLAG_DEBUG_LOG | \
     CAG_CONTAINER_FLAG_HIDE_VIRTUAL_FILES | CAG_CONTAINER_FLAG_CACHE_UNCOMPRESSED | \
     CAG_CONTAINER_FLAG_RUN_AS_VIRTUAL_EXE | CAG_CONTAINER_FLAG_SHARE_ENVIRONMENT)
#define CAG_CONTAINER_HEADER_SIZE 24u
#define CAG_CONTAINER_END_SIZE    12u

#define CAG_CONTAINER_MAX_ENTRIES 4096u
#define CAG_CONTAINER_MAX_VALUES  65536u

/*
 * The largest logical (inflated) size a compressed entry may declare. An
 * uncompressed entry's size is already bounded by the blob (stored_size ==
 * size); a compressed entry's is not -- the stream expands past the bytes on
 * disk -- so it is bounded here instead. The number is not new: it is the
 * ceiling the rest of the stub already puts on a single in-memory object.
 * PNG_MAX_RAW_BYTES (src/png.c), CAG_SECTION_MAX_FILE (src/vfs_section.c) and
 * CAG_CACHE_DEFAULT_CAP (src/vfs_internal.h) are all 256 MiB. An entry above
 * this could never be inflated into the store, mapped as a section or cached,
 * so accepting it would only move the failure later.
 */
#define CAG_CONTAINER_MAX_ENTRY_SIZE (256ull * 1024ull * 1024ull)

/*
 * The largest packed image this build will map and parse.
 *
 * The reader is pointer-based: cag_container_open() keeps one base pointer and
 * every accessor returns base + offset. That only works while the whole file is
 * mapped in one contiguous view, so the ceiling is a mapping/address-space
 * property, not a format limit -- the format itself addresses entries with u64
 * offsets and sizes (4 GiB-class per field).
 *
 *   CAG_CONTAINER_MAX_IMAGE_SIZE_X64 (1 TiB)
 *       A sanity bound far above any packed application. A 64-bit process has a
 *       128 TiB user address space, one MapViewOfFile(0, 0, 0) is contiguous,
 *       and size_t is 64 bits, so no validated offset can wrap.
 *
 *   CAG_CONTAINER_MAX_IMAGE_SIZE_X86 (1 GiB)
 *       A 32-bit process has 2 GiB of user address space and the view has to be
 *       contiguous; a larger image can never be mapped there. More importantly
 *       size_t is 32 bits, so base + (size_t)offset would silently wrap for an
 *       offset above 4 GiB. Rather than leave that wrap to chance, the Win32
 *       build refuses an image over this documented per-architecture ceiling
 *       with an explicit error (main.c checks it before it even maps) and the
 *       reader enforces the same bound as a second line of defence. This is a
 *       Win32-only policy: the x64 build has no 256 MiB-class wall at all.
 */
#define CAG_CONTAINER_MAX_IMAGE_SIZE_X64 (1ull << 40) /* 1 TiB */
#define CAG_CONTAINER_MAX_IMAGE_SIZE_X86 (1ull << 30) /* 1 GiB */

#if defined(_WIN64)
#define CAG_CONTAINER_MAX_IMAGE_SIZE CAG_CONTAINER_MAX_IMAGE_SIZE_X64
#else
#define CAG_CONTAINER_MAX_IMAGE_SIZE CAG_CONTAINER_MAX_IMAGE_SIZE_X86
#endif

/* TRUE when this build can map and parse an image of `size` bytes. Callers
 * that map the file themselves must ask this before MapViewOfFile; the reader
 * applies the same bound in cag_container_open(). */
BOOL cag_container_image_size_supported(uint64_t size);

/* Splash data block header, see the layout above. */
#define CAG_CONTAINER_SPLASH_MAGIC       0x4C485343u /* 'CSHL' */
#define CAG_CONTAINER_SPLASH_VERSION     1u
#define CAG_CONTAINER_SPLASH_HEADER_SIZE 16u

#define CAG_CONTAINER_SPLASH_HIDE_ON_WINDOW 0x00000001u

typedef enum cag_container_kind {
    CAG_CONTAINER_KIND_EXE          = 1,
    CAG_CONTAINER_KIND_DLL          = 2,
    CAG_CONTAINER_KIND_DATA         = 3,
    CAG_CONTAINER_KIND_SPLASH       = 4,
    CAG_CONTAINER_KIND_DELETE_FILE  = 5, /* hide a file/directory and its subtree */
    CAG_CONTAINER_KIND_DELETE_KEY   = 6, /* hide a registry key and its subtree */
    CAG_CONTAINER_KIND_DELETE_VALUE = 7, /* hide one registry value */
    CAG_CONTAINER_KIND_COMMAND_LINE = 8, /* replace the payload's command line */
    CAG_CONTAINER_KIND_CACHE_DIR    = 9  /* the inflated-entry cache directory */
} cag_container_kind;

typedef struct cag_container_entry {
    uint32_t kind;
    const wchar_t *path;  /* points into the image; NUL-terminated */
    uint32_t path_len;    /* wchar_t count including the NUL */
    uint32_t flags;       /* CAG_CONTAINER_ENTRY_FLAG_*; 0 in version 1 */
    uint64_t size;        /* logical payload size (always the file's size) */
    uint64_t stored_size; /* bytes at `offset`; == size when not compressed */
    uint64_t offset;      /* absolute offset from the start of the image */
} cag_container_entry;

typedef struct cag_container_value {
    const wchar_t *key;   /* points into the image; NUL-terminated */
    const wchar_t *name;  /* NULL for the default value */
    uint32_t type;
    const void *data;     /* points into the image */
    uint32_t size;
} cag_container_value;

typedef struct cag_container cag_container;

/*
 * Parses the container that must end exactly at the end of image.
 *
 *   CAG_OK           a valid container was found; *out owns the view
 *   CAG_ERR_NOT_FOUND no container at all (not a packed file): the image does
 *                    not end with an end marker and does not begin with
 *                    CAG_CONTAINER_MAGIC
 *   CAG_ERR_IO       the file looks like it carries a container but the
 *                    container is truncated, corrupt or from another version.
 *                    An image that begins with 'CAGP' and has no valid end
 *                    marker is this case, never CAG_ERR_NOT_FOUND.
 *
 * *out must be released with cag_container_close(). The returned object
 * points into image; keep the buffer alive.
 */
cag_result cag_container_open(const void *image, size_t size, cag_container **out);

/*
 * Like cag_container_open(), but also recognises a container header sitting
 * directly behind the PE image whose tail was lost (a truncated pack). That
 * case reports CAG_ERR_IO instead of CAG_ERR_NOT_FOUND so the stub can print a
 * clear error instead of falling back to the command line.
 */
cag_result cag_container_scan(const void *image, size_t size, cag_container **out);

void cag_container_close(cag_container *container);

/* Bytes before the container (the stub executable), 0 when malformed. */
size_t cag_container_prefix_size(const cag_container *container);

size_t cag_container_entry_count(const cag_container *container);
const cag_container_entry *cag_container_entry_at(const cag_container *container, size_t index);
/* The stored bytes: a zlib stream when the entry is compressed. */
const void *cag_container_entry_data(const cag_container *container,
                                     const cag_container_entry *entry);

/* TRUE when the entry is a compressed payload entry. cag_container_open() only
 * returns a container in which every such entry passed the open-time checks:
 * its stored bytes begin with a zlib header this build's inflater accepts
 * (CM == 8, CINFO <= 7, FDICT clear, FCHECK valid) and its logical size is
 * non-zero and at most CAG_CONTAINER_MAX_ENTRY_SIZE. That makes the predicate
 * safe to trust for routing before the entry is opened. It is not a promise
 * that the whole stream is intact -- only cag_inflate_zlib() proves the
 * Adler-32 and the exact expanded size, at first use -- but FALSE always means
 * "plain bytes", never "compressed but unverified". Always FALSE for version 1
 * entries. */
BOOL cag_container_entry_is_compressed(const cag_container_entry *entry);

/*
 * The optional UTF-16 text behind a delete entry:
 *   CAG_CONTAINER_KIND_DELETE_FILE   the real path of the hidden file, or
 *                                    NULL when the entry names only a
 *                                    virtual path
 *   CAG_CONTAINER_KIND_DELETE_VALUE  the value name, NULL/0 for the key's
 *                                    default value
 *   anything else                    NULL
 * The text is NOT NUL-terminated; *chars receives its character count.
 */
const wchar_t *cag_container_entry_extra(const cag_container *container,
                                        const cag_container_entry *entry,
                                        size_t *chars);

/*
 * The overridden command line the container carries (kind 8), or NULL when it
 * carries none. The text is NOT NUL-terminated; *chars receives its character
 * count. Expansion of the <Token> forms happens in the stub, at launch time
 * (cag_cmdline_expand), never here: the entry stores exactly what the packer
 * wrote.
 */
const wchar_t *cag_container_command_line(const cag_container *container, size_t *chars);

/*
 * The inflated-entry cache directory the container carries (kind 9), or NULL
 * when it carries none -- the stub then uses its default. The text is
 * NUL-terminated and points into the image; *chars receives its character
 * count excluding the terminator. The reader has already validated it as a
 * string (non-empty, one terminating NUL, no embedded NUL, at most 32766
 * characters); whether it names a usable directory is decided by the cache
 * when it is enabled, because only then can the path be probed.
 */
const wchar_t *cag_container_cache_directory(const cag_container *container, size_t *chars);

size_t cag_container_value_count(const cag_container *container);
const cag_container_value *cag_container_value_at(const cag_container *container, size_t index);

/* Index of the entry the stub must run (always < entry_count for a valid
 * container). */
size_t cag_container_payload_index(const cag_container *container);

/* The header flags (CAG_CONTAINER_FLAG_*), 0 when the pack was written without
 * any. Unknown bits a newer packer may have set are masked out. */
uint32_t cag_container_flags(const cag_container *container);

/*
 * The splash screen the stub must show before the payload runs. Returns FALSE
 * when the container carries no splash entry; *out is untouched then. The
 * image bytes point into the container's image and the label points at the
 * entry's path (the source file name, never a virtual path).
 */
typedef struct cag_container_splash {
    const wchar_t *label;
    uint32_t timeout_ms;
    uint32_t flags;
    const void *image;
    size_t image_size;
} cag_container_splash;

BOOL cag_container_splash_at(const cag_container *container, cag_container_splash *out);

#ifdef __cplusplus
}
#endif

#endif /* CAG_CONTAINER_READ_H */
