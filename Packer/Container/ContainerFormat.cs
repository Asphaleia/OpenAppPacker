/*
 * ContainerFormat.cs -- the on-disk contract of the CAgent packer overlay.
 *
 * Everything here mirrors include/cagent/container.h in the stub. The stub is
 * the authority: a value that disagrees with that header is a bug here, not a
 * new format.
 *
 * Layout of a packed executable (all integers little-endian, all strings
 * UTF-16LE with one trailing NUL counted in their byte length):
 *
 *   header (24 bytes)
 *     u32 magic          'CAGP'
 *     u32 version        1 or 2
 *     u32 entry_count
 *     u32 reg_count
 *     u32 payload_index
 *     u32 flags          bit 0 = virtualize writes, bit 1 = debug log,
 *                        bit 2 = hide virtual files, bit 3 = cache inflated
 *                        entries, bit 4 = run as virtual exe, bit 5 = share
 *                        the virtual environment with child processes
 *
 *   entry_count entry records
 *     u32 kind, u32 path_bytes, wchar_t path[path_bytes/2]
 *     u64 size (logical), u64 offset (absolute in the packed file)
 *     [version 2] u32 flags, u32 reserved, u64 stored_size
 *
 *   reg_count registry values
 *     u32 key_bytes, wchar_t key[key_bytes/2]
 *     u32 name_bytes (0 = default value), wchar_t name[name_bytes/2]
 *     u32 type, u32 size, u8 data[size]
 *
 *   data blocks, each 8-byte aligned relative to the start of the container
 *
 *   end marker (12 bytes)
 *     u32 magic          'CAGE'
 *     u64 total_length   header .. end marker inclusive
 *
 * Kind 8 (CommandLine) is the only entry that is not a file: at most one per
 * container, its path is the label "cmdline", and its data block is the
 * overridden command line as a bare UTF-16LE run (no terminator) of 1..32767
 * characters. It is never compressed, and its presence selects container
 * version 2.
 *
 * Kind 9 (CacheDir) is not a file either: at most one per container, its path
 * field IS the directory the inflated-entry cache writes to, as a
 * NUL-terminated UTF-16LE string, and it carries no data block (size 0,
 * stored_size 0, flags 0). It is written only when the header carries
 * CacheUncompressed and the project named a directory; with the flag and no
 * entry the stub uses %LOCALAPPDATA%\OpenAppPacker\cache. It never changes the
 * header layout, so a reader that predates it rejects the unknown kind rather
 * than misreading a header it thinks it knows.
 */

using System;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>The kind word stored in every entry record (CAG_CONTAINER_KIND_*).</summary>
    public enum ContainerEntryKind : uint
    {
        /// <summary>Kind 1: the payload executable the stub runs.</summary>
        Exe = 1,

        /// <summary>Kind 2: a DLL exposed through the virtual file system.</summary>
        Dll = 2,

        /// <summary>Kind 3: a data file (the "registry seed" slot) exposed through the VFS.</summary>
        Data = 3,

        /// <summary>Kind 4: the splash block: a 16-byte 'CSHL' header followed by the PNG.</summary>
        Splash = 4,

        /// <summary>Kind 5: hide a file or directory (and its subtree).</summary>
        DeleteFile = 5,

        /// <summary>Kind 6: hide a registry key (and its subtree).</summary>
        DeleteKey = 6,

        /// <summary>Kind 7: hide one registry value.</summary>
        DeleteValue = 7,

        /// <summary>
        /// Kind 8: the command line the payload must run with instead of its
        /// own. Not a file: the path is the label "cmdline" and the data block
        /// is a bare UTF-16LE run (no terminator). The stub expands the tokens
        /// documented in Stub\docs\COMMAND_LINE.md at launch.
        /// </summary>
        CommandLine = 8,

        /// <summary>
        /// Kind 9: the directory the inflated-entry cache writes to. Not a
        /// file: the path field is the directory itself, stored as a
        /// NUL-terminated UTF-16LE string, and the entry carries no data block
        /// (size 0, stored size 0, never compressed). Written only when
        /// <see cref="ContainerFlag.CacheUncompressed"/> is set and the
        /// project names a directory; with the flag and no entry the stub uses
        /// %LOCALAPPDATA%\OpenAppPacker\cache.
        /// </summary>
        CacheDir = 9
    }

    /// <summary>Header flags (the word at offset 20).</summary>
    [Flags]
    public enum ContainerFlag : uint
    {
        None = 0u,

        /// <summary>
        /// Every write, delete, rename and directory operation the payload
        /// performs is redirected into the in-process store.
        /// </summary>
        VirtualizeWrites = 0x00000001u,

        /// <summary>
        /// The stub writes a bounded, timestamped log to
        /// %TEMP%\openapppacker-&lt;pid&gt;.log for the whole run.
        /// </summary>
        DebugLog = 0x00000002u,

        /// <summary>
        /// While a standard file dialog (comdlg32 or IFileOpenDialog) lists a
        /// directory, names that exist only in the virtual store are omitted
        /// from that listing. The payload's own enumerations are unchanged.
        /// Bit 2.
        /// </summary>
        HideVirtualFiles = 0x00000004u,

        /// <summary>
        /// Compressed entries are inflated once per user into a directory and
        /// reused on later runs, instead of being inflated again. The directory
        /// is the one a kind-9 entry carries (see
        /// <see cref="ContainerEntryKind.CacheDir"/>); with no such entry it is
        /// %LOCALAPPDATA%\OpenAppPacker\cache. Bit 3.
        /// </summary>
        CacheUncompressed = 0x00000008u,

        /// <summary>
        /// The payload runs as its own virtual executable image instead of
        /// being hosted inline by the stub. Selected at pack time via the
        /// RunAsVirtualExe project property. Bit 4;
        /// the stub honours it (it is a launch-mode choice, not an entry
        /// kind, so the container writer needs no other change).
        /// </summary>
        RunAsVirtualExe = 0x00000010u,

        /// <summary>
        /// A child the payload starts is handed the parent's virtual view as it
        /// lives in a shared-memory arena every participant maps, so file writes are
        /// whose image resolves to one of the container's own EXE entries and
        /// whose bytes are a PE is attached; a deny list (conhost, dllhost,
        /// rundll32, WerFault, csrss, smss) and any build failure fall through
        /// to the real CreateProcess untouched. Files the parent creates after
        /// the child starts are not visible to that child. Bit 5.
        /// </summary>
        ShareEnvironment = 0x00000020u
    }

    /// <summary>Per-entry flags, version 2 entry records only.</summary>
    [Flags]
    public enum ContainerEntryFlag : uint
    {
        None = 0u,

        /// <summary>The stored bytes are a zlib stream that expands to the logical size.</summary>
        Compressed = 0x00000001u
    }

    /// <summary>
    /// Registry value types, numerically identical to Microsoft.Win32.RegistryValueKind
    /// (REG_NONE = 0 ... REG_QWORD = 11). Defined here so the container writer has no
    /// dependency on the registry API.
    /// REG_LINK (6) is excluded because the container format stores no REG_OPTION_CREATE_LINK
    /// key attribute and the stub's NtOpenKey/NtCreateKey hooks do not follow symbolic links.
    /// </summary>
    public enum RegKind : uint
    {
        None = 0,                      /* REG_NONE */
        String = 1,                    /* REG_SZ */
        ExpandString = 2,              /* REG_EXPAND_SZ */
        Binary = 3,                    /* REG_BINARY */
        DWord = 4,                     /* REG_DWORD, little-endian */
        DWordBigEndian = 5,            /* REG_DWORD_BIG_ENDIAN, big-endian */
        MultiString = 7,               /* REG_MULTI_SZ */
        ResourceList = 8,              /* REG_RESOURCE_LIST */
        FullResourceDescriptor = 9,    /* REG_FULL_RESOURCE_DESCRIPTOR */
        ResourceRequirementsList = 10, /* REG_RESOURCE_REQUIREMENTS_LIST */
        QWord = 11                     /* REG_QWORD, little-endian */
    }

    /// <summary>Constants from the stub's container.h.</summary>
    public static class ContainerFormat
    {
        public const uint Magic = 0x50474143u;      /* 'CAGP' */
        public const uint EndMagic = 0x45474143u;   /* 'CAGE' */

        /// <summary>Version written when an entry is compressed or a header flag is set.</summary>
        public const uint Version = 2u;

        /// <summary>Version written for an ordinary uncompressed pack.</summary>
        public const uint LegacyVersion = 1u;

        public const int HeaderSize = 24;
        public const int EndSize = 12;

        public const int MaxEntries = 4096;
        public const int MaxValues = 65536;

        /// <summary>Entries at least this large are candidates for compression.</summary>
        public const int CompressMin = 1024;

        /// <summary>
        /// Largest logical size a compressed entry may declare
        /// (CAG_CONTAINER_MAX_ENTRY_SIZE in Stub/include/cagent/container_read.h).
        /// A compressed entry's logical size is not bounded by the bytes it
        /// stores -- the stream expands past them -- so the reader bounds it
        /// here instead and rejects the whole container above it. An entry
        /// larger than this is stored raw: the reader's uncompressed path is
        /// bounded by the blob and carries no such ceiling.
        /// </summary>
        public const long MaxCompressedEntrySize = 256L * 1024L * 1024L;

        /// <summary>
        /// Largest packed image the x64 stub maps (CAG_CONTAINER_MAX_IMAGE_SIZE_X64
        /// in Stub/include/cagent/container_read.h). The stub maps its own file
        /// as one contiguous view and every entry is served from that view, so
        /// this is an address-space sanity bound, not a format limit: the
        /// container addresses entries with u64 offsets.
        /// </summary>
        public const long MaxPackedImageSizeX64 = 1L << 40; /* 1 TiB */

        /// <summary>
        /// Largest packed image the 32-bit stub maps (CAG_CONTAINER_MAX_IMAGE_SIZE_X86).
        /// A 32-bit process has 2 GiB of user address space and the view must be
        /// contiguous, so a larger image cannot be mapped; the Win32 stub
        /// refuses it with an explicit message instead of letting
        /// base + (size_t)offset wrap. This is the one per-architecture ceiling
        /// that remains, and it does not exist on the x64 stub.
        /// </summary>
        public const long MaxPackedImageSizeX86 = 1L << 30; /* 1 GiB */

        /// <summary>Maximum wchar_t units in a serialized string, including its NUL.</summary>
        public const int MaxPathChars = 32767;

        /// <summary>
        /// Longest string a field may carry. The count includes the terminating
        /// NUL the format writes, so one character less than MaxPathChars.
        /// </summary>
        public const int MaxPathLength = MaxPathChars - 1;

        /// <summary>
        /// Longest bare wide run a delete entry or the command line may carry.
        /// A run has no terminating NUL, so it may use the full
        /// <see cref="MaxPathChars"/>; a NUL-terminated field such as an entry
        /// path, a registry key or a registry value name is capped at
        /// <see cref="MaxPathLength"/> instead.
        /// </summary>
        public const int MaxExtraChars = MaxPathChars;

        public const uint SplashMagic = 0x4C485343u; /* 'CSHL' */
        public const uint SplashVersion = 1u;
        public const int SplashHeaderSize = 16;
        public const uint SplashHideOnWindow = 0x00000001u;

        /// <summary>Every header flag bit this build understands.</summary>
        public const ContainerFlag KnownFlags = ContainerFlag.VirtualizeWrites | ContainerFlag.DebugLog |
                                                ContainerFlag.HideVirtualFiles | ContainerFlag.CacheUncompressed |
                                                ContainerFlag.RunAsVirtualExe | ContainerFlag.ShareEnvironment;

        /// <summary>Every per-entry flag bit this build understands.</summary>
        public const ContainerEntryFlag KnownEntryFlags = ContainerEntryFlag.Compressed;
    }
}
