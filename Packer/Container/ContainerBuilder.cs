/*
 * ContainerBuilder.cs -- byte-compatible writer for the CAgent packer overlay.
 *
 * This is a port of cag_container_builder_* in src/container.c. The layout it
 * emits is the one the stub's reader validates:
 *
 *   header, entry records, registry values, 8-byte-aligned data blocks, end marker
 *
 * Two details are deliberately copied from the C builder because they are part
 * of the bytes a reader sees, not implementation choices:
 *
 *   1. The metadata size reserves 8 bytes more per registry value than the
 *      value record actually occupies. Offsets of the data blocks are computed
 *      from that cursor, so dropping the slack would move every data offset and
 *      break byte-identity with files cagent_pack.exe has produced.
 *
 *   2. Data blocks are aligned on 8 bytes relative to the start of the
 *      container, not relative to the start of the file. When a stub whose
 *      length is not a multiple of 8 is used, the absolute offsets are
 *      therefore unaligned -- which is what the C builder emits.
 *
 * Version selection is also inherited: version 1 while nothing needs the v2
 * record, version 2 as soon as an entry is compressed or a header flag is set.
 * That keeps an ordinary unpacked/default pack byte-for-byte identical to the
 * output of the older packer.
 */

using System;
using System.Collections.Generic;
using System.IO;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>What adding one entry did, for the packer's log.</summary>
    public struct ContainerAddResult
    {
        public ContainerAddResult(long rawSize, long storedSize, bool compressed)
            : this(rawSize, storedSize, compressed, null)
        {
        }

        public ContainerAddResult(long rawSize, long storedSize, bool compressed, string compressionNote)
        {
            RawSize = rawSize;
            StoredSize = storedSize;
            Compressed = compressed;
            CompressionNote = compressionNote;
        }

        /// <summary>Logical size the payload will see when it reads the entry.</summary>
        public long RawSize { get; }

        /// <summary>Bytes the entry actually occupies in the container.</summary>
        public long StoredSize { get; }

        /// <summary>True when the stored bytes are a zlib stream.</summary>
        public bool Compressed { get; }

        /// <summary>
        /// Why a requested compression was not applied and the entry is stored
        /// raw instead, phrased for the pack log; null when compression was not
        /// requested or it happened. A caller that shows the entry's stored size
        /// should show this too: "stored raw" with no reason reads like a bug.
        /// </summary>
        public string CompressionNote { get; }

        /// <summary>Bytes saved by compression; 0 when stored raw.</summary>
        public long Saved
        {
            get { return RawSize - StoredSize; }
        }
    }

    /// <summary>
    /// Builds the container appended to a cagent stub. Entries are appended in
    /// call order and that order is preserved on disk, which is what makes the
    /// output comparable with cagent_pack.exe.
    /// </summary>
    public sealed class ContainerBuilder
    {
        private sealed class Entry
        {
            public ContainerEntryKind Kind;
            public string Path;
            public byte[] Stored;      /* bytes written at Offset */
            public long LogicalSize;   /* size the payload reads */
            public ContainerEntryFlag Flags;
            public long Offset;        /* absolute in the packed file, set by Build */
        }

        private sealed class Value
        {
            public string Key;
            public string Name;        /* null for the key's default value */
            public uint Type;
            public byte[] Data;
        }

        private static readonly byte[] Empty = new byte[0];

        private readonly List<Entry> _entries = new List<Entry>();
        private readonly List<Value> _values = new List<Value>();
        private readonly Dictionary<string, Entry> _filePaths =
            new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        private ContainerFlag _flags;
        private int _payloadIndex = -1;
        private bool _splashAdded;
        private bool _commandLineAdded;
        private bool _cacheDirAdded;
        private string _cacheDir;

        /// <summary>Header flags that will be written (offset 20).</summary>
        public ContainerFlag Flags
        {
            get { return _flags; }
        }

        /// <summary>Number of entries added so far.</summary>
        public int EntryCount
        {
            get { return _entries.Count; }
        }

        /// <summary>Number of registry values added so far.</summary>
        public int ValueCount
        {
            get { return _values.Count; }
        }

        /// <summary>Index of the kind=Exe entry, or -1 while none has been added.</summary>
        public int PayloadIndex
        {
            get { return _payloadIndex; }
        }

        /// <summary>True once a payload executable has been added.</summary>
        public bool HasPayload
        {
            get { return _payloadIndex >= 0; }
        }

        // ------------------------------------------------------------- flags

        /// <summary>
        /// Replaces the container's header flags. Unknown bits are rejected the
        /// way the stub's writer-side rules require; clearing every bit keeps the
        /// pack on container version 1.
        /// </summary>
        public void SetFlags(ContainerFlag flags)
        {
            if (((uint)flags & ~(uint)ContainerFormat.KnownFlags) != 0)
                throw new ArgumentException("unknown container flag bits: 0x" +
                                            ((uint)flags & ~(uint)ContainerFormat.KnownFlags).ToString("x8"),
                                            "flags");
            _flags = flags;
        }

        /// <summary>Adds one header flag without disturbing the others.</summary>
        public void SetFlag(ContainerFlag flag)
        {
            SetFlags(_flags | flag);
        }

        // ---------------------------------------------------------- payload

        /// <summary>
        /// Adds the payload executable (kind 1). It is exposed at
        /// <paramref name="virtualPath"/> and becomes the entry the stub runs.
        /// </summary>
        public ContainerAddResult AddPayload(string virtualPath, string sourcePath, bool compress = false)
        {
            return AddPayload(virtualPath, ReadSource(sourcePath), compress);
        }

        /// <summary>Adds the payload executable from memory.</summary>
        public ContainerAddResult AddPayload(string virtualPath, byte[] data, bool compress = false)
        {
            return AddStreamEntry(ContainerEntryKind.Exe, virtualPath, data, compress);
        }

        // -------------------------------------------------------------- dll

        /// <summary>Adds a DLL (kind 2) from a file.</summary>
        public ContainerAddResult AddDll(string virtualPath, string sourcePath, bool compress = false)
        {
            return AddDll(virtualPath, ReadSource(sourcePath), compress);
        }

        /// <summary>Adds a DLL (kind 2) from memory.</summary>
        public ContainerAddResult AddDll(string virtualPath, byte[] data, bool compress = false)
        {
            return AddStreamEntry(ContainerEntryKind.Dll, virtualPath, data, compress);
        }

        // ------------------------------------------------------------- file

        /// <summary>Adds a data file (kind 3) from a file.</summary>
        public ContainerAddResult AddFile(string virtualPath, string sourcePath, bool compress = false)
        {
            return AddFile(virtualPath, ReadSource(sourcePath), compress);
        }

        /// <summary>Adds a data file (kind 3) from memory.</summary>
        public ContainerAddResult AddFile(string virtualPath, byte[] data, bool compress = false)
        {
            return AddStreamEntry(ContainerEntryKind.Data, virtualPath, data, compress);
        }

        // --------------------------------------------------------- registry

        /// <summary>
        /// Adds a registry value. <paramref name="valueName"/> may be null or
        /// empty for the key's default value. REG_SZ/REG_EXPAND_SZ data must
        /// include its terminating NUL, exactly as RegSetValueExW takes it.
        /// </summary>
        public void AddRegistry(string keyPath, string valueName, RegKind kind, byte[] data)
        {
            ContainerPaths.ValidateRegistryKey(keyPath, "keyPath");

            if (valueName != null && valueName.Length != 0)
                ContainerPaths.ValidateRegistryValueName(valueName, "valueName");

            if (_values.Count >= ContainerFormat.MaxValues)
                throw new InvalidOperationException("a container holds at most " + ContainerFormat.MaxValues +
                                                    " registry values; cannot add '" + keyPath + "'");

            _values.Add(new Value
            {
                Key = keyPath,
                Name = string.IsNullOrEmpty(valueName) ? null : valueName,
                Type = (uint)kind,
                Data = data == null ? Empty : (byte[])data.Clone()
            });
        }

        /// <summary>Adds a REG_SZ value; the terminating NUL is added here.</summary>
        public void AddRegistry(string keyPath, string valueName, string value)
        {
            if (value == null)
                throw new ArgumentNullException("value");

            AddRegistry(keyPath, valueName, RegKind.String, WideText.GetBytes(value, true));
        }

        /// <summary>Adds a REG_DWORD value (four bytes, little-endian).</summary>
        public void AddRegistry(string keyPath, string valueName, int value)
        {
            byte[] data = new byte[4];

            ByteIo.WriteU32(data, 0, unchecked((uint)value));
            AddRegistry(keyPath, valueName, RegKind.DWord, data);
        }

        // ----------------------------------------------------------- splash

        /// <summary>
        /// Adds the splash image from a PNG file. The entry's path is the file
        /// name (a label for diagnostics), never a virtual path.
        /// </summary>
        public void AddSplash(string pngPath, int timeoutMs, bool hideOnWindow)
        {
            if (pngPath == null)
                throw new ArgumentNullException("pngPath");

            string label = Path.GetFileName(pngPath);

            if (string.IsNullOrEmpty(label))
                throw new ArgumentException("splash path has no file name", "pngPath");

            AddSplash(label, ReadSource(pngPath), timeoutMs, hideOnWindow);
        }

        /// <summary>
        /// Adds the splash block: a 'CSHL' header carrying the auto-hide delay,
        /// followed by the encoded image.
        /// </summary>
        public void AddSplash(string label, byte[] pngBytes, int timeoutMs, bool hideOnWindow)
        {
            if (pngBytes == null)
                throw new ArgumentNullException("pngBytes");
            if (pngBytes.Length == 0)
                throw new ArgumentException("splash image is empty", "pngBytes");
            if (timeoutMs < 0)
                throw new ArgumentOutOfRangeException("timeoutMs", "splash timeout cannot be negative");

            string problem;

            if (!PngImage.TryValidate(pngBytes, out problem))
                throw new ArgumentException("splash image " + problem, "pngBytes");

            byte[] block = new byte[ContainerFormat.SplashHeaderSize + pngBytes.Length];

            ByteIo.WriteU32(block, 0, ContainerFormat.SplashMagic);
            ByteIo.WriteU32(block, 4, ContainerFormat.SplashVersion);
            ByteIo.WriteU32(block, 8, (uint)timeoutMs);
            ByteIo.WriteU32(block, 12, hideOnWindow ? ContainerFormat.SplashHideOnWindow : 0u);
            Buffer.BlockCopy(pngBytes, 0, block, ContainerFormat.SplashHeaderSize, pngBytes.Length);

            AddEntry(ContainerEntryKind.Splash, label, block, block.Length, ContainerEntryFlag.None);
        }

        // ---------------------------------------------------------- deletes

        /// <summary>
        /// Hides a file or directory (and its subtree) from the packed
        /// application. <paramref name="realPath"/>, when given, is the real path
        /// the virtual path stands for; the '=' form of --vdelete.
        /// </summary>
        public void AddDeleteFile(string virtualPath, string realPath = null)
        {
            if (!string.IsNullOrEmpty(realPath))
                realPath = ContainerPaths.CanonicalizeVirtualPath(realPath, "realPath");

            byte[] extra = ExtraBytes(realPath, "realPath");

            AddEntry(ContainerEntryKind.DeleteFile, virtualPath, extra, extra.Length,
                     ContainerEntryFlag.None);
        }

        // ------------------------------------------------------ command line

        /// <summary>The label a command-line entry carries in its path field.</summary>
        public const string CommandLineLabel = "cmdline";

        /// <summary>
        /// Adds the command line the payload must run with (kind 8) instead of
        /// its own. Stored as a bare UTF-16LE run with no terminator; the stub
        /// expands the &lt;Token&gt; forms at launch. Like other entries, an
        /// override moves the container to version 2.
        /// </summary>
        public void AddCommandLine(string commandLine)
        {
            if (commandLine == null)
                throw new ArgumentNullException("commandLine");
            if (commandLine.Length == 0)
                throw new ArgumentException("the command line override is empty", "commandLine");
            if (commandLine.Length > ContainerFormat.MaxExtraChars)
                throw new ArgumentException("the command line override is longer than " +
                                            ContainerFormat.MaxExtraChars + " characters",
                                            "commandLine");
            if (commandLine.IndexOf('\0') >= 0)
                throw new ArgumentException("the command line override contains a NUL",
                                            "commandLine");
            if (_commandLineAdded)
                throw new InvalidOperationException("the container already has a command line");

            byte[] data = WideText.GetBytes(commandLine, false);

            AddEntry(ContainerEntryKind.CommandLine, CommandLineLabel, data, data.Length,
                     ContainerEntryFlag.None);
            _commandLineAdded = true;
        }

        /// <summary>True once a command line has been added.</summary>
        public bool HasCommandLine
        {
            get { return _commandLineAdded; }
        }

        // ------------------------------------------------------ cache directory

        /// <summary>
        /// Adds the directory the packed application's inflated-entry cache
        /// writes to (kind 9). Stored in the entry's path field as a
        /// NUL-terminated UTF-16LE string with no data block; the stub prefers
        /// it over %LOCALAPPDATA%\OpenAppPacker\cache.
        ///
        /// Only written when <see cref="ContainerFlag.CacheUncompressed"/> is
        /// set: a directory with the cache off would grant a write that was
        /// never enabled, which the product does not do. The path is validated
        /// and canonicalised by <see cref="CacheDirectory"/>, so the CLI and the
        /// GUI store the same string for the same input and therefore write
        /// identical bytes.
        /// </summary>
        public void AddCacheDirectory(string directory)
        {
            if ((_flags & ContainerFlag.CacheUncompressed) == 0)
                throw new InvalidOperationException(
                    "a cache directory is only written when the container's cache flag " +
                    "(ContainerFlag.CacheUncompressed) is set; enable the cache or leave the directory blank");

            if (_cacheDirAdded)
                throw new InvalidOperationException("the container already has a cache directory");

            string canonical = CacheDirectory.Validate(directory, "directory");

            AddEntry(ContainerEntryKind.CacheDir, canonical, Empty, 0, ContainerEntryFlag.None);
            _cacheDir = canonical;
            _cacheDirAdded = true;
        }

        /// <summary>
        /// The canonical cache directory that will be written, or null when the
        /// pack has none (the cache is off, or it is on with the default).
        /// </summary>
        public string CacheDirectoryPath
        {
            get { return _cacheDir; }
        }

        /// <summary>Hides a registry key and its subtree.</summary>
        public void AddDeleteKey(string keyPath)
        {
            AddEntry(ContainerEntryKind.DeleteKey, keyPath, Empty, 0, ContainerEntryFlag.None);
        }

        /// <summary>
        /// Hides one registry value; <paramref name="valueName"/> null or empty
        /// means the key's default value.
        /// </summary>
        public void AddDeleteValue(string keyPath, string valueName = null)
        {
            valueName = ContainerPaths.ValidateRegistryValueName(valueName, "valueName");

            byte[] extra = ExtraBytes(valueName, "valueName");

            AddEntry(ContainerEntryKind.DeleteValue, keyPath, extra, extra.Length,
                     ContainerEntryFlag.None);
        }

        // ------------------------------------------------------------ build

        /// <summary>
        /// Builds stub + container into a new image. <paramref name="stubImage"/>
        /// is copied verbatim; the container is appended after it.
        /// </summary>
        public byte[] Build(byte[] stubImage)
        {
            if (stubImage == null)
                throw new ArgumentNullException("stubImage");

            return Build(stubImage, stubImage.Length);
        }

        /// <summary>
        /// Builds stub + container, keeping only the first
        /// <paramref name="stubLength"/> bytes of <paramref name="stubImage"/>.
        /// Used to replace a container an already-packed stub carries: the old
        /// overlay is dropped, the PE image is kept.
        /// </summary>
        public byte[] Build(byte[] stubImage, int stubLength)
        {
            if (stubImage == null)
                throw new ArgumentNullException("stubImage");
            if (stubLength < 0 || stubLength > stubImage.Length)
                throw new ArgumentOutOfRangeException("stubLength");

            /*
             * The stub maps its own file as one view and serves every entry
             * from that view, so the size that has to be runnable is the whole
             * image (stub + container), and the stub's machine decides which
             * ceiling applies. Measure first: a 32-bit stub with a projected
             * image over 1 GiB must fail before a container is allocated, not
             * after the pack has spent the memory.
             */
            long projected = (long)stubLength + MeasureContainerLength();
            string tooLarge = DescribePackedImageLimit(projected, StubMachine(stubImage, stubLength));

            if (tooLarge != null)
                throw new InvalidOperationException(tooLarge);

            byte[] container = BuildContainerCore(stubLength);
            long packedLength = (long)stubLength + container.Length;

            if (packedLength > int.MaxValue)
                throw new InvalidOperationException("packed image would be " + packedLength +
                                                    " bytes; a single image is limited to 2 GiB " +
                                                    "(the writer holds the whole image in one byte[])");

            byte[] packed = new byte[(int)packedLength];

            Buffer.BlockCopy(stubImage, 0, packed, 0, stubLength);
            Buffer.BlockCopy(container, 0, packed, stubLength, container.Length);
            Verify(packed);

            return packed;
        }

        /// <summary>
        /// Builds the container alone, with offsets relative to a zero-length
        /// prefix. Useful for tests and inspection; a real pack appends it to a
        /// stub, which is what <see cref="Build(byte[])"/> does.
        /// </summary>
        public byte[] BuildContainer()
        {
            byte[] container = BuildContainerCore(0);

            Verify(container);

            return container;
        }

        /// <summary>
        /// Why a packed image of this many bytes cannot run under a stub of
        /// <paramref name="machine"/>, or null when it can.
        ///
        /// The stub maps its own file as a single contiguous view and serves
        /// every entry from that view, so the whole image must be mappable in
        /// the stub's address space. x64 accepts up to
        /// <see cref="ContainerFormat.MaxPackedImageSizeX64"/>; the 32-bit stub
        /// accepts up to <see cref="ContainerFormat.MaxPackedImageSizeX86"/>
        /// because a 32-bit process cannot map a larger single view (and
        /// base + (size_t)offset would wrap). The limit is chosen from the
        /// stub's PE machine, which is the same stub the pack will carry, so
        /// the writer and the reader agree on the number for that pack.
        /// </summary>
        public static string DescribePackedImageLimit(long packedLength, ushort machine)
        {
            bool x86 = machine == 0x014c;
            long limit = x86 ? ContainerFormat.MaxPackedImageSizeX86
                             : ContainerFormat.MaxPackedImageSizeX64;

            if (packedLength <= limit)
                return null;

            if (x86)
                return "the packed image would be " + packedLength + " bytes; the 32-bit stub " +
                       "maps the packed image as one view inside a 32-bit process and cannot map " +
                       "more than " + limit + " bytes (1 GiB), so the packed executable would " +
                       "refuse to start. Pack with the x64 stub, or reduce the payload or the " +
                       "embedded files";

            return "the packed image would be " + packedLength + " bytes; the stub maps the " +
                   "packed image as one view and this build refuses more than " + limit +
                   " bytes. Reduce the payload or the embedded files";
        }

        /// <summary>
        /// The PE machine of the stub an image will be built on: IMAGE_FILE_MACHINE_I386
        /// (0x014c) marks the 32-bit stub, every other value is treated as a
        /// 64-bit stub (whose ceiling no realistically packable image reaches).
        /// 0 means "not a PE I can read", which selects the x64 ceiling and lets
        /// BuildContainerCore's own checks report the real problem.
        /// </summary>
        public static ushort StubMachine(byte[] stubImage, int stubLength)
        {
            const uint peSignature = 0x00004550; /* "PE\0\0" */

            if (stubImage == null || stubLength < 0x40 || stubLength > stubImage.Length)
                return 0;

            uint peOffset = ByteIo.ReadU32(stubImage, 0x3c);

            if ((ulong)peOffset + 6 > (ulong)stubLength)
                return 0;
            if (ByteIo.ReadU32(stubImage, (int)peOffset) != peSignature)
                return 0;

            return (ushort)(stubImage[(int)peOffset + 4] |
                            (stubImage[(int)peOffset + 5] << 8));
        }

        /// <summary>
        /// Exact size of the container <see cref="BuildContainer"/> would
        /// produce, without allocating it. Add the stub prefix to this and ask
        /// <see cref="DescribePackedImageLimit(long, ushort)"/> (with the
        /// stub's machine) to decide a pack before any bytes are written.
        /// </summary>
        public long MeasureContainerLength()
        {
            EnsureBuildable();

            ulong meta;

            return (long)ComputeTotal(0, out meta);
        }

        // ------------------------------------------------------- internals

        /// <summary>
        /// Size of the container for a stub prefix of
        /// <paramref name="prefixSize"/> bytes: the metadata region, every
        /// data block at its 8-aligned offset, and the end marker. Fills each
        /// entry's absolute offset as a side effect, which is why the build
        /// path computes it exactly once with its real prefix.
        /// </summary>
        private ulong ComputeTotal(int prefixSize, out ulong metadataSize)
        {
            uint version = SelectVersion();
            bool version2 = version >= ContainerFormat.Version;

            /* Metadata size. The registry-value term intentionally carries the
             * extra 8 bytes per value that container.c reserves; see the file
             * header. */
            ulong meta = ContainerFormat.HeaderSize;

            for (int i = 0; i < _entries.Count; i++)
            {
                Entry entry = _entries[i];

                meta += 8u + (ulong)(entry.Path.Length + 1) * 2u + 16u + (version2 ? 16u : 0u);
            }

            for (int i = 0; i < _values.Count; i++)
            {
                Value value = _values[i];

                meta += 8u + (ulong)(value.Key.Length + 1) * 2u + 8u +
                        (ulong)(value.Name == null ? 0 : (value.Name.Length + 1) * 2) + 8u +
                        (ulong)value.Data.Length;
            }

            /* Data blocks: each aligned on 8 relative to the container start. */
            ulong cursor = meta;

            for (int i = 0; i < _entries.Count; i++)
            {
                Entry entry = _entries[i];

                cursor = Align8(cursor);
                entry.Offset = (long)((ulong)prefixSize + cursor);
                cursor += (ulong)entry.Stored.Length;
            }

            metadataSize = meta;

            return cursor + ContainerFormat.EndSize;
        }

        private static byte[] ReadSource(string sourcePath)
        {
            if (sourcePath == null)
                throw new ArgumentNullException("sourcePath");

            return File.ReadAllBytes(sourcePath);
        }

        private ContainerAddResult AddStreamEntry(ContainerEntryKind kind, string virtualPath,
                                                  byte[] data, bool compress)
        {
            if (data == null)
                throw new ArgumentNullException("data");

            if (!compress)
            {
                AddEntry(kind, virtualPath, data, data.LongLength, ContainerEntryFlag.None);

                return new ContainerAddResult(data.LongLength, data.Length, false, null);
            }

            string why = DescribeCompressionSkip(data.LongLength);

            if (why == null)
            {
                byte[] stream = ZlibCodec.Compress(data);

                if (stream.Length < data.Length)
                {
                    AddEntry(kind, virtualPath, stream, data.LongLength, ContainerEntryFlag.Compressed);

                    return new ContainerAddResult(data.LongLength, stream.Length, true, null);
                }

                why = "deflate did not shrink it (" + data.Length + " bytes in, " + stream.Length + " out)";
            }

            /* Stored raw on purpose: see DescribeCompressionSkip(). The entry
             * still round-trips -- the reader's uncompressed path is bounded by
             * the blob, not by the compressed-entry ceiling. */
            AddEntry(kind, virtualPath, data, data.LongLength, ContainerEntryFlag.None);

            return new ContainerAddResult(data.LongLength, data.Length, false, why);
        }

        /// <summary>
        /// True when a file entry of this logical size may be written as a zlib
        /// stream. The reader refuses a compressed entry above
        /// <see cref="ContainerFormat.MaxCompressedEntrySize"/>, so compressing
        /// one would produce a container that never runs; such an entry is
        /// stored raw instead.
        /// </summary>
        public static bool MayCompress(long logicalSize)
        {
            return logicalSize >= ContainerFormat.CompressMin &&
                   logicalSize <= ContainerFormat.MaxCompressedEntrySize;
        }

        /// <summary>
        /// Why a file entry of this logical size is not eligible for
        /// compression, or null when it is. The text goes into the pack log.
        /// </summary>
        public static string DescribeCompressionSkip(long logicalSize)
        {
            if (logicalSize < ContainerFormat.CompressMin)
            {
                return "smaller than the " + ContainerFormat.CompressMin +
                       "-byte compression minimum";
            }

            if (logicalSize > ContainerFormat.MaxCompressedEntrySize)
            {
                return "larger than the " + ContainerFormat.MaxCompressedEntrySize +
                       "-byte limit on a compressed entry";
            }

            return null;
        }

        private void AddEntry(ContainerEntryKind kind, string path, byte[] data, long logicalSize,
                              ContainerEntryFlag flags)
        {
            if (kind < ContainerEntryKind.Exe || kind > ContainerEntryKind.CacheDir)
                throw new ArgumentOutOfRangeException("kind");
            if (data == null)
                throw new ArgumentNullException("data");

            string canonical = CanonicalEntryPath(kind, path);

            if (_entries.Count >= ContainerFormat.MaxEntries)
                throw new InvalidOperationException("a container holds at most " +
                                                    ContainerFormat.MaxEntries + " entries; cannot add '" +
                                                    canonical + "'");
            if (kind == ContainerEntryKind.Exe && _payloadIndex >= 0)
                throw new InvalidOperationException("the container already has a payload executable");
            if (kind == ContainerEntryKind.Splash && _splashAdded)
                throw new InvalidOperationException("the container already has a splash entry");

            /* The virtual file system is case-insensitive, so two entries whose
             * paths differ only by case (or only by separator spelling) would
             * resolve to the same name; the second would shadow the first. A
             * hand-edited project must not be able to create that ambiguity. */
            if (IsFileKind(kind))
            {
                Entry existing;

                if (_filePaths.TryGetValue(canonical, out existing))
                    throw new InvalidOperationException("the container already has a " +
                                                        KindText(existing.Kind) + " entry at '" +
                                                        existing.Path + "'; '" + canonical +
                                                        "' would resolve to the same virtual file");
            }

            if ((flags & ContainerEntryFlag.Compressed) != 0)
            {
                if (kind == ContainerEntryKind.Splash || IsDelete(kind) ||
                    kind == ContainerEntryKind.CommandLine || kind == ContainerEntryKind.CacheDir)
                    throw new ArgumentException("splash, delete and cache-directory entries are never compressed");
                if (logicalSize <= 0 || data.Length < 6)
                    throw new ArgumentException("a compressed entry needs a logical size and at least 6 stored bytes");
                if (logicalSize > ContainerFormat.MaxCompressedEntrySize)
                    throw new InvalidOperationException("a compressed entry cannot declare " + logicalSize +
                                                        " bytes; the stub accepts at most " +
                                                        ContainerFormat.MaxCompressedEntrySize +
                                                        " and the entry must be stored raw");
            }
            else if (logicalSize != data.Length)
            {
                throw new ArgumentException("stored size differs from the logical size on an uncompressed entry");
            }

            /* The cache directory is the path field alone; a data block would
             * be a second copy of the text the reader never looks at. */
            if (kind == ContainerEntryKind.CacheDir && (logicalSize != 0 || data.Length != 0))
                throw new ArgumentException("a cache-directory entry carries no data block");

            Entry entry = new Entry
            {
                Kind = kind,
                Path = canonical,
                Stored = (byte[])data.Clone(),
                LogicalSize = logicalSize,
                Flags = flags
            };

            _entries.Add(entry);

            if (kind == ContainerEntryKind.Exe)
                _payloadIndex = _entries.Count - 1;
            if (kind == ContainerEntryKind.Splash)
                _splashAdded = true;
            if (IsFileKind(kind))
                _filePaths.Add(canonical, entry);
        }

        /// <summary>Kinds whose path names a virtual file the VFS resolves.</summary>
        private static bool IsFileKind(ContainerEntryKind kind)
        {
            return kind == ContainerEntryKind.Exe || kind == ContainerEntryKind.Dll ||
                   kind == ContainerEntryKind.Data;
        }

        private static string KindText(ContainerEntryKind kind)
        {
            switch (kind)
            {
                case ContainerEntryKind.Exe: return "payload";
                case ContainerEntryKind.Dll: return "DLL";
                case ContainerEntryKind.Data: return "data file";
                default: return kind.ToString();
            }
        }

        /// <summary>
        /// Validates the entry's path field according to what the entry is.
        /// File entries are canonicalized so ".." can never survive into the
        /// container; labels and registry keys are validated as themselves.
        /// </summary>
        private static string CanonicalEntryPath(ContainerEntryKind kind, string path)
        {
            switch (kind)
            {
                case ContainerEntryKind.Exe:
                case ContainerEntryKind.Dll:
                case ContainerEntryKind.Data:
                case ContainerEntryKind.DeleteFile:
                    return ContainerPaths.CanonicalizeVirtualPath(path, "path");

                case ContainerEntryKind.Splash:
                case ContainerEntryKind.CommandLine:
                    return ContainerPaths.ValidateLabel(path, "path");

                case ContainerEntryKind.CacheDir:
                    return CacheDirectory.Validate(path, "path");

                case ContainerEntryKind.DeleteKey:
                case ContainerEntryKind.DeleteValue:
                    return ContainerPaths.ValidateRegistryKey(path, "path");
            }

            throw new ArgumentOutOfRangeException("kind");
        }

        private void EnsureBuildable()
        {
            if (_entries.Count == 0)
                throw new InvalidOperationException("the container has no entries");
            if (_payloadIndex < 0)
                throw new InvalidOperationException("the container has no payload executable (kind Exe)");
            if (_entries.Count > ContainerFormat.MaxEntries)
                throw new InvalidOperationException("too many entries");
            if (_values.Count > ContainerFormat.MaxValues)
                throw new InvalidOperationException("too many registry values");
            if (_entries[_payloadIndex].LogicalSize == 0)
                throw new InvalidOperationException("the payload executable is empty");
        }

        private byte[] BuildContainerCore(int prefixSize)
        {
            EnsureBuildable();

            uint version = SelectVersion();
            bool version2 = version >= ContainerFormat.Version;
            ulong meta;
            ulong total = ComputeTotal(prefixSize, out meta);

            /* The writer holds the whole image in one byte[] (a container this
             * build appends must fit an int index), which is a structural
             * limit of the writer, not of the format or the stub. The
             * architecture-dependent stub ceiling is checked in Build(), where
             * the stub's PE machine is known. */
            if (total > int.MaxValue)
                throw new InvalidOperationException("container would be " + total +
                                                    " bytes; a single image is limited to 2 GiB " +
                                                    "(the writer holds the whole image in one byte[])");

            byte[] container = new byte[(int)total];
            int p = 0;

            ByteIo.WriteU32(container, p, ContainerFormat.Magic);
            ByteIo.WriteU32(container, p + 4, version);
            ByteIo.WriteU32(container, p + 8, (uint)_entries.Count);
            ByteIo.WriteU32(container, p + 12, (uint)_values.Count);
            ByteIo.WriteU32(container, p + 16, (uint)_payloadIndex);
            ByteIo.WriteU32(container, p + 20, (uint)_flags);
            p += ContainerFormat.HeaderSize;

            for (int i = 0; i < _entries.Count; i++)
            {
                Entry entry = _entries[i];
                int pathBytes = (entry.Path.Length + 1) * 2;

                ByteIo.WriteU32(container, p, (uint)entry.Kind);
                ByteIo.WriteU32(container, p + 4, (uint)pathBytes);
                WideText.Write(container, p + 8, entry.Path, true);
                p += 8 + pathBytes;

                ByteIo.WriteU64(container, p, (ulong)entry.LogicalSize);
                ByteIo.WriteU64(container, p + 8, (ulong)entry.Offset);
                p += 16;

                if (version2)
                {
                    ByteIo.WriteU32(container, p, (uint)entry.Flags);
                    ByteIo.WriteU32(container, p + 4, 0u); /* reserved */
                    ByteIo.WriteU64(container, p + 8, (ulong)entry.Stored.Length);
                    p += 16;
                }
            }

            for (int i = 0; i < _values.Count; i++)
            {
                Value value = _values[i];
                int keyBytes = (value.Key.Length + 1) * 2;
                int nameBytes = value.Name == null ? 0 : (value.Name.Length + 1) * 2;

                ByteIo.WriteU32(container, p, (uint)keyBytes);
                WideText.Write(container, p + 4, value.Key, true);
                p += 4 + keyBytes;

                ByteIo.WriteU32(container, p, (uint)nameBytes);
                p += 4;
                if (nameBytes != 0)
                {
                    WideText.Write(container, p, value.Name, true);
                    p += nameBytes;
                }

                ByteIo.WriteU32(container, p, value.Type);
                ByteIo.WriteU32(container, p + 4, (uint)value.Data.Length);
                p += 8;

                if (value.Data.Length != 0)
                {
                    Buffer.BlockCopy(value.Data, 0, container, p, value.Data.Length);
                    p += value.Data.Length;
                }
            }

            if ((ulong)p > meta)
                throw new InvalidOperationException("metadata outgrew its reserved region (internal layout bug)");

            for (int i = 0; i < _entries.Count; i++)
            {
                Entry entry = _entries[i];

                if (entry.Stored.Length == 0)
                    continue;

                Buffer.BlockCopy(entry.Stored, 0, container,
                                 (int)(entry.Offset - prefixSize), entry.Stored.Length);
            }

            ByteIo.WriteU32(container, (int)total - ContainerFormat.EndSize, ContainerFormat.EndMagic);
            ByteIo.WriteU64(container, (int)total - ContainerFormat.EndSize + 4, total);

            return container;
        }

        private uint SelectVersion()
        {
            if (_flags != ContainerFlag.None)
                return ContainerFormat.Version;
            /* Kind 8 and kind 9 did not exist in version 1's vocabulary: a
             * container that carries one says so with the version word. */
            if (_commandLineAdded || _cacheDirAdded)
                return ContainerFormat.Version;

            for (int i = 0; i < _entries.Count; i++)
            {
                if (_entries[i].Flags != ContainerEntryFlag.None)
                    return ContainerFormat.Version;
            }

            return ContainerFormat.LegacyVersion;
        }

        /// <summary>
        /// Re-reads the bytes just produced with the ported reader and compares
        /// them against the builder state. A builder that cannot round-trip is a
        /// bug; never hand the caller an image the stub would reject.
        /// </summary>
        private void Verify(byte[] image)
        {
            ContainerImage parsed;

            try
            {
                parsed = ContainerReader.Read(image);
            }
            catch (InvalidDataException ex)
            {
                throw new InvalidOperationException("container self-check failed: " + ex.Message, ex);
            }

            if (parsed.Entries.Count != _entries.Count ||
                parsed.Values.Count != _values.Count ||
                parsed.PayloadIndex != _payloadIndex ||
                parsed.Flags != (uint)_flags ||
                parsed.CacheDirectory != _cacheDir)
            {
                throw new InvalidOperationException("container self-check failed: header does not match the builder state");
            }

            for (int i = 0; i < _entries.Count; i++)
            {
                ContainerEntryInfo actual = parsed.Entries[i];
                Entry expected = _entries[i];

                if (actual.Kind != expected.Kind ||
                    actual.Path != expected.Path ||
                    actual.Flags != (uint)expected.Flags ||
                    actual.LogicalSize != expected.LogicalSize ||
                    actual.StoredSize != expected.Stored.Length)
                {
                    throw new InvalidOperationException("container self-check failed at entry " + i);
                }
            }
        }

        private static ulong Align8(ulong value)
        {
            return (value + 7u) & ~7ul;
        }

        private static bool IsDelete(ContainerEntryKind kind)
        {
            return kind == ContainerEntryKind.DeleteFile ||
                   kind == ContainerEntryKind.DeleteKey ||
                   kind == ContainerEntryKind.DeleteValue;
        }

        private static byte[] ExtraBytes(string text, string parameterName)
        {
            if (string.IsNullOrEmpty(text))
                return Empty;
            if (text.Length > ContainerFormat.MaxExtraChars)
                throw new ArgumentException("delete entry text is longer than " +
                                            ContainerFormat.MaxExtraChars + " characters", parameterName);
            if (text.IndexOf('\0') >= 0)
                throw new ArgumentException("delete entry text contains a NUL", parameterName);

            /* A delete entry's data block is a bare wide run: no terminator. */
            return WideText.GetBytes(text, false);
        }
    }
}
