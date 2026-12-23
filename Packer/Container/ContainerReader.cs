/*
 * ContainerReader.cs -- validating reader for the overlay this library writes.
 *
 * A straight port of cag_container_open() in src/container.c, used by
 * ContainerBuilder as a self-check and by the CLI/GUI to inspect a pack. It
 * enforces the same rules the stub does, so a builder bug fails at pack time
 * instead of inside a customer's executable:
 *
 *   - the end marker must sit at the very end of the image and name a total
 *     length that places the header inside it;
 *   - every length, offset and size must lie inside the metadata or file-data
 *     region;
 *   - every path must be NUL-terminated exactly once;
 *   - a compressed entry must be an ordinary file entry carrying a zlib header
 *     this build accepts (CM == 8, CINFO <= 7, FDICT clear, FCHECK valid), a
 *     non-zero logical size and no more than ContainerFormat.MaxCompressedEntrySize
 *     (256 MiB) -- the stub's CAG_CONTAINER_MAX_ENTRY_SIZE;
 *   - delete entries carry at most one bare wide run, a key deletion nothing;
 *   - at most one command-line entry (kind 8), whose block is a non-empty bare
 *     wide run of at most 32767 characters and never compressed;
 *   - at most one cache-directory entry (kind 9): its path field is the
 *     directory, a non-empty NUL-terminated string, and it carries no data
 *     block, no size and no compression;
 *   - at most one splash, whose block starts with the 'CSHL' header;
 *   - the payload index must name a non-empty kind=Exe entry.
 *
 * Byte views: entries point into the image the caller passed in. GetStoredBytes
 * copies; GetEntryData inflates when needed.
 */

using System;
using System.Collections.Generic;
using System.IO;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>One entry as it appears in a packed image.</summary>
    public sealed class ContainerEntryInfo
    {
        internal ContainerEntryInfo(ContainerEntryKind kind, string path, long logicalSize,
                                    long storedSize, long offset, uint flags, string extra)
        {
            Kind = kind;
            Path = path;
            LogicalSize = logicalSize;
            StoredSize = storedSize;
            Offset = offset;
            Flags = flags;
            Extra = extra;
        }

        public ContainerEntryKind Kind { get; }

        /// <summary>The virtual path (or splash label) exactly as stored.</summary>
        public string Path { get; }

        /// <summary>Bytes the payload sees when it reads the entry.</summary>
        public long LogicalSize { get; }

        /// <summary>Bytes the entry occupies in the image (the zlib stream when compressed).</summary>
        public long StoredSize { get; }

        /// <summary>Absolute offset from the start of the packed file.</summary>
        public long Offset { get; }

        /// <summary>ContainerEntryFlag bits.</summary>
        public uint Flags { get; }

        /// <summary>
        /// The optional UTF-16 text behind a delete entry: the real path for
        /// DeleteFile, the value name for DeleteValue. Null when absent.
        /// </summary>
        public string Extra { get; }

        public bool IsCompressed
        {
            get { return (Flags & (uint)ContainerEntryFlag.Compressed) != 0; }
        }
    }

    /// <summary>One registry seed value.</summary>
    public sealed class ContainerValueInfo
    {
        internal ContainerValueInfo(string key, string name, RegKind kind, byte[] data)
        {
            Key = key;
            Name = name;
            Kind = kind;
            Data = data;
        }

        public string Key { get; }

        /// <summary>Null for the key's default (unnamed) value.</summary>
        public string Name { get; }

        public RegKind Kind { get; }

        public byte[] Data { get; }
    }

    /// <summary>The splash block, decoded from its 'CSHL' header.</summary>
    public sealed class ContainerSplashInfo
    {
        internal ContainerSplashInfo(string label, uint timeoutMs, uint flags, byte[] image)
        {
            Label = label;
            TimeoutMs = timeoutMs;
            Flags = flags;
            Image = image;
        }

        public string Label { get; }
        public uint TimeoutMs { get; }
        public uint Flags { get; }
        public byte[] Image { get; }

        public bool HideOnWindow
        {
            get { return (Flags & ContainerFormat.SplashHideOnWindow) != 0; }
        }
    }

    /// <summary>A parsed, validated packed image.</summary>
    public sealed class ContainerImage
    {
        private readonly byte[] _image;

        internal ContainerImage(byte[] image, int prefixSize, uint version, uint flags,
                                int payloadIndex, IReadOnlyList<ContainerEntryInfo> entries,
                                IReadOnlyList<ContainerValueInfo> values, string commandLine,
                                string cacheDirectory)
        {
            _image = image;
            PrefixSize = prefixSize;
            Version = version;
            Flags = flags;
            PayloadIndex = payloadIndex;
            Entries = entries;
            Values = values;
            CommandLine = commandLine;
            CacheDirectory = cacheDirectory;
        }

        /// <summary>The bytes that were parsed; entry data points into it.</summary>
        public byte[] Image
        {
            get { return _image; }
        }

        /// <summary>Bytes before the container (the stub executable).</summary>
        public int PrefixSize { get; }

        /// <summary>1 or 2.</summary>
        public uint Version { get; }

        /// <summary>ContainerFlag bits (unknown bits masked out, as the stub does).</summary>
        public uint Flags { get; }

        public int PayloadIndex { get; }

        public IReadOnlyList<ContainerEntryInfo> Entries { get; }

        public IReadOnlyList<ContainerValueInfo> Values { get; }

        /// <summary>
        /// The overridden command line a kind 8 entry carries, exactly as
        /// stored (tokens unexpanded); null when the container has none.
        /// </summary>
        public string CommandLine { get; }

        /// <summary>
        /// The inflated-entry cache directory a kind 9 entry carries, exactly
        /// as stored (not canonicalised again); null when the container has
        /// none, in which case the stub uses its default.
        /// </summary>
        public string CacheDirectory { get; }

        /// <summary>Copies the entry's stored bytes (still compressed if IsCompressed).</summary>
        public byte[] GetStoredBytes(int index)
        {
            ContainerEntryInfo entry = GetEntry(index);
            byte[] bytes = new byte[(int)entry.StoredSize];

            if (bytes.Length != 0)
                Buffer.BlockCopy(_image, (int)entry.Offset, bytes, 0, bytes.Length);

            return bytes;
        }

        /// <summary>Returns the entry's logical bytes, inflating them when needed.</summary>
        public byte[] GetEntryData(int index)
        {
            ContainerEntryInfo entry = GetEntry(index);
            byte[] stored = GetStoredBytes(index);

            if (!entry.IsCompressed)
                return stored;
            if (entry.LogicalSize > int.MaxValue)
                throw new InvalidDataException("compressed entry is larger than 2 GiB");

            return ZlibCodec.Decompress(stored, (int)entry.LogicalSize);
        }

        /// <summary>Fills <paramref name="splash"/> when the container carries a splash block.</summary>
        public bool TryGetSplash(out ContainerSplashInfo splash)
        {
            for (int i = 0; i < Entries.Count; i++)
            {
                ContainerEntryInfo entry = Entries[i];

                if (entry.Kind != ContainerEntryKind.Splash)
                    continue;
                if (entry.LogicalSize > int.MaxValue)
                    throw new InvalidDataException("splash block is larger than 2 GiB");

                int size = (int)entry.LogicalSize;
                byte[] image = new byte[size - ContainerFormat.SplashHeaderSize];

                Buffer.BlockCopy(_image, (int)entry.Offset + ContainerFormat.SplashHeaderSize,
                                 image, 0, image.Length);

                splash = new ContainerSplashInfo(entry.Path,
                                                 ByteIo.ReadU32(_image, (int)entry.Offset + 8),
                                                 ByteIo.ReadU32(_image, (int)entry.Offset + 12),
                                                 image);
                return true;
            }

            splash = null;
            return false;
        }

        private ContainerEntryInfo GetEntry(int index)
        {
            if (index < 0 || index >= Entries.Count)
                throw new ArgumentOutOfRangeException("index");

            return Entries[index];
        }
    }

    /// <summary>Parses and validates a packed image exactly as the stub does.</summary>
    public static class ContainerReader
    {
        /// <summary>
        /// Validates the container that must end exactly at the end of
        /// <paramref name="image"/>. Throws <see cref="InvalidDataException"/>
        /// when the image carries no container or a container the stub would
        /// reject.
        /// </summary>
        public static ContainerImage Read(byte[] image)
        {
            if (image == null)
                throw new ArgumentNullException("image");

            int length = image.Length;

            if (length < ContainerFormat.EndSize)
                throw new InvalidDataException("not a packed image: too short for a container end marker");
            if (ByteIo.ReadU32(image, length - ContainerFormat.EndSize) != ContainerFormat.EndMagic)
                throw new InvalidDataException("not a packed image: no container end marker");

            ulong total = ByteIo.ReadU64(image, length - 8);

            if (total < ContainerFormat.HeaderSize + ContainerFormat.EndSize || total > (ulong)length)
                throw new InvalidDataException("container end marker names an impossible total length");

            int prefix = length - (int)total;

            if (ByteIo.ReadU32(image, prefix) != ContainerFormat.Magic)
                throw new InvalidDataException("container magic missing at the start of the container");

            uint version = ByteIo.ReadU32(image, prefix + 4);

            if (version != ContainerFormat.Version && version != ContainerFormat.LegacyVersion)
                throw new InvalidDataException("unsupported container version " + version);

            uint entryCount = ByteIo.ReadU32(image, prefix + 8);
            uint valueCount = ByteIo.ReadU32(image, prefix + 12);
            uint payloadIndex = ByteIo.ReadU32(image, prefix + 16);
            uint flags = ByteIo.ReadU32(image, prefix + 20) & (uint)ContainerFormat.KnownFlags;

            if (entryCount == 0 || entryCount > ContainerFormat.MaxEntries ||
                valueCount > ContainerFormat.MaxValues || payloadIndex >= entryCount)
                throw new InvalidDataException("container header carries an out-of-range count");

            List<ContainerEntryInfo> entries = new List<ContainerEntryInfo>((int)entryCount);
            List<ContainerValueInfo> values = new List<ContainerValueInfo>((int)valueCount);

            int cursor = prefix + ContainerFormat.HeaderSize;
            int limit = length - ContainerFormat.EndSize;

            for (uint i = 0; i < entryCount; i++)
            {
                Require(cursor <= limit && limit - cursor >= 8, "entry record is truncated");

                uint kindWord = ByteIo.ReadU32(image, cursor);
                uint pathBytes = ByteIo.ReadU32(image, cursor + 4);

                cursor += 8;

                if (kindWord < (uint)ContainerEntryKind.Exe || kindWord > (uint)ContainerEntryKind.CacheDir)
                    throw new InvalidDataException("entry " + i + " has an unknown kind " + kindWord);
                if (pathBytes < 2 || (pathBytes & 1) != 0 || pathBytes > ContainerFormat.MaxPathChars * 2u)
                    throw new InvalidDataException("entry " + i + " has an invalid path length");
                Require(cursor <= limit && limit - cursor >= (int)pathBytes + 16,
                        "entry " + i + " runs past the metadata region");

                string path = ReadField(image, cursor, (int)pathBytes, "entry " + i + " path");

                cursor += (int)pathBytes;

                ulong logicalSize = ByteIo.ReadU64(image, cursor);
                ulong offset = ByteIo.ReadU64(image, cursor + 8);

                cursor += 16;

                uint entryFlags = 0;
                ulong storedSize = logicalSize;

                if (version >= ContainerFormat.Version)
                {
                    Require(cursor <= limit && limit - cursor >= 16,
                            "entry " + i + " is missing its version 2 fields");

                    entryFlags = ByteIo.ReadU32(image, cursor);
                    /* the reserved word at +4 carries nothing the reader uses */
                    storedSize = ByteIo.ReadU64(image, cursor + 8);
                    cursor += 16;

                    if ((entryFlags & ~(uint)ContainerFormat.KnownEntryFlags) != 0)
                        throw new InvalidDataException("entry " + i + " has unknown flag bits");

                    ContainerEntryKind kind = (ContainerEntryKind)kindWord;

                    if ((entryFlags & (uint)ContainerEntryFlag.Compressed) != 0)
                    {
                        if (kind == ContainerEntryKind.Splash || IsDelete(kind) ||
                            kind == ContainerEntryKind.CommandLine ||
                            kind == ContainerEntryKind.CacheDir ||
                            logicalSize == 0 ||
                            logicalSize > (ulong)ContainerFormat.MaxCompressedEntrySize ||
                            storedSize < 6)
                            throw new InvalidDataException("entry " + i + " is not a valid compressed entry");
                    }
                    else if (storedSize != logicalSize)
                    {
                        throw new InvalidDataException("entry " + i + " stores a size that differs from its logical size");
                    }
                }

                if (logicalSize > long.MaxValue || storedSize > long.MaxValue || offset > long.MaxValue)
                    throw new InvalidDataException("entry " + i + " carries an unrepresentable size");

                entries.Add(new ContainerEntryInfo((ContainerEntryKind)kindWord, path,
                                                   (long)logicalSize, (long)storedSize,
                                                   (long)offset, entryFlags, null));
            }

            for (uint i = 0; i < valueCount; i++)
            {
                Require(cursor <= limit && limit - cursor >= 4, "registry value record is truncated");

                uint keyBytes = ByteIo.ReadU32(image, cursor);

                cursor += 4;

                if (keyBytes < 2 || (keyBytes & 1) != 0 || keyBytes > ContainerFormat.MaxPathChars * 2u)
                    throw new InvalidDataException("registry value " + i + " has an invalid key length");
                Require(cursor <= limit && limit - cursor >= (int)keyBytes + 4,
                        "registry value " + i + " runs past the metadata region");

                string key = ReadField(image, cursor, (int)keyBytes, "registry value " + i + " key");

                cursor += (int)keyBytes;

                uint nameBytes = ByteIo.ReadU32(image, cursor);

                cursor += 4;

                if ((nameBytes & 1) != 0 || nameBytes > ContainerFormat.MaxPathChars * 2u)
                    throw new InvalidDataException("registry value " + i + " has an invalid name length");
                Require(cursor <= limit && limit - cursor >= (int)nameBytes + 8,
                        "registry value " + i + " runs past the metadata region");

                string name = nameBytes == 0
                                  ? null
                                  : ReadField(image, cursor, (int)nameBytes, "registry value " + i + " name");

                cursor += (int)nameBytes;

                uint type = ByteIo.ReadU32(image, cursor);
                uint dataSize = ByteIo.ReadU32(image, cursor + 4);

                cursor += 8;

                Require(cursor <= limit && limit - cursor >= (int)dataSize,
                        "registry value " + i + " data runs past the metadata region");

                byte[] data = new byte[dataSize];

                if (dataSize != 0)
                    Buffer.BlockCopy(image, cursor, data, 0, (int)dataSize);
                cursor += (int)dataSize;

                values.Add(new ContainerValueInfo(key, name, (RegKind)type, data));
            }

            /* Every data block must live between the metadata and the end
             * marker. This is what rejects a body truncated under a surviving
             * end marker. */
            for (int i = 0; i < entries.Count; i++)
            {
                ContainerEntryInfo entry = entries[i];

                if (entry.Offset < cursor || entry.Offset > limit ||
                    entry.StoredSize > limit - entry.Offset)
                    throw new InvalidDataException("entry " + i + " data block lies outside the file-data region");
                if (entry.IsCompressed && !IsZlibHeader(image, (int)entry.Offset))
                    throw new InvalidDataException("entry " + i + " is marked compressed but does not start with a zlib header");
            }

            /* Delete entries carry at most one bare wide run; a key deletion
             * carries nothing. The command-line entry is a bare run too, and a
             * container may hold only one. */
            string commandLine = null;
            string cacheDirectory = null;

            for (int i = 0; i < entries.Count; i++)
            {
                ContainerEntryInfo entry = entries[i];

                if (entry.Kind == ContainerEntryKind.DeleteKey)
                {
                    if (entry.StoredSize != 0)
                        throw new InvalidDataException("delete-key entry " + i + " carries data");
                }
                else if (entry.Kind == ContainerEntryKind.DeleteFile ||
                         entry.Kind == ContainerEntryKind.DeleteValue)
                {
                    if (entry.StoredSize > ContainerFormat.MaxExtraChars * 2)
                        throw new InvalidDataException("delete entry " + i + " carries an over-long path");

                    string extra = entry.StoredSize == 0
                                       ? null
                                       : ReadRun(image, (int)entry.Offset, (int)entry.StoredSize,
                                                 "delete entry " + i + " text");

                    entries[i] = new ContainerEntryInfo(entry.Kind, entry.Path, entry.LogicalSize,
                                                        entry.StoredSize, entry.Offset, entry.Flags, extra);
                }
                else if (entry.Kind == ContainerEntryKind.CommandLine)
                {
                    if (commandLine != null || entry.LogicalSize == 0 ||
                        entry.LogicalSize > ContainerFormat.MaxExtraChars * 2 ||
                        entry.IsCompressed)
                        throw new InvalidDataException("command-line entry " + i + " is malformed");

                    commandLine = ReadRun(image, (int)entry.Offset, (int)entry.StoredSize,
                                          "command-line entry " + i + " text");
                }
                else if (entry.Kind == ContainerEntryKind.CacheDir)
                {
                    /* The directory is the path field, so ReadField already
                     * enforced the string rules (one terminating NUL, no
                     * embedded NUL, at most 32766 characters). What is left is
                     * the rest of the record: no data block, no compression,
                     * no size, and no second directory. */
                    if (cacheDirectory != null || entry.Path.Length == 0 ||
                        entry.LogicalSize != 0 || entry.StoredSize != 0 || entry.IsCompressed)
                        throw new InvalidDataException("cache-directory entry " + i + " is malformed");

                    cacheDirectory = entry.Path;
                }
            }

            /* At most one splash, and its data block must carry the header the
             * writer puts there. */
            int splashIndex = -1;

            for (int i = 0; i < entries.Count; i++)
            {
                ContainerEntryInfo entry = entries[i];

                if (entry.Kind != ContainerEntryKind.Splash)
                    continue;
                if (splashIndex >= 0 || entry.LogicalSize < ContainerFormat.SplashHeaderSize ||
                    ByteIo.ReadU32(image, (int)entry.Offset) != ContainerFormat.SplashMagic ||
                    ByteIo.ReadU32(image, (int)entry.Offset + 4) != ContainerFormat.SplashVersion ||
                    entry.LogicalSize == ContainerFormat.SplashHeaderSize)
                    throw new InvalidDataException("splash entry " + i + " is malformed");

                splashIndex = i;
            }

            if (entries[(int)payloadIndex].Kind != ContainerEntryKind.Exe ||
                entries[(int)payloadIndex].LogicalSize == 0)
                throw new InvalidDataException("the payload index does not name a non-empty kind=Exe entry");

            return new ContainerImage(image, prefix, version, flags, (int)payloadIndex,
                                      entries.AsReadOnly(), values.AsReadOnly(), commandLine,
                                      cacheDirectory);
        }

        /// <summary>Non-throwing form of <see cref="Read(byte[])"/>.</summary>
        public static bool TryRead(byte[] image, out ContainerImage parsed, out string error)
        {
            try
            {
                parsed = Read(image);
                error = null;
                return true;
            }
            catch (InvalidDataException ex)
            {
                parsed = null;
                error = ex.Message;
                return false;
            }
        }

        private static bool IsDelete(ContainerEntryKind kind)
        {
            return kind == ContainerEntryKind.DeleteFile ||
                   kind == ContainerEntryKind.DeleteKey ||
                   kind == ContainerEntryKind.DeleteValue;
        }

        /// <summary>
        /// The two-byte zlib header every compressed entry must start with,
        /// checked exactly as valid_zlib_header() checks it: CM == 8,
        /// CINFO &lt;= 7, FDICT clear, FCHECK valid. Two bytes are readable here
        /// because the caller has already proved the block lies inside the file.
        /// </summary>
        private static bool IsZlibHeader(byte[] image, int offset)
        {
            int cmf = image[offset];
            int flg = image[offset + 1];

            if ((cmf & 0x0f) != 8)
                return false;
            if ((cmf >> 4) > 7)
                return false;
            if ((flg & 0x20) != 0)
                return false;

            return ((cmf << 8) | flg) % 31 == 0;
        }

        private static void Require(bool condition, string message)
        {
            if (!condition)
                throw new InvalidDataException(message);
        }

        private static string ReadField(byte[] image, int offset, int byteLength, string what)
        {
            try
            {
                return WideText.ReadField(image, offset, byteLength);
            }
            catch (InvalidOperationException ex)
            {
                throw new InvalidDataException(what + ": " + ex.Message);
            }
        }

        private static string ReadRun(byte[] image, int offset, int byteLength, string what)
        {
            try
            {
                return WideText.ReadRun(image, offset, byteLength);
            }
            catch (InvalidOperationException ex)
            {
                throw new InvalidDataException(what + ": " + ex.Message);
            }
        }
    }
}
