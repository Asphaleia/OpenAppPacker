using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace OpenAppPacker.Snapshots
{
    /// <summary>
    /// The .oasnap container: a binary record stream behind an 8-byte magic and an
    /// integer version. The head of the file carries a UTF-8 descriptor block naming the
    /// format, the host, the process bitness, the registry view used, the scope tokens and
    /// every cap, so a reader never has to guess what a file does and does not contain.
    ///
    /// Layout:
    ///   "OASNAP\0\x01"          magic, 8 bytes
    ///   int32                    format version (currently 1)
    ///   string                   descriptor block, "key=value" lines separated by CRLF
    ///   record*                  tag byte + fixed fields
    ///   0                        end tag
    ///
    /// Record tags:
    ///   1 file       string path, byte existed, int64 size, int64 lastWriteUtcTicks
    ///   2 directory  string path, byte existed
    ///   3 key        string path
    ///   4 value      string keyPath, string name, int32 kind, byte hasData,
    ///                [int32 length, bytes data], 32-byte SHA-256 digest
    ///   5 skipped    string path, string reason, string detail
    ///   6 summary    int64 files, dirs, keys, values, skippedTotal
    ///
    /// All strings are 7-bit-length-prefixed UTF-8 (BinaryWriter default). Timestamps are
    /// UTC ticks. Nothing is written in place: the capture writes a temporary file and
    /// moves it over the target, so a cancelled or failed capture leaves no half snapshot.
    /// </summary>
    internal static class SnapshotFormat
    {
        public const string Name = "OpenAppPacker.Snapshot";
        public const string Extension = ".oasnap";
        public const string Filter = "OpenAppPacker Snapshots (*.oasnap)|*.oasnap|All Files (*.*)|*.*";
        public const int Version = 1;

        /// <summary>The largest value whose bytes are stored; larger values keep only a digest.</summary>
        public const int MaxEmbeddedValueBytes = 1024;

        /// <summary>Total bytes of embedded value data per snapshot; past this, digests only.</summary>
        public const long EmbeddedValueBudget = 32L * 1024 * 1024;

        /// <summary>Skip detail records written; the rest are counted in the summary record.</summary>
        public const int MaxSkipRecords = 2000;

        private static readonly byte[] Magic = { (byte)'O', (byte)'A', (byte)'S', (byte)'N', (byte)'A', (byte)'P', 0, 1 };

        private const byte TagFile = 1;
        private const byte TagDirectory = 2;
        private const byte TagKey = 3;
        private const byte TagValue = 4;
        private const byte TagSkip = 5;
        private const byte TagSummary = 6;
        private const byte TagEnd = 0;

        public static void Save(SnapshotDocument snapshot, string path)
        {
            string full = Path.GetFullPath(path);
            string directory = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                throw new DirectoryNotFoundException("the folder does not exist: " + directory);
            }

            string temporary = full + ".tmp" + System.Diagnostics.Process.GetCurrentProcess().Id.ToString();

            try
            {
                using (var stream = new FileStream(temporary, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var writer = new BinaryWriter(stream, new UTF8Encoding(false)))
                {
                    writer.Write(Magic);
                    writer.Write(Version);
                    writer.Write(snapshot.Header.Describe());

                    foreach (var file in snapshot.Files)
                    {
                        writer.Write(TagFile);
                        writer.Write(file.Path ?? string.Empty);
                        writer.Write(file.Existed);
                        writer.Write(file.Size);
                        writer.Write(file.LastWriteUtcTicks);
                    }

                    foreach (var directoryEntry in snapshot.Directories)
                    {
                        writer.Write(TagDirectory);
                        writer.Write(directoryEntry.Path ?? string.Empty);
                        writer.Write(directoryEntry.Existed);
                    }

                    foreach (var key in snapshot.Keys)
                    {
                        writer.Write(TagKey);
                        writer.Write(key.Path ?? string.Empty);
                    }

                    foreach (var value in snapshot.Values)
                    {
                        writer.Write(TagValue);
                        writer.Write(value.KeyPath ?? string.Empty);
                        writer.Write(value.Name ?? string.Empty);
                        writer.Write(value.Kind);
                        writer.Write(value.Data != null);
                        if (value.Data != null)
                        {
                            writer.Write(value.Data.Length);
                            writer.Write(value.Data);
                        }
                        writer.Write(Digest(value.Data));
                    }

                    foreach (var skip in snapshot.Skips)
                    {
                        writer.Write(TagSkip);
                        writer.Write(skip.Path ?? string.Empty);
                        writer.Write(skip.Reason ?? string.Empty);
                        writer.Write(skip.Detail ?? string.Empty);
                    }

                    writer.Write(TagSummary);
                    writer.Write((long)snapshot.Files.Count);
                    writer.Write((long)snapshot.Directories.Count);
                    writer.Write((long)snapshot.Keys.Count);
                    writer.Write((long)snapshot.Values.Count);
                    writer.Write(snapshot.TotalSkips);
                    writer.Write(TagEnd);
                }

                if (File.Exists(full)) File.Delete(full);
                File.Move(temporary, full);
            }
            catch
            {
                try
                {
                    if (File.Exists(temporary)) File.Delete(temporary);
                }
                catch
                {
                    // The original failure is the one worth reporting.
                }
                throw;
            }
        }

        public static SnapshotDocument Load(string path)
        {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var reader = new BinaryReader(stream, new UTF8Encoding(false)))
            {
                byte[] magic = reader.ReadBytes(Magic.Length);
                if (magic.Length != Magic.Length || magic[0] != Magic[0] || magic[1] != Magic[1] ||
                    magic[2] != Magic[2] || magic[3] != Magic[3] || magic[4] != Magic[4] ||
                    magic[5] != Magic[5] || magic[6] != Magic[6] || magic[7] != Magic[7])
                {
                    throw new InvalidDataException("This file is not an OpenAppPacker snapshot.");
                }

                int version = reader.ReadInt32();
                if (version <= 0 || version > Version)
                {
                    throw new InvalidDataException("Snapshot format version " + version +
                                                   " is newer than this build understands (1).");
                }

                var snapshot = new SnapshotDocument();
                snapshot.Header.Version = version;
                ParseDescriptor(reader.ReadString(), snapshot.Header);

                while (true)
                {
                    if (stream.Position >= stream.Length)
                    {
                        throw new InvalidDataException("The snapshot ends before its end marker; the file is truncated.");
                    }

                    byte tag = reader.ReadByte();
                    if (tag == TagEnd) break;

                    switch (tag)
                    {
                        case TagFile:
                            snapshot.Files.Add(new SnapshotFileEntry
                            {
                                Path = reader.ReadString(),
                                Existed = reader.ReadBoolean(),
                                Size = reader.ReadInt64(),
                                LastWriteUtcTicks = reader.ReadInt64()
                            });
                            break;

                        case TagDirectory:
                            snapshot.Directories.Add(new SnapshotDirectoryEntry
                            {
                                Path = reader.ReadString(),
                                Existed = reader.ReadBoolean()
                            });
                            break;

                        case TagKey:
                            snapshot.Keys.Add(new SnapshotKeyEntry { Path = reader.ReadString() });
                            break;

                        case TagValue:
                        {
                            var value = new SnapshotValueEntry
                            {
                                KeyPath = reader.ReadString(),
                                Name = reader.ReadString(),
                                Kind = reader.ReadInt32()
                            };
                            bool hasData = reader.ReadBoolean();
                            if (hasData)
                            {
                                int length = reader.ReadInt32();
                                if (length < 0 || length > 64 * 1024 * 1024)
                                {
                                    throw new InvalidDataException("A snapshot value declares an impossible length.");
                                }
                                value.Data = reader.ReadBytes(length);
                            }
                            value.Digest = reader.ReadBytes(32);
                            if (value.Digest.Length != 32)
                            {
                                throw new InvalidDataException("A snapshot value digest is truncated.");
                            }
                            snapshot.Values.Add(value);
                            break;
                        }

                        case TagSkip:
                            snapshot.Skips.Add(new SnapshotSkipEntry
                            {
                                Path = reader.ReadString(),
                                Reason = reader.ReadString(),
                                Detail = reader.ReadString()
                            });
                            break;

                        case TagSummary:
                        {
                            long files = reader.ReadInt64();
                            long directories = reader.ReadInt64();
                            long keys = reader.ReadInt64();
                            long values = reader.ReadInt64();
                            long skips = reader.ReadInt64();

                            if (files != snapshot.Files.Count || directories != snapshot.Directories.Count ||
                                keys != snapshot.Keys.Count || values != snapshot.Values.Count)
                            {
                                throw new InvalidDataException(
                                    "The snapshot summary does not match its records; the file is damaged.");
                            }
                            snapshot.UnlistedSkips = Math.Max(0, skips - snapshot.Skips.Count);
                            break;
                        }

                        default:
                            throw new InvalidDataException("Unknown snapshot record tag " + tag + ".");
                    }
                }

                snapshot.Index();
                return snapshot;
            }
        }

        /// <summary>True when the file names itself as a snapshot with a version this build reads.</summary>
        public static bool IsSnapshot(string path, out string problem)
        {
            problem = null;
            try
            {
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var reader = new BinaryReader(stream, new UTF8Encoding(false)))
                {
                    byte[] magic = reader.ReadBytes(Magic.Length);
                    for (int i = 0; i < Magic.Length; i++)
                    {
                        if (i >= magic.Length || magic[i] != Magic[i])
                        {
                            problem = "This file is not an OpenAppPacker snapshot.";
                            return false;
                        }
                    }
                    int version = reader.ReadInt32();
                    if (version <= 0 || version > Version)
                    {
                        problem = "Snapshot format version " + version + " is not supported by this build.";
                        return false;
                    }
                    if (version < Version)
                    {
                        problem = "Snapshot format version " + version +
                                  " predates this build; reload and re-save it.";
                    }
                    return true;
                }
            }
            catch (Exception ex)
            {
                problem = ex.Message;
                return false;
            }
        }

        private static void ParseDescriptor(string text, SnapshotHeader header)
        {
            foreach (string raw in (text ?? string.Empty).Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
            {
                int equals = raw.IndexOf('=');
                if (equals <= 0) continue;
                string key = raw.Substring(0, equals);
                string value = raw.Substring(equals + 1);

                switch (key)
                {
                    case "capturedUtc":
                    {
                        DateTime parsed;
                        if (DateTime.TryParse(value, System.Globalization.CultureInfo.InvariantCulture,
                                              System.Globalization.DateTimeStyles.RoundtripKind, out parsed))
                        {
                            header.CapturedUtc = parsed;
                        }
                        break;
                    }
                    case "machine": header.Machine = value; break;
                    case "os": header.OperatingSystem = value; break;
                    case "processBitness": header.ProcessBitness = value; break;
                    case "registryView": header.RegistryView = value; break;
                    case "scope": header.ScopeTokens = value; break;
                    case "fileDepth": header.FileDepth = ParseInt(value, header.FileDepth); break;
                    case "keyDepth": header.KeyDepth = ParseInt(value, header.KeyDepth); break;
                    case "maxEntries": header.MaxEntries = ParseLong(value, header.MaxEntries); break;
                    case "maxKeys": header.MaxKeys = ParseLong(value, header.MaxKeys); break;
                    case "maxValues": header.MaxValues = ParseLong(value, header.MaxValues); break;
                    case "note": header.Note = value; break;
                }
            }
        }

        private static int ParseInt(string text, int fallback)
        {
            int value;
            return int.TryParse(text, System.Globalization.NumberStyles.Integer,
                                System.Globalization.CultureInfo.InvariantCulture, out value) ? value : fallback;
        }

        private static long ParseLong(string text, long fallback)
        {
            long value;
            return long.TryParse(text, System.Globalization.NumberStyles.Integer,
                                 System.Globalization.CultureInfo.InvariantCulture, out value) ? value : fallback;
        }

        public static byte[] Digest(byte[] data)
        {
            using (var sha = SHA256.Create())
            {
                return sha.ComputeHash(data ?? new byte[0]);
            }
        }

        /// <summary>The descriptor the header writes; also used by the CLI to print what a file holds.</summary>
        public static string DescribeScope(IList<string> tokens)
        {
            return string.Join(",", new List<string>(tokens).ToArray());
        }
    }
}
