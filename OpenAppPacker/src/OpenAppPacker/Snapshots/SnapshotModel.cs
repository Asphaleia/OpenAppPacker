using System;
using System.Collections.Generic;

namespace OpenAppPacker.Snapshots
{
    /// <summary>One file the capture saw (or probed and found gone: <see cref="Existed"/> is false).</summary>
    internal sealed class SnapshotFileEntry
    {
        public string Path;
        public bool Existed;
        public long Size;
        public long LastWriteUtcTicks;
    }

    internal sealed class SnapshotDirectoryEntry
    {
        public string Path;
        public bool Existed;
    }

    /// <summary>A registry key, hive-prefixed exactly as the container spells it.</summary>
    internal sealed class SnapshotKeyEntry
    {
        public string Path;
    }

    /// <summary>
    /// A registry value. <see cref="Data"/> is the raw value bytes when the value fits the
    /// embed budget; otherwise it is null and only <see cref="Digest"/> identifies it.
    /// </summary>
    internal sealed class SnapshotValueEntry
    {
        public string KeyPath;
        public string Name;
        public int Kind;
        public byte[] Data;
        public byte[] Digest;

        public bool HasData
        {
            get { return Data != null; }
        }
    }

    /// <summary>Something the capture deliberately did not look at, with the reason.</summary>
    internal sealed class SnapshotSkipEntry
    {
        public string Path;
        public string Reason;
        public string Detail;

        public const string ReasonDepth = "depth";
        public const string ReasonEntries = "entries";
        public const string ReasonAccess = "access";
        public const string ReasonReparse = "reparse";
        public const string ReasonError = "error";
    }

    /// <summary>The descriptor block at the head of the file: what was captured, how, and its limits.</summary>
    internal sealed class SnapshotHeader
    {
        public int Version = SnapshotFormat.Version;
        public DateTime CapturedUtc = DateTime.UtcNow;
        public string Machine = string.Empty;
        public string OperatingSystem = string.Empty;
        public string ProcessBitness = string.Empty;
        public string RegistryView = string.Empty;
        public string ScopeTokens = string.Empty;
        public int FileDepth;
        public int KeyDepth;
        public long MaxEntries;
        public long MaxKeys;
        public long MaxValues;
        public string Note = string.Empty;

        public string Describe()
        {
            return "format=" + SnapshotFormat.Name + " version=" + Version +
                   "\r\ncapturedUtc=" + CapturedUtc.ToString("o") +
                   "\r\nmachine=" + Machine +
                   "\r\nos=" + OperatingSystem +
                   "\r\nprocessBitness=" + ProcessBitness +
                   "\r\nregistryView=" + RegistryView +
                   "\r\nscope=" + ScopeTokens +
                   "\r\nfileDepth=" + FileDepth +
                   "\r\nkeyDepth=" + KeyDepth +
                   "\r\nmaxEntries=" + MaxEntries +
                   "\r\nmaxKeys=" + MaxKeys +
                   "\r\nmaxValues=" + MaxValues +
                   "\r\nnote=" + Note;
        }
    }

    /// <summary>An in-memory snapshot. Loading and capture produce the same shape.</summary>
    internal sealed class SnapshotDocument
    {
        public readonly SnapshotHeader Header = new SnapshotHeader();
        public readonly List<SnapshotFileEntry> Files = new List<SnapshotFileEntry>();
        public readonly List<SnapshotDirectoryEntry> Directories = new List<SnapshotDirectoryEntry>();
        public readonly List<SnapshotKeyEntry> Keys = new List<SnapshotKeyEntry>();
        public readonly List<SnapshotValueEntry> Values = new List<SnapshotValueEntry>();
        public readonly List<SnapshotSkipEntry> Skips = new List<SnapshotSkipEntry>();

        /// <summary>Skips that are counted but not listed (the detail list is capped on write).</summary>
        public long UnlistedSkips;

        public readonly Dictionary<string, SnapshotFileEntry> FilesByPath =
            new Dictionary<string, SnapshotFileEntry>(StringComparer.OrdinalIgnoreCase);

        public readonly Dictionary<string, SnapshotKeyEntry> KeysByPath =
            new Dictionary<string, SnapshotKeyEntry>(StringComparer.OrdinalIgnoreCase);

        public readonly Dictionary<string, SnapshotValueEntry> ValuesByKey =
            new Dictionary<string, SnapshotValueEntry>(StringComparer.OrdinalIgnoreCase);

        public long TotalSkips
        {
            get { return Skips.Count + UnlistedSkips; }
        }

        /// <summary>Stable identity for a value: key path + NUL + value name.</summary>
        public static string ValueKey(string keyPath, string name)
        {
            return (keyPath ?? string.Empty) + "\0" + (name ?? string.Empty);
        }

        public void Index()
        {
            FilesByPath.Clear();
            foreach (var file in Files) FilesByPath[file.Path] = file;

            KeysByPath.Clear();
            foreach (var key in Keys) KeysByPath[key.Path] = key;

            ValuesByKey.Clear();
            foreach (var value in Values) ValuesByKey[ValueKey(value.KeyPath, value.Name)] = value;
        }
    }

    internal enum SnapshotPhase
    {
        Starting,
        Files,
        Registry,
        Writing,
        Done
    }

    internal sealed class SnapshotProgress
    {
        public SnapshotPhase Phase;
        public string CurrentPath = string.Empty;
        public long Files;
        public long Directories;
        public long Keys;
        public long Values;
        public long Skipped;
        public long MaxEntries;
        public long MaxValues;
    }
}
