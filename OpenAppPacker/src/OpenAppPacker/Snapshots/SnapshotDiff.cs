using System;
using System.Collections.Generic;

namespace OpenAppPacker.Snapshots
{
    /// <summary>What changed between two snapshots, as sets. Lists are ordered deterministically.</summary>
    internal sealed class SnapshotDiffResult
    {
        public SnapshotDocument Before;
        public SnapshotDocument After;

        public readonly List<SnapshotFileEntry> AddedFiles = new List<SnapshotFileEntry>();
        public readonly List<SnapshotFileEntry> ChangedFiles = new List<SnapshotFileEntry>();
        public readonly List<string> RemovedFiles = new List<string>();
        public readonly List<SnapshotDirectoryEntry> AddedDirectories = new List<SnapshotDirectoryEntry>();

        public readonly List<SnapshotKeyEntry> AddedKeys = new List<SnapshotKeyEntry>();

        public readonly List<SnapshotValueEntry> AddedValues = new List<SnapshotValueEntry>();
        public readonly List<SnapshotValueEntry> ChangedValues = new List<SnapshotValueEntry>();
        public readonly List<string> RemovedValues = new List<string>();

        /// <summary>True when the two captures did not use the same scope; the diff says so up front.</summary>
        public bool ScopeDiffers;

        /// <summary>True when either capture hit an entry cap, so its coverage is partial.</summary>
        public bool Truncated;

        public string BeforeScope = string.Empty;
        public string AfterScope = string.Empty;

        public long AddedFileBytes
        {
            get
            {
                long total = 0;
                foreach (var file in AddedFiles) total += Math.Max(0, file.Size);
                return total;
            }
        }

        public int ChangedValueCount
        {
            get { return ChangedValues.Count; }
        }
    }

    /// <summary>
    /// Compares an "after" snapshot against a "before" snapshot. A path counts as added when
    /// it is present (existed) in the after capture and absent or non-existent in the before
    /// capture. Changed files are reported by count only: the snapshot holds no content, so
    /// the project could not recreate the old state from it either way.
    /// </summary>
    internal static class SnapshotDiff
    {
        public static SnapshotDiffResult Compare(SnapshotDocument before, SnapshotDocument after)
        {
            if (before == null) throw new ArgumentNullException("before");
            if (after == null) throw new ArgumentNullException("after");

            var result = new SnapshotDiffResult { Before = before, After = after };
            result.BeforeScope = before.Header.ScopeTokens ?? string.Empty;
            result.AfterScope = after.Header.ScopeTokens ?? string.Empty;
            result.ScopeDiffers = !string.Equals(result.BeforeScope, result.AfterScope, StringComparison.OrdinalIgnoreCase);
            result.Truncated = WasTruncated(before) || WasTruncated(after);

            CompareFiles(result);
            CompareRegistry(result);
            return result;
        }

        private static bool WasTruncated(SnapshotDocument snapshot)
        {
            foreach (var skip in snapshot.Skips)
            {
                // Depth skips are the designed horizon of the scope; entry-cap cuts are the
                // ones that can hide real additions, so only those raise the warning.
                if (skip.Reason == SnapshotSkipEntry.ReasonEntries) return true;
            }
            // Skips past the listed cap still count: an unlisted skip means something was cut.
            return snapshot.UnlistedSkips > 0;
        }

        private static void CompareFiles(SnapshotDiffResult result)
        {
            var beforeDirectories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var directory in result.Before.Directories) beforeDirectories.Add(directory.Path);

            foreach (var directory in result.After.Directories)
            {
                if (directory.Existed && !beforeDirectories.Contains(directory.Path))
                {
                    result.AddedDirectories.Add(directory);
                }
            }

            foreach (var file in result.After.Files)
            {
                if (!file.Existed) continue;

                SnapshotFileEntry previous;
                if (!result.Before.FilesByPath.TryGetValue(file.Path, out previous) || !previous.Existed)
                {
                    result.AddedFiles.Add(file);
                    continue;
                }

                if (previous.Size != file.Size || previous.LastWriteUtcTicks != file.LastWriteUtcTicks)
                {
                    result.ChangedFiles.Add(file);
                }
            }

            foreach (var file in result.Before.Files)
            {
                if (!file.Existed) continue;
                if (result.After.FilesByPath.ContainsKey(file.Path)) continue;
                result.RemovedFiles.Add(file.Path);
            }

            result.AddedFiles.Sort(delegate(SnapshotFileEntry a, SnapshotFileEntry b)
            {
                return string.Compare(a.Path, b.Path, StringComparison.OrdinalIgnoreCase);
            });
            result.RemovedFiles.Sort(StringComparer.OrdinalIgnoreCase);
        }

        private static void CompareRegistry(SnapshotDiffResult result)
        {
            foreach (var key in result.After.Keys)
            {
                if (!result.Before.KeysByPath.ContainsKey(key.Path))
                {
                    result.AddedKeys.Add(key);
                }
            }

            foreach (var value in result.After.Values)
            {
                string identity = SnapshotDocument.ValueKey(value.KeyPath, value.Name);
                SnapshotValueEntry previous;

                if (!result.Before.ValuesByKey.TryGetValue(identity, out previous))
                {
                    result.AddedValues.Add(value);
                    continue;
                }

                if (previous.Kind != value.Kind || !SameBytes(previous.Digest, value.Digest))
                {
                    result.ChangedValues.Add(value);
                }
            }

            foreach (var value in result.Before.Values)
            {
                string identity = SnapshotDocument.ValueKey(value.KeyPath, value.Name);
                if (!result.After.ValuesByKey.ContainsKey(identity))
                {
                    result.RemovedValues.Add(value.KeyPath + " [" +
                                             (string.IsNullOrEmpty(value.Name) ? "(default)" : value.Name) + "]");
                }
            }

            result.AddedKeys.Sort(delegate(SnapshotKeyEntry a, SnapshotKeyEntry b)
            {
                return string.Compare(a.Path, b.Path, StringComparison.OrdinalIgnoreCase);
            });
            result.AddedValues.Sort(delegate(SnapshotValueEntry a, SnapshotValueEntry b)
            {
                int byKey = string.Compare(a.KeyPath, b.KeyPath, StringComparison.OrdinalIgnoreCase);
                return byKey != 0 ? byKey : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });
            result.RemovedValues.Sort(StringComparer.OrdinalIgnoreCase);
        }

        private static bool SameBytes(byte[] a, byte[] b)
        {
            if (a == null || b == null) return a == b;
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
            {
                if (a[i] != b[i]) return false;
            }
            return true;
        }
    }
}
