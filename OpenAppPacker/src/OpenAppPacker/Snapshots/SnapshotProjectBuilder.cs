using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Microsoft.Win32;
using OpenAppPacker.Model;

namespace OpenAppPacker.Snapshots
{
    internal sealed class DiffProjectResult
    {
        public PackProject Project;
        public int FilesAdded;
        public int FilesUnmapped;
        public int FilesMissing;
        public int DirectoriesAdded;
        public int KeysAdded;
        public int ValuesAdded;
        public int ValuesSkipped;
        public readonly List<string> Notes = new List<string>();
        public readonly List<string> Problems = new List<string>();

        public string Describe()
        {
            return FilesAdded + " file(s), " + DirectoriesAdded + " folder(s), " + KeysAdded +
                   " key(s), " + ValuesAdded + " value(s)";
        }
    }

    /// <summary>
    /// Turns a diff into a populated <see cref="PackProject"/>. Files that appeared are
    /// embedded under the matching predefined folder (Program Files, Program Files (x86),
    /// User Profile, All Users, Windows); anything outside those roots is counted as
    /// unmapped instead of being invented into the tree. Registry keys and values are
    /// grafted onto the hive scaffold, with values recreated from the bytes the snapshot
    /// embedded.
    /// </summary>
    internal static class SnapshotProjectBuilder
    {
        private sealed class VirtualRoot
        {
            public string RealPath;
            public string VirtualPath;
            public VirtualFileNode Node;
        }

        public static DiffProjectResult Build(SnapshotDiffResult diff, PackProject target, string inputExePath)
        {
            if (diff == null) throw new ArgumentNullException("diff");

            // A null target gets a blank project (the CLI path); the GUI passes the one
            // instance its controls are already bound to, after resetting it.
            var project = target ?? new PackProject();
            var result = new DiffProjectResult { Project = project };

            if (!string.IsNullOrEmpty(inputExePath))
            {
                project.InputExePath = inputExePath;
            }

            var roots = ResolveRoots(project);

            foreach (var file in diff.AddedFiles)
            {
                AddFile(project, roots, file, result);
            }

            foreach (var key in diff.AddedKeys)
            {
                if (project.EnsureKeyPath(key.Path) != null) result.KeysAdded++;
            }

            var values = new List<SnapshotValueEntry>(diff.AddedValues);
            values.AddRange(diff.ChangedValues);

            foreach (var entry in values)
            {
                AddValue(project, entry, result);
            }

            result.Notes.Add("Registry values that changed (not only those that appeared) are recreated too: " +
                             "a snapshot stores enough bytes to repeat the after state, and leaving them out would " +
                             "build the wrong machine.");

            if (result.FilesUnmapped > 0)
            {
                result.Problems.Add(result.FilesUnmapped + " added file(s) sit outside the predefined project " +
                                    "roots and were not added.");
            }
            if (result.FilesMissing > 0)
            {
                result.Problems.Add(result.FilesMissing + " added file(s) no longer exist on disk and were not added.");
            }
            if (result.ValuesSkipped > 0)
            {
                result.Problems.Add(result.ValuesSkipped + " registry value(s) could not be recreated (unsupported " +
                                    "type, or only a digest was stored because the value was larger than " +
                                    SnapshotFormat.MaxEmbeddedValueBytes + " bytes).");
            }

            return result;
        }

        // ---- files -----------------------------------------------------------

        private static List<VirtualRoot> ResolveRoots(PackProject project)
        {
            var roots = new List<VirtualRoot>();

            AddRoot(roots, project, "<ProgramFiles>", ProgramFiles64());
            AddRoot(roots, project, "<ProgramFilesX86>", Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
            AddRoot(roots, project, "<UserProfile>", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            AddRoot(roots, project, "<AllUsers>", Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
            AddRoot(roots, project, "<SystemDrive>\\Windows", Environment.GetFolderPath(Environment.SpecialFolder.Windows));

            // Longest real path first, so Common Files lands under Program Files rather
            // than under a shorter root that happens to be a prefix.
            roots.Sort(delegate(VirtualRoot a, VirtualRoot b)
            {
                return b.RealPath.Length.CompareTo(a.RealPath.Length);
            });
            return roots;
        }

        private static string ProgramFiles64()
        {
            string path = Environment.GetEnvironmentVariable("ProgramW6432");
            if (!string.IsNullOrEmpty(path)) return path;
            return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        }

        private static void AddRoot(List<VirtualRoot> roots, PackProject project, string virtualPath, string realPath)
        {
            if (project.PackageRoot == null || string.IsNullOrEmpty(realPath)) return;

            var node = FindByVirtualPath(project.PackageRoot, virtualPath);
            if (node == null) return;

            roots.Add(new VirtualRoot
            {
                RealPath = realPath.TrimEnd('\\'),
                VirtualPath = virtualPath,
                Node = node
            });
        }

        private static VirtualFileNode FindByVirtualPath(VirtualFileNode start, string virtualPath)
        {
            foreach (var node in start.Walk())
            {
                if (node.IsDirectory && string.Equals(node.VirtualPath, virtualPath, StringComparison.OrdinalIgnoreCase))
                {
                    return node;
                }
            }
            return null;
        }

        private static void AddFile(PackProject project, List<VirtualRoot> roots,
                                    SnapshotFileEntry file, DiffProjectResult result)
        {
            string path = (file.Path ?? string.Empty).TrimEnd('\\');
            if (path.Length == 0) return;

            VirtualRoot root = null;
            foreach (var candidate in roots)
            {
                if (IsUnder(path, candidate.RealPath))
                {
                    root = candidate;
                    break;
                }
            }

            if (root == null)
            {
                result.FilesUnmapped++;
                return;
            }

            if (!File.Exists(path))
            {
                result.FilesMissing++;
                return;
            }

            string relative = path.Substring(root.RealPath.Length).TrimStart('\\');
            if (relative.Length == 0) return;

            string[] parts = relative.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return;

            var current = root.Node;
            string virtualPath = root.Node.VirtualPath;

            for (int i = 0; i < parts.Length - 1; i++)
            {
                string name = parts[i];
                var child = current.FindChild(name);
                if (child == null || !child.IsDirectory)
                {
                    child = new VirtualFileNode
                    {
                        Name = name,
                        IsDirectory = true,
                        Type = EntryType.Embedded,
                        VirtualPath = VirtualFileNode.CombineVirtual(virtualPath, name)
                    };
                    current.Add(child);
                    result.DirectoriesAdded++;
                }
                current = child;
                virtualPath = child.VirtualPath;
            }

            string fileName = parts[parts.Length - 1];
            var existing = current.FindChild(fileName);
            if (existing != null) current.Remove(existing);

            var node = new VirtualFileNode
            {
                Name = fileName,
                IsDirectory = false,
                Type = EntryType.Embedded,
                SourcePath = path,
                VirtualPath = VirtualFileNode.CombineVirtual(virtualPath, fileName)
            };
            current.Add(node);
            result.FilesAdded++;
        }

        private static bool IsUnder(string path, string root)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(root)) return false;
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return false;
            if (path.Length == root.Length) return false;
            char boundary = path[root.Length];
            return boundary == '\\' || boundary == '/';
        }

        // ---- registry --------------------------------------------------------

        /// <summary>
        /// True when the snapshot kept enough of the value to recreate it: a supported kind
        /// and its raw bytes (not just a digest).
        /// REG_LINK (6) is excluded because the container stores no REG_OPTION_CREATE_LINK key
        /// flag and the stub does not follow registry symbolic links on NtOpenKey/NtCreateKey.
        /// </summary>
        public static bool CanRecreate(SnapshotValueEntry entry)
        {
            if (entry == null || entry.Data == null) return false;

            RegValueKind binaryKind;
            var kind = (RegistryValueKind)entry.Kind;
            if (RegValueTypes.TryMapBinaryKind(kind, out binaryKind)) return true;

            switch (kind)
            {
                case RegistryValueKind.String:
                case RegistryValueKind.ExpandString:
                case RegistryValueKind.MultiString:
                    return true;
                case RegistryValueKind.DWord:
                case (RegistryValueKind)5: // REG_DWORD_BIG_ENDIAN
                    return entry.Data.Length == 4;
                case RegistryValueKind.QWord:
                    return entry.Data.Length == 8;
                default:
                    return false;
            }
        }

        /// <summary>How many of the values a diff would carry over cannot be recreated.</summary>
        public static int CountUnreproducible(IEnumerable<SnapshotValueEntry> values)
        {
            int count = 0;
            foreach (var entry in values)
            {
                if (!CanRecreate(entry)) count++;
            }
            return count;
        }

        private static void AddValue(PackProject project, SnapshotValueEntry entry, DiffProjectResult result)
        {
            VirtualValueNode value;
            string problem;

            if (!TryCreateValue(entry, out value, out problem))
            {
                result.ValuesSkipped++;
                return;
            }

            var key = project.EnsureKeyPath(entry.KeyPath);
            if (key == null)
            {
                result.ValuesSkipped++;
                return;
            }

            var existing = key.FindValue(value.Name);
            if (existing != null) key.Values.Remove(existing);

            value.Parent = key;
            key.Values.Add(value);
            result.ValuesAdded++;
        }

        private static bool TryCreateValue(SnapshotValueEntry entry, out VirtualValueNode value, out string problem)
        {
            value = null;
            problem = null;

            if (!CanRecreate(entry))
            {
                if (entry != null && entry.Data != null && entry.Kind == 6)
                {
                    problem = "REG_LINK symbolic links cannot be served by the stub or encoded with REG_OPTION_CREATE_LINK";
                    return false;
                }
                problem = entry == null || entry.Data == null ? "only a digest was stored" : "unsupported value type";
                return false;
            }

            var kind = (RegistryValueKind)entry.Kind;
            byte[] data = entry.Data;

            var node = new VirtualValueNode { Name = entry.Name ?? string.Empty };
            RegValueKind binaryKind;
            if (RegValueTypes.TryMapBinaryKind(kind, out binaryKind))
            {
                node.Kind = binaryKind;
                node.BinaryData = data;
                node.Type = EntryType.Embedded;
                value = node;
                return true;
            }

            switch (kind)
            {
                case RegistryValueKind.String:
                case RegistryValueKind.ExpandString:
                    node.Kind = kind == RegistryValueKind.String ? RegValueKind.String : RegValueKind.ExpandString;
                    node.StringData = Encoding.Unicode.GetString(data);
                    break;

                case RegistryValueKind.MultiString:
                    node.Kind = RegValueKind.MultiString;
                    node.StringData = Encoding.Unicode.GetString(data);
                    break;

                case RegistryValueKind.DWord:
                    if (data.Length != 4) { problem = "dword with " + data.Length + " bytes"; return false; }
                    node.Kind = RegValueKind.DWord;
                    node.DwordData = BitConverter.ToUInt32(data, 0);
                    break;

                case (RegistryValueKind)5: // REG_DWORD_BIG_ENDIAN
                    if (data.Length != 4) { problem = "dword big-endian with " + data.Length + " bytes"; return false; }
                    node.Kind = RegValueKind.DWordBigEndian;
                    node.DwordData = RegValueTypes.DecodeBigEndianDWord(data);
                    break;

                case RegistryValueKind.QWord:
                    if (data.Length != 8) { problem = "qword with " + data.Length + " bytes"; return false; }
                    node.Kind = RegValueKind.QWord;
                    node.QwordData = BitConverter.ToUInt64(data, 0);
                    break;

                default:
                    problem = "the project format has no encoding for " + kind;
                    return false;
            }

            node.Type = EntryType.Embedded;
            value = node;
            return true;
        }
    }
}
