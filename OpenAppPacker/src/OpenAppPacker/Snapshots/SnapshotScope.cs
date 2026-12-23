using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;

namespace OpenAppPacker.Snapshots
{
    internal sealed class SnapshotFileRoot
    {
        public SnapshotFileRoot(string token, string path)
        {
            Token = token;
            Path = path;
        }

        public string Token;
        public string Path;
    }

    internal sealed class SnapshotKeyRoot
    {
        public SnapshotKeyRoot(string token, RegistryHive hive, string subPath, string displayPath)
        {
            Token = token;
            Hive = hive;
            SubPath = subPath;
            DisplayPath = displayPath;
        }

        public string Token;
        public RegistryHive Hive;
        public string SubPath;
        public string DisplayPath;
    }

    /// <summary>
    /// What a snapshot looks at, and the caps that keep it from becoming glacial.
    ///
    /// The defaults are the folders and keys a Windows installer writes to:
    ///   files  : %ProgramW6432%, %ProgramFiles(x86)%, %LOCALAPPDATA%, %APPDATA%,
    ///            %CommonProgramW6432% (each recursed to <see cref="FileDepth"/> = 6 levels)
    ///   registry: HKLM\Software, HKCU\Software, HKCU\Software\Classes
    ///            (each recursed to <see cref="KeyDepth"/> = 6 levels)
    ///
    /// Known limits, all recorded in the file's descriptor block:
    ///   * Depth and entry ceilings, applied per root so one huge root (Program Files or
    ///     HKLM\Software) cannot starve the roots after it. Anything past a ceiling is
    ///     written as a skip record, so a reader can tell "not present" from "not looked at".
    ///   * The 64-bit Program Files folder is read through %ProgramW6432% because this
    ///     process is x86 and the ProgramFiles special folder would be redirected.
    ///   * The registry is read through the 32-bit view (the view an x86 installer sees).
    ///     HKLM\Software\Wow6432Node is therefore what is captured for HKLM, not the
    ///     64-bit Software tree.
    ///   * Reparse points (junctions, symlinks) are recorded but not recursed into, so a
    ///     link loop cannot spin the capture and a linked folder's contents are not claimed.
    ///   * Files are recorded by path, size and last-write time only. Contents are not
    ///     copied; the diff marks a changed file as changed, it does not store its bytes.
    ///   * Registry values up to 1 KB embed their raw bytes (32 MB budget overall). Larger
    ///     or over-budget values keep a SHA-256 digest, so a change is visible but the value
    ///     cannot be recreated from the snapshot.
    /// </summary>
    internal sealed class SnapshotScope
    {
        public readonly List<SnapshotFileRoot> FileRoots = new List<SnapshotFileRoot>();
        public readonly List<SnapshotKeyRoot> KeyRoots = new List<SnapshotKeyRoot>();

        /// <summary>Folder levels below each root that are walked. Six covers every real install layout.</summary>
        public int FileDepth = 6;
        public int KeyDepth = 6;
        /// <summary>Files + folders recorded per file root; past this the root is cut off.</summary>
        public long MaxEntries = 200000;
        /// <summary>Keys recorded per registry root. HKLM\Software\Classes alone is far bigger.</summary>
        public long MaxKeys = 60000;
        /// <summary>Values recorded per registry root.</summary>
        public long MaxValues = 80000;

        public const string TokenProgramFiles = "programfiles";
        public const string TokenProgramFilesX86 = "programfilesx86";
        public const string TokenLocalAppData = "localappdata";
        public const string TokenAppData = "appdata";
        public const string TokenCommonProgramFiles = "commonprogramfiles";
        public const string TokenHklmSoftware = "hklm-software";
        public const string TokenHkcuSoftware = "hkcu-software";
        public const string TokenHkcuClasses = "hkcu-classes";

        public static readonly string[] KnownTokens =
        {
            TokenProgramFiles, TokenProgramFilesX86, TokenLocalAppData, TokenAppData,
            TokenCommonProgramFiles, TokenHklmSoftware, TokenHkcuSoftware, TokenHkcuClasses
        };

        /// <summary>The folders and keys a packaging capture wants, as described above.</summary>
        public static SnapshotScope Default()
        {
            var scope = new SnapshotScope();
            scope.AddKnownFileRoot(TokenProgramFiles);
            scope.AddKnownFileRoot(TokenProgramFilesX86);
            scope.AddKnownFileRoot(TokenLocalAppData);
            scope.AddKnownFileRoot(TokenAppData);
            scope.AddKnownFileRoot(TokenCommonProgramFiles);
            scope.AddKnownKeyRoot(TokenHklmSoftware);
            scope.AddKnownKeyRoot(TokenHkcuSoftware);
            scope.AddKnownKeyRoot(TokenHkcuClasses);
            scope.RemoveNestedFileRoots();
            return scope;
        }

        /// <summary>
        /// Parses a comma-separated scope list. Besides the known tokens, two explicit forms
        /// are accepted so a capture can be narrowed to one folder or key (used by the
        /// acceptance harness and useful when chasing a single installer):
        ///   path:&lt;folder&gt;           an extra file root
        ///   key:&lt;HKEY_...\sub\key&gt;   an extra registry root
        /// Special tokens: all (the default), files (only the default folders),
        /// registry (only the default keys).
        /// </summary>
        public static SnapshotScope Parse(string list)
        {
            if (string.IsNullOrWhiteSpace(list) || string.Equals(list.Trim(), "all", StringComparison.OrdinalIgnoreCase))
            {
                return Default();
            }

            var scope = new SnapshotScope();
            bool any = false;

            foreach (string rawToken in list.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string token = rawToken.Trim();
                if (token.Length == 0) continue;

                if (string.Equals(token, "all", StringComparison.OrdinalIgnoreCase))
                {
                    return Default();
                }
                if (string.Equals(token, "files", StringComparison.OrdinalIgnoreCase))
                {
                    scope.AddKnownFileRoot(TokenProgramFiles);
                    scope.AddKnownFileRoot(TokenProgramFilesX86);
                    scope.AddKnownFileRoot(TokenLocalAppData);
                    scope.AddKnownFileRoot(TokenAppData);
                    scope.AddKnownFileRoot(TokenCommonProgramFiles);
                    any = true;
                    continue;
                }
                if (string.Equals(token, "registry", StringComparison.OrdinalIgnoreCase))
                {
                    scope.AddKnownKeyRoot(TokenHklmSoftware);
                    scope.AddKnownKeyRoot(TokenHkcuSoftware);
                    scope.AddKnownKeyRoot(TokenHkcuClasses);
                    any = true;
                    continue;
                }
                if (token.StartsWith("path:", StringComparison.OrdinalIgnoreCase))
                {
                    string path = token.Substring(5).Trim().Trim('"');
                    if (path.Length == 0) throw new ArgumentException("path: needs a folder after it.");
                    path = Environment.ExpandEnvironmentVariables(path);
                    scope.FileRoots.Add(new SnapshotFileRoot("path:" + path, Path.GetFullPath(path)));
                    any = true;
                    continue;
                }
                if (token.StartsWith("key:", StringComparison.OrdinalIgnoreCase))
                {
                    string path = token.Substring(4).Trim().Trim('"');
                    SnapshotKeyRoot root;
                    if (!TryParseKeyPath(path, out root))
                    {
                        throw new ArgumentException("key: needs HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, " +
                                                    "HKEY_CLASSES_ROOT or HKEY_USERS followed by a key path: " + path);
                    }
                    root.Token = "key:" + root.DisplayPath;
                    scope.KeyRoots.Add(root);
                    any = true;
                    continue;
                }

                if (IsKnownFileToken(token))
                {
                    scope.AddKnownFileRoot(token.ToLowerInvariant());
                    any = true;
                    continue;
                }
                if (IsKnownKeyToken(token))
                {
                    scope.AddKnownKeyRoot(token.ToLowerInvariant());
                    any = true;
                    continue;
                }

                throw new ArgumentException("unknown scope token '" + token + "'. Known tokens: " +
                                            string.Join(", ", KnownTokens) +
                                            ", all, files, registry, path:<folder>, key:<HKEY_...\\key>");
            }

            if (!any)
            {
                throw new ArgumentException("the scope list is empty.");
            }

            // Explicit path:/key: roots are not deduplicated against the defaults: narrowing
            // by hand should capture what was asked for, even if a default already covers it.
            scope.RemoveNestedFileRoots();
            return scope;
        }

        private static bool IsKnownFileToken(string token)
        {
            foreach (string known in new[]
            {
                TokenProgramFiles, TokenProgramFilesX86, TokenLocalAppData, TokenAppData, TokenCommonProgramFiles
            })
            {
                if (string.Equals(known, token, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static bool IsKnownKeyToken(string token)
        {
            foreach (string known in new[] { TokenHklmSoftware, TokenHkcuSoftware, TokenHkcuClasses })
            {
                if (string.Equals(known, token, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private void AddKnownFileRoot(string token)
        {
            string path;
            switch (token)
            {
                case TokenProgramFiles:
                    // 64-bit Program Files. In an x86 process the special folder and the
                    // ProgramFiles variable are both redirected, so read the W6432 one.
                    path = Environment.GetEnvironmentVariable("ProgramW6432");
                    if (string.IsNullOrEmpty(path)) path = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                    break;
                case TokenProgramFilesX86:
                    path = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                    break;
                case TokenLocalAppData:
                    path = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                    break;
                case TokenAppData:
                    path = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                    break;
                case TokenCommonProgramFiles:
                    path = Environment.GetEnvironmentVariable("CommonProgramW6432");
                    if (string.IsNullOrEmpty(path))
                    {
                        path = Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles);
                    }
                    break;
                default:
                    return;
            }

            if (string.IsNullOrEmpty(path)) return;
            foreach (var existing in FileRoots)
            {
                if (string.Equals(existing.Path, path, StringComparison.OrdinalIgnoreCase)) return;
            }
            FileRoots.Add(new SnapshotFileRoot(token, path));
        }

        private void AddKnownKeyRoot(string token)
        {
            SnapshotKeyRoot root;
            switch (token)
            {
                case TokenHklmSoftware:
                    root = new SnapshotKeyRoot(token, RegistryHive.LocalMachine, "Software", "HKEY_LOCAL_MACHINE\\Software");
                    break;
                case TokenHkcuSoftware:
                    root = new SnapshotKeyRoot(token, RegistryHive.CurrentUser, "Software", "HKEY_CURRENT_USER\\Software");
                    break;
                case TokenHkcuClasses:
                    root = new SnapshotKeyRoot(token, RegistryHive.CurrentUser, "Software\\Classes",
                                               "HKEY_CURRENT_USER\\Software\\Classes");
                    break;
                default:
                    return;
            }

            foreach (var existing in KeyRoots)
            {
                if (string.Equals(existing.DisplayPath, root.DisplayPath, StringComparison.OrdinalIgnoreCase)) return;
            }
            KeyRoots.Add(root);
        }

        /// <summary>Drops a folder root that already sits inside another selected folder.</summary>
        public void RemoveNestedFileRoots()
        {
            for (int i = FileRoots.Count - 1; i >= 0; i--)
            {
                for (int j = 0; j < FileRoots.Count; j++)
                {
                    if (i == j) continue;
                    if (IsInside(FileRoots[i].Path, FileRoots[j].Path))
                    {
                        FileRoots.RemoveAt(i);
                        break;
                    }
                }
            }
        }

        private static bool IsInside(string candidate, string parent)
        {
            if (string.IsNullOrEmpty(candidate) || string.IsNullOrEmpty(parent)) return false;
            if (!candidate.StartsWith(parent, StringComparison.OrdinalIgnoreCase)) return false;
            if (candidate.Length == parent.Length) return false;
            char boundary = candidate[parent.Length];
            return boundary == '\\' || boundary == '/';
        }

        public static bool TryParseKeyPath(string path, out SnapshotKeyRoot root)
        {
            root = null;
            if (string.IsNullOrEmpty(path)) return false;

            string[] parts = path.Split(new[] { '\\' }, 2);
            string hiveName = parts[0].Trim();
            string rest = parts.Length > 1 ? parts[1].Trim() : string.Empty;

            RegistryHive hive;
            string canonical;
            switch (hiveName.ToUpperInvariant())
            {
                case "HKEY_LOCAL_MACHINE":
                case "HKLM":
                    hive = RegistryHive.LocalMachine;
                    canonical = "HKEY_LOCAL_MACHINE";
                    break;
                case "HKEY_CURRENT_USER":
                case "HKCU":
                    hive = RegistryHive.CurrentUser;
                    canonical = "HKEY_CURRENT_USER";
                    break;
                case "HKEY_CLASSES_ROOT":
                case "HKCR":
                    hive = RegistryHive.ClassesRoot;
                    canonical = "HKEY_CLASSES_ROOT";
                    break;
                case "HKEY_USERS":
                case "HKU":
                    hive = RegistryHive.Users;
                    canonical = "HKEY_USERS";
                    break;
                default:
                    return false;
            }

            root = new SnapshotKeyRoot("key", hive, rest, rest.Length == 0 ? canonical : canonical + "\\" + rest);
            return true;
        }

        public string DescribeTokens()
        {
            var tokens = new List<string>();
            foreach (var root in FileRoots) tokens.Add(root.Token);
            foreach (var root in KeyRoots) tokens.Add(root.Token);
            return string.Join(",", tokens.ToArray());
        }
    }
}
