using System;
using System.Collections.Generic;
using OpenAppPacker.Packing.Container;

namespace OpenAppPacker.Cli
{
    /// <summary>One embedded file or DLL: where it lives in the virtual tree and where it comes from.</summary>
    internal sealed class FileSpec
    {
        public FileSpec(string virtualPath, string sourcePath)
        {
            VirtualPath = virtualPath;
            SourcePath = sourcePath;
        }

        public string VirtualPath { get; private set; }

        public string SourcePath { get; private set; }
    }

    /// <summary>One registry seed value.</summary>
    internal sealed class RegistrySpec
    {
        public RegistrySpec(string keyPath, string valueName, RegKind kind, byte[] data)
        {
            KeyPath = keyPath;
            ValueName = valueName;
            Kind = kind;
            Data = data;
        }

        public string KeyPath { get; private set; }

        /// <summary>Null means the key's default value.</summary>
        public string ValueName { get; private set; }

        public RegKind Kind { get; private set; }

        public byte[] Data { get; private set; }
    }

    /// <summary>One virtual-delete entry (file, key or value).</summary>
    internal sealed class DeleteSpec
    {
        public DeleteSpec(ContainerEntryKind kind, string path, string extra)
        {
            Kind = kind;
            Path = path;
            Extra = extra;
        }

        public ContainerEntryKind Kind { get; private set; }

        public string Path { get; private set; }

        /// <summary>Real path for a file delete, value name for a value delete.</summary>
        public string Extra { get; private set; }
    }

    /// <summary>
    /// Everything a pack needs, independent of whether it came from a project
    /// file or from direct flags.
    /// </summary>
    internal sealed class PackInvocation
    {
        public string ProjectPath;
        public string InputPath;
        public string InputVirtualPath;
        public string OutputPath;
        public string StubPath;
        public bool ShowHelp;
        public bool Verbose;
        public bool CompressDll;
        public bool CompressFile;
        public bool CompressRequested;
        public bool VirtualizeWrites;
        public bool DebugLog;
        public bool HideVirtualFiles;
        public bool CacheUncompressed;
        /// <summary>
        /// Directory the packed application's inflated-entry cache writes to
        /// (container kind 9). Written only when <see cref="CacheUncompressed"/>
        /// is on; null/empty means the stub's default. The string is validated
        /// and canonicalised by the container builder, so the CLI and the GUI
        /// store the same value for the same input.
        /// </summary>
        public string CacheDirectory;
        public bool RunAsVirtualExe;
        /// <summary>
        /// Set header flag bit 5: a child the payload starts gets the parent's
        /// virtual view as of spawn time. Off unless --share-virtual-environment
        /// is given or the project's ShareVirtualEnvironmentWithChildProcesses
        /// option (default true) says so.
        /// </summary>
        public bool ShareEnvironment;
        /// <summary>
        /// Pack a payload the detector calls packed or encrypted. Off unless
        /// --allow-packed-input is given or the project's Options/AllowPackedInput
        /// says so. The build log names the detection when this is on.
        /// </summary>
        public bool AllowPackedInput;
        public string CommandLine;
        public string SplashPath;
        public int SplashTimeoutMs = 2000;
        public bool SplashHideOnWindow;
        public string IconPath;

        public readonly List<FileSpec> Dlls = new List<FileSpec>();
        public readonly List<FileSpec> Files = new List<FileSpec>();
        public readonly List<RegistrySpec> RegistryValues = new List<RegistrySpec>();
        public readonly List<DeleteSpec> Deletes = new List<DeleteSpec>();
        public readonly Dictionary<string, string> VersionFields =
            new Dictionary<string, string>(StringComparer.Ordinal);
    }

    /// <summary>Well-formedness rules shared by the project reader and the flag parser.</summary>
    internal static class VirtualPaths
    {
        /// <summary>
        /// The predefined roots a virtual path may start with, the same list
        /// <see cref="VirtualPathRoots"/> expands for project files.
        /// </summary>
        private static readonly string[] RootTokens =
        {
            "<ExeDir>", "<SystemDrive>", "<UserProfile>", "<AllUsers>",
            "<ProgramFilesX86>", "<ProgramFiles>"
        };

        /// <summary>
        /// True for "X:\...", the same shape the container writer requires.
        /// </summary>
        public static bool IsDriveRooted(string path)
        {
            return ContainerPaths.IsDriveRooted(path);
        }

        /// <summary>Normalizes separators to backslashes and drops a trailing one.</summary>
        public static string Normalize(string path)
        {
            if (path == null)
            {
                return null;
            }

            return path.Replace('/', '\\');
        }

        /// <summary>
        /// True when the path starts with one of the predefined root tokens,
        /// either alone or followed by a separator.
        /// </summary>
        public static bool HasRootToken(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return false;
            }

            for (int i = 0; i < RootTokens.Length; i++)
            {
                string token = RootTokens[i];

                if (!path.StartsWith(token, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (path.Length == token.Length)
                {
                    return true;
                }

                char next = path[token.Length];

                if (next == '\\' || next == '/')
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Resolves a virtual path given on the command line: either
        /// drive-rooted or rooted at one of the predefined tokens (<c>&lt;ExeDir&gt;</c>
        /// and friends). The result is canonical and drive-rooted, exactly what
        /// <see cref="VirtualPathRoots.TryExpand"/> produces for a project node.
        /// </summary>
        public static bool TryResolve(string raw, out string resolved, out string problem)
        {
            resolved = null;
            problem = null;

            string path = Normalize(raw);

            if (!IsDriveRooted(path) && !HasRootToken(path))
            {
                problem = "is neither drive-rooted nor rooted at a predefined token";
                return false;
            }

            return VirtualPathRoots.TryExpand(path, out resolved, out problem);
        }

        public static string DefaultFor(string sourcePath)
        {
            string name = System.IO.Path.GetFileName(sourcePath);

            if (string.IsNullOrEmpty(name))
            {
                throw new UsageException("cannot build a virtual path for '" + sourcePath + "'");
            }

            return "C:\\" + name;
        }

        /// <summary>A registry key spec: at least "hive\key" and no trailing separator.</summary>
        public static bool IsRegistryKeyPath(string key)
        {
            if (string.IsNullOrEmpty(key) || key.IndexOf('\\') < 0)
            {
                return false;
            }

            return key[key.Length - 1] != '\\';
        }
    }
}
