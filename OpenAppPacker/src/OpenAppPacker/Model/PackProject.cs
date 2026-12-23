using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Xml;

namespace OpenAppPacker.Model
{
    internal enum EntryType
    {
        External,
        Embedded
    }

    internal enum RegValueKind
    {
        None,
        String,
        ExpandString,
        Binary,
        DWord,
        DWordBigEndian,
        // Retained only so legacy .oaproj files parse; REG_LINK is excluded from creation
        // and packing because the container format carries no REG_OPTION_CREATE_LINK flag
        // and the stub does not resolve symlink targets on NtOpenKey/NtCreateKey.
        Link,
        MultiString,
        ResourceList,
        FullResourceDescriptor,
        ResourceRequirementsList,
        QWord
    }

    /// <summary>A node in the project's virtual file system.</summary>
    internal sealed class VirtualFileNode
    {
        public string Name;
        public string VirtualPath;
        public bool IsDirectory;
        public EntryType Type = EntryType.External;
        public bool VirtuallyDeleted;
        public string SourcePath;
        public bool IsPredefined;
        /// <summary>Label shown in the tree when it differs from <see cref="Name"/>.</summary>
        public string DisplayName;
        public VirtualFileNode Parent;
        public bool Expanded = true;

        public readonly List<VirtualFileNode> Children = new List<VirtualFileNode>();

        public string TreeText
        {
            get { return DisplayName ?? Name; }
        }

        public VirtualFileNode Add(VirtualFileNode child)
        {
            child.Parent = this;
            if (child.VirtualPath == null)
            {
                child.VirtualPath = CombineVirtual(VirtualPath, child.Name);
            }
            Children.Add(child);
            return child;
        }

        public void Remove(VirtualFileNode child)
        {
            Children.Remove(child);
        }

        public VirtualFileNode FindChild(string name)
        {
            foreach (var c in Children)
            {
                if (string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase)) return c;
            }
            return null;
        }

        public IEnumerable<VirtualFileNode> Walk()
        {
            yield return this;
            foreach (var c in Children)
            {
                foreach (var n in c.Walk()) yield return n;
            }
        }

        public int Depth
        {
            get
            {
                int d = 0;
                for (var p = Parent; p != null; p = p.Parent) d++;
                return d;
            }
        }

        public static string CombineVirtual(string parent, string leaf)
        {
            if (string.IsNullOrEmpty(parent)) return leaf;
            if (parent.EndsWith("\\", StringComparison.Ordinal)) return parent + leaf;
            return parent + "\\" + leaf;
        }
    }

    /// <summary>A node in the project's virtual registry.</summary>
    internal sealed class VirtualKeyNode
    {
        public string Name;
        public EntryType Type = EntryType.External;
        public bool VirtuallyDeleted;
        public bool IsPredefined;
        public VirtualKeyNode Parent;
        public bool Expanded = true;

        public readonly List<VirtualKeyNode> Children = new List<VirtualKeyNode>();
        public readonly List<VirtualValueNode> Values = new List<VirtualValueNode>();

        public VirtualKeyNode Add(VirtualKeyNode child)
        {
            child.Parent = this;
            Children.Add(child);
            return child;
        }

        public VirtualKeyNode FindChild(string name)
        {
            foreach (var c in Children)
            {
                if (string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase)) return c;
            }
            return null;
        }

        public string FullPath
        {
            get
            {
                if (Parent == null) return Name;
                return Parent.FullPath + "\\" + Name;
            }
        }

        public VirtualValueNode FindValue(string name)
        {
            foreach (var v in Values)
            {
                if (string.Equals(v.Name ?? string.Empty, name ?? string.Empty, StringComparison.OrdinalIgnoreCase)) return v;
            }
            return null;
        }

        public IEnumerable<VirtualKeyNode> Walk()
        {
            yield return this;
            foreach (var c in Children)
            {
                foreach (var n in c.Walk()) yield return n;
            }
        }
    }

    internal sealed class VirtualValueNode
    {
        public string Name;                 // "" = default value
        public RegValueKind Kind = RegValueKind.String;
        public string StringData;           // REG_SZ / REG_EXPAND_SZ / REG_MULTI_SZ (multiline)
        public uint DwordData;
        public ulong QwordData;
        public byte[] BinaryData;
        public EntryType Type = EntryType.Embedded;
        public bool VirtuallyDeleted;
        public VirtualKeyNode Parent;

        public string DisplayName
        {
            get { return string.IsNullOrEmpty(Name) ? "(Default)" : Name; }
        }

        public string TypeText
        {
            get
            {
                switch (Kind)
                {
                    case RegValueKind.None: return "REG_NONE";
                    case RegValueKind.String: return "REG_SZ";
                    case RegValueKind.ExpandString: return "REG_EXPAND_SZ";
                    case RegValueKind.Binary: return "REG_BINARY";
                    case RegValueKind.DWord: return "REG_DWORD";
                    case RegValueKind.DWordBigEndian: return "REG_DWORD_BIG_ENDIAN";
                    case RegValueKind.Link: return "REG_LINK";
                    case RegValueKind.MultiString: return "REG_MULTI_SZ";
                    case RegValueKind.ResourceList: return "REG_RESOURCE_LIST";
                    case RegValueKind.FullResourceDescriptor: return "REG_FULL_RESOURCE_DESCRIPTOR";
                    case RegValueKind.ResourceRequirementsList: return "REG_RESOURCE_REQUIREMENTS_LIST";
                    case RegValueKind.QWord: return "REG_QWORD";
                    default: return Kind.ToString().ToUpperInvariant();
                }
            }
        }

        public string DataText
        {
            get
            {
                if (RegValueTypes.IsDWord(Kind)) return "0x" + DwordData.ToString("x8");
                if (Kind == RegValueKind.QWord) return "0x" + QwordData.ToString("x16");
                if (RegValueTypes.IsBinary(Kind)) return BinaryData == null ? "(zero-length binary value)" : HexPreview(BinaryData);
                if (Kind == RegValueKind.MultiString) return (StringData ?? string.Empty).Replace("\n", ", ");
                return StringData ?? string.Empty;
            }
        }

        private static string HexPreview(byte[] data)
        {
            if (data.Length == 0) return "(zero-length binary value)";
            var parts = new List<string>();
            int n = Math.Min(data.Length, 12);
            for (int i = 0; i < n; i++) parts.Add(data[i].ToString("x2"));
            string s = string.Join(" ", parts);
            if (data.Length > n) s += " ...";
            return s;
        }
    }

    internal sealed class ProjectOptions
    {
        /// <summary>
        /// On by default: a packed payload and the processes it starts share one
        /// virtual environment. Carried into the container header for the stub.
        /// </summary>
        public bool ShareVirtualEnvironmentWithChildProcesses = true;
        public bool EnableDebugLog;
        public bool HideVirtualFilesFromFileDialog;
        public bool AllChangesAreVirtual;
        public bool CompressFiles;
        /// <summary>Dependent sub-option of <see cref="CompressFiles"/>; off until compression is on.</summary>
        public bool CacheUncompressedFiles;
        /// <summary>
        /// Where the packed application's inflated-entry cache writes. Empty
        /// means the stub's default (%LOCALAPPDATA%\OpenAppPacker\cache). The
        /// value is kept even while the cache is off (so re-enabling it does not
        /// lose the path) but is only written into the container when
        /// <see cref="CacheUncompressedFiles"/> is on. Validated at build time.
        /// </summary>
        public string CacheDirectory = string.Empty;
        public bool RunAsVirtualExe;
        /// <summary>
        /// Pack a payload the detector calls packed or encrypted. Off by default:
        /// the image is decrypted by its own stub at run time, so the container
        /// cannot map or relocate it. The build log names what was overridden.
        /// </summary>
        public bool AllowPackedInput;
        /// <summary>When false the project's registry tree is left out of the build.</summary>
        public bool RegistryEnabled = true;
    }

    internal sealed class VersionInformation
    {
        public bool Override;
        public string FileVersion = "0.0.0.0";
        public string FileDescription = string.Empty;
        public string LegalCopyright = string.Empty;
        public string LegalTrademarks = string.Empty;
        public string OriginalFilename = string.Empty;
        public string ProductName = string.Empty;
        public string ProductVersion = string.Empty;
        /// <summary>CompanyName and InternalName complete the nine named version
        /// strings. Both default to empty, like any other unspecified version field.</summary>
        public string CompanyName = string.Empty;
        public string InternalName = string.Empty;
    }

    internal sealed class IconSettings
    {
        public bool UseOriginalIcon = true;
        public string IconPath = string.Empty;
    }

    internal sealed class SplashSettings
    {
        public bool Enabled;
        public string ImagePath = string.Empty;
        public bool DisplayTime;
        public int Seconds = 2;
        /// <summary>
        /// Off by default: the splash stays for its configured time unless the user
        /// ticks "Close it once the packed app shows its first window".
        /// </summary>
        public bool HideWhenWindowShown;
    }

    /// <summary>
    /// The editing model behind the GUI: the virtual file tree, the virtual registry,
    /// the packer options and the metadata that the build step feeds to the engine.
    /// </summary>
    internal sealed class PackProject
    {
        public string FilePath;
        public string InputExePath = string.Empty;
        public string OutputExePath = string.Empty;
        public bool OverrideCommandLine;
        public string CommandLine = string.Empty;

        public readonly ProjectOptions Options = new ProjectOptions();
        public readonly VersionInformation Version = new VersionInformation();
        public readonly IconSettings Icon = new IconSettings();
        public readonly SplashSettings Splash = new SplashSettings();

        public VirtualFileNode PackageRoot { get; private set; }
        public readonly List<VirtualKeyNode> RegistryRoots = new List<VirtualKeyNode>();

        public event EventHandler NewProjectCreated;
        public event EventHandler Loaded;
        public event EventHandler Changed;

        private bool _suspendModified;

        public PackProject()
        {
            BuildFileScaffold();
            BuildRegistryScaffold();
        }

        public bool IsModified { get; private set; }

        public void MarkModified()
        {
            if (_suspendModified) return;
            IsModified = true;
            var h = Changed;
            if (h != null) h(this, EventArgs.Empty);
        }

        public void MarkSaved()
        {
            IsModified = false;
            var h = Changed;
            if (h != null) h(this, EventArgs.Empty);
        }

        public void RaiseNewProject()
        {
            var h = NewProjectCreated;
            if (h != null) h(this, EventArgs.Empty);
        }

        public void RaiseLoaded()
        {
            var h = Loaded;
            if (h != null) h(this, EventArgs.Empty);
        }

        // ---- predefined virtual file tree ------------------------------------

        public void BuildFileScaffold()
        {
            PackageRoot = new VirtualFileNode
            {
                Name = "Package",
                VirtualPath = string.Empty,
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.Embedded
            };

            PackageRoot.Add(new VirtualFileNode
            {
                Name = "<ExeDir>",
                DisplayName = "Application Directory",
                VirtualPath = "<ExeDir>",
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.External
            });

            var systemDrive = PackageRoot.Add(new VirtualFileNode
            {
                Name = "<SystemDrive>",
                DisplayName = "System Drive",
                VirtualPath = "<SystemDrive>",
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.External
            });

            var windows = systemDrive.Add(new VirtualFileNode
            {
                Name = "Windows",
                VirtualPath = "<SystemDrive>\\Windows",
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.External
            });

            windows.Add(new VirtualFileNode
            {
                Name = "System32 (32-bit)",
                VirtualPath = "<SystemDrive>\\Windows\\SysWOW64",
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.External
            });

            windows.Add(new VirtualFileNode
            {
                Name = "System32 (64-bit)",
                VirtualPath = "<SystemDrive>\\Windows\\System32",
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.External
            });

            systemDrive.Add(new VirtualFileNode
            {
                Name = "<UserProfile>",
                DisplayName = "User Profile",
                VirtualPath = "<UserProfile>",
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.External
            });

            systemDrive.Add(new VirtualFileNode
            {
                Name = "<AllUsers>",
                DisplayName = "All Users",
                VirtualPath = "<AllUsers>",
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.External
            });

            systemDrive.Add(new VirtualFileNode
            {
                Name = "Program Files (32-bit)",
                VirtualPath = "<ProgramFilesX86>",
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.External
            });

            systemDrive.Add(new VirtualFileNode
            {
                Name = "Program Files (64-bit)",
                VirtualPath = "<ProgramFiles>",
                IsDirectory = true,
                IsPredefined = true,
                Type = EntryType.External
            });
        }

        // ---- predefined virtual registry --------------------------------------

        public void BuildRegistryScaffold()
        {
            RegistryRoots.Clear();

            // The default scaffold has two hives, each already drilled into
            // Software\Classes. Anything else the user imports is grafted on top of
            // this scaffold by EnsureKeyPath and survives the project round-trip.
            var currentUser = new VirtualKeyNode { Name = "HKEY_CURRENT_USER", IsPredefined = true };
            currentUser.Add(new VirtualKeyNode { Name = "Software", IsPredefined = true })
                .Add(new VirtualKeyNode { Name = "Classes", IsPredefined = true });
            RegistryRoots.Add(currentUser);

            var localMachine = new VirtualKeyNode { Name = "HKEY_LOCAL_MACHINE", IsPredefined = true };
            localMachine.Add(new VirtualKeyNode { Name = "Software", IsPredefined = true })
                .Add(new VirtualKeyNode { Name = "Classes", IsPredefined = true });
            RegistryRoots.Add(localMachine);
        }

        /// <summary>Restores every option and metadata block to its new-project default.</summary>
        public void ResetToDefaults()
        {
            var o = Options;
            o.ShareVirtualEnvironmentWithChildProcesses = true;
            o.EnableDebugLog = false;
            o.HideVirtualFilesFromFileDialog = false;
            o.AllChangesAreVirtual = false;
            o.CompressFiles = false;
            o.CacheUncompressedFiles = false;
            o.CacheDirectory = string.Empty;
            o.RunAsVirtualExe = false;
            o.AllowPackedInput = false;
            o.RegistryEnabled = true;

            var v = Version;
            v.Override = false;
            v.FileVersion = "0.0.0.0";
            v.FileDescription = string.Empty;
            v.LegalCopyright = string.Empty;
            v.LegalTrademarks = string.Empty;
            v.OriginalFilename = string.Empty;
            v.ProductName = string.Empty;
            v.ProductVersion = string.Empty;
            v.CompanyName = string.Empty;
            v.InternalName = string.Empty;

            Icon.UseOriginalIcon = true;
            Icon.IconPath = string.Empty;

            Splash.Enabled = false;
            Splash.ImagePath = string.Empty;
            Splash.DisplayTime = false;
            Splash.Seconds = 2;
            Splash.HideWhenWindowShown = false;

            OverrideCommandLine = false;
            CommandLine = string.Empty;
        }

        public VirtualKeyNode FindKeyByPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            string[] parts = path.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            VirtualKeyNode current = null;
            foreach (var root in RegistryRoots)
            {
                if (string.Equals(root.Name, parts[0], StringComparison.OrdinalIgnoreCase))
                {
                    current = root;
                    break;
                }
            }
            if (current == null) return null;
            for (int i = 1; i < parts.Length; i++)
            {
                current = current.FindChild(parts[i]);
                if (current == null) return null;
            }
            return current;
        }

        public VirtualKeyNode EnsureKeyPath(string path)
        {
            string[] parts = path.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return null;
            VirtualKeyNode current = null;
            foreach (var root in RegistryRoots)
            {
                if (string.Equals(root.Name, parts[0], StringComparison.OrdinalIgnoreCase))
                {
                    current = root;
                    break;
                }
            }
            if (current == null)
            {
                current = new VirtualKeyNode { Name = parts[0], IsPredefined = true };
                RegistryRoots.Add(current);
            }
            for (int i = 1; i < parts.Length; i++)
            {
                var next = current.FindChild(parts[i]);
                if (next == null)
                {
                    next = new VirtualKeyNode { Name = parts[i] };
                    current.Add(next);
                }
                current = next;
            }
            return current;
        }

        // ---- convenience ------------------------------------------------------

        public VirtualFileNode ApplicationDirectory
        {
            get { return PackageRoot.FindChild("<ExeDir>"); }
        }

        public string EffectiveOutputPath
        {
            get
            {
                if (!string.IsNullOrEmpty(OutputExePath)) return OutputExePath;
                if (string.IsNullOrEmpty(InputExePath)) return string.Empty;
                return Path.Combine(
                    Path.GetDirectoryName(InputExePath) ?? string.Empty,
                    Path.GetFileNameWithoutExtension(InputExePath) + ".packed.exe");
            }
        }

        public string TitleName
        {
            get
            {
                if (string.IsNullOrEmpty(FilePath)) return "<New Project>";
                return Path.GetFileNameWithoutExtension(FilePath);
            }
        }

        internal void BeginBatch()
        {
            _suspendModified = true;
        }

        internal void EndBatch(bool modified)
        {
            _suspendModified = false;
            if (modified) MarkModified();
        }

        /// <summary>
        /// Replaces this project's state with <paramref name="other"/>'s. The
        /// project reader parses into a fresh instance and adopts it only after
        /// the whole file has validated, so a malformed project can never leave
        /// the open project half-loaded.
        /// </summary>
        internal void AdoptFrom(PackProject other)
        {
            if (other == null) throw new ArgumentNullException("other");

            InputExePath = other.InputExePath;
            OutputExePath = other.OutputExePath;
            OverrideCommandLine = other.OverrideCommandLine;
            CommandLine = other.CommandLine;

            Options.ShareVirtualEnvironmentWithChildProcesses = other.Options.ShareVirtualEnvironmentWithChildProcesses;
            Options.EnableDebugLog = other.Options.EnableDebugLog;
            Options.HideVirtualFilesFromFileDialog = other.Options.HideVirtualFilesFromFileDialog;
            Options.AllChangesAreVirtual = other.Options.AllChangesAreVirtual;
            Options.CompressFiles = other.Options.CompressFiles;
            Options.CacheUncompressedFiles = other.Options.CacheUncompressedFiles;
            Options.CacheDirectory = other.Options.CacheDirectory;
            Options.RunAsVirtualExe = other.Options.RunAsVirtualExe;
            Options.AllowPackedInput = other.Options.AllowPackedInput;
            Options.RegistryEnabled = other.Options.RegistryEnabled;

            Version.Override = other.Version.Override;
            Version.FileVersion = other.Version.FileVersion;
            Version.FileDescription = other.Version.FileDescription;
            Version.LegalCopyright = other.Version.LegalCopyright;
            Version.LegalTrademarks = other.Version.LegalTrademarks;
            Version.OriginalFilename = other.Version.OriginalFilename;
            Version.ProductName = other.Version.ProductName;
            Version.ProductVersion = other.Version.ProductVersion;
            Version.CompanyName = other.Version.CompanyName;
            Version.InternalName = other.Version.InternalName;

            Icon.UseOriginalIcon = other.Icon.UseOriginalIcon;
            Icon.IconPath = other.Icon.IconPath;

            Splash.Enabled = other.Splash.Enabled;
            Splash.ImagePath = other.Splash.ImagePath;
            Splash.DisplayTime = other.Splash.DisplayTime;
            Splash.Seconds = other.Splash.Seconds;
            Splash.HideWhenWindowShown = other.Splash.HideWhenWindowShown;

            PackageRoot = other.PackageRoot;
            RegistryRoots.Clear();
            RegistryRoots.AddRange(other.RegistryRoots);
        }
    }
}
