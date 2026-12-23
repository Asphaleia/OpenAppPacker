using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using OpenAppPacker.Model;
using OpenAppPacker.Packing.Container;
using OpenAppPacker.Packing.Resources;

namespace OpenAppPacker.Engine
{
    internal enum StubBitness
    {
        X86,
        X64
    }

    /// <summary>
    /// Where the cagent stub lives. Packing itself happens in process in
    /// <see cref="PackBuilder"/>: this type only finds the binary the container
    /// is appended to.
    /// </summary>
    internal static class PackEngine
    {
        public const string StubExe = "cagent.exe";

        public static string CaopCagentDir()
        {
            string env = Environment.GetEnvironmentVariable("CAOP_CAGENT_DIR");
            if (!string.IsNullOrEmpty(env)) return env;
            return null;
        }

        /// <summary>
        /// Every place a stub may live, most specific first. An x86 payload
        /// prefers the 32-bit build tree, exactly like the console front end.
        /// </summary>
        public static List<string> Candidates(StubBitness bitness)
        {
            var candidates = new List<string>();
            string configured = CaopCagentDir();
            if (!string.IsNullOrEmpty(configured))
            {
                candidates.Add(Path.Combine(configured, StubExe));
            }

            string baseDirectory = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');

            // A release ships both stubs side by side: stub\cagent.exe (x64) and
            // stub\x86\cagent.exe. Look for the one that matches the payload first,
            // then the single-stub layouts.
            if (bitness == StubBitness.X86)
            {
                candidates.Add(Path.Combine(baseDirectory, "stub", "x86", StubExe));
                candidates.Add(Path.Combine(baseDirectory, "stub32", StubExe));
            }
            else
            {
                candidates.Add(Path.Combine(baseDirectory, "stub", "x64", StubExe));
            }

            candidates.Add(Path.Combine(baseDirectory, StubExe));
            candidates.Add(Path.Combine(baseDirectory, "stub", StubExe));
            candidates.Add(Path.Combine(baseDirectory, "Stub", StubExe));

            bool x86 = bitness == StubBitness.X86;
            string directory = baseDirectory;
            for (int depth = 0; depth < 8 && !string.IsNullOrEmpty(directory); depth++)
            {
                AddBuildTree(candidates, Path.Combine(directory, "Stub"), x86);
                directory = Path.GetDirectoryName(directory);
            }

            var unique = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string candidate in candidates)
            {
                if (seen.Add(candidate)) unique.Add(candidate);
            }
            return unique;
        }

        private static void AddBuildTree(List<string> candidates, string root, bool x86)
        {
            if (x86)
            {
                candidates.Add(Path.Combine(root, "build32", "bin", "Release", StubExe));
                candidates.Add(Path.Combine(root, "build32", "bin", "Debug", StubExe));
            }
            candidates.Add(Path.Combine(root, "build", "bin", "Release", StubExe));
            candidates.Add(Path.Combine(root, "build", "bin", "Debug", StubExe));
        }

        public static string FindStub(StubBitness bitness)
        {
            foreach (string candidate in Candidates(bitness))
            {
                if (File.Exists(candidate)) return Path.GetFullPath(candidate);
            }
            return null;
        }

        /// <summary>
        /// The command that produces the stub <see cref="Candidates"/> looks for.
        /// A missing build must say how to fix it: the silent fallback to the
        /// former combined tree is gone, because that cagent.exe predates every
        /// change this tree carries.
        /// </summary>
        public static string BuildCommand(StubBitness bitness)
        {
            string tree = bitness == StubBitness.X86 ? "build32" : "build";
            string arch = bitness == StubBitness.X86 ? "Win32" : "x64";

            return "cmake -S Stub -B Stub\\" + tree + " -G \"Visual Studio 17 2022\" -A " + arch +
                   " && cmake --build Stub\\" + tree + " --config Release (or Stub\\build.ps1 -Arch " +
                   arch + ")";
        }
    }

    internal sealed class PackResult
    {
        public bool Succeeded;
        public string OutputPath;
        public string Output;
        public int ExitCode;
    }

    /// <summary>
    /// Builds the packed executable in process: read the stub, apply the icon
    /// and version resources, add every entry to a <see cref="ContainerBuilder"/>,
    /// append the container and write the file atomically. Nothing is handed to
    /// cagent_pack.exe any more.
    /// </summary>
    internal sealed class PackBuilder
    {
        private readonly PackProject _project;
        private readonly Action<LogLevel2, string> _log;
        private readonly StringBuilder _text = new StringBuilder();

        private readonly List<FileSpec> _dlls = new List<FileSpec>();
        private readonly List<FileSpec> _files = new List<FileSpec>();
        private readonly List<DeleteSpec> _fileDeletes = new List<DeleteSpec>();
        private readonly List<DeleteSpec> _registryDeletes = new List<DeleteSpec>();
        private readonly List<RegistrySeed> _registrySeeds = new List<RegistrySeed>();

        private int _dllCount;
        private int _fileCount;
        private int _registryCount;
        private int _deleteCount;
        private int _compressCandidates;
        private int _compressSkipped;
        private int _compressedCount;
        private long _compressedRaw;
        private long _compressedStored;
        private string _clrBootstrapPath;

        public PackBuilder(PackProject project, Action<LogLevel2, string> log)
        {
            _project = project;
            _log = log;
        }

        internal enum LogLevel2
        {
            Info,
            Warning,
            Error
        }

        public PackResult Build(string outputPath)
        {
            var result = new PackResult
            {
                OutputPath = outputPath
            };

            try
            {
                return BuildCore(result);
            }
            catch (Exception ex)
            {
                return Fail(result, "Packing failed: " + ex.Message);
            }
        }

        private PackResult BuildCore(PackResult result)
        {
            string inputPath;

            try
            {
                inputPath = ResolvePath(_project.InputExePath);
            }
            catch (Exception ex)
            {
                return Fail(result, "Input path '" + (_project.InputExePath ?? "(none)") +
                                    "' is not valid: " + ex.Message);
            }

            if (string.IsNullOrEmpty(inputPath))
            {
                return Fail(result, "No input exe is selected; choose the payload executable first.");
            }

            /* The payload is validated before the stub is touched: a DLL, a
             * 16-bit NE image or a non-PE file must fail here, not inside the
             * packed executable the customer runs. A packed or encrypted image
             * is refused by default; Options/AllowPackedInput is the explicit
             * opt-in, and the log names what it let through. */
            PayloadInfo payloadInfo;
            string payloadProblem = PayloadImage.ReadProblem(inputPath, _project.Options.AllowPackedInput,
                                                             out payloadInfo);

            if (payloadProblem != null)
            {
                return Fail(result, "Payload '" + inputPath + "' " + payloadProblem);
            }

            if (payloadInfo.Packed != null)
            {
                Info("Payload : " + payloadInfo.Packed.OverrideNotice);
            }
            else if (payloadInfo.InspectionNote != null)
            {
                Info("Payload : " + payloadInfo.InspectionNote);
            }

            string fullOutput;

            try
            {
                fullOutput = Path.GetFullPath(result.OutputPath ?? string.Empty);
            }
            catch (Exception ex)
            {
                return Fail(result, "Output path '" + (result.OutputPath ?? "(none)") +
                                    "' is not valid: " + ex.Message);
            }

            StubBitness bitness = payloadInfo.Machine == 0x8664 ? StubBitness.X64 : StubBitness.X86;
            string stubPath = PackEngine.FindStub(bitness);

            if (stubPath == null)
            {
                return Fail(result, "No " + bitness + " stub (" + PackEngine.StubExe +
                                    ") found. Build one: " + PackEngine.BuildCommand(bitness) +
                                    ". Looked in: " +
                                    string.Join("; ", PackEngine.Candidates(bitness).ToArray()));
            }

            string stubFileProblem;
            byte[] stubBytes = FileSource.TryReadAllBytes(stubPath, 0, out stubFileProblem);

            if (stubBytes == null)
            {
                return Fail(result, "Stub '" + stubPath + "' " + stubFileProblem);
            }

            PayloadInfo stubInfo;
            string stubProblem = PayloadImage.DescribeProblem(stubBytes, stubBytes.Length, out stubInfo);

            if (stubProblem != null)
            {
                return Fail(result, "Stub '" + stubPath + "' " + stubProblem);
            }

            Info("Input   : " + inputPath);
            Info("Output  : " + fullOutput);
            Info("Stub    : " + stubPath + " (" + bitness + ", " + stubBytes.Length + " bytes)");

            /* A managed payload is hosted through a CLR host and the stub looks
             * for clr_bootstrap.dll in the container (Z:\clr_bootstrap.dll, or
             * C:\clr_bootstrap.dll). Embedding it here is what makes the packed
             * exe start without the user adding it by hand. */
            if (payloadInfo.IsManaged && !PackageHasClrBootstrap())
            {
                var searched = ClrBootstrapCandidates(stubPath);
                _clrBootstrapPath = null;

                foreach (string candidate in searched)
                {
                    if (File.Exists(candidate))
                    {
                        _clrBootstrapPath = candidate;
                        break;
                    }
                }

                if (_clrBootstrapPath == null)
                {
                    return Fail(result, "Managed payload '" + inputPath + "' needs clr_bootstrap.dll, but the " +
                                        "package has no Z:\\clr_bootstrap.dll entry and none was found. Looked in: " +
                                        string.Join("; ", searched.ToArray()) +
                                        ". Put clr_bootstrap.dll beside the stub '" + stubPath +
                                        "' or set CAOP_CLR_BOOTSTRAP to its full path.");
                }

                Info("clr bootstrap : " + _clrBootstrapPath + " -> Z:\\clr_bootstrap.dll");
            }

            StubPrefix prefix = StubImage.Prepare(stubBytes, stubPath);

            if (prefix.ReplacedExisting)
            {
                Info("Stub    : replacing the existing container (" + prefix.KeptBytes +
                     " bytes of stub kept)");
            }

            byte[] stubImage = prefix.Image;

            byte[] iconBytes;
            IDictionary<string, string> versionFields;
            ReadResources(out iconBytes, out versionFields);

            if (iconBytes != null || versionFields != null)
            {
                if (!PeResourcePatcher.HasResources(stubImage))
                {
                    return Fail(result, "Cannot rewrite resources: '" + stubPath +
                                        "' has no resource section");
                }

                stubImage = new PeResourcePatcher().Apply(stubImage, iconBytes, versionFields);
            }

            string payloadReadProblem;
            byte[] payloadBytes = FileSource.TryReadAllBytes(inputPath, PayloadImage.MaxImageBytes,
                                                             out payloadReadProblem);

            if (payloadBytes == null)
            {
                return Fail(result, "Payload '" + inputPath + "' " + payloadReadProblem);
            }

            string payloadPath = "C:\\" + Path.GetFileName(inputPath);
            var builder = new ContainerBuilder();

            if (_project.Options.AllChangesAreVirtual)
            {
                builder.SetFlag(ContainerFlag.VirtualizeWrites);
                Info("Flag    : VirtualizeWrites");
            }

            if (_project.Options.EnableDebugLog)
            {
                builder.SetFlag(ContainerFlag.DebugLog);
                Info("Flag    : DebugLog (%TEMP%\\openapppacker-<pid>.log, capped at 4 MiB)");
            }

            if (_project.Options.HideVirtualFilesFromFileDialog)
            {
                builder.SetFlag(ContainerFlag.HideVirtualFiles);
                Info("Flag    : HideVirtualFiles (standard file dialogs omit store-only names)");
            }

            if (_project.Options.CacheUncompressedFiles)
            {
                builder.SetFlag(ContainerFlag.CacheUncompressed);
                Info("Flag    : CacheUncompressed (256 MiB LRU)");
            }

            /* The chosen directory travels as its own entry (kind 9) only when the
             * cache is on and a directory was given; with the cache on and the
             * box blank the stub uses its default, exactly as before this entry
             * kind existed. Validation happens in the builder, which both front
             * ends share, so a bad path stops the pack with the same sentence in
             * the GUI and the CLI. */
            if (_project.Options.CacheUncompressedFiles &&
                !string.IsNullOrEmpty(_project.Options.CacheDirectory))
            {
                try
                {
                    builder.AddCacheDirectory(_project.Options.CacheDirectory);
                }
                catch (Exception ex)
                {
                    return Fail(result, "Cache directory: " + ex.Message);
                }

                Info("Cache   : " + builder.CacheDirectoryPath + " (written into the container)");
            }

            if (_project.Options.RunAsVirtualExe)
            {
                builder.SetFlag(ContainerFlag.RunAsVirtualExe);
                Info("Flag    : RunAsVirtualExe (the stub launches the payload as a virtual executable)");
            }

            if (_project.Options.ShareVirtualEnvironmentWithChildProcesses)
            {
                builder.SetFlag(ContainerFlag.ShareEnvironment);
                Info("Flag    : ShareEnvironment (a child gets the parent's virtual view as of the spawn; " +
                     "file bytes shared live through a shared-memory arena; the registry is a snapshot)");
            }

            ContainerAddResult payload = builder.AddPayload(payloadPath, payloadBytes);
            Info("Payload : " + payloadPath + " <- " + inputPath + " (" + payloadBytes.Length +
                 " bytes" + (payload.Compressed ? ", compressed" : string.Empty) + ")");

            string splashProblem = AddSplash(builder);

            if (splashProblem != null)
            {
                return Fail(result, splashProblem);
            }

            AddFileSystem(builder);
            AddRegistryValues(builder);
            AddDeletes(builder);
            AddCommandLine(builder);

            Info("Entries : " + _fileCount + " data file(s), " + _dllCount + " dll(s), " +
                 _registryCount + " registry value(s), " + _deleteCount + " delete(s)");

            if (versionFields != null)
            {
                foreach (KeyValuePair<string, string> field in versionFields)
                {
                    Info("Version : " + field.Key + " = " + field.Value);
                }
            }

            if (_compressCandidates != 0)
            {
                long saved = _compressedRaw == 0 ? 0 : (_compressedRaw - _compressedStored) * 1000 / _compressedRaw;
                Info("Compress: " + _compressedCount + " of " + _compressCandidates +
                     " embedded entries deflated, " + _compressedRaw + " -> " + _compressedStored +
                     " bytes (" + (saved / 10) + "." + (saved % 10) + "% saved)" +
                     (_compressSkipped == 0
                          ? string.Empty
                          : "; " + _compressSkipped + " stored raw (reason on the entry line)"));
            }

            uint expectedFlags = 0u;

            if (_project.Options.AllChangesAreVirtual)
                expectedFlags |= (uint)ContainerFlag.VirtualizeWrites;
            if (_project.Options.EnableDebugLog)
                expectedFlags |= (uint)ContainerFlag.DebugLog;
            if (_project.Options.HideVirtualFilesFromFileDialog)
                expectedFlags |= (uint)ContainerFlag.HideVirtualFiles;
            if (_project.Options.CacheUncompressedFiles)
                expectedFlags |= (uint)ContainerFlag.CacheUncompressed;
            if (_project.Options.RunAsVirtualExe)
                expectedFlags |= (uint)ContainerFlag.RunAsVirtualExe;
            if (_project.Options.ShareVirtualEnvironmentWithChildProcesses)
                expectedFlags |= (uint)ContainerFlag.ShareEnvironment;

            ReportUnsupportedOptions();

            byte[] packed;

            try
            {
                packed = builder.Build(stubImage);
            }
            catch (Exception ex)
            {
                return Fail(result, "Container build failed: " + ex.Message);
            }

            try
            {
                WriteAtomic(fullOutput, packed);
            }
            catch (Exception ex)
            {
                return Fail(result, "Cannot write '" + fullOutput + "': " + ex.Message);
            }

            string writtenProblem;
            byte[] written = FileSource.TryReadAllBytes(fullOutput, PayloadImage.MaxImageBytes,
                                                        out writtenProblem);

            if (written == null)
            {
                RemoveFailedOutput(fullOutput);
                return Fail(result, "The written file '" + fullOutput + "' " + writtenProblem);
            }

            ContainerImage check;

            try
            {
                check = ContainerReader.Read(written);
            }
            catch (InvalidDataException ex)
            {
                RemoveFailedOutput(fullOutput);
                return Fail(result, "The written file does not round-trip: " + ex.Message);
            }

            if (check.Entries.Count != builder.EntryCount ||
                check.Values.Count != builder.ValueCount ||
                check.PayloadIndex != builder.PayloadIndex ||
                check.Flags != expectedFlags ||
                check.CommandLine != WantedCommandLine() ||
                check.CacheDirectory != builder.CacheDirectoryPath ||
                check.Entries[check.PayloadIndex].Path != payloadPath)
            {
                RemoveFailedOutput(fullOutput);
                return Fail(result, "The written file does not round-trip: the container state " +
                                    "differs from the builder");
            }

            Info("Container: v" + check.Version + ", " + check.Entries.Count + " entries, " +
                 check.Values.Count + " registry values, flags 0x" +
                 check.Flags.ToString("x8", CultureInfo.InvariantCulture) +
                 ", payload #" + check.PayloadIndex);
            Info("Verified: the file on disk round-trips (" + check.Entries.Count + " entries, " +
                 check.Values.Count + " registry values)");
            Info("Wrote " + fullOutput + " (" + written.Length.ToString("n0", CultureInfo.CurrentCulture) +
                 " bytes, container " + (written.Length - stubImage.Length) + " bytes)");

            result.Succeeded = true;
            result.ExitCode = 0;
            result.Output = _text.ToString();
            return result;
        }

        // ---- resources ------------------------------------------------------

        /// <summary>
        /// Loads the icon and collects the version fields the project asks for.
        /// </summary>
        private void ReadResources(out byte[] iconBytes, out IDictionary<string, string> versionFields)
        {
            iconBytes = null;
            versionFields = null;

            var icon = _project.Icon;
            if (!icon.UseOriginalIcon && !string.IsNullOrEmpty(icon.IconPath))
            {
                string path = ResolvePath(icon.IconPath);
                if (File.Exists(path))
                {
                    iconBytes = File.ReadAllBytes(path);
                    Info("Icon    : " + path);
                }
                else
                {
                    Warning("Icon file not found: " + path);
                }
            }

            var version = _project.Version;
            if (version.Override)
            {
                var fields = new Dictionary<string, string>(StringComparer.Ordinal);
                AddVersionField(fields, "FileDescription", version.FileDescription);
                AddVersionField(fields, "FileVersion", version.FileVersion);
                AddVersionField(fields, "ProductVersion", version.ProductVersion);
                AddVersionField(fields, "ProductName", version.ProductName);
                AddVersionField(fields, "LegalCopyright", version.LegalCopyright);
                AddVersionField(fields, "LegalTrademarks", version.LegalTrademarks);
                AddVersionField(fields, "OriginalFilename", version.OriginalFilename);
                // The project model stores version metadata as named fields, so
                // these two travel through the same path as the other seven.
                AddVersionField(fields, "CompanyName", version.CompanyName);
                AddVersionField(fields, "InternalName", version.InternalName);
                if (fields.Count != 0) versionFields = fields;
            }
        }

        private static void AddVersionField(IDictionary<string, string> fields, string name, string value)
        {
            if (value == null || value.Trim().Length == 0) return;
            fields[name] = value;
        }

        // ---- entry mapping --------------------------------------------------

        private string AddSplash(ContainerBuilder builder)
        {
            var splash = _project.Splash;
            if (!splash.Enabled) return null;

            string path = ResolvePath(splash.ImagePath);

            if (string.IsNullOrEmpty(path))
                return "Splash screen is enabled but no image path is set.";

            string problem;
            byte[] png = FileSource.TryReadAllBytes(path, PngImage.MaxBytes, out problem);

            if (png == null)
                return "Splash image '" + path + "' " + problem;

            if (!PngImage.TryValidate(png, out problem))
                return "Splash image '" + path + "' " + problem;

            int seconds = Math.Max(0, Math.Min(3600, splash.Seconds));

            // "Display time" is what turns the duration on; with it off the splash
            // stays up until the window shows, which the container spells as 0 ms.
            int timeoutMs = splash.DisplayTime ? seconds * 1000 : 0;

            try
            {
                builder.AddSplash(Path.GetFileName(path), png, timeoutMs, splash.HideWhenWindowShown);
            }
            catch (Exception ex)
            {
                return "Cannot add the splash image '" + path + "': " + ex.Message;
            }

            Info("Splash  : " + Path.GetFileName(path) + " <- " + path + " (" + timeoutMs + " ms" +
                 (splash.HideWhenWindowShown ? ", hide-on-window" : string.Empty) + ")");
            return null;
        }

        private void AddFileSystem(ContainerBuilder builder)
        {
            if (_project.PackageRoot != null)
            {
                foreach (var child in _project.PackageRoot.Children)
                {
                    CollectFileNodes(child);
                }
            }

            /* The CLR bootstrap joins after the project's own DLLs, the same
             * place the console front end appends it, so both front ends hand
             * the builder the entries in the same order. */
            if (_clrBootstrapPath != null)
            {
                _dlls.Add(new FileSpec("Z:\\clr_bootstrap.dll", _clrBootstrapPath));
            }

            bool compress = _project.Options.CompressFiles;
            if (compress) Info("Compress: embedded dll and file entries");

            foreach (var spec in _dlls)
            {
                byte[] bytes = ReadEntrySource(spec, "DLL");
                if (compress) _compressCandidates++;

                ContainerAddResult added = builder.AddDll(spec.VirtualPath, bytes, compress);
                CountCompression(added);
                _dllCount++;
                Info("Dll     : " + spec.VirtualPath + " <- " + spec.SourcePath + " (" +
                     bytes.Length + " bytes" + StorageText(added) + ")");
            }

            foreach (var spec in _files)
            {
                byte[] bytes = ReadEntrySource(spec, "data file");
                if (compress) _compressCandidates++;

                ContainerAddResult added = builder.AddFile(spec.VirtualPath, bytes, compress);
                CountCompression(added);
                _fileCount++;
                Info("Data    : " + spec.VirtualPath + " <- " + spec.SourcePath + " (" +
                     bytes.Length + " bytes" + StorageText(added) + ")");
            }
        }

        private static byte[] ReadEntrySource(FileSpec spec, string role)
        {
            string problem;
            byte[] bytes = FileSource.TryReadAllBytes(spec.SourcePath, 0, out problem);

            if (bytes == null)
            {
                throw new InvalidDataException(role + " source '" + spec.SourcePath + "' for '" +
                                               spec.VirtualPath + "' " + problem);
            }

            return bytes;
        }

        // ---- CLR bootstrap --------------------------------------------------

        /// <summary>
        /// True when the project already embeds an entry at the default
        /// virtual path the stub looks for or the fallback beside the packed
        /// executable. Deleted and external nodes contribute no entry.
        /// </summary>
        private bool PackageHasClrBootstrap()
        {
            if (_project.PackageRoot == null) return false;

            foreach (var child in _project.PackageRoot.Children)
            {
                if (PackageHasClrBootstrapNode(child)) return true;
            }

            return false;
        }

        private bool PackageHasClrBootstrapNode(VirtualFileNode node)
        {
            if (node.IsDirectory)
            {
                if (node.VirtuallyDeleted) return false;

                foreach (var child in node.Children)
                {
                    if (PackageHasClrBootstrapNode(child)) return true;
                }

                return false;
            }

            if (node.Type == EntryType.External && !node.VirtuallyDeleted) return false;
            if (node.VirtuallyDeleted) return false;

            return IsClrBootstrapPath(ExpandNodePath(node));
        }

        private static bool IsClrBootstrapPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;

            string normalized = path.Replace('/', '\\');

            return string.Equals(normalized, "Z:\\clr_bootstrap.dll", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(normalized, "C:\\clr_bootstrap.dll", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Where clr_bootstrap.dll is looked for: beside the selected stub (the
        /// shipped layout), the path in CAOP_CLR_BOOTSTRAP when set, then
        /// beside the front end itself. The list is also what the
        /// missing-bootstrap error names.
        /// </summary>
        private static List<string> ClrBootstrapCandidates(string stubPath)
        {
            var candidates = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            string stubDirectory = Path.GetDirectoryName(stubPath);

            if (!string.IsNullOrEmpty(stubDirectory))
            {
                string besideStub = Path.Combine(stubDirectory, "clr_bootstrap.dll");

                if (seen.Add(besideStub))
                {
                    candidates.Add(besideStub);
                }
            }

            string configured = Environment.GetEnvironmentVariable("CAOP_CLR_BOOTSTRAP");

            if (!string.IsNullOrEmpty(configured) && seen.Add(configured))
            {
                candidates.Add(configured);
            }

            string baseDirectory = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');

            if (!string.IsNullOrEmpty(baseDirectory))
            {
                string besideFrontEnd = Path.Combine(baseDirectory, "clr_bootstrap.dll");

                if (seen.Add(besideFrontEnd))
                {
                    candidates.Add(besideFrontEnd);
                }
            }

            return candidates;
        }

        private sealed class FileSpec
        {
            public FileSpec(string virtualPath, string sourcePath)
            {
                VirtualPath = virtualPath;
                SourcePath = sourcePath;
            }

            public string VirtualPath;
            public string SourcePath;
        }

        /// <summary>
        /// Walks the project's file tree in document order. DLLs and data files
        /// are collected separately (DLLs are added first, like the CLI); a
        /// deleted directory stops the walk below it.
        /// </summary>
        private void CollectFileNodes(VirtualFileNode node)
        {
            if (node.IsDirectory)
            {
                if (node.VirtuallyDeleted)
                {
                    string deletedPath = ExpandNodePath(node);
                    _fileDeletes.Add(new DeleteSpec(ContainerEntryKind.DeleteFile, deletedPath, null));
                    return;
                }

                foreach (var child in node.Children)
                {
                    CollectFileNodes(child);
                }
                return;
            }

            /* An external node that is not tombstoned contributes nothing to the
             * container, so its path never has to be a valid entry path. */
            if (node.Type == EntryType.External && !node.VirtuallyDeleted)
                return;

            string virtualPath = ExpandNodePath(node);

            if (node.VirtuallyDeleted)
            {
                _fileDeletes.Add(new DeleteSpec(ContainerEntryKind.DeleteFile, virtualPath, null));
                return;
            }

            if (string.IsNullOrEmpty(node.SourcePath))
            {
                throw new InvalidDataException("embedded file '" + virtualPath +
                                               "' has no source path; the project names what to embed " +
                                               "but not where it comes from");
            }

            string sourcePath = ResolvePath(node.SourcePath);
            string problem = FileSource.Check(sourcePath, 0);

            if (problem != null)
            {
                throw new InvalidDataException("source file '" + sourcePath + "' for embedded file '" +
                                               virtualPath + "' " + problem);
            }

            var spec = new FileSpec(virtualPath, sourcePath);
            string extension = Path.GetExtension(sourcePath) ?? string.Empty;

            if (string.Equals(extension, ".dll", StringComparison.OrdinalIgnoreCase))
                _dlls.Add(spec);
            else
                _files.Add(spec);
        }

        /// <summary>
        /// Expands a node's virtual path or fails the pack. Skipping an entry
        /// with a warning would silently ship an executable that is missing a
        /// file the project asked for.
        /// </summary>
        private static string ExpandNodePath(VirtualFileNode node)
        {
            string expanded;
            string problem;

            if (!VirtualPathRoots.TryExpand(node.VirtualPath, out expanded, out problem))
            {
                throw new InvalidDataException("file-tree node '" + (node.VirtualPath ?? "(none)") +
                                               "' has a virtual path that " + problem);
            }

            return expanded;
        }

        private sealed class DeleteSpec
        {
            public DeleteSpec(ContainerEntryKind kind, string path, string extra)
            {
                Kind = kind;
                Path = path;
                Extra = extra;
            }

            public ContainerEntryKind Kind;
            public string Path;
            public string Extra;
        }

        private sealed class RegistrySeed
        {
            public string KeyPath;
            public string ValueName;
            public RegKind Kind;
            public byte[] Data;
            public string Problem;
        }

        private void AddRegistryValues(ContainerBuilder builder)
        {
            if (!_project.Options.RegistryEnabled)
            {
                Info(Strings.RegistryDisabledLog);
                return;
            }

            foreach (var root in _project.RegistryRoots)
            {
                CollectRegistry(root);
            }

            foreach (var seed in _registrySeeds)
            {
                if (seed.Data == null)
                {
                    Warning("Unsupported registry value type: " + seed.KeyPath + " [" +
                            (seed.ValueName ?? "(default)") + "] - " + seed.Problem);
                    continue;
                }

                try
                {
                    builder.AddRegistry(seed.KeyPath, seed.ValueName, seed.Kind, seed.Data);
                }
                catch (Exception ex)
                {
                    Warning("Cannot add the registry value '" + seed.KeyPath + "' [" +
                            (seed.ValueName ?? "(default)") + "]: " + ex.Message);
                    continue;
                }

                _registryCount++;
                Info("Registry: " + seed.KeyPath + " [" + (seed.ValueName ?? "(default)") + "] = " +
                     seed.Kind + " (" + seed.Data.Length + " bytes)");
            }
        }

        private void CollectRegistry(VirtualKeyNode key)
        {
            string fullPath = key.FullPath ?? string.Empty;

            if (key.VirtuallyDeleted)
            {
                if (fullPath.Length != 0)
                {
                    _registryDeletes.Add(new DeleteSpec(ContainerEntryKind.DeleteKey, fullPath, null));
                }
                return;
            }

            foreach (var value in key.Values)
            {
                string name = string.IsNullOrEmpty(value.Name) ? null : value.Name;

                if (value.VirtuallyDeleted)
                {
                    _registryDeletes.Add(new DeleteSpec(ContainerEntryKind.DeleteValue, fullPath, name));
                    continue;
                }

                RegKind kind;
                byte[] data;
                string problem;
                if (!TryBuildRegistryData(value, out kind, out data, out problem))
                {
                    _registrySeeds.Add(new RegistrySeed
                    {
                        KeyPath = fullPath,
                        ValueName = name,
                        Kind = RegKind.None,
                        Data = null,
                        Problem = value.TypeText + (problem == null ? string.Empty : " (" + problem + ")")
                    });
                    continue;
                }

                _registrySeeds.Add(new RegistrySeed
                {
                    KeyPath = fullPath,
                    ValueName = name,
                    Kind = kind,
                    Data = data
                });
            }

            foreach (var child in key.Children)
            {
                CollectRegistry(child);
            }
        }

        private static bool TryBuildRegistryData(VirtualValueNode value, out RegKind kind,
                                                 out byte[] data, out string problem)
        {
            kind = RegKind.None;
            data = null;
            problem = null;

            switch (value.Kind)
            {
                case RegValueKind.String:
                    kind = RegKind.String;
                    data = Encoding.Unicode.GetBytes((value.StringData ?? string.Empty) + "\0");
                    return true;

                case RegValueKind.ExpandString:
                    kind = RegKind.ExpandString;
                    data = Encoding.Unicode.GetBytes((value.StringData ?? string.Empty) + "\0");
                    return true;

                case RegValueKind.MultiString:
                    kind = RegKind.MultiString;
                    data = MultiStringBytes(value.StringData ?? string.Empty);
                    return true;

                case RegValueKind.DWord:
                    kind = RegKind.DWord;
                    data = BitConverter.GetBytes(value.DwordData);
                    return true;

                case RegValueKind.DWordBigEndian:
                    kind = RegKind.DWordBigEndian;
                    data = RegValueTypes.EncodeBigEndianDWord(value.DwordData);
                    return true;

                case RegValueKind.QWord:
                    kind = RegKind.QWord;
                    data = BitConverter.GetBytes(value.QwordData);
                    return true;

                case RegValueKind.None:
                case RegValueKind.Binary:
                case RegValueKind.ResourceList:
                case RegValueKind.FullResourceDescriptor:
                case RegValueKind.ResourceRequirementsList:
                    kind = BinaryContainerKind(value.Kind);
                    data = value.BinaryData ?? new byte[0];
                    return true;

                case RegValueKind.Link:
                    // The container format carries no REG_OPTION_CREATE_LINK key attribute
                    // and Stub/src/reg_hooks.c does not follow symlinks on NtOpenKey/NtCreateKey.
                    problem = "REG_LINK symbolic links require key flags and open-time redirection that are not implemented";
                    return false;

                default:
                    problem = "this value type has no container encoding";
                    return false;
            }
        }

        private static RegKind BinaryContainerKind(RegValueKind kind)
        {
            switch (kind)
            {
                case RegValueKind.None: return RegKind.None;
                case RegValueKind.ResourceList: return RegKind.ResourceList;
                case RegValueKind.FullResourceDescriptor: return RegKind.FullResourceDescriptor;
                case RegValueKind.ResourceRequirementsList: return RegKind.ResourceRequirementsList;
                default: return RegKind.Binary;
            }
        }

        /// <summary>REG_MULTI_SZ: every line is NUL terminated, then a final NUL.</summary>
        private static byte[] MultiStringBytes(string text)
        {
            var bytes = new List<byte>();

            foreach (string raw in text.Split('\n'))
            {
                string line = raw.EndsWith("\r", StringComparison.Ordinal)
                                  ? raw.Substring(0, raw.Length - 1)
                                  : raw;
                bytes.AddRange(Encoding.Unicode.GetBytes(line + "\0"));
            }

            bytes.Add(0);
            bytes.Add(0);
            return bytes.ToArray();
        }

        private void AddDeletes(ContainerBuilder builder)
        {
            foreach (var delete in _fileDeletes)
            {
                builder.AddDeleteFile(delete.Path, delete.Extra);
                _deleteCount++;
                Info("VDelete : " + delete.Path + " (hidden file/directory)");
            }

            foreach (var delete in _registryDeletes)
            {
                if (delete.Kind == ContainerEntryKind.DeleteKey)
                {
                    builder.AddDeleteKey(delete.Path);
                    _deleteCount++;
                    Info("VDelete : key " + delete.Path + " (hidden)");
                }
                else
                {
                    builder.AddDeleteValue(delete.Path, delete.Extra);
                    _deleteCount++;
                    Info("VDelete : value " + delete.Path + " [" +
                         (string.IsNullOrEmpty(delete.Extra) ? "(default)" : delete.Extra) + "] (hidden)");
                }
            }
        }

        private void AddCommandLine(ContainerBuilder builder)
        {
            string text = WantedCommandLine();

            if (text == null)
            {
                return;
            }

            try
            {
                builder.AddCommandLine(text);
            }
            catch (Exception ex)
            {
                Warning("Cannot add the command line override: " + ex.Message);
                return;
            }

            Info("Cmdline : " + text);
        }

        /// <summary>
        /// The override the project asks for, or null. Empty text with the
        /// checkbox on is a project that says "override" and names nothing:
        /// the payload keeps its own command line, and the log says so.
        /// </summary>
        private string WantedCommandLine()
        {
            if (!_project.OverrideCommandLine)
            {
                return null;
            }

            string text = _project.CommandLine;
            if (string.IsNullOrEmpty(text))
            {
                return null;
            }

            return text;
        }

        private void CountCompression(ContainerAddResult result)
        {
            if (result.CompressionNote != null) _compressSkipped++;

            if (!result.Compressed) return;

            _compressedCount++;
            _compressedRaw += result.RawSize;
            _compressedStored += result.StoredSize;
        }

        /// <summary>
        /// The tail of a per-entry log line: what the entry cost, and -- when
        /// compression was asked for and refused -- why it was stored raw.
        /// </summary>
        private static string StorageText(ContainerAddResult result)
        {
            if (result.Compressed) return " -> " + result.StoredSize + ", compressed";

            return result.CompressionNote == null
                       ? string.Empty
                       : ", stored raw: " + result.CompressionNote;
        }

        // ---- honest warning list --------------------------------------------

        private void ReportUnsupportedOptions()
        {
            if (_project.OverrideCommandLine && string.IsNullOrEmpty(_project.CommandLine))
            {
                Warning("Override command line: the option is on but the command line is empty, " +
                        "so the payload's own command line is passed through.");
            }
        }

        // ---- paths -----------------------------------------------------------

        private string ResolvePath(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;

            string expanded = Environment.ExpandEnvironmentVariables(path.Trim());

            if (Path.IsPathRooted(expanded)) return Path.GetFullPath(expanded);

            string baseDirectory = !string.IsNullOrEmpty(_project.FilePath)
                                       ? Path.GetDirectoryName(Path.GetFullPath(_project.FilePath))
                                       : Directory.GetCurrentDirectory();

            return Path.GetFullPath(Path.Combine(baseDirectory ?? Directory.GetCurrentDirectory(), expanded));
        }

        // ---- output ----------------------------------------------------------

        private static void WriteAtomic(string path, byte[] bytes)
        {
            AtomicFile.WriteAllBytes(path, bytes);
        }

        /// <summary>
        /// A file that failed its own round-trip check is not left on disk: the
        /// contract is that a failed pack leaves no output at all.
        /// </summary>
        private static void RemoveFailedOutput(string path)
        {
            try
            {
                if (File.Exists(path)) File.Delete(path);
            }
            catch (Exception)
            {
                // The round-trip error is the one worth reporting.
            }
        }

        // ---- logging ---------------------------------------------------------

        private void Info(string message)
        {
            _text.AppendLine(message);
            _log(LogLevel2.Info, message);
        }

        private void Warning(string message)
        {
            _text.AppendLine(message);
            _log(LogLevel2.Warning, message);
        }

        private PackResult Fail(PackResult result, string message)
        {
            _text.AppendLine(message);
            _log(LogLevel2.Error, message);
            result.ExitCode = 1;
            result.Output = _text.ToString();
            return result;
        }
    }
}
