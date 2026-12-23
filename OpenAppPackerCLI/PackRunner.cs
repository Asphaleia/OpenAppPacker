using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using OpenAppPacker.Packing.Container;
using OpenAppPacker.Packing.Resources;

namespace OpenAppPacker.Cli
{
    /// <summary>
    /// Drives the packing library: read the stub, replace or keep its container,
    /// rewrite resources, add every entry, build, write atomically, then read
    /// the file back and validate it again.
    /// </summary>
    internal sealed class PackRunner
    {
        private readonly PackInvocation _invocation;
        private int _compressedCount;
        private int _compressCandidates;
        private int _compressSkipped;
        private long _compressedRaw;
        private long _compressedStored;

        private PackRunner(PackInvocation invocation)
        {
            _invocation = invocation;
        }

        public static void Run(PackInvocation invocation)
        {
            new PackRunner(invocation).Execute();
        }

        private void Execute()
        {
            string rawInput = _invocation.InputPath;

            if (!string.IsNullOrEmpty(rawInput))
            {
                char last = rawInput[rawInput.Length - 1];

                if (last == ' ' || last == '.')
                {
                    throw new CliException(ExitCodes.Usage,
                                           "input path '" + rawInput + "' ends with a " +
                                           (last == ' ' ? "space" : "dot") +
                                           ", which Windows strips; no file can be opened under that name");
                }
            }

            string inputPath;

            try
            {
                inputPath = Path.GetFullPath(rawInput);
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "input path '" + _invocation.InputPath + "' is not valid: " + ex.Message);
            }

            /* The payload must be something the stub can actually start. This
             * runs before the stub is even read, so a hostile or wrong file
             * cannot rewrite a stub in memory first. */
            PayloadInfo payloadInfo;
            string payloadProblem = PayloadImage.ReadProblem(inputPath, _invocation.AllowPackedInput,
                                                             out payloadInfo);

            if (payloadProblem == "does not exist")
            {
                throw new CliException(ExitCodes.Usage, "input executable not found: " + inputPath);
            }

            if (payloadProblem != null)
            {
                throw new CliException(ExitCodes.Usage,
                                       "payload '" + inputPath + "' " + payloadProblem);
            }

            /* Detection runs even when the override allows the image through, so
             * the log says what was seen rather than silently proceeding. */
            if (payloadInfo.Packed != null)
            {
                Console.WriteLine("payload : " + payloadInfo.Packed.OverrideNotice);
            }
            else if (payloadInfo.InspectionNote != null)
            {
                Console.WriteLine("payload : " + payloadInfo.InspectionNote);
            }

            string outputPath = ResolveOutputPath(inputPath);
            string stubPath = StubLocator.Resolve(_invocation.StubPath, inputPath);
            byte[] stubBytes = ReadFile(stubPath, "stub");

            PayloadInfo stubInfo;
            string stubProblem = PayloadImage.DescribeProblem(stubBytes, stubBytes.Length, out stubInfo);

            if (stubProblem != null)
            {
                throw new CliException(ExitCodes.Usage,
                                       "stub '" + stubPath + "' " + stubProblem);
            }

            /* A 32-bit stub cannot host a 64-bit payload (or the reverse); the
             * result would build cleanly and fail on the customer's machine. */
            bool payload64 = payloadInfo.Machine == 0x8664;
            bool stub64 = stubInfo.Machine == 0x8664;

            if (payload64 != stub64)
            {
                throw new CliException(ExitCodes.Usage,
                                       "stub '" + stubPath + "' is " + (stub64 ? "64-bit" : "32-bit") +
                                       " but the payload '" + inputPath + "' is " +
                                       (payload64 ? "64-bit" : "32-bit") +
                                       "; pass a stub of the payload's bitness");
            }

            if (!StubMarker.Contains(stubBytes))
            {
                throw new CliException(ExitCodes.Usage,
                                       "'" + stubPath + "' is not a CAgent stub (the stub's " +
                                       "'CAgent packed stub' marker was not found)");
            }

            Console.WriteLine("stub    : " + stubPath + " (" + stubBytes.Length + " bytes)");

            /* A managed payload is hosted through a CLR host and the stub looks
             * for clr_bootstrap.dll in the container (Z:\clr_bootstrap.dll, or
             * C:\clr_bootstrap.dll). Embedding it here is what makes the packed
             * exe start without the user passing --dll by hand. */
            if (payloadInfo.IsManaged && !PackageHasClrBootstrap())
            {
                List<string> searched = ClrBootstrapCandidates(stubPath);
                string bootstrapPath = null;

                foreach (string candidate in searched)
                {
                    if (File.Exists(candidate))
                    {
                        bootstrapPath = candidate;
                        break;
                    }
                }

                if (bootstrapPath == null)
                {
                    throw new CliException(ExitCodes.Usage,
                                           "managed payload '" + inputPath + "' needs clr_bootstrap.dll, but the " +
                                           "package has no Z:\\clr_bootstrap.dll entry and none was found. Looked in: " +
                                           string.Join("; ", searched.ToArray()) +
                                           ". Put clr_bootstrap.dll beside the stub '" + stubPath +
                                           "' or set CAOP_CLR_BOOTSTRAP to its full path.");
                }

                _invocation.Dlls.Add(new FileSpec("Z:\\clr_bootstrap.dll", bootstrapPath));
                Console.WriteLine("clr bootstrap : " + bootstrapPath + " -> Z:\\clr_bootstrap.dll");
            }

            StubPrefix prefix = StubImage.Prepare(stubBytes, stubPath);

            if (prefix.ReplacedExisting)
            {
                // One policy for both front ends: there is no "already packed"
                // refusal and no force switch. The console repacks a packed
                // input and overwrites an existing output with no prompt; the GUI
                // has no error string for a carried container. The old overlay is
                // therefore replaced unconditionally.
                Console.WriteLine("stub    : replacing the existing container (" +
                                  prefix.KeptBytes + " bytes of stub kept)");
            }

            byte[] stubImage = prefix.Image;

            stubImage = ApplyResources(stubImage, stubPath);

            byte[] payloadBytes = ReadFile(inputPath, "payload", PayloadImage.MaxImageBytes);

            if (payloadBytes.Length == 0)
            {
                throw new CliException(ExitCodes.Failure, "payload executable is empty: " + inputPath);
            }

            string inputVirtualPath;

            try
            {
                inputVirtualPath = ContainerPaths.CanonicalizeVirtualPath(
                    _invocation.InputVirtualPath ?? VirtualPaths.DefaultFor(inputPath), "input virtual path");
            }
            catch (ArgumentException ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "bad input virtual path '" + _invocation.InputVirtualPath + "': " +
                                       Text.Clean(ex.Message));
            }

            var builder = new ContainerBuilder();

            if (_invocation.VirtualizeWrites)
            {
                builder.SetFlag(ContainerFlag.VirtualizeWrites);
            }

            if (_invocation.DebugLog)
            {
                builder.SetFlag(ContainerFlag.DebugLog);
            }

            if (_invocation.HideVirtualFiles)
            {
                builder.SetFlag(ContainerFlag.HideVirtualFiles);
            }

            if (_invocation.CacheUncompressed)
            {
                builder.SetFlag(ContainerFlag.CacheUncompressed);
            }

            /* The chosen directory travels as kind 9 only when the flag is on
             * and a directory was given; with the flag and no directory the
             * stub uses its default, exactly as before this entry kind. The
             * builder validates and canonicalises, so a bad path fails the pack
             * with a sentence naming the problem instead of producing an image
             * whose cache would silently land elsewhere. */
            if (_invocation.CacheUncompressed && !string.IsNullOrEmpty(_invocation.CacheDirectory))
            {
                try
                {
                    builder.AddCacheDirectory(_invocation.CacheDirectory);
                }
                catch (Exception ex)
                {
                    throw new CliException(ExitCodes.Usage,
                                           "cache directory: " + Text.Clean(ex.Message));
                }

                Console.WriteLine("cache   : directory " + builder.CacheDirectoryPath +
                                  " (written into the container)");
            }

            if (_invocation.RunAsVirtualExe)
            {
                builder.SetFlag(ContainerFlag.RunAsVirtualExe);
            }

            if (_invocation.ShareEnvironment)
            {
                builder.SetFlag(ContainerFlag.ShareEnvironment);
            }

            ContainerAddResult payload = Guard("payload", inputVirtualPath,
                                               delegate { return builder.AddPayload(inputVirtualPath, payloadBytes); });

            Console.WriteLine("payload : " + inputVirtualPath + " <- " + inputPath +
                              " (" + payloadBytes.Length + " bytes" +
                              (payload.Compressed ? ", compressed" : string.Empty) + ")");

            AddSplash(builder);
            AddDlls(builder);
            AddFiles(builder);
            AddRegistryValues(builder);
            AddDeletes(builder);
            AddCommandLine(builder);

            if (_compressCandidates != 0)
            {
                long saved = _compressedRaw == 0
                                 ? 0
                                 : (_compressedRaw - _compressedStored) * 1000 / _compressedRaw;

                Console.WriteLine("compress: " + _compressedCount + " of " + _compressCandidates +
                                  " embedded entries deflated, " + _compressedRaw + " -> " +
                                  _compressedStored + " bytes (" +
                                  (saved / 10).ToString(CultureInfo.InvariantCulture) + "." +
                                  (saved % 10).ToString(CultureInfo.InvariantCulture) + "% saved)" +
                                  (_compressSkipped == 0
                                       ? string.Empty
                                       : "; " + _compressSkipped + " stored raw (reason on the entry line)"));
            }

            byte[] packed;

            try
            {
                packed = builder.Build(stubImage);
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Failure,
                                       "container build failed: " + Text.Clean(ex.Message));
            }

            WriteAtomic(outputPath, packed);

            byte[] written = ReadFile(outputPath, "written output", PayloadImage.MaxImageBytes);
            ContainerImage check;

            try
            {
                check = ContainerReader.Read(written);
            }
            catch (InvalidDataException ex)
            {
                RemoveCorruptOutput(outputPath);
                throw new CliException(ExitCodes.Failure,
                                       "the written file does not round-trip: " + ex.Message);
            }

            uint expectedFlags = 0u;

            if (_invocation.VirtualizeWrites)
                expectedFlags |= (uint)ContainerFlag.VirtualizeWrites;
            if (_invocation.DebugLog)
                expectedFlags |= (uint)ContainerFlag.DebugLog;
            if (_invocation.HideVirtualFiles)
                expectedFlags |= (uint)ContainerFlag.HideVirtualFiles;
            if (_invocation.CacheUncompressed)
                expectedFlags |= (uint)ContainerFlag.CacheUncompressed;
            if (_invocation.RunAsVirtualExe)
                expectedFlags |= (uint)ContainerFlag.RunAsVirtualExe;
            if (_invocation.ShareEnvironment)
                expectedFlags |= (uint)ContainerFlag.ShareEnvironment;

            if (check.Entries.Count != builder.EntryCount ||
                check.Values.Count != builder.ValueCount ||
                check.PayloadIndex != builder.PayloadIndex ||
                check.Flags != expectedFlags ||
                check.CommandLine != _invocation.CommandLine ||
                check.CacheDirectory != builder.CacheDirectoryPath ||
                check.Entries[check.PayloadIndex].Path != inputVirtualPath)
            {
                RemoveCorruptOutput(outputPath);
                throw new CliException(ExitCodes.Failure,
                                       "the written file does not round-trip: the container state " +
                                       "differs from the builder");
            }

            int containerLength = written.Length - stubImage.Length;

            Console.WriteLine("out     : " + outputPath + " (" + written.Length +
                              " bytes, container " + containerLength + " bytes)");

            if (_invocation.Verbose)
            {
                Console.WriteLine("container: v" + check.Version +
                                  ", " + Text.Plural(check.Entries.Count, "entry", "entries") +
                                  ", " + Text.Plural(check.Values.Count, "registry value", "registry values") +
                                  ", flags 0x" + check.Flags.ToString("x8", CultureInfo.InvariantCulture) +
                                  ", payload #" + check.PayloadIndex);
            }

            Console.WriteLine("verified: the file on disk round-trips (" +
                              Text.Plural(check.Entries.Count, "entry", "entries") + ", " +
                              Text.Plural(check.Values.Count, "registry value", "registry values") + ")");
        }

        // ---- stub and resources -------------------------------------------

        private byte[] ApplyResources(byte[] stubImage, string stubPath)
        {
            byte[] iconBytes = null;

            if (_invocation.IconPath != null)
            {
                iconBytes = ReadFile(_invocation.IconPath, "icon");
            }

            IDictionary<string, string> fields = _invocation.VersionFields.Count == 0
                                                     ? null
                                                     : _invocation.VersionFields;

            if (iconBytes == null && fields == null)
            {
                return stubImage;
            }

            if (!PeResourcePatcher.HasResources(stubImage))
            {
                throw new CliException(ExitCodes.Failure,
                                       "cannot rewrite resources: '" + stubPath +
                                       "' has no resource section");
            }

            byte[] patched;

            try
            {
                patched = new PeResourcePatcher().Apply(stubImage, iconBytes, fields);
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Failure,
                                       "cannot rewrite the stub's resources: " + Text.Clean(ex.Message));
            }

            if (_invocation.IconPath != null)
            {
                Console.WriteLine("icon    : " + _invocation.IconPath);
            }

            if (_invocation.Verbose)
            {
                foreach (KeyValuePair<string, string> field in _invocation.VersionFields)
                {
                    Console.WriteLine("version : " + field.Key + " = " + field.Value);
                }
            }

            return patched;
        }

        // ---- entries -------------------------------------------------------

        private void AddSplash(ContainerBuilder builder)
        {
            if (_invocation.SplashPath == null)
            {
                return;
            }

            byte[] png = ReadFile(_invocation.SplashPath, "splash image", PngImage.MaxBytes);
            string problem;

            if (!PngImage.TryValidate(png, out problem))
            {
                throw new CliException(ExitCodes.Usage,
                                       "splash image '" + _invocation.SplashPath + "' " + problem);
            }

            string label = Path.GetFileName(_invocation.SplashPath);

            try
            {
                builder.AddSplash(label, png, _invocation.SplashTimeoutMs, _invocation.SplashHideOnWindow);
            }
            catch (ArgumentException ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "cannot add the splash image '" + _invocation.SplashPath +
                                       "': " + Text.Clean(ex.Message));
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Failure,
                                       "cannot add the splash image '" + _invocation.SplashPath +
                                       "': " + Text.Clean(ex.Message));
            }

            Console.WriteLine("splash  : " + label + " <- " + _invocation.SplashPath + " (" +
                              _invocation.SplashTimeoutMs + " ms" +
                              (_invocation.SplashHideOnWindow ? ", hide-on-window" : string.Empty) + ")");
        }

        private void AddDlls(ContainerBuilder builder)
        {
            foreach (FileSpec dll in _invocation.Dlls)
            {
                byte[] bytes = ReadFile(dll.SourcePath, "DLL");

                if (_invocation.CompressDll)
                {
                    _compressCandidates++;
                }

                ContainerAddResult result = Guard("DLL", dll.VirtualPath,
                                                  delegate
                                                  {
                                                      return builder.AddDll(dll.VirtualPath, bytes,
                                                                            _invocation.CompressDll);
                                                  });

                CountCompression(result);
                Console.WriteLine("dll     : " + dll.VirtualPath + " <- " + dll.SourcePath + " (" +
                                  bytes.Length + " bytes" + StorageText(result) + ")");
            }
        }

        private void AddFiles(ContainerBuilder builder)
        {
            foreach (FileSpec file in _invocation.Files)
            {
                byte[] bytes = ReadFile(file.SourcePath, "data file");

                if (_invocation.CompressFile)
                {
                    _compressCandidates++;
                }

                ContainerAddResult result = Guard("data file", file.VirtualPath,
                                                  delegate
                                                  {
                                                      return builder.AddFile(file.VirtualPath, bytes,
                                                                             _invocation.CompressFile);
                                                  });

                CountCompression(result);
                Console.WriteLine("data    : " + file.VirtualPath + " <- " + file.SourcePath + " (" +
                                  bytes.Length + " bytes" + StorageText(result) + ")");
            }
        }

        private void AddRegistryValues(ContainerBuilder builder)
        {
            foreach (RegistrySpec value in _invocation.RegistryValues)
            {
                try
                {
                    builder.AddRegistry(value.KeyPath, value.ValueName, value.Kind, value.Data);
                }
                catch (ArgumentException ex)
                {
                    throw new CliException(ExitCodes.Usage,
                                           "cannot add the registry value '" + value.KeyPath +
                                           "': " + Text.Clean(ex.Message));
                }
                catch (Exception ex)
                {
                    throw new CliException(ExitCodes.Failure,
                                           "cannot add the registry value '" + value.KeyPath +
                                           "': " + Text.Clean(ex.Message));
                }

                Console.WriteLine("reg     : " +
                                  RegistryText.Describe(value.KeyPath, value.ValueName, value.Kind, value.Data));
            }
        }

        private void AddDeletes(ContainerBuilder builder)
        {
            foreach (DeleteSpec delete in _invocation.Deletes)
            {
                try
                {
                    if (delete.Kind == ContainerEntryKind.DeleteFile)
                    {
                        builder.AddDeleteFile(delete.Path, delete.Extra);
                        Console.WriteLine("vdelete : " + delete.Path +
                                          (delete.Extra != null ? " = " + delete.Extra : string.Empty) +
                                          " (hidden file/directory)");
                    }
                    else if (delete.Kind == ContainerEntryKind.DeleteKey)
                    {
                        builder.AddDeleteKey(delete.Path);
                        Console.WriteLine("vdelete : key " + delete.Path + " (hidden)");
                    }
                    else
                    {
                        builder.AddDeleteValue(delete.Path, delete.Extra);
                        Console.WriteLine("vdelete : value " + delete.Path + " [" +
                                          (string.IsNullOrEmpty(delete.Extra) ? "(default)" : delete.Extra) +
                                          "] (hidden)");
                    }
                }
                catch (ArgumentException ex)
                {
                    throw new CliException(ExitCodes.Usage,
                                           "cannot add the virtual delete entry '" + delete.Path +
                                           "': " + Text.Clean(ex.Message));
                }
                catch (Exception ex)
                {
                    throw new CliException(ExitCodes.Failure,
                                           "cannot add the virtual delete entry '" + delete.Path +
                                           "': " + Text.Clean(ex.Message));
                }
            }
        }

        private void AddCommandLine(ContainerBuilder builder)
        {
            if (_invocation.CommandLine == null)
            {
                return;
            }

            try
            {
                builder.AddCommandLine(_invocation.CommandLine);
            }
            catch (ArgumentException ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "cannot add the command line override: " +
                                       Text.Clean(ex.Message));
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Failure,
                                       "cannot add the command line override: " +
                                       Text.Clean(ex.Message));
            }

            Console.WriteLine("cmdline : " + _invocation.CommandLine);
        }

        private void CountCompression(ContainerAddResult result)
        {
            if (result.CompressionNote != null)
            {
                _compressSkipped++;
            }

            if (!result.Compressed)
            {
                return;
            }

            _compressedCount++;
            _compressedRaw += result.RawSize;
            _compressedStored += result.StoredSize;
        }

        /// <summary>
        /// The tail of a per-entry pack line: what the entry cost, and -- when
        /// compression was asked for and refused -- why it was stored raw.
        /// </summary>
        private static string StorageText(ContainerAddResult result)
        {
            if (result.Compressed)
            {
                return " -> " + result.StoredSize + ", compressed";
            }

            return result.CompressionNote == null
                       ? string.Empty
                       : ", stored raw: " + result.CompressionNote;
        }

        // ---- CLR bootstrap --------------------------------------------------

        /// <summary>
        /// True when the package already carries a CLR bootstrap entry, at the
        /// default virtual path the stub looks for or the fallback beside the
        /// packed executable.
        /// </summary>
        private bool PackageHasClrBootstrap()
        {
            foreach (FileSpec spec in _invocation.Dlls)
            {
                if (IsClrBootstrapPath(spec.VirtualPath))
                {
                    return true;
                }
            }

            foreach (FileSpec spec in _invocation.Files)
            {
                if (IsClrBootstrapPath(spec.VirtualPath))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsClrBootstrapPath(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return false;
            }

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

        // ---- plumbing ------------------------------------------------------

        private string ResolveOutputPath(string inputPath)
        {
            string raw = !string.IsNullOrEmpty(_invocation.OutputPath)
                             ? _invocation.OutputPath
                             : Path.Combine(Path.GetDirectoryName(inputPath) ?? Directory.GetCurrentDirectory(),
                                            Path.GetFileNameWithoutExtension(inputPath) + ".packed.exe");

            string full;

            try
            {
                full = Path.GetFullPath(raw);
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "output path '" + raw + "' is not valid: " + ex.Message);
            }

            if (full.Length > 259)
            {
                throw new CliException(ExitCodes.Usage,
                                       "output path is " + full.Length +
                                       " characters long; this build writes paths up to 259 characters (MAX_PATH)");
            }

            if (Directory.Exists(full))
            {
                throw new CliException(ExitCodes.Usage,
                                       "output path is a directory, not a file: " + full);
            }

            string directory = Path.GetDirectoryName(full);

            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                throw new CliException(ExitCodes.Usage, "output directory does not exist: " + directory);
            }

            return full;
        }

        private static byte[] ReadFile(string path, string role)
        {
            return ReadFile(path, role, 0);
        }

        private static byte[] ReadFile(string path, string role, long maxBytes)
        {
            string problem;
            byte[] bytes = FileSource.TryReadAllBytes(path, maxBytes, out problem);

            if (bytes == null)
            {
                throw new CliException(ExitCodes.Usage, role + " '" + path + "' " + problem);
            }

            return bytes;
        }

        private static ContainerAddResult Guard(string what, string path, Func<ContainerAddResult> action)
        {
            try
            {
                return action();
            }
            catch (ArgumentException ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "cannot add the " + what + " '" + path + "': " + Text.Clean(ex.Message));
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Failure,
                                       "cannot add the " + what + " '" + path + "': " + Text.Clean(ex.Message));
            }
        }

        private static void WriteAtomic(string path, byte[] bytes)
        {
            try
            {
                AtomicFile.WriteAllBytes(path, bytes);
            }
            catch (DirectoryNotFoundException ex)
            {
                throw new CliException(ExitCodes.Usage, ex.Message);
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Failure,
                                       "cannot write '" + path + "': " + Text.Clean(ex.Message));
            }
        }

        /// <summary>
        /// A file that failed its own round-trip check is not left on disk:
        /// the contract is that a pack failure leaves no output at all.
        /// </summary>
        private static void RemoveCorruptOutput(string path)
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch (Exception)
            {
                // The round-trip error is the one worth reporting.
            }
        }
    }
}
