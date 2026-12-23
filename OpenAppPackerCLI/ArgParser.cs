using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using OpenAppPacker.Packing.Container;

namespace OpenAppPacker.Cli
{
    /// <summary>Turns the tokens after "pack" into a <see cref="PackInvocation"/>.</summary>
    internal static class ArgParser
    {
        internal static readonly string[] VersionFieldNames =
        {
            "FileDescription", "FileVersion", "ProductVersion", "ProductName",
            "LegalCopyright", "LegalTrademarks", "OriginalFilename", "CompanyName",
            "InternalName"
        };

        public static PackInvocation Parse(string[] args, int start)
        {
            var invocation = new PackInvocation();
            var positional = new List<string>();
            bool compressGiven = false;
            bool splashTimeGiven = false;
            bool splashHideGiven = false;

            for (int i = start; i < args.Length; i++)
            {
                string arg = args[i];

                if (arg == "--help" || arg == "-h" || arg == "-?")
                {
                    invocation.ShowHelp = true;
                    return invocation;
                }

                if (arg.Length == 0)
                {
                    throw new UsageException("empty argument");
                }

                if (arg[0] != '-' || arg == "-")
                {
                    positional.Add(arg);
                    continue;
                }

                string option = arg;
                string inline = null;

                if (arg.StartsWith("--", StringComparison.Ordinal))
                {
                    int equals = arg.IndexOf('=');

                    if (equals > 2)
                    {
                        option = arg.Substring(0, equals);
                        inline = arg.Substring(equals + 1);
                    }
                }

                if (option == "--input" || option == "-i" || option == "--exe")
                {
                    if (invocation.InputPath != null)
                        throw new UsageException(option + " was given twice");

                    ParseInput(invocation, Value(option, inline, args, ref i));
                }
                else if (option == "--output" || option == "-o" || option == "--out")
                {
                    if (invocation.OutputPath != null)
                        throw new UsageException(option + " was given twice");

                    invocation.OutputPath = Value(option, inline, args, ref i);
                }
                else if (option == "--project")
                {
                    if (invocation.ProjectPath != null)
                    {
                        throw new UsageException("the project file was given twice");
                    }

                    invocation.ProjectPath = Value(option, inline, args, ref i);
                }
                else if (option == "--stub")
                {
                    if (invocation.StubPath != null)
                        throw new UsageException(option + " was given twice");

                    invocation.StubPath = Value(option, inline, args, ref i);
                }
                else if (option == "--file")
                {
                    ParseFile(invocation, Value(option, inline, args, ref i));
                }
                else if (option == "--dll")
                {
                    ParseDll(invocation, Value(option, inline, args, ref i));
                }
                else if (option == "--reg")
                {
                    RegistrySpec parsed = ParseRegistry(Value(option, inline, args, ref i));

                    for (int r = 0; r < invocation.RegistryValues.Count; r++)
                    {
                        RegistrySpec existing = invocation.RegistryValues[r];

                        if (string.Equals(existing.KeyPath, parsed.KeyPath, StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(existing.ValueName, parsed.ValueName, StringComparison.OrdinalIgnoreCase))
                        {
                            throw new UsageException("--reg for the value '" + parsed.KeyPath + "' [" +
                                                     (parsed.ValueName ?? "(default)") + "] was given twice");
                        }
                    }

                    invocation.RegistryValues.Add(parsed);
                }
                else if (option == "--vdelete")
                {
                    ParseDeleteFile(invocation, Value(option, inline, args, ref i));
                }
                else if (option == "--vdelete-key")
                {
                    ParseDeleteKey(invocation, Value(option, inline, args, ref i));
                }
                else if (option == "--vdelete-value")
                {
                    ParseDeleteValue(invocation, Value(option, inline, args, ref i));
                }
                else if (option == "--icon")
                {
                    if (invocation.IconPath != null)
                        throw new UsageException(option + " was given twice");

                    invocation.IconPath = Value(option, inline, args, ref i);
                }
                else if (option == "--version")
                {
                    ParseVersion(invocation, Value(option, inline, args, ref i));
                }
                else if (option == "--splash")
                {
                    if (invocation.SplashPath != null)
                        throw new UsageException(option + " was given twice");

                    invocation.SplashPath = Value(option, inline, args, ref i);
                }
                else if (option == "--splash-time")
                {
                    if (splashTimeGiven)
                        throw new UsageException(option + " was given twice");

                    splashTimeGiven = true;
                    ParseSplashTime(invocation, Value(option, inline, args, ref i));
                }
                else if (option == "--splash-hide-on-window")
                {
                    NoValue(option, inline);

                    if (splashHideGiven)
                        throw new UsageException(option + " was given twice");

                    splashHideGiven = true;
                    invocation.SplashHideOnWindow = true;
                }
                else if (option == "--virtualize-writes")
                {
                    NoValue(option, inline);
                    invocation.VirtualizeWrites = true;
                }
                else if (option == "--debug-log")
                {
                    NoValue(option, inline);
                    invocation.DebugLog = true;
                }
                else if (option == "--hide-virtual-files")
                {
                    NoValue(option, inline);
                    invocation.HideVirtualFiles = true;
                }
                else if (option == "--cache-uncompressed")
                {
                    NoValue(option, inline);
                    invocation.CacheUncompressed = true;
                }
                else if (option == "--cache-dir")
                {
                    if (invocation.CacheDirectory != null)
                        throw new UsageException(option + " was given twice");

                    invocation.CacheDirectory = Value(option, inline, args, ref i);
                }
                else if (option == "--run-as-virtual-exe")
                {
                    NoValue(option, inline);
                    invocation.RunAsVirtualExe = true;
                }
                else if (option == "--share-virtual-environment")
                {
                    NoValue(option, inline);
                    invocation.ShareEnvironment = true;
                }
                else if (option == "--allow-packed-input")
                {
                    NoValue(option, inline);
                    invocation.AllowPackedInput = true;
                }
                else if (option == "--cmdline")
                {
                    SetCommandLine(invocation, Value(option, inline, args, ref i));
                }
                else if (option == "--compress")
                {
                    if (compressGiven)
                        throw new UsageException("--compress was given twice; combine the kinds " +
                                                 "(dll,file,all,none) in one --compress=list option");

                    compressGiven = true;
                    ParseCompress(invocation, inline);
                }
                else if (option == "--verbose")
                {
                    NoValue(option, inline);
                    invocation.Verbose = true;
                }
                else
                {
                    throw new UsageException("unknown option '" + option + "'");
                }
            }

            if (positional.Count > 1)
            {
                throw new UsageException("unexpected argument '" + positional[1] + "'");
            }

            if (positional.Count == 1)
            {
                if (invocation.ProjectPath != null)
                {
                    throw new UsageException("the project file was given twice");
                }

                invocation.ProjectPath = positional[0];
            }

            if (splashTimeGiven && invocation.SplashPath == null)
                throw new UsageException("--splash-time needs --splash <image.png>");

            if (splashHideGiven && invocation.SplashPath == null)
                throw new UsageException("--splash-hide-on-window needs --splash <image.png>");

            /* The directory only means something while the cache is on; a value
             * without the flag would be silently dropped, so it is a usage
             * error naming both switches instead. */
            if (invocation.CacheDirectory != null && !invocation.CacheUncompressed)
                throw new UsageException("--cache-dir needs --cache-uncompressed: the directory is only " +
                                         "written into the container when the inflated-entry cache is enabled");

            if (invocation.ProjectPath != null)
            {
                if (HasEntryOptions(invocation) || splashTimeGiven || splashHideGiven)
                {
                    throw new UsageException("a project file cannot be combined with --input, --file, --dll, " +
                                             "--reg, --vdelete, --icon, --version, --splash, --splash-time, " +
                                             "--splash-hide-on-window, --virtualize-writes, " +
                                             "--hide-virtual-files, --cache-uncompressed, --cache-dir, " +
                                             "--run-as-virtual-exe or --share-virtual-environment; " +
                                             "edit the project instead");
                }
            }
            else
            {
                if (invocation.InputPath == null)
                {
                    throw new UsageException("pack needs a project file or --input <exe>");
                }

                if (invocation.OutputPath == null || invocation.OutputPath.Length == 0)
                {
                    throw new UsageException("pack needs --output <exe>");
                }
            }

            return invocation;
        }

        private static bool HasEntryOptions(PackInvocation invocation)
        {
            return invocation.InputPath != null || invocation.Dlls.Count != 0 || invocation.Files.Count != 0 ||
                   invocation.RegistryValues.Count != 0 || invocation.Deletes.Count != 0 ||
                   invocation.SplashPath != null || invocation.IconPath != null ||
                   invocation.VersionFields.Count != 0 || invocation.VirtualizeWrites ||
                   invocation.DebugLog || invocation.HideVirtualFiles ||
                   invocation.CacheUncompressed || invocation.CacheDirectory != null ||
                   invocation.CommandLine != null ||
                   invocation.RunAsVirtualExe || invocation.ShareEnvironment ||
                   invocation.SplashHideOnWindow;
        }

        private static void SetCommandLine(PackInvocation invocation, string text)
        {
            if (invocation.CommandLine != null)
            {
                throw new UsageException("--cmdline was given twice");
            }

            if (text == null)
            {
                throw new UsageException("--cmdline needs a value");
            }

            /* An empty override is not "no override": it is a request the
             * container cannot express (the entry is a non-empty run), so it is
             * rejected here rather than silently packing the payload's own. */
            if (text.Length == 0)
            {
                throw new UsageException("--cmdline needs a non-empty command line");
            }

            invocation.CommandLine = text;
        }

        private static string Value(string option, string inline, string[] args, ref int index)
        {
            if (inline != null)
            {
                return inline;
            }

            if (index + 1 >= args.Length)
            {
                throw new UsageException(option + " needs a value");
            }

            return args[++index];
        }

        private static void NoValue(string option, string inline)
        {
            if (inline != null)
            {
                throw new UsageException(option + " does not take a value");
            }
        }

        private static void ParseInput(PackInvocation invocation, string spec)
        {
            if (string.IsNullOrEmpty(spec))
            {
                throw new UsageException("--input needs an executable path");
            }

            int equals = spec.IndexOf('=');

            if (equals > 0)
            {
                string virtualPath = spec.Substring(0, equals);
                string source = spec.Substring(equals + 1);

                invocation.InputVirtualPath = ResolveDirectVirtualPath("--input", virtualPath, "Z:\\app.exe");

                if (source.Length == 0)
                {
                    throw new UsageException("--input has no source path after '='");
                }

                invocation.InputPath = source;
            }
            else
            {
                invocation.InputPath = spec;
            }
        }

        private static void ParseFile(PackInvocation invocation, string spec)
        {
            int equals = spec.IndexOf('=');

            if (equals <= 0)
            {
                throw new UsageException("--file expects <vpath>=<path>");
            }

            string virtualPath = spec.Substring(0, equals);
            string source = spec.Substring(equals + 1);
            string resolved = ResolveDirectVirtualPath("--file", virtualPath, "Z:\\data\\config.txt");

            if (source.Length == 0)
            {
                throw new UsageException("--file has no source path after '='");
            }

            invocation.Files.Add(new FileSpec(resolved, source));
        }

        private static void ParseDll(PackInvocation invocation, string spec)
        {
            if (string.IsNullOrEmpty(spec))
            {
                throw new UsageException("--dll needs a path");
            }

            int equals = spec.IndexOf('=');

            if (equals > 0)
            {
                string virtualPath = spec.Substring(0, equals);
                string source = spec.Substring(equals + 1);
                string resolved = ResolveDirectVirtualPath("--dll", virtualPath, "Z:\\helper.dll");

                if (source.Length == 0)
                {
                    throw new UsageException("--dll has no source path after '='");
                }

                invocation.Dlls.Add(new FileSpec(resolved, source));
            }
            else
            {
                invocation.Dlls.Add(new FileSpec(VirtualPaths.DefaultFor(spec), spec));
            }
        }

        /// <summary>
        /// Validates a virtual path given directly on the command line and
        /// returns its canonical drive-rooted form. A direct path is either
        /// drive-rooted (the historic rule) or starts with one of the
        /// predefined root tokens the project reader accepts, so a flag and a
        /// project node produce the same container entry.
        /// </summary>
        private static string ResolveDirectVirtualPath(string option, string virtualPath, string example)
        {
            string resolved;
            string problem;

            if (VirtualPaths.TryResolve(virtualPath, out resolved, out problem))
            {
                return resolved;
            }

            if (VirtualPaths.IsDriveRooted(virtualPath) || VirtualPaths.HasRootToken(virtualPath))
            {
                throw new UsageException("bad " + option + " virtual path '" + virtualPath + "': " + problem);
            }

            throw new UsageException("bad " + option + " virtual path '" + virtualPath +
                                     "' (expected a drive-rooted path such as " + example +
                                     ", or a predefined root such as <ExeDir>\\data\\config.txt)");
        }

        private static RegistrySpec ParseRegistry(string spec)
        {
            int equals = spec.IndexOf('=');

            if (equals <= 0)
            {
                throw new UsageException("--reg expects <key>[#name]=<TYPE>:<data>");
            }

            string left = spec.Substring(0, equals);
            string right = spec.Substring(equals + 1);
            int colon = right.IndexOf(':');

            if (colon <= 0)
            {
                throw new UsageException("--reg value needs the form <TYPE>:<data>");
            }

            string typeName = right.Substring(0, colon);
            string data = right.Substring(colon + 1);
            int hash = left.LastIndexOf('#');
            string key = hash >= 0 ? left.Substring(0, hash) : left;
            string name = hash >= 0 ? left.Substring(hash + 1) : null;

            if (key.Length == 0)
            {
                throw new UsageException("--reg needs a key path");
            }

            if (name != null && name.Length == 0)
            {
                name = null;
            }

            ValidateRegistryKey(key);
            ValidateRegistryValueName(name);

            RegKind kind;
            byte[] bytes;

            switch (typeName.ToUpperInvariant())
            {
                case "REG_NONE":
                    kind = RegKind.None;
                    bytes = ParseOptionalHex(data);
                    break;
                case "REG_SZ":
                    kind = RegKind.String;
                    bytes = Utf16Z(data);
                    break;
                case "REG_EXPAND_SZ":
                    kind = RegKind.ExpandString;
                    bytes = Utf16Z(data);
                    break;
                case "REG_MULTI_SZ":
                    kind = RegKind.MultiString;
                    bytes = MultiString(new[] { data });
                    break;
                case "REG_DWORD":
                    kind = RegKind.DWord;
                    bytes = BitConverter.GetBytes(ParseUInt32(data));
                    break;
                case "REG_DWORD_BIG_ENDIAN":
                    kind = RegKind.DWordBigEndian;
                    bytes = BigEndianUInt32(ParseUInt32(data));
                    break;
                case "REG_QWORD":
                    kind = RegKind.QWord;
                    bytes = BitConverter.GetBytes(ParseUInt64(data));
                    break;
                case "REG_BINARY":
                    kind = RegKind.Binary;
                    bytes = ParseHex(data);
                    break;
                case "REG_RESOURCE_LIST":
                    kind = RegKind.ResourceList;
                    bytes = ParseOptionalHex(data);
                    break;
                case "REG_FULL_RESOURCE_DESCRIPTOR":
                    kind = RegKind.FullResourceDescriptor;
                    bytes = ParseOptionalHex(data);
                    break;
                case "REG_RESOURCE_REQUIREMENTS_LIST":
                    kind = RegKind.ResourceRequirementsList;
                    bytes = ParseOptionalHex(data);
                    break;
                default:
                    throw new UsageException("unknown --reg type '" + typeName +
                                             "' (use REG_NONE, REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_DWORD, " +
                                             "REG_DWORD_BIG_ENDIAN, REG_QWORD, REG_BINARY, REG_RESOURCE_LIST, " +
                                             "REG_FULL_RESOURCE_DESCRIPTOR or REG_RESOURCE_REQUIREMENTS_LIST)");
            }

            return new RegistrySpec(key, name, kind, bytes);
        }

        private static void ParseDeleteFile(PackInvocation invocation, string spec)
        {
            int equals = spec.IndexOf('=');

            if (equals > 0)
            {
                string virtualPath = spec.Substring(0, equals);
                string realPath = spec.Substring(equals + 1);

                if (!VirtualPaths.IsDriveRooted(virtualPath) || !VirtualPaths.IsDriveRooted(realPath))
                {
                    throw new UsageException("--vdelete expects <path> or <vpath>=<realpath>, both drive-rooted ('" +
                                             spec + "')");
                }

                invocation.Deletes.Add(new DeleteSpec(ContainerEntryKind.DeleteFile,
                                                      CanonicalDeletePath("--vdelete", virtualPath),
                                                      CanonicalDeletePath("--vdelete", realPath)));
            }
            else
            {
                if (!VirtualPaths.IsDriveRooted(spec))
                {
                    throw new UsageException("--vdelete expects a drive-rooted path such as C:\\dir\\file ('" +
                                             spec + "')");
                }

                invocation.Deletes.Add(new DeleteSpec(ContainerEntryKind.DeleteFile,
                                                      CanonicalDeletePath("--vdelete", spec), null));
            }
        }

        private static string CanonicalDeletePath(string option, string path)
        {
            string canonical;
            string problem;

            if (!ContainerPaths.TryCanonicalizeVirtualPath(VirtualPaths.Normalize(path), out canonical, out problem))
            {
                throw new UsageException("bad " + option + " path '" + path + "': " + problem);
            }

            return canonical;
        }

        private static void ParseDeleteKey(PackInvocation invocation, string spec)
        {
            if (!VirtualPaths.IsRegistryKeyPath(spec))
            {
                throw new UsageException("--vdelete-key expects <hive\\key> such as HKLM\\Software\\Acme ('" +
                                         spec + "')");
            }

            ValidateRegistryKey(spec);

            invocation.Deletes.Add(new DeleteSpec(ContainerEntryKind.DeleteKey, spec, null));
        }

        private static void ParseDeleteValue(PackInvocation invocation, string spec)
        {
            int hash = spec.LastIndexOf('#');

            if (hash < 0)
            {
                throw new UsageException("--vdelete-value expects <hive\\key#name> " +
                                         "(use a trailing '#' for the default value) ('" + spec + "')");
            }

            string key = spec.Substring(0, hash);
            string name = spec.Substring(hash + 1);

            if (!VirtualPaths.IsRegistryKeyPath(key))
            {
                throw new UsageException("--vdelete-value needs a key before '#' ('" + spec + "')");
            }

            ValidateRegistryKey(key);
            ValidateRegistryValueName(name.Length == 0 ? null : name);

            invocation.Deletes.Add(new DeleteSpec(ContainerEntryKind.DeleteValue,
                                                  key, name.Length == 0 ? null : name));
        }

        /// <summary>
        /// Fails with a usage error, not a pack failure, when a registry key
        /// given on the command line is one the container writer would reject.
        /// </summary>
        private static void ValidateRegistryKey(string key)
        {
            try
            {
                ContainerPaths.ValidateRegistryKey(key, "keyPath");
            }
            catch (ArgumentException ex)
            {
                throw new UsageException(Text.Clean(ex.Message));
            }
        }

        private static void ValidateRegistryValueName(string name)
        {
            if (name == null)
            {
                return;
            }

            try
            {
                ContainerPaths.ValidateRegistryValueName(name, "valueName");
            }
            catch (ArgumentException ex)
            {
                throw new UsageException(Text.Clean(ex.Message));
            }
        }

        private static void ParseVersion(PackInvocation invocation, string spec)
        {
            int equals = spec.IndexOf('=');

            if (equals <= 0)
            {
                throw new UsageException("--version expects <field>=<value>");
            }

            string field = spec.Substring(0, equals);
            string canonical = CanonicalVersionField(field);

            if (canonical == null)
            {
                throw new UsageException("unknown --version field '" + field + "' (use " +
                                         string.Join(", ", VersionFieldNames) + ")");
            }

            if (invocation.VersionFields.ContainsKey(canonical))
                throw new UsageException("the --version field '" + canonical + "' was given twice");

            invocation.VersionFields[canonical] = spec.Substring(equals + 1);
        }

        private static string CanonicalVersionField(string name)
        {
            for (int i = 0; i < VersionFieldNames.Length; i++)
            {
                if (string.Equals(VersionFieldNames[i], name, StringComparison.OrdinalIgnoreCase))
                {
                    return VersionFieldNames[i];
                }
            }

            return null;
        }

        private static void ParseSplashTime(PackInvocation invocation, string text)
        {
            // This value is edited as whole seconds: the splash page reads
            // SplashScreenDisplayTime / 1000 with uint.TryParse and writes
            // result * 1000, and rejects anything else with "Enter integer".
            // Fractions therefore have no place in either front end.
            int seconds;

            if (!int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out seconds) ||
                seconds < 0 || seconds > 3600)
            {
                throw new UsageException("--splash-time expects whole seconds between 0 and 3600 ('" +
                                         text + "')");
            }

            invocation.SplashTimeoutMs = seconds * 1000;
        }

        private static void ParseCompress(PackInvocation invocation, string list)
        {
            invocation.CompressRequested = true;

            if (list == null)
            {
                invocation.CompressDll = true;
                invocation.CompressFile = true;
                return;
            }

            if (list.Length == 0)
            {
                throw new UsageException("--compress needs a kind list after '=' (dll, file, data, all or none)");
            }

            string[] kinds = list.Split(',');

            for (int i = 0; i < kinds.Length; i++)
            {
                string kind = kinds[i].Trim();

                if (kind.Length == 0)
                {
                    throw new UsageException("bad --compress kind in '" + list + "'");
                }

                if (string.Equals(kind, "dll", StringComparison.OrdinalIgnoreCase))
                {
                    invocation.CompressDll = true;
                }
                else if (string.Equals(kind, "file", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(kind, "data", StringComparison.OrdinalIgnoreCase))
                {
                    invocation.CompressFile = true;
                }
                else if (string.Equals(kind, "all", StringComparison.OrdinalIgnoreCase))
                {
                    invocation.CompressDll = true;
                    invocation.CompressFile = true;
                }
                else if (string.Equals(kind, "none", StringComparison.OrdinalIgnoreCase))
                {
                    invocation.CompressDll = false;
                    invocation.CompressFile = false;
                }
                else
                {
                    throw new UsageException("unknown --compress kind '" + kind +
                                             "' (use dll, file, data, all or none)");
                }
            }
        }

        // ---- registry data -------------------------------------------------

        internal static byte[] Utf16Z(string value)
        {
            return Encoding.Unicode.GetBytes(value + "\0");
        }

        internal static byte[] MultiString(IEnumerable<string> lines)
        {
            var bytes = new List<byte>();

            foreach (string line in lines)
            {
                string trimmed = line.EndsWith("\r", StringComparison.Ordinal)
                                     ? line.Substring(0, line.Length - 1)
                                     : line;
                bytes.AddRange(Encoding.Unicode.GetBytes(trimmed + "\0"));
            }

            bytes.Add(0);
            bytes.Add(0);
            return bytes.ToArray();
        }

        internal static uint ParseUInt32(string text)
        {
            string value = text.Trim();

            if (value.Length == 0)
            {
                throw new UsageException("bad REG_DWORD value '" + text + "'");
            }

            try
            {
                if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                {
                    return Convert.ToUInt32(value.Substring(2), 16);
                }

                if (value.Length > 1 && value[0] == '0' && IsOctal(value))
                {
                    return Convert.ToUInt32(value.Substring(1), 8);
                }

                return Convert.ToUInt32(value, 10);
            }
            catch (Exception)
            {
                throw new UsageException("bad REG_DWORD value '" + text + "'");
            }
        }

        internal static ulong ParseUInt64(string text)
        {
            string value = text.Trim();

            if (value.Length == 0)
            {
                throw new UsageException("bad REG_QWORD value '" + text + "'");
            }

            try
            {
                if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                {
                    return Convert.ToUInt64(value.Substring(2), 16);
                }

                return Convert.ToUInt64(value, 10);
            }
            catch (Exception)
            {
                throw new UsageException("bad REG_QWORD value '" + text + "'");
            }
        }

        private static bool IsOctal(string text)
        {
            for (int i = 0; i < text.Length; i++)
            {
                if (text[i] < '0' || text[i] > '7')
                {
                    return false;
                }
            }

            return true;
        }

        internal static byte[] BigEndianUInt32(uint value)
        {
            return new byte[]
            {
                (byte)(value >> 24),
                (byte)(value >> 16),
                (byte)(value >> 8),
                (byte)value
            };
        }

        internal static byte[] ParseOptionalHex(string text)
        {
            return string.IsNullOrEmpty(text) ? new byte[0] : ParseHex(text);
        }

        internal static byte[] ParseHex(string text)
        {
            var digits = new StringBuilder(text.Length);

            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];

                if (c == ' ' || c == '\t' || c == '-')
                {
                    continue;
                }

                if (!Uri.IsHexDigit(c))
                {
                    throw new UsageException("bad REG_BINARY value '" + text +
                                             "' (an even number of hex digits is required)");
                }

                digits.Append(c);
            }

            if (digits.Length == 0 || (digits.Length & 1) != 0)
            {
                throw new UsageException("bad REG_BINARY value '" + text +
                                         "' (an even number of hex digits is required)");
            }

            var bytes = new byte[digits.Length / 2];

            for (int i = 0; i < bytes.Length; i++)
            {
                bytes[i] = Convert.ToByte(digits.ToString(i * 2, 2), 16);
            }

            return bytes;
        }
    }
}
