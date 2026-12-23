using System;
using System.Globalization;
using System.IO;
using System.Xml;
using OpenAppPacker.Packing.Container;
using OpenAppPacker.Packing.Resources;

namespace OpenAppPacker.Cli
{
    /// <summary>
    /// Reads the XML project the GUI saves (<c>&lt;OpenAppPackerProject&gt;</c>).
    /// The reader is deliberately local to the CLI: the console front end must
    /// not pull in the GUI assembly, and the shared packing library stays free
    /// of a second project model.
    ///
    /// The file is user-editable, so it is treated as hostile input: DTDs are
    /// prohibited (no external entities, no entity expansion), the size is
    /// bounded, the schema version is checked, every typed element is parsed
    /// strictly, and every failure names the file, the element and the reason.
    /// </summary>
    internal sealed class ProjectReader
    {
        /// <summary>The newest project schema this build understands.</summary>
        public const int SupportedSchemaVersion = 1;

        /// <summary>A project larger than this is rejected before it is parsed.</summary>
        public const long MaxProjectBytes = 32L * 1024 * 1024;

        private readonly PackInvocation _invocation;
        private readonly string _projectPath;
        private readonly string _baseDirectory;
        private readonly Action<string> _warn;
        private XmlElement _root;
        private bool _registryEnabled = true;

        private ProjectReader(PackInvocation invocation, string projectPath, Action<string> warn)
        {
            _invocation = invocation;
            _projectPath = Path.GetFullPath(projectPath);
            _baseDirectory = Path.GetDirectoryName(_projectPath) ?? Directory.GetCurrentDirectory();
            _warn = warn;
        }

        public static void Apply(PackInvocation invocation, string projectPath, Action<string> warn)
        {
            new ProjectReader(invocation, projectPath, warn).Load();
        }

        private void Load()
        {
            if (!File.Exists(_projectPath))
                throw new CliException(ExitCodes.Usage, "project file not found: " + _projectPath);

            long length;

            try
            {
                length = new FileInfo(_projectPath).Length;
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "cannot read project '" + _projectPath + "': " + ex.Message);
            }

            if (length > MaxProjectBytes)
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' is " + length +
                                       " bytes; the maximum project size is " + MaxProjectBytes + " bytes");
            }

            XmlDocument document = LoadDocument();
            XmlElement root = document.DocumentElement;

            if (root == null || root.Name != "OpenAppPackerProject")
            {
                throw new CliException(ExitCodes.Usage,
                                       "'" + _projectPath + "' is not an OpenAppPacker project " +
                                       "(the root element is <" + (root == null ? "(none)" : root.Name) +
                                       ">, expected <OpenAppPackerProject>)");
            }

            _root = root;
            CheckSchemaVersion(root);

            ReadApplication();
            ReadOptions();
            ReadVersion();
            ReadIcon();
            ReadSplash();
            ReadFileSystem();
            ReadRegistry();
        }

        /// <summary>
        /// Parses the file with DTD processing prohibited and no resolver: an
        /// external entity (XXE) can therefore never read a local file, and a
        /// billion-laughs expansion is rejected by the reader itself.
        /// </summary>
        private XmlDocument LoadDocument()
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                IgnoreComments = true,
                IgnoreProcessingInstructions = true,
                MaxCharactersInDocument = MaxProjectBytes,
                CloseInput = true
            };

            var document = new XmlDocument { XmlResolver = null, PreserveWhitespace = false };

            try
            {
                using (var stream = new FileStream(_projectPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (XmlReader reader = XmlReader.Create(stream, settings))
                {
                    document.Load(reader);
                }
            }
            catch (XmlException ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "cannot read project '" + _projectPath + "': " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "cannot read project '" + _projectPath + "': access denied (" +
                                       ex.Message + ")");
            }
            catch (IOException ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "cannot read project '" + _projectPath + "': " + ex.Message);
            }

            return document;
        }

        private void CheckSchemaVersion(XmlElement root)
        {
            string attribute = root.GetAttributeNode("version") == null
                                   ? string.Empty
                                   : root.GetAttribute("version").Trim();

            if (attribute.Length == 0)
                return; /* projects written before the attribute existed are version 1 */

            int version;

            if (!int.TryParse(attribute, NumberStyles.Integer, CultureInfo.InvariantCulture, out version) ||
                version < 1)
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' has an invalid version attribute '" +
                                       Clip(attribute) + "' (expected a whole number such as 1)");
            }

            if (version > SupportedSchemaVersion)
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' uses schema version " + version +
                                       "; this build reads version " + SupportedSchemaVersion +
                                       ". A newer OpenAppPacker is required to open it");
            }
        }

        // ---- sections ------------------------------------------------------

        private void ReadApplication()
        {
            string input = Required("Application/InputExe", "the project names no payload executable");

            _invocation.InputPath = Resolve(input, "input");

            string output = Text("Application/OutputExe");

            if (_invocation.OutputPath == null && !string.IsNullOrEmpty(output))
                _invocation.OutputPath = Resolve(output, "output");

            if (Flag("Application/OverrideCommandLine"))
            {
                string commandLine = Text("Application/CommandLine");

                if (!string.IsNullOrEmpty(commandLine))
                {
                    _invocation.CommandLine = commandLine;
                }
                else
                {
                    _warn("the project overrides the command line but Application/CommandLine is " +
                          "empty; the payload keeps its own");
                }
            }
        }

        private void ReadOptions()
        {
            if (Flag("Options/CompressFiles"))
            {
                _invocation.CompressDll = true;
                _invocation.CompressFile = true;
                _invocation.CompressRequested = true;
            }

            if (Flag("Options/AllChangesAreVirtual"))
                _invocation.VirtualizeWrites = true;

            if (Flag("Options/EnableDebugLog"))
                _invocation.DebugLog = true;

            if (Flag("Options/HideVirtualFilesFromFileDialog"))
                _invocation.HideVirtualFiles = true;

            if (Flag("Options/CacheUncompressedFiles"))
                _invocation.CacheUncompressed = true;

            /* The directory is only written with the cache flag on. A project
             * keeps it while the checkbox is off (as the GUI does), so its
             * presence alone is not an error -- but it is not silently packed
             * either, and the warning says which switch is missing. */
            {
                string cacheDir = Text("Options/CacheDirectory");

                if (!string.IsNullOrEmpty(cacheDir))
                {
                    if (_invocation.CacheUncompressed)
                        _invocation.CacheDirectory = cacheDir;
                    else
                        _warn("the project names Options/CacheDirectory but Options/CacheUncompressedFiles " +
                              "is off; the directory is not written into the container");
                }
            }

            if (Flag("Options/RunAsVirtualExe"))
                _invocation.RunAsVirtualExe = true;

            // This property defaults to true, matching the GUI's project model; a
            // project that predates the element must keep that default rather than
            // silently turning sharing off.
            if (Flag("Options/ShareVirtualEnvironmentWithChildProcesses", true))
                _invocation.ShareEnvironment = true;

            // Off unless the project says so; true only ORs with the CLI switch,
            // so --allow-packed-input also works when the input comes from a project.
            if (Flag("Options/AllowPackedInput"))
                _invocation.AllowPackedInput = true;

            _registryEnabled = Flag("Options/RegistryEnabled", true);
        }

        private void ReadVersion()
        {
            if (!Flag("VersionInformation/Override"))
                return;

            AddVersionField("FileDescription");
            AddVersionField("FileVersion");
            AddVersionField("ProductVersion");
            AddVersionField("ProductName");
            AddVersionField("LegalCopyright");
            AddVersionField("LegalTrademarks");
            AddVersionField("OriginalFilename");
            AddVersionField("CompanyName");
            AddVersionField("InternalName");
        }

        private void AddVersionField(string field)
        {
            string value = Text("VersionInformation/" + field);

            if (!string.IsNullOrEmpty(value))
                _invocation.VersionFields[field] = value;
        }

        private void ReadIcon()
        {
            if (Flag("Icon/UseOriginalIcon", true))
                return;

            string icon = Text("Icon/IconPath");

            if (string.IsNullOrEmpty(icon))
            {
                _warn("the project says to use a custom icon but Icon/IconPath is empty; " +
                      "the stub's original icon is kept");
                return;
            }

            string path = Resolve(icon, "icon");
            RequireFile(path, "project icon");

            _invocation.IconPath = path;
        }

        private void ReadSplash()
        {
            if (!Flag("SplashScreen/Enabled"))
                return;

            string image = Text("SplashScreen/ImagePath");

            if (string.IsNullOrEmpty(image))
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath +
                                       "' has SplashScreen/Enabled=true but SplashScreen/ImagePath is empty");
            }

            string path = Resolve(image, "splash image");
            RequireFile(path, "project splash image");

            int seconds = ReadClampedInt("SplashScreen/Seconds", 2, 0, 3600);

            _invocation.SplashPath = path;
            _invocation.SplashTimeoutMs = Flag("SplashScreen/DisplayTime", true)
                                              ? seconds * 1000
                                              : 0;
            _invocation.SplashHideOnWindow = Flag("SplashScreen/HideWhenWindowShown", true);
        }

        // ---- file system ---------------------------------------------------

        private void ReadFileSystem()
        {
            XmlElement package = Select("FileSystem/Package") as XmlElement;

            if (package == null)
                return;

            foreach (XmlNode child in package.ChildNodes)
            {
                XmlElement node = child as XmlElement;

                if (node != null && node.Name == "Node")
                    ReadFileNode(node, string.Empty);
            }
        }

        private void ReadFileNode(XmlElement node, string parentVirtualPath)
        {
            string name = Attribute(node, "name") ?? string.Empty;
            string virtualPath = Attribute(node, "virtual");

            if (string.IsNullOrEmpty(virtualPath))
            {
                virtualPath = string.IsNullOrEmpty(parentVirtualPath)
                                  ? name
                                  : parentVirtualPath.TrimEnd('\\') + "\\" + name;
            }

            string where = "file-tree node '" + Clip(virtualPath) + "'";
            bool isDirectory = AttributeBool(node, "directory", where);
            bool deleted = AttributeBool(node, "deleted", where);

            if (isDirectory)
            {
                if (deleted)
                {
                    _invocation.Deletes.Add(new DeleteSpec(ContainerEntryKind.DeleteFile,
                                                           ExpandVirtualPath(virtualPath, where), null));
                    return;
                }

                foreach (XmlNode child in node.ChildNodes)
                {
                    XmlElement sub = child as XmlElement;

                    if (sub != null && sub.Name == "Node")
                        ReadFileNode(sub, virtualPath);
                }

                return;
            }

            string type = Attribute(node, "type") ?? "External";
            bool external = string.Equals(type, "External", StringComparison.OrdinalIgnoreCase);

            if (!external && !string.Equals(type, "Embedded", StringComparison.OrdinalIgnoreCase))
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' has " + where + " with type '" +
                                       Clip(type) + "'; expected External or Embedded");
            }

            /* An external node that is not tombstoned contributes nothing to the
             * container, so its path never has to be a valid entry path. */
            if (external && !deleted)
                return;

            string expanded = ExpandVirtualPath(virtualPath, where);

            if (deleted)
            {
                _invocation.Deletes.Add(new DeleteSpec(ContainerEntryKind.DeleteFile, expanded, null));
                return;
            }

            string source = Attribute(node, "source");

            if (string.IsNullOrEmpty(source))
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' embeds '" + Clip(virtualPath) +
                                       "' but names no source path");
            }

            string sourcePath = Resolve(source, "source");
            RequireFile(sourcePath, "source file for '" + Clip(virtualPath) + "'");

            FileSpec spec = new FileSpec(expanded, sourcePath);
            string extension = Path.GetExtension(sourcePath) ?? string.Empty;

            if (string.Equals(extension, ".dll", StringComparison.OrdinalIgnoreCase))
                _invocation.Dlls.Add(spec);
            else
                _invocation.Files.Add(spec);
        }

        // ---- registry ------------------------------------------------------

        private void ReadRegistry()
        {
            if (!_registryEnabled)
                return;

            XmlElement registry = Select("Registry") as XmlElement;

            if (registry == null)
                return;

            foreach (XmlNode child in registry.ChildNodes)
            {
                XmlElement key = child as XmlElement;

                if (key != null && key.Name == "Key")
                    ReadRegistryKey(key, string.Empty);
            }
        }

        private void ReadRegistryKey(XmlElement element, string parentPath)
        {
            string name = Attribute(element, "name") ?? string.Empty;

            if (name.Length == 0)
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath +
                                       "' has a <Key> element without a name attribute");
            }

            string fullPath = parentPath.Length == 0 ? name : parentPath + "\\" + name;

            if (AttributeBool(element, "deleted", "registry key '" + Clip(fullPath) + "'"))
            {
                _invocation.Deletes.Add(new DeleteSpec(ContainerEntryKind.DeleteKey, fullPath, null));
                return;
            }

            foreach (XmlNode child in element.ChildNodes)
            {
                XmlElement sub = child as XmlElement;

                if (sub == null)
                    continue;

                if (sub.Name == "Value")
                    ReadRegistryValue(sub, fullPath);
                else if (sub.Name == "Key")
                    ReadRegistryKey(sub, fullPath);
            }
        }

        private void ReadRegistryValue(XmlElement element, string keyPath)
        {
            string name = Attribute(element, "name") ?? string.Empty;
            string displayName = name.Length == 0 ? "(default)" : name;
            string where = "registry value '" + Clip(keyPath) + "' [" + Clip(displayName) + "]";

            if (AttributeBool(element, "deleted", where))
            {
                _invocation.Deletes.Add(new DeleteSpec(ContainerEntryKind.DeleteValue,
                                                       keyPath, name.Length == 0 ? null : name));
                return;
            }

            string kindName = Attribute(element, "kind") ?? "String";
            string data = Attribute(element, "data") ?? string.Empty;
            RegKind kind;
            byte[] bytes;

            try
            {
                if (!TryBuildRegistryData(kindName, data, out kind, out bytes))
                {
                    if (IsKnownUnsupportedRegistryKind(kindName))
                    {
                        _warn("registry value '" + keyPath + "' [" + displayName + "] has kind " + kindName +
                              ", which cannot be served as a registry symbolic link (the container carries no " +
                              "REG_OPTION_CREATE_LINK key flag and the stub does not resolve symlinks); skipped");
                        return;
                    }

                    throw new CliException(ExitCodes.Usage,
                                           "project '" + _projectPath + "' has " + where +
                                           " with unknown kind '" + Clip(kindName) + "'");
                }
            }
            catch (UsageException ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' " + where + " is invalid: " + ex.Message);
            }

            _invocation.RegistryValues.Add(new RegistrySpec(keyPath, name.Length == 0 ? null : name, kind, bytes));
        }

        private static bool TryBuildRegistryData(string kindName, string data, out RegKind kind, out byte[] bytes)
        {
            bytes = null;

            switch (kindName.ToLowerInvariant())
            {
                case "none":
                    kind = RegKind.None;
                    bytes = ArgParser.ParseOptionalHex(data);
                    return true;
                case "string":
                    kind = RegKind.String;
                    bytes = ArgParser.Utf16Z(data);
                    return true;
                case "expandstring":
                    kind = RegKind.ExpandString;
                    bytes = ArgParser.Utf16Z(data);
                    return true;
                case "multistring":
                    kind = RegKind.MultiString;
                    bytes = ArgParser.MultiString(data.Split('\n'));
                    return true;
                case "dword":
                    kind = RegKind.DWord;
                    bytes = BitConverter.GetBytes(ArgParser.ParseUInt32(data));
                    return true;
                case "dwordbigendian":
                case "dwordbe":
                    kind = RegKind.DWordBigEndian;
                    bytes = ArgParser.BigEndianUInt32(ArgParser.ParseUInt32(data));
                    return true;
                case "qword":
                    kind = RegKind.QWord;
                    bytes = BitConverter.GetBytes(ArgParser.ParseUInt64(data));
                    return true;
                case "binary":
                    kind = RegKind.Binary;
                    bytes = ArgParser.ParseOptionalHex(data);
                    return true;
                case "resourcelist":
                    kind = RegKind.ResourceList;
                    bytes = ArgParser.ParseOptionalHex(data);
                    return true;
                case "fullresourcedescriptor":
                    kind = RegKind.FullResourceDescriptor;
                    bytes = ArgParser.ParseOptionalHex(data);
                    return true;
                case "resourcerequirementslist":
                    kind = RegKind.ResourceRequirementsList;
                    bytes = ArgParser.ParseOptionalHex(data);
                    return true;
            }

            kind = RegKind.None;
            return false;
        }

        /// <summary>
        /// REG_LINK is excluded because the container format stores no REG_OPTION_CREATE_LINK
        /// key flag and the stub does not follow symbolic links on NtOpenKey/NtCreateKey.
        /// </summary>
        private static bool IsKnownUnsupportedRegistryKind(string kindName)
        {
            return string.Equals(kindName, "link", StringComparison.OrdinalIgnoreCase);
        }

        // ---- virtual paths -------------------------------------------------

        private string ExpandVirtualPath(string raw, string where)
        {
            string expanded;
            string problem;

            if (!VirtualPathRoots.TryExpand(raw, out expanded, out problem))
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' has " + where + " with virtual path '" +
                                       Clip(raw) + "' that " + problem);
            }

            return expanded;
        }

        // ---- xml helpers ---------------------------------------------------

        private string Resolve(string path, string role)
        {
            if (string.IsNullOrEmpty(path))
                return path;

            try
            {
                string expanded = Environment.ExpandEnvironmentVariables(path.Trim());

                return Path.IsPathRooted(expanded)
                           ? Path.GetFullPath(expanded)
                           : Path.GetFullPath(Path.Combine(_baseDirectory, expanded));
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' has an invalid " + role + " path '" +
                                       Clip(path) + "': " + ex.Message);
            }
        }

        private void RequireFile(string path, string role)
        {
            string problem = FileSource.Check(path, 0);

            if (problem != null)
            {
                throw new CliException(ExitCodes.Usage,
                                       role + " '" + path + "' " + problem);
            }
        }

        private XmlNode Select(string path)
        {
            return _root.SelectSingleNode(path);
        }

        private string Text(string path)
        {
            XmlNode node = Select(path);
            return node == null ? string.Empty : node.InnerText;
        }

        private string Required(string path, string missing)
        {
            XmlNode node = Select(path);

            if (node == null || node.InnerText.Trim().Length == 0)
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' has no <" + path + "> element; " +
                                       missing);
            }

            return node.InnerText;
        }

        private bool Flag(string path)
        {
            return Flag(path, false);
        }

        private bool Flag(string path, bool fallback)
        {
            XmlNode node = Select(path);

            if (node == null)
                return fallback;

            return ParseBool(node.InnerText, path);
        }

        private bool ParseBool(string text, string path)
        {
            string value = (text ?? string.Empty).Trim();

            if (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase) || value == "1")
                return true;
            if (string.Equals(value, "false", StringComparison.OrdinalIgnoreCase) || value == "0")
                return false;

            throw new CliException(ExitCodes.Usage,
                                   "project '" + _projectPath + "' has an invalid <" + path + "> value '" +
                                   Clip(value) + "': expected true or false");
        }

        private int ReadClampedInt(string path, int fallback, int minimum, int maximum)
        {
            XmlNode node = Select(path);

            if (node == null)
                return fallback;

            string text = node.InnerText.Trim();
            int value;

            if (!int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value))
            {
                throw new CliException(ExitCodes.Usage,
                                       "project '" + _projectPath + "' has an invalid <" + path + "> value '" +
                                       Clip(text) + "': expected a whole number between " + minimum +
                                       " and " + maximum);
            }

            if (value < minimum || value > maximum)
            {
                _warn("project '" + _projectPath + "' has <" + path + "> = " + value +
                      ", outside " + minimum + ".." + maximum + "; clamped");
                return Math.Max(minimum, Math.Min(maximum, value));
            }

            return value;
        }

        private static string Attribute(XmlElement element, string name)
        {
            XmlAttribute attribute = element.GetAttributeNode(name);
            return attribute == null ? null : attribute.Value;
        }

        private bool AttributeBool(XmlElement element, string name, string what)
        {
            XmlAttribute attribute = element.GetAttributeNode(name);

            if (attribute == null)
                return false;

            string value = (attribute.Value ?? string.Empty).Trim();

            if (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase) || value == "1")
                return true;
            if (string.Equals(value, "false", StringComparison.OrdinalIgnoreCase) || value == "0")
                return false;

            throw new CliException(ExitCodes.Usage,
                                   "project '" + _projectPath + "' has " + what + " with an invalid " + name +
                                   " attribute value '" + Clip(value) + "': expected true or false");
        }

        /// <summary>Keeps a hostile value from flooding the console.</summary>
        internal static string Clip(string value)
        {
            if (value == null)
                return "(none)";
            if (value.Length <= 80)
                return value;

            return value.Substring(0, 77) + "...";
        }
    }
}
