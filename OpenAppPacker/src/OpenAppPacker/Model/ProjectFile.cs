using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Xml;
using OpenAppPacker.Packing.Container;

namespace OpenAppPacker.Model
{
    /// <summary>A project file that cannot be read, with a message that names it.</summary>
    internal sealed class ProjectFormatException : Exception
    {
        public ProjectFormatException(string message) : base(message)
        {
        }
    }

    /// <summary>
    /// Reads and writes the OpenAppPacker project file (.oaproj).
    /// The format is plain XML so a project stays diffable and hand-editable.
    ///
    /// A project is user-editable input, so reading treats it as hostile:
    /// DTDs are prohibited (an external entity can never read a local file),
    /// the size is bounded, the schema version is checked, and every typed
    /// element or attribute is parsed strictly. All failures are a
    /// <see cref="ProjectFormatException"/> naming the file and the problem.
    /// </summary>
    internal static class ProjectFile
    {
        public const string Extension = ".oaproj";
        public const string Filter = "OpenAppPacker Project (*.oaproj)|*.oaproj|All Files (*.*)|*.*";

        /// <summary>The newest project schema this build understands.</summary>
        public const int SupportedSchemaVersion = 1;

        /// <summary>A project larger than this is rejected before it is parsed.</summary>
        public const long MaxProjectBytes = 32L * 1024 * 1024;

        private const int MaxVersionPart = 65535;
        private const int MaxSplashSeconds = 3600;

        public static void Save(PackProject project, string path)
        {
            if (project == null)
                throw new ArgumentNullException("project");
            if (string.IsNullOrEmpty(path))
                throw new IOException("no project path was given");

            string full;

            try
            {
                full = Path.GetFullPath(path);
            }
            catch (Exception ex)
            {
                throw new IOException("cannot resolve the project path '" + path + "': " + ex.Message, ex);
            }

            string directory = Path.GetDirectoryName(full);

            if (string.IsNullOrEmpty(directory))
                directory = Directory.GetCurrentDirectory();

            if (!Directory.Exists(directory))
                throw new IOException("project directory does not exist: " + directory);

            /* Save to a unique temporary and rename, so a crash in the middle of
             * a save can never leave a truncated project file. */
            string temporary = Path.Combine(directory,
                                            "." + Path.GetFileName(full) + "." +
                                            Guid.NewGuid().ToString("N") + ".tmp");

            try
            {
                var settings = new XmlWriterSettings
                {
                    Indent = true,
                    IndentChars = "  ",
                    Encoding = new UTF8Encoding(false),
                    NewLineChars = "\r\n",
                    CloseOutput = false
                };

                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                                                   FileShare.None))
                {
                    using (var w = XmlWriter.Create(stream, settings))
                    {
                w.WriteStartDocument();
                w.WriteStartElement("OpenAppPackerProject");
                w.WriteAttributeString("version", SupportedSchemaVersion.ToString(CultureInfo.InvariantCulture));

                w.WriteStartElement("Application");
                w.WriteElementString("InputExe", project.InputExePath ?? string.Empty);
                w.WriteElementString("OutputExe", project.OutputExePath ?? string.Empty);
                w.WriteElementString("OverrideCommandLine", Bool(project.OverrideCommandLine));
                w.WriteElementString("CommandLine", project.CommandLine ?? string.Empty);
                w.WriteEndElement();

                var o = project.Options;
                w.WriteStartElement("Options");
                w.WriteElementString("ShareVirtualEnvironmentWithChildProcesses", Bool(o.ShareVirtualEnvironmentWithChildProcesses));
                w.WriteElementString("EnableDebugLog", Bool(o.EnableDebugLog));
                w.WriteElementString("HideVirtualFilesFromFileDialog", Bool(o.HideVirtualFilesFromFileDialog));
                w.WriteElementString("AllChangesAreVirtual", Bool(o.AllChangesAreVirtual));
                w.WriteElementString("CompressFiles", Bool(o.CompressFiles));
                w.WriteElementString("CacheUncompressedFiles", Bool(o.CacheUncompressedFiles));
                w.WriteElementString("CacheDirectory", o.CacheDirectory ?? string.Empty);
                w.WriteElementString("RunAsVirtualExe", Bool(o.RunAsVirtualExe));
                w.WriteElementString("AllowPackedInput", Bool(o.AllowPackedInput));
                w.WriteElementString("RegistryEnabled", Bool(o.RegistryEnabled));
                w.WriteEndElement();

                var v = project.Version;
                w.WriteStartElement("VersionInformation");
                w.WriteElementString("Override", Bool(v.Override));
                w.WriteElementString("FileVersion", v.FileVersion ?? string.Empty);
                w.WriteElementString("FileDescription", v.FileDescription ?? string.Empty);
                w.WriteElementString("LegalCopyright", v.LegalCopyright ?? string.Empty);
                w.WriteElementString("LegalTrademarks", v.LegalTrademarks ?? string.Empty);
                w.WriteElementString("OriginalFilename", v.OriginalFilename ?? string.Empty);
                w.WriteElementString("ProductName", v.ProductName ?? string.Empty);
                w.WriteElementString("ProductVersion", v.ProductVersion ?? string.Empty);
                w.WriteElementString("CompanyName", v.CompanyName ?? string.Empty);
                w.WriteElementString("InternalName", v.InternalName ?? string.Empty);
                w.WriteEndElement();

                w.WriteStartElement("Icon");
                w.WriteElementString("UseOriginalIcon", Bool(project.Icon.UseOriginalIcon));
                w.WriteElementString("IconPath", project.Icon.IconPath ?? string.Empty);
                w.WriteEndElement();

                var s = project.Splash;
                w.WriteStartElement("SplashScreen");
                w.WriteElementString("Enabled", Bool(s.Enabled));
                w.WriteElementString("ImagePath", s.ImagePath ?? string.Empty);
                w.WriteElementString("DisplayTime", Bool(s.DisplayTime));
                w.WriteElementString("Seconds", s.Seconds.ToString(CultureInfo.InvariantCulture));
                w.WriteElementString("HideWhenWindowShown", Bool(s.HideWhenWindowShown));
                w.WriteEndElement();

                w.WriteStartElement("FileSystem");
                WriteFileNode(w, project.PackageRoot, isRoot: true);
                w.WriteEndElement();

                w.WriteStartElement("Registry");
                foreach (var key in project.RegistryRoots)
                {
                    WriteKeyNode(w, key, isRoot: true);
                }
                w.WriteEndElement();

                w.WriteEndElement();
                w.WriteEndDocument();
                    }

                    stream.Flush(true);
                }

                if (File.Exists(full))
                    File.Replace(temporary, full, null);
                else
                    File.Move(temporary, full);
            }
            catch (Exception ex)
            {
                TryDelete(temporary);
                throw new IOException("cannot save project '" + full + "': " + ex.Message, ex);
            }
            finally
            {
                TryDelete(temporary);
            }
        }

        private static void WriteFileNode(XmlWriter w, VirtualFileNode node, bool isRoot)
        {
            if (isRoot)
            {
                w.WriteStartElement("Package");
            }
            else
            {
                w.WriteStartElement("Node");
                w.WriteAttributeString("name", node.Name ?? string.Empty);
                if (node.DisplayName != null) w.WriteAttributeString("display", node.DisplayName);
                w.WriteAttributeString("virtual", node.VirtualPath ?? string.Empty);
                w.WriteAttributeString("directory", Bool(node.IsDirectory));
                w.WriteAttributeString("type", node.Type.ToString());
                if (!string.IsNullOrEmpty(node.SourcePath)) w.WriteAttributeString("source", node.SourcePath);
                if (node.VirtuallyDeleted) w.WriteAttributeString("deleted", Bool(true));
                if (node.IsPredefined) w.WriteAttributeString("predefined", Bool(true));
                if (!node.Expanded) w.WriteAttributeString("collapsed", Bool(true));
            }

            foreach (var child in node.Children)
            {
                WriteFileNode(w, child, isRoot: false);
            }

            w.WriteEndElement();
        }

        private static void WriteKeyNode(XmlWriter w, VirtualKeyNode key, bool isRoot)
        {
            w.WriteStartElement("Key");
            w.WriteAttributeString("name", key.Name ?? string.Empty);
            w.WriteAttributeString("type", key.Type.ToString());
            if (key.VirtuallyDeleted) w.WriteAttributeString("deleted", Bool(true));
            if (key.IsPredefined) w.WriteAttributeString("predefined", Bool(true));
            if (!key.Expanded) w.WriteAttributeString("collapsed", Bool(true));

            foreach (var value in key.Values)
            {
                w.WriteStartElement("Value");
                w.WriteAttributeString("name", value.Name ?? string.Empty);
                w.WriteAttributeString("kind", value.Kind.ToString());
                w.WriteAttributeString("type", value.Type.ToString());
                if (value.VirtuallyDeleted) w.WriteAttributeString("deleted", Bool(true));
                if (RegValueTypes.IsDWord(value.Kind))
                    w.WriteAttributeString("data", value.DwordData.ToString(CultureInfo.InvariantCulture));
                else if (value.Kind == RegValueKind.QWord)
                    w.WriteAttributeString("data", value.QwordData.ToString(CultureInfo.InvariantCulture));
                else if (RegValueTypes.IsBinary(value.Kind))
                    w.WriteAttributeString("data", ToHex(value.BinaryData));
                else
                    w.WriteAttributeString("data", value.StringData ?? string.Empty);
                w.WriteEndElement();
            }

            foreach (var child in key.Children)
            {
                WriteKeyNode(w, child, isRoot: false);
            }

            w.WriteEndElement();
        }

        public static void Load(PackProject project, string path)
        {
            Load(project, path, null);
        }

        /// <summary>
        /// Reads <paramref name="path"/> and adopts it into <paramref name="project"/>.
        /// The file is parsed into a fresh model first, so a malformed project
        /// leaves the open project untouched.
        /// </summary>
        public static void Load(PackProject project, string path, Action<string> warn)
        {
            if (project == null)
                throw new ArgumentNullException("project");

            PackProject fresh = Read(path, warn);

            project.AdoptFrom(fresh);
            project.FilePath = fresh.FilePath;
            project.MarkSaved();
            project.RaiseLoaded();
        }

        /// <summary>Parses a project file; every failure names the file.</summary>
        public static PackProject Read(string path, Action<string> warn)
        {
            if (string.IsNullOrEmpty(path))
                throw new ProjectFormatException("No project file was given.");

            string full;

            try
            {
                full = Path.GetFullPath(path);
            }
            catch (Exception ex)
            {
                throw new ProjectFormatException("Project path '" + path + "' is not valid: " + ex.Message);
            }

            if (!File.Exists(full))
                throw new ProjectFormatException("Project file not found: " + full);

            long length;

            try
            {
                length = new FileInfo(full).Length;
            }
            catch (Exception ex)
            {
                throw new ProjectFormatException("Cannot read project '" + full + "': " + ex.Message);
            }

            if (length > MaxProjectBytes)
            {
                throw new ProjectFormatException("Project '" + full + "' is " + length +
                                                 " bytes; the maximum project size is " + MaxProjectBytes +
                                                 " bytes.");
            }

            XmlDocument document = LoadDocument(full);
            XmlElement root = document.DocumentElement;

            if (root == null || root.Name != "OpenAppPackerProject")
            {
                throw new ProjectFormatException("'" + full + "' is not an OpenAppPacker project (the root " +
                                                 "element is <" + (root == null ? "(none)" : root.Name) +
                                                 ">, expected <OpenAppPackerProject>).");
            }

            CheckSchemaVersion(root, full);

            var project = new PackProject();
            project.BeginBatch();

            try
            {
                ReadInto(project, root, full, warn);
            }
            finally
            {
                project.EndBatch(false);
            }

            project.FilePath = full;
            project.MarkSaved();
            return project;
        }

        /// <summary>
        /// Parses with DTD processing prohibited and no resolver: an external
        /// entity (XXE) can never read a local file, and entity expansion is
        /// rejected rather than performed.
        /// </summary>
        private static XmlDocument LoadDocument(string path)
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
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (XmlReader reader = XmlReader.Create(stream, settings))
                {
                    document.Load(reader);
                }
            }
            catch (XmlException ex)
            {
                throw new ProjectFormatException("Cannot read project '" + path + "': " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw new ProjectFormatException("Cannot read project '" + path + "': access denied (" +
                                                 ex.Message + ").");
            }
            catch (IOException ex)
            {
                throw new ProjectFormatException("Cannot read project '" + path + "': " + ex.Message);
            }

            return document;
        }

        private static void CheckSchemaVersion(XmlElement root, string path)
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
                throw new ProjectFormatException("Project '" + path + "' has an invalid version attribute '" +
                                                 Clip(attribute) + "'; expected a whole number such as 1.");
            }

            if (version > SupportedSchemaVersion)
            {
                throw new ProjectFormatException("Project '" + path + "' uses schema version " + version +
                                                 "; this build reads version " + SupportedSchemaVersion +
                                                 ". A newer OpenAppPacker is required to open it.");
            }
        }

        private static void ReadInto(PackProject project, XmlElement root, string path, Action<string> warn)
        {
            project.InputExePath = Text(root, "Application/InputExe");
            project.OutputExePath = Text(root, "Application/OutputExe");
            project.OverrideCommandLine = Flag(root, "Application/OverrideCommandLine", false, path);
            project.CommandLine = Text(root, "Application/CommandLine");

            if (string.IsNullOrEmpty(project.InputExePath) && warn != null)
                warn("Project '" + path + "' names no payload executable; the build will ask for one.");

            var o = project.Options;
            // This option defaults to true; a project file that predates the
            // element must keep that default instead of reading as false. The
            // model's field initializer and ResetToDefaults agree.
            o.ShareVirtualEnvironmentWithChildProcesses =
                Flag(root, "Options/ShareVirtualEnvironmentWithChildProcesses", true, path);
            o.EnableDebugLog = Flag(root, "Options/EnableDebugLog", false, path);
            o.HideVirtualFilesFromFileDialog = Flag(root, "Options/HideVirtualFilesFromFileDialog", false, path);
            o.AllChangesAreVirtual = Flag(root, "Options/AllChangesAreVirtual", false, path);
            o.CompressFiles = Flag(root, "Options/CompressFiles", false, path);
            o.CacheUncompressedFiles = Flag(root, "Options/CacheUncompressedFiles", false, path);
            // Empty (or absent: a project written before this element existed) means
            // the stub's default directory. It is kept even while the cache is off.
            o.CacheDirectory = Text(root, "Options/CacheDirectory");
            o.RunAsVirtualExe = Flag(root, "Options/RunAsVirtualExe", false, path);
            // Off unless written; a project that predates the element keeps the
            // default (refuse a packed input) rather than silently opting in.
            o.AllowPackedInput = Flag(root, "Options/AllowPackedInput", false, path);
            // Projects written before the flag existed had an always-on registry page.
            o.RegistryEnabled = Flag(root, "Options/RegistryEnabled", true, path);

            var v = project.Version;
            v.Override = Flag(root, "VersionInformation/Override", false, path);
            v.FileVersion = NormalizeFileVersion(Text(root, "VersionInformation/FileVersion"), path);
            v.FileDescription = Text(root, "VersionInformation/FileDescription");
            v.LegalCopyright = Text(root, "VersionInformation/LegalCopyright");
            v.LegalTrademarks = Text(root, "VersionInformation/LegalTrademarks");
            v.OriginalFilename = Text(root, "VersionInformation/OriginalFilename");
            v.ProductName = Text(root, "VersionInformation/ProductName");
            v.ProductVersion = Text(root, "VersionInformation/ProductVersion");
            // Projects written before these two elements existed load with an
            // empty string in both fields.
            v.CompanyName = Text(root, "VersionInformation/CompanyName");
            v.InternalName = Text(root, "VersionInformation/InternalName");

            project.Icon.UseOriginalIcon = Flag(root, "Icon/UseOriginalIcon", true, path);
            project.Icon.IconPath = Text(root, "Icon/IconPath");

            var sp = project.Splash;
            sp.Enabled = Flag(root, "SplashScreen/Enabled", false, path);
            sp.ImagePath = Text(root, "SplashScreen/ImagePath");
            sp.DisplayTime = Flag(root, "SplashScreen/DisplayTime", false, path);
            sp.Seconds = ReadClampedInt(root, "SplashScreen/Seconds", 2, 0, MaxSplashSeconds, path, warn);
            sp.HideWhenWindowShown = Flag(root, "SplashScreen/HideWhenWindowShown", false, path);

            // File system: start from a fresh scaffold and graft the saved project on it.
            project.BuildFileScaffold();
            var fileSystem = root.SelectSingleNode("FileSystem/Package");

            if (fileSystem != null)
            {
                foreach (XmlNode child in fileSystem.ChildNodes)
                {
                    var el = child as XmlElement;

                    if (el != null && el.Name == "Node")
                        ReadFileNode(project.PackageRoot, el, path);
                }
            }

            project.BuildRegistryScaffold();
            var registry = root.SelectSingleNode("Registry");

            if (registry != null)
            {
                project.RegistryRoots.Clear();

                foreach (XmlNode child in registry.ChildNodes)
                {
                    var el = child as XmlElement;

                    if (el != null && el.Name == "Key")
                        project.RegistryRoots.Add(ReadKeyNode(null, el, path));
                }
            }
        }

        private static void ReadFileNode(VirtualFileNode parent, XmlElement el, string path)
        {
            string name = Attr(el, "name") ?? string.Empty;
            string where = "file-tree node '" +
                           Clip(string.IsNullOrEmpty(name) ? Attr(el, "virtual") : name) + "'";

            var node = new VirtualFileNode
            {
                Name = name,
                DisplayName = Attr(el, "display"),
                VirtualPath = Attr(el, "virtual") ?? string.Empty,
                IsDirectory = AttrBool(el, "directory", where, path),
                Type = AttrEnum(el, "type", EntryType.External, where, path),
                SourcePath = Attr(el, "source"),
                VirtuallyDeleted = AttrBool(el, "deleted", where, path),
                IsPredefined = AttrBool(el, "predefined", where, path),
                Expanded = !AttrBool(el, "collapsed", where, path)
            };

            /* A node that will become a container entry is validated now, while
             * the error can still name the project file; the builder would
             * otherwise only have the expanded path to report. */
            if (node.VirtuallyDeleted ||
                (!node.IsDirectory && node.Type == EntryType.Embedded))
            {
                string expanded;
                string problem;

                if (!VirtualPathRoots.TryExpand(node.VirtualPath, out expanded, out problem))
                {
                    throw new ProjectFormatException("Project '" + path + "' has " + where +
                                                     " with virtual path '" + Clip(node.VirtualPath) + "' that " +
                                                     problem + ".");
                }
            }

            // Merge onto an existing predefined node of the same name when present.
            var existing = parent.FindChild(node.Name);
            VirtualFileNode target;

            if (existing != null && existing.IsPredefined && node.IsPredefined)
            {
                target = existing;
                target.Expanded = node.Expanded;
                target.VirtuallyDeleted = node.VirtuallyDeleted;
            }
            else
            {
                parent.Add(node);
                target = node;
            }

            foreach (XmlNode child in el.ChildNodes)
            {
                var sub = child as XmlElement;

                if (sub != null && sub.Name == "Node")
                    ReadFileNode(target, sub, path);
            }
        }

        private static VirtualKeyNode ReadKeyNode(VirtualKeyNode parent, XmlElement el, string path)
        {
            string name = Attr(el, "name") ?? string.Empty;

            if (name.Length == 0)
            {
                throw new ProjectFormatException("Project '" + path +
                                                 "' has a <Key> element without a name attribute.");
            }

            string where = "registry key '" + Clip(name) + "'";

            var key = new VirtualKeyNode
            {
                Name = name,
                Type = AttrEnum(el, "type", EntryType.External, where, path),
                VirtuallyDeleted = AttrBool(el, "deleted", where, path),
                IsPredefined = AttrBool(el, "predefined", where, path),
                Expanded = !AttrBool(el, "collapsed", where, path),
                Parent = parent
            };

            foreach (XmlNode child in el.ChildNodes)
            {
                var sub = child as XmlElement;

                if (sub == null)
                    continue;

                if (sub.Name == "Value")
                {
                    string valueName = Attr(sub, "name") ?? string.Empty;
                    string valueWhere = "registry value '" + Clip(name) + "' [" +
                                        Clip(valueName.Length == 0 ? "(default)" : valueName) + "]";

                    var value = new VirtualValueNode
                    {
                        Name = valueName,
                        Kind = AttrEnum(sub, "kind", RegValueKind.String, valueWhere, path),
                        Type = AttrEnum(sub, "type", EntryType.Embedded, valueWhere, path),
                        VirtuallyDeleted = AttrBool(sub, "deleted", valueWhere, path),
                        Parent = key
                    };

                    string data = Attr(sub, "data") ?? string.Empty;

                    if (RegValueTypes.IsDWord(value.Kind))
                    {
                        uint dw;

                        // Decimal is what Save writes; bare hex is accepted for hand-edited
                        // projects. AllowHexSpecifier cannot be combined with Integer (the
                        // sign bit is illegal), so the two parses stay separate.
                        if (!uint.TryParse(data, NumberStyles.Integer, CultureInfo.InvariantCulture, out dw) &&
                            !uint.TryParse(data, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out dw))
                        {
                            throw BadValue(path, valueWhere, "data attribute", data,
                                           "a 32-bit number (decimal or hex)");
                        }

                        value.DwordData = dw;
                    }
                    else if (value.Kind == RegValueKind.QWord)
                    {
                        ulong qw;

                        if (!ulong.TryParse(data, NumberStyles.Integer, CultureInfo.InvariantCulture, out qw) &&
                            !ulong.TryParse(data, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out qw))
                        {
                            throw BadValue(path, valueWhere, "data attribute", data,
                                           "a 64-bit number (decimal or hex)");
                        }

                        value.QwordData = qw;
                    }
                    else if (RegValueTypes.IsBinary(value.Kind))
                    {
                        value.BinaryData = ParseHexData(data, path, valueWhere);
                    }
                    else
                    {
                        value.StringData = data;
                    }

                    key.Values.Add(value);
                }
                else if (sub.Name == "Key")
                {
                    key.Children.Add(ReadKeyNode(key, sub, path));
                }
            }

            return key;
        }

        // ---- xml helpers ------------------------------------------------------

        private static string Bool(bool value)
        {
            return value ? "true" : "false";
        }

        private static string Text(XmlNode root, string path)
        {
            var n = root.SelectSingleNode(path);
            return n == null ? string.Empty : n.InnerText;
        }

        private static bool Flag(XmlNode root, string path, bool fallback, string file)
        {
            var n = root.SelectSingleNode(path);

            if (n == null)
                return fallback;

            string text = n.InnerText.Trim();

            if (string.Equals(text, "true", StringComparison.OrdinalIgnoreCase) || text == "1")
                return true;
            if (string.Equals(text, "false", StringComparison.OrdinalIgnoreCase) || text == "0")
                return false;

            throw BadValue(file, "element <" + path + ">", "value", text, "true or false");
        }

        private static int ReadClampedInt(XmlNode root, string path, int fallback, int minimum,
                                          int maximum, string file, Action<string> warn)
        {
            var n = root.SelectSingleNode(path);

            if (n == null)
                return fallback;

            int value;

            if (!int.TryParse(n.InnerText.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture,
                              out value))
            {
                throw BadValue(file, "element <" + path + ">", "value", n.InnerText,
                               "a whole number between " + minimum + " and " + maximum);
            }

            if (value < minimum || value > maximum)
            {
                int clamped = Math.Max(minimum, Math.Min(maximum, value));

                if (warn != null)
                {
                    warn("Project '" + file + "' has <" + path + "> = " + value + ", outside " +
                         minimum + ".." + maximum + "; using " + clamped + ".");
                }

                return clamped;
            }

            return value;
        }

        /// <summary>
        /// The version resource stores four 16-bit words. Anything else is
        /// meaningless, so a hand-edited string that is not 1..4 numeric parts
        /// is rejected rather than silently coerced to zero.
        /// </summary>
        private static string NormalizeFileVersion(string text, string path)
        {
            if (string.IsNullOrEmpty(text))
                return "0.0.0.0";

            string[] parts = text.Split('.');

            if (parts.Length > 4)
            {
                throw BadValue(path, "element <VersionInformation/FileVersion>", "value", text,
                               "up to four dot-separated numbers");
            }

            for (int i = 0; i < parts.Length; i++)
            {
                int part;

                if (!int.TryParse(parts[i].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture,
                                  out part) || part < 0 || part > MaxVersionPart)
                {
                    throw BadValue(path, "element <VersionInformation/FileVersion>", "value", text,
                                   "four numbers between 0 and " + MaxVersionPart);
                }
            }

            return text;
        }

        private static string Attr(XmlElement el, string name)
        {
            var a = el.GetAttributeNode(name);
            return a == null ? null : a.Value;
        }

        private static bool AttrBool(XmlElement el, string name, string where, string file)
        {
            var a = el.GetAttributeNode(name);

            if (a == null)
                return false;

            string text = (a.Value ?? string.Empty).Trim();

            if (string.Equals(text, "true", StringComparison.OrdinalIgnoreCase) || text == "1")
                return true;
            if (string.Equals(text, "false", StringComparison.OrdinalIgnoreCase) || text == "0")
                return false;

            throw BadValue(file, where, name + " attribute", text, "true or false");
        }

        private static T AttrEnum<T>(XmlElement el, string name, T fallback, string where, string file)
            where T : struct
        {
            var a = el.GetAttributeNode(name);

            if (a == null)
                return fallback;

            T parsed;

            if (!Enum.TryParse(a.Value, true, out parsed) || !Enum.IsDefined(typeof(T), parsed))
            {
                throw BadValue(file, where, name + " attribute", a.Value,
                               "one of " + string.Join(", ", Enum.GetNames(typeof(T))));
            }

            return parsed;
        }

        private static ProjectFormatException BadValue(string file, string where, string what,
                                                       string value, string expected)
        {
            return new ProjectFormatException("Project '" + file + "' has " + where + " with " + what + " '" +
                                              Clip(value) + "'; expected " + expected + ".");
        }

        /// <summary>Keeps a hostile value from flooding a dialog.</summary>
        private static string Clip(string value)
        {
            if (value == null)
                return "(none)";
            if (value.Length <= 80)
                return value;

            return value.Substring(0, 77) + "...";
        }

        private static void TryDelete(string path)
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch (Exception)
            {
                // The original failure is the one worth reporting.
            }
        }

        public static string ToHex(byte[] data)
        {
            if (data == null) return string.Empty;

            var sb = new StringBuilder(data.Length * 2);

            foreach (byte b in data)
                sb.Append(b.ToString("x2"));

            return sb.ToString();
        }

        /// <summary>Strict hex reader for the Binary kind: bad input is an error, not a truncation.</summary>
        private static byte[] ParseHexData(string text, string file, string where)
        {
            if (string.IsNullOrEmpty(text))
                return new byte[0];

            var digits = new StringBuilder(text.Length);

            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];

                if (c == ' ' || c == '\t' || c == '-')
                    continue;

                if (!Uri.IsHexDigit(c))
                {
                    throw BadValue(file, where, "data attribute", text,
                                   "an even number of hex digits");
                }

                digits.Append(c);
            }

            if (digits.Length == 0 || (digits.Length & 1) != 0)
            {
                throw BadValue(file, where, "data attribute", text,
                               "an even number of hex digits");
            }

            var bytes = new byte[digits.Length / 2];

            for (int i = 0; i < bytes.Length; i++)
                bytes[i] = Convert.ToByte(digits.ToString(i * 2, 2), 16);

            return bytes;
        }
    }
}
