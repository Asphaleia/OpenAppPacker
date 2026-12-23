using System;
using System.Globalization;
using System.IO;
using OpenAppPacker.Packing.Container;

namespace OpenAppPacker.Cli
{
    /// <summary>Dumps the container a packed executable carries.</summary>
    internal static class InfoCommand
    {
        public static int Run(string[] args, int start)
        {
            string path = null;

            for (int i = start; i < args.Length; i++)
            {
                string arg = args[i];

                if (arg == "--help" || arg == "-h" || arg == "-?")
                {
                    Help.Print(Console.Out);
                    return ExitCodes.Success;
                }

                if (arg.Length != 0 && arg[0] == '-')
                {
                    throw new UsageException("unknown option '" + arg + "' (info takes one packed executable)");
                }

                if (path != null)
                {
                    throw new UsageException("unexpected argument '" + arg + "' (info takes one packed executable)");
                }

                path = arg;
            }

            if (path == null)
            {
                throw new UsageException("info needs a packed executable");
            }

            return Dump(path);
        }

        private static int Dump(string path)
        {
            string full = Path.GetFullPath(path);
            byte[] image;

            try
            {
                image = File.ReadAllBytes(full);
            }
            catch (FileNotFoundException)
            {
                throw new CliException(ExitCodes.Usage, "packed executable not found: " + full);
            }
            catch (DirectoryNotFoundException)
            {
                throw new CliException(ExitCodes.Usage, "packed executable not found: " + full);
            }
            catch (Exception ex)
            {
                throw new CliException(ExitCodes.Usage,
                                       "cannot read '" + full + "': " + Text.Clean(ex.Message));
            }

            ContainerImage container;
            string error;

            if (!ContainerReader.TryRead(image, out container, out error))
            {
                throw new CliException(ExitCodes.Failure,
                                       "'" + full + "' does not carry a readable container: " +
                                       Text.Clean(error));
            }

            Console.WriteLine("file     : " + full + " (" + image.Length + " bytes)");
            Console.WriteLine("container: version " + container.Version + ", " +
                              (image.Length - container.PrefixSize) + " bytes at offset " +
                              container.PrefixSize + ", " +
                              Text.Plural(container.Entries.Count, "entry", "entries") + ", " +
                              Text.Plural(container.Values.Count, "registry value", "registry values") +
                              ", payload #" + container.PayloadIndex);
            Console.WriteLine("flags    : 0x" +
                              container.Flags.ToString("x8", CultureInfo.InvariantCulture) +
                              " (" + FlagText(container.Flags) + ")");

            Console.WriteLine("entries  :");
            Console.WriteLine("  #  " + "kind".PadRight(13) + "size".PadLeft(10) +
                              "stored".PadLeft(10) + "  comp  path");

            for (int i = 0; i < container.Entries.Count; i++)
            {
                ContainerEntryInfo entry = container.Entries[i];
                string compressed = entry.IsCompressed ? "yes" : "no";

                Console.WriteLine("  " + i.ToString(CultureInfo.InvariantCulture).PadLeft(2) + "  " +
                                  KindName(entry.Kind).PadRight(13) +
                                  entry.LogicalSize.ToString(CultureInfo.InvariantCulture).PadLeft(10) +
                                  entry.StoredSize.ToString(CultureInfo.InvariantCulture).PadLeft(10) +
                                  "  " + compressed.PadRight(4) + "  " + entry.Path +
                                  ExtraText(entry) +
                                  (i == container.PayloadIndex ? "  (payload)" : string.Empty));
            }

            if (container.Values.Count != 0)
            {
                Console.WriteLine("registry :");

                for (int i = 0; i < container.Values.Count; i++)
                {
                    ContainerValueInfo value = container.Values[i];

                    Console.WriteLine("  " +
                                      RegistryText.Describe(value.Key, value.Name, value.Kind, value.Data));
                }
            }

            ContainerSplashInfo splash;

            if (container.TryGetSplash(out splash))
            {
                Console.WriteLine("splash   : " + splash.Label + ", " + splash.TimeoutMs + " ms" +
                                  (splash.HideOnWindow ? ", hide-on-window" : ", no auto-hide-on-window") +
                                  " (" + splash.Image.Length + " PNG bytes)");
            }

            if (container.CommandLine != null)
            {
                Console.WriteLine("cmdline  : " + container.CommandLine +
                                  "  (tokens expand when the packed exe starts)");
            }

            if (container.CacheDirectory != null)
            {
                Console.WriteLine("cache dir: " + container.CacheDirectory + "  (inflated entries are written here)");
            }

            return ExitCodes.Success;
        }

        private static string FlagText(uint flags)
        {
            if (flags == 0)
            {
                return "none";
            }

            var text = string.Empty;

            if ((flags & (uint)ContainerFlag.VirtualizeWrites) != 0)
            {
                text = "VirtualizeWrites";
            }

            if ((flags & (uint)ContainerFlag.DebugLog) != 0)
            {
                text += (text.Length == 0 ? string.Empty : ", ") + "DebugLog";
            }

            if ((flags & (uint)ContainerFlag.HideVirtualFiles) != 0)
            {
                text += (text.Length == 0 ? string.Empty : ", ") + "HideVirtualFiles";
            }

            if ((flags & (uint)ContainerFlag.CacheUncompressed) != 0)
            {
                text += (text.Length == 0 ? string.Empty : ", ") + "CacheUncompressed";
            }

            if ((flags & (uint)ContainerFlag.RunAsVirtualExe) != 0)
            {
                text += (text.Length == 0 ? string.Empty : ", ") + "RunAsVirtualExe";
            }

            if ((flags & (uint)ContainerFlag.ShareEnvironment) != 0)
            {
                text += (text.Length == 0 ? string.Empty : ", ") + "ShareEnvironment";
            }

            uint unknown = flags & ~(uint)ContainerFormat.KnownFlags;

            if (unknown != 0)
            {
                text += (text.Length == 0 ? string.Empty : ", ") +
                        "unknown 0x" + unknown.ToString("x8", CultureInfo.InvariantCulture);
            }

            return text.Length == 0 ? "none" : text;
        }

        private static string KindName(ContainerEntryKind kind)
        {
            switch (kind)
            {
                case ContainerEntryKind.Exe: return "exe";
                case ContainerEntryKind.Dll: return "dll";
                case ContainerEntryKind.Data: return "data";
                case ContainerEntryKind.Splash: return "splash";
                case ContainerEntryKind.DeleteFile: return "delete-file";
                case ContainerEntryKind.DeleteKey: return "delete-key";
                case ContainerEntryKind.DeleteValue: return "delete-value";
                case ContainerEntryKind.CommandLine: return "command-line";
                case ContainerEntryKind.CacheDir: return "cache-dir";
                default: return "kind-" + ((uint)kind).ToString(CultureInfo.InvariantCulture);
            }
        }

        private static string ExtraText(ContainerEntryInfo entry)
        {
            if (entry.Kind == ContainerEntryKind.DeleteFile && entry.Extra != null)
            {
                return " -> " + entry.Extra;
            }

            if (entry.Kind == ContainerEntryKind.DeleteValue && entry.Extra != null)
            {
                return " [" + entry.Extra + "]";
            }

            if (entry.Kind == ContainerEntryKind.Splash)
            {
                return " (splash block)";
            }

            if (entry.Kind == ContainerEntryKind.CacheDir)
            {
                return " (inflated-entry cache)";
            }

            return string.Empty;
        }
    }
}
