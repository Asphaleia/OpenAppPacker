using System;
using System.IO;
using System.Reflection;

namespace OpenAppPacker.Cli
{
    /// <summary>The text behind --help. Every accepted option is listed here.</summary>
    internal static class Help
    {
        public static string VersionText()
        {
            Assembly assembly = typeof(Help).Assembly;
            Version version = assembly.GetName().Version;
            return "OpenAppPackerCLI " + version;
        }

        public static void PrintBanner(TextWriter writer)
        {
            writer.WriteLine(VersionText());
            writer.WriteLine("Command line front end for the OpenAppPacker packer.");
            writer.WriteLine();
        }

        public static void PrintUsage(TextWriter writer)
        {
            writer.WriteLine("usage:");
            writer.WriteLine("  OpenAppPackerCLI pack <project.oaproj> [-o <out.exe>] [--stub <cagent.exe>]");
            writer.WriteLine("                                         [--compress] [--verbose]");
            writer.WriteLine("  OpenAppPackerCLI pack --input <exe> --output <exe> [options]");
            writer.WriteLine("  OpenAppPackerCLI info <packed.exe>");
            writer.WriteLine("  OpenAppPackerCLI --help | -h");
        }

        public static void Print(TextWriter writer)
        {
            PrintBanner(writer);
            PrintUsage(writer);

            writer.WriteLine();
            writer.WriteLine("commands:");
            writer.WriteLine("  pack                      build a packed executable from a project file or");
            writer.WriteLine("                            from direct options");
            writer.WriteLine("  info                      list the container a packed executable carries:");
            writer.WriteLine("                            version, header flags, entries, registry values");
            writer.WriteLine("                            and splash timing");
            writer.WriteLine("  --help, -h                show this help and exit");
            writer.WriteLine("  --version                 show the tool version and exit");

            writer.WriteLine();
            writer.WriteLine("project form:");
            writer.WriteLine("  pack <project.oaproj> reads the XML project the GUI saves. Relative paths");
            writer.WriteLine("  inside the project are resolved against the project file's directory.");
            writer.WriteLine("  --project <path>          the same project file, named by option");
            writer.WriteLine("  -o, --output <path>       packed executable to write (default: the project's");
            writer.WriteLine("                            OutputExe, else <input>.packed.exe beside the input)");
            writer.WriteLine("  --stub <path>             cagent.exe stub to extend");
            writer.WriteLine("  --compress                compress embedded DLL and data entries");
            writer.WriteLine("  --verbose                 print extra detail (version fields, container summary)");
            writer.WriteLine("  The project's Options/AllChangesAreVirtual, Options/EnableDebugLog,");
            writer.WriteLine("  Options/HideVirtualFilesFromFileDialog, Options/CacheUncompressedFiles,");
            writer.WriteLine("  Options/RunAsVirtualExe and");
            writer.WriteLine("  Options/ShareVirtualEnvironmentWithChildProcesses (default true)");
            writer.WriteLine("  select the container header flags. Options/CacheDirectory names");
            writer.WriteLine("  the directory the inflated-entry cache writes to and is written as its own");
            writer.WriteLine("  container entry (kind 9) when Options/CacheUncompressedFiles is on; with it");
            writer.WriteLine("  off the directory is kept but not packed. Options/AllowPackedInput");
            writer.WriteLine("  opts into packing an input detected as packed or encrypted (off by default).");

            writer.WriteLine();
            writer.WriteLine("direct form:");
            writer.WriteLine("  --input, -i <exe>         payload executable. <vpath>=<path> embeds it at an");
            writer.WriteLine("                            explicit virtual path (default C:\\<basename>)");
            writer.WriteLine("  --output, -o <exe>        packed executable to write (required)");
            writer.WriteLine("  --file <vpath>=<path>     embed a data file at a virtual path (repeatable)");
            writer.WriteLine("  --dll <path>              embed a DLL at C:\\<basename>, or");
            writer.WriteLine("      <vpath>=<path>        embed it at an explicit virtual path (repeatable)");
            writer.WriteLine("  --reg <key>[#name]=<TYPE>:<data>");
            writer.WriteLine("                            seed one registry value (repeatable). TYPE is");
            writer.WriteLine("                            REG_NONE, REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ,");
            writer.WriteLine("                            REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD, REG_BINARY,");
            writer.WriteLine("                            REG_RESOURCE_LIST, REG_FULL_RESOURCE_DESCRIPTOR or");
            writer.WriteLine("                            REG_RESOURCE_REQUIREMENTS_LIST (hex, spaces allowed).");
            writer.WriteLine("                            '#name' names the value; without it, or with a");
            writer.WriteLine("                            trailing '#', the key's default value is written.");
            writer.WriteLine("  --vdelete <path>          hide a file or directory and its subtree, or");
            writer.WriteLine("      <vpath>=<realpath>    hide the real path as well (repeatable)");
            writer.WriteLine("  --vdelete-key <hive\\key>  hide a registry key and its subtree (repeatable)");
            writer.WriteLine("  --vdelete-value <hive\\key#name>");
            writer.WriteLine("                            hide one registry value; '#' alone is the");
            writer.WriteLine("                            key's default value (repeatable)");
            writer.WriteLine("  --icon <path.ico>         replace the executable's icon");
            writer.WriteLine("  --version <field>=<value> set one version resource string (repeatable).");
            writer.WriteLine("                            Fields: FileDescription, FileVersion, ProductVersion,");
            writer.WriteLine("                            ProductName, LegalCopyright, LegalTrademarks,");
            writer.WriteLine("                            OriginalFilename, CompanyName, InternalName");
            writer.WriteLine("  --splash <image.png>      show a PNG while the payload starts");
            writer.WriteLine("  --splash-time <s>         whole seconds before the splash hides itself (0-3600;");
            writer.WriteLine("                            default 2, 0 keeps it until exit)");
            writer.WriteLine("  --splash-hide-on-window   hide the splash when the payload shows its first window");
            writer.WriteLine("  --virtualize-writes       redirect every write, delete, rename and directory");
            writer.WriteLine("                            change into the in-process store");
            writer.WriteLine("  --cmdline \"<string>\"      run the payload with this command line instead of the");
            writer.WriteLine("                            one it was started with. Expanded at launch:");
            writer.WriteLine("                            <OriginalCmdLine> <ExeDir> <ExePath> <ExeName>");
            writer.WriteLine("                            <TempDir> <SystemDir>. Unknown tokens are left");
            writer.WriteLine("                            literally; see Stub\\docs\\COMMAND_LINE.md");
            writer.WriteLine("  --debug-log               the packed exe writes a bounded, timestamped log to");
            writer.WriteLine("                            %TEMP%\\openapppacker-<pid>.log (capped at 4 MiB)");
            writer.WriteLine("  --hide-virtual-files      keep store-only names (embedded files, redirected");
            writer.WriteLine("                            writes) out of a standard file dialog's listing");
            writer.WriteLine("  --cache-uncompressed      inflate each compressed entry once per user and reuse");
            writer.WriteLine("                            it from a cache directory (default");
            writer.WriteLine("                            %LOCALAPPDATA%\\OpenAppPacker\\cache)");
            writer.WriteLine("  --cache-dir <path>        directory the packed application's inflated-entry cache");
            writer.WriteLine("                            writes to (written into the container as its own entry,");
            writer.WriteLine("                            kind 9, so it travels with the exe). Needs");
            writer.WriteLine("                            --cache-uncompressed. Must be an absolute local drive");
            writer.WriteLine("                            path (C:\\dir), with no '..', no device path, at most");
            writer.WriteLine("                            519 characters. An unusable directory at run time");
            writer.WriteLine("                            falls back to the default; it never fails the launch.");
            writer.WriteLine("  --run-as-virtual-exe      set header flag bit 4: the stub launches the payload as");
            writer.WriteLine("                            a virtual executable instead of running it inline.");
            writer.WriteLine("                            Honoured by the stub; stored in the project as");
            writer.WriteLine("                            Options/RunAsVirtualExe.");
            writer.WriteLine("  --share-virtual-environment");
            writer.WriteLine("                            set header flag bit 5: a child the payload starts is");
            writer.WriteLine("                            handed the parent's virtual files and registry values");
            writer.WriteLine("                            shared through a shared-memory arena: file writes made");
            writer.WriteLine("                            files the parent creates after the child starts are");
            writer.WriteLine("                            not visible to it. Only a child whose image is one");
            writer.WriteLine("                            of the container's own EXE entries is attached; every");
            writer.WriteLine("                            other child, and any hand-off that cannot be built,");
            writer.WriteLine("                            runs through the real CreateProcess untouched.");
            writer.WriteLine("  --allow-packed-input      pack a payload detected as packed or encrypted (UPX,");
            writer.WriteLine("                            ASPack, Themida/WinLicense, VMProtect, MPRESS, Enigma,");
            writer.WriteLine("                            or a writable+executable high-entropy section). Off by");
            writer.WriteLine("                            default: such an image is decrypted by its own stub");
            writer.WriteLine("                            at run time, so the container cannot map or relocate");
            writer.WriteLine("                            it. The build log names what was overridden.");
            writer.WriteLine("  --compress[=list]         deflate embedded entries. Bare --compress applies to");
            writer.WriteLine("                            both DLLs and data files; the =list form accepts");
            writer.WriteLine("                            dll, file, data, all or none (comma separated)");
            writer.WriteLine("  --stub <path>             cagent.exe stub to extend");
            writer.WriteLine("  --verbose                 print extra detail (version fields, container summary)");
            writer.WriteLine();
            writer.WriteLine("  --exe and --out are accepted as aliases for --input and --output.");
            writer.WriteLine("  Every header flag (--virtualize-writes, --debug-log, --hide-virtual-files,");
            writer.WriteLine("  --cache-uncompressed, --run-as-virtual-exe, --share-virtual-environment) is");
            writer.WriteLine("  honoured by the stub.");
            writer.WriteLine("  --cache-dir is not a flag of its own: it names where the cache writes and is");
            writer.WriteLine("  carried in the container, so the packed exe needs no switch at run time.");

            writer.WriteLine();
            writer.WriteLine("stub selection:");
            writer.WriteLine("  --stub wins. Otherwise CAOP_CAGENT_DIR is tried, then the Stub build");
            writer.WriteLine("  tree beside the CLI (Stub\\build\\bin\\Release\\cagent.exe). A 32-bit");
            writer.WriteLine("  payload prefers build32 when one exists. When no stub is found the");
            writer.WriteLine("  error names every path searched and the command that builds it.");

            writer.WriteLine();
            writer.WriteLine("info:");
            writer.WriteLine("  info <packed.exe> prints the container version, the header flags, every");
            writer.WriteLine("  entry (kind, virtual path, logical and stored size, compression), every");
            writer.WriteLine("  registry value and the splash timing. It reads containers the C packer");
            writer.WriteLine("  wrote as well as ones this tool wrote.");

            writer.WriteLine();
            writer.WriteLine("exit codes:");
            writer.WriteLine("  0  success");
            writer.WriteLine("  1  usage or tool error (bad arguments, missing input, unreadable project)");
            writer.WriteLine("  2  the operation failed (container build or verification, damaged container)");

            writer.WriteLine();
            writer.WriteLine("examples:");
            writer.WriteLine("  OpenAppPackerCLI pack app.oaproj -o app.packed.exe --stub cagent.exe");
            writer.WriteLine("  OpenAppPackerCLI pack --input C:\\build\\app.exe --output app.packed.exe --compress");
            writer.WriteLine("  OpenAppPackerCLI pack --input Z:\\app.exe=C:\\build\\app.exe --output app.packed.exe");
            writer.WriteLine("      --file Z:\\data\\config.txt=C:\\build\\config.txt");
            writer.WriteLine("      --reg \"HKLM\\Software\\Acme#Greeting=REG_SZ:hello\"");
            writer.WriteLine("  OpenAppPackerCLI info app.packed.exe");
        }
    }
}
