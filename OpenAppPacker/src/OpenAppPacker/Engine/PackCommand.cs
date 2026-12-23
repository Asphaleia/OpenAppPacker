using System;
using System.IO;
using OpenAppPacker.Model;

namespace OpenAppPacker.Engine
{
    /// <summary>
    /// Hidden build switch used by the acceptance harness:
    ///
    ///   OpenAppPacker.exe --pack-project &lt;file.oaproj&gt; [--output &lt;exe&gt;] [--log &lt;file&gt;]
    ///
    /// It loads the project through the same reader the GUI uses and calls
    /// <see cref="PackBuilder"/> directly, so the bytes it writes are the bytes
    /// the Build button writes. Exit code 0 means the pack succeeded.
    /// </summary>
    internal static class PackCommand
    {
        public const string Switch = "--pack-project";

        public static bool IsPackCommand(string[] args)
        {
            return args != null && args.Length > 0 &&
                   string.Equals(args[0], Switch, StringComparison.OrdinalIgnoreCase);
        }

        public static int Run(string[] args)
        {
            string projectPath = null;
            string outputPath = null;
            string logPath = null;

            for (int i = 1; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--output", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    outputPath = args[++i];
                }
                else if (string.Equals(arg, "--log", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    logPath = args[++i];
                }
                else if (projectPath == null)
                {
                    projectPath = arg;
                }
                else
                {
                    Console.Error.WriteLine("unexpected argument: " + arg);
                    return 2;
                }
            }

            if (string.IsNullOrEmpty(projectPath))
            {
                Console.Error.WriteLine("usage: OpenAppPacker.exe " + Switch +
                                        " <project.oaproj> [--output <exe>] [--log <file>]");
                return 2;
            }

            int warnings = 0;
            int errors = 0;
            var text = new System.Text.StringBuilder();

            Action<PackBuilder.LogLevel2, string> log = delegate(PackBuilder.LogLevel2 level, string message)
            {
                if (level == PackBuilder.LogLevel2.Warning) warnings++;
                else if (level == PackBuilder.LogLevel2.Error) errors++;

                string prefix = level == PackBuilder.LogLevel2.Error ? "ERROR: "
                                : level == PackBuilder.LogLevel2.Warning ? "WARN: "
                                : string.Empty;

                Console.WriteLine(prefix + message);
                text.AppendLine(prefix + message);
            };

            int exitCode;

            try
            {
                var project = new PackProject();
                ProjectFile.Load(project, projectPath, delegate(string message)
                {
                    log(PackBuilder.LogLevel2.Warning, message);
                });

                string target = outputPath ?? project.EffectiveOutputPath;

                if (string.IsNullOrEmpty(target))
                {
                    Console.Error.WriteLine("no output path: pass --output");
                    return 2;
                }

                var result = new PackBuilder(project, log).Build(target);
                exitCode = result.Succeeded ? 0 : 1;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                text.AppendLine("ERROR: " + ex.Message);
                errors++;
                exitCode = 1;
            }

            Console.WriteLine("PACK " + (exitCode == 0 ? "OK" : "FAILED") + " (" + warnings +
                              " warnings, " + errors + " errors)");

            if (!string.IsNullOrEmpty(logPath))
            {
                try
                {
                    File.WriteAllText(logPath, text.ToString());
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("cannot write the log: " + ex.Message);
                }
            }

            return exitCode;
        }
    }
}
