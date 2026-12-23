using System;

namespace OpenAppPacker.Cli
{
    internal static class Program
    {
        public static int Main(string[] args)
        {
            try
            {
                if (args.Length == 0)
                {
                    Help.PrintBanner(Console.Error);
                    Help.PrintUsage(Console.Error);
                    Console.Error.WriteLine();
                    Console.Error.WriteLine("run OpenAppPackerCLI --help for the full list of commands and options.");
                    return ExitCodes.Usage;
                }

                string command = args[0];

                switch (command)
                {
                    case "--help":
                    case "-h":
                    case "-?":
                    case "/?":
                        Help.Print(Console.Out);
                        return ExitCodes.Success;

                    case "--version":
                        Console.WriteLine(Help.VersionText());
                        return ExitCodes.Success;

                    case "pack":
                        return PackCommand.Run(args, 1);

                    case "info":
                        return InfoCommand.Run(args, 1);
                }

                if (command.Length != 0 && command[0] == '-')
                {
                    Console.Error.WriteLine("error: unknown option '" + command + "'");
                    Console.Error.WriteLine("run OpenAppPackerCLI --help for the list of options.");
                    return ExitCodes.Usage;
                }

                Console.Error.WriteLine("error: unknown command '" + command + "'");
                Help.PrintUsage(Console.Error);
                Console.Error.WriteLine("run OpenAppPackerCLI --help for the full list of commands and options.");
                return ExitCodes.Usage;
            }
            catch (UsageException ex)
            {
                Console.Error.WriteLine("error: " + Text.Clean(ex.Message));
                Console.Error.WriteLine("run OpenAppPackerCLI --help for the list of options.");
                return ExitCodes.Usage;
            }
            catch (CliException ex)
            {
                Console.Error.WriteLine("error: " + Text.Clean(ex.Message));
                return ex.ExitCode;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("error: " + Text.Flatten(ex));
                return ExitCodes.Failure;
            }
        }
    }
}
