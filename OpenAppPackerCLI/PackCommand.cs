using System;

namespace OpenAppPacker.Cli
{
    /// <summary>The "pack" verb: parse, optionally load a project, then run the packer.</summary>
    internal static class PackCommand
    {
        public static int Run(string[] args, int start)
        {
            PackInvocation invocation = ArgParser.Parse(args, start);

            if (invocation.ShowHelp)
            {
                Help.Print(Console.Out);
                return ExitCodes.Success;
            }

            if (invocation.ProjectPath != null)
            {
                ProjectReader.Apply(invocation, invocation.ProjectPath, Warn);
            }

            PackRunner.Run(invocation);
            return ExitCodes.Success;
        }

        private static void Warn(string message)
        {
            Console.Error.WriteLine("warning: " + message);
        }
    }
}
