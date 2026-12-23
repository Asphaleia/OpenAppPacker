using System;
using System.Text;

namespace OpenAppPacker.Cli
{
    /// <summary>Process exit codes, as documented in --help.</summary>
    internal static class ExitCodes
    {
        public const int Success = 0;

        /// <summary>Bad arguments or a missing tool prerequisite.</summary>
        public const int Usage = 1;

        /// <summary>The operation itself failed (build, verification, bad container).</summary>
        public const int Failure = 2;
    }

    /// <summary>The command line is wrong; print the message and exit 1.</summary>
    internal sealed class UsageException : Exception
    {
        public UsageException(string message) : base(message)
        {
        }
    }

    /// <summary>A handled failure carrying the exit code it must produce.</summary>
    internal sealed class CliException : Exception
    {
        public CliException(int exitCode, string message) : base(message)
        {
            ExitCode = exitCode;
        }

        public int ExitCode { get; private set; }
    }

    internal static class Text
    {
        /// <summary>
        /// Strips a leading "error: " so messages raised by the library can be
        /// wrapped without doubling the prefix.
        /// </summary>
        public static string Clean(string message)
        {
            if (message == null)
            {
                return string.Empty;
            }

            string text = StripParameterName(message.Trim());

            while (text.StartsWith("error:", StringComparison.OrdinalIgnoreCase))
            {
                text = StripParameterName(text.Substring(6).TrimStart());
            }

            return text;
        }

        /// <summary>
        /// Removes the ".NET parameter trailer" an ArgumentException appends
        /// ("\r\nParameter name: path" on .NET Framework, " (Parameter 'path')"
        /// on newer runtimes). The trailer names an internal parameter and is
        /// noise in a CLI error line.
        /// </summary>
        private static string StripParameterName(string message)
        {
            if (string.IsNullOrEmpty(message))
            {
                return string.Empty;
            }

            string text = message;
            int named = text.IndexOf("Parameter name:", StringComparison.Ordinal);

            if (named >= 0)
            {
                text = text.Substring(0, named);
            }

            int parenthesised = text.IndexOf("(Parameter '", StringComparison.Ordinal);

            if (parenthesised >= 0)
            {
                int close = text.IndexOf(')', parenthesised);

                if (close > parenthesised && text.Substring(close + 1).Trim().Length == 0)
                {
                    text = text.Substring(0, parenthesised);
                }
            }

            return text.Trim();
        }

        /// <summary>Flattens an exception chain into one line without a stack trace.</summary>
        public static string Flatten(Exception exception)
        {
            var builder = new StringBuilder();
            var names = new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);

            for (Exception current = exception; current != null; current = current.InnerException)
            {
                if (names.Add(current.Message))
                {
                    if (builder.Length != 0)
                    {
                        builder.Append(" -> ");
                    }

                    builder.Append(Clean(current.Message));
                }
            }

            return builder.ToString();
        }

        public static string Plural(int count, string singular, string plural)
        {
            return count + " " + (count == 1 ? singular : plural);
        }
    }
}
