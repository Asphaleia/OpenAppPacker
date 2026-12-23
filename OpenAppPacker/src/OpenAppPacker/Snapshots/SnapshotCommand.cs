using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using OpenAppPacker.Model;

namespace OpenAppPacker.Snapshots
{
    /// <summary>
    /// Hidden command-line entry points, in the same spirit as --pack-project: the GUI's
    /// snapshot code, driven from a script so the round trip is provable without clicking.
    ///
    ///   OpenAppPacker.exe --snapshot &lt;out.oasnap&gt; [--scope &lt;list&gt;] [--depth &lt;n&gt;]
    ///                                      [--max-entries &lt;n&gt;] [--log &lt;file&gt;]
    ///   OpenAppPacker.exe --snapshot-diff &lt;before.oasnap&gt; &lt;after.oasnap&gt;
    ///                                      --output &lt;project.oaproj&gt; [--input &lt;exe&gt;] [--log &lt;file&gt;]
    ///
    /// Exit codes: 0 success, 1 failure, 2 usage.
    /// </summary>
    internal static class SnapshotCommand
    {
        public const string SnapshotSwitch = "--snapshot";
        public const string DiffSwitch = "--snapshot-diff";

        private const int ExitOk = 0;
        private const int ExitFailed = 1;
        private const int ExitUsage = 2;

        public static bool IsSnapshotCommand(string[] args)
        {
            if (args == null || args.Length == 0) return false;
            return IsSwitch(args[0], SnapshotSwitch) || IsSwitch(args[0], DiffSwitch);
        }

        public static int Run(string[] args)
        {
            try
            {
                if (IsSwitch(args[0], SnapshotSwitch)) return RunSnapshot(args);
                if (IsSwitch(args[0], DiffSwitch)) return RunDiff(args);
                return ExitUsage;
            }
            catch (OperationCanceledException)
            {
                Console.Error.WriteLine("cancelled");
                return ExitFailed;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("error: " + ex.Message);
                return ExitFailed;
            }
        }

        // ---- --snapshot ------------------------------------------------------

        private static int RunSnapshot(string[] args)
        {
            string output = null;
            string scopeList = null;
            string logPath = null;
            int depth = -1;
            long maxEntries = -1;

            for (int i = 1; i < args.Length; i++)
            {
                string arg = args[i];
                if (IsSwitch(arg, "--scope") && i + 1 < args.Length) scopeList = args[++i];
                else if (IsSwitch(arg, "--depth") && i + 1 < args.Length) depth = ParseInt(args[++i], "--depth");
                else if (IsSwitch(arg, "--max-entries") && i + 1 < args.Length) maxEntries = ParseLong(args[++i], "--max-entries");
                else if (IsSwitch(arg, "--log") && i + 1 < args.Length) logPath = args[++i];
                else if (arg.StartsWith("-", StringComparison.Ordinal)) return Usage("unexpected option: " + arg);
                else if (output == null) output = arg;
                else return Usage("unexpected argument: " + arg);
            }

            if (string.IsNullOrEmpty(output))
            {
                return Usage("--snapshot needs an output path: --snapshot <file.oasnap>");
            }

            var scope = SnapshotScope.Parse(scopeList);
            if (depth > 0)
            {
                scope.FileDepth = depth;
                scope.KeyDepth = depth;
            }
            if (maxEntries > 0)
            {
                scope.MaxEntries = maxEntries;
            }

            var text = new StringBuilder();
            var capture = new SnapshotCapture(scope, new ConsoleProgress(), CancellationToken.None);

            SnapshotDocument snapshot;
            try
            {
                snapshot = capture.Run();
                SnapshotFormat.Save(snapshot, output);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("error: " + ex.Message);
                text.AppendLine("error: " + ex.Message);
                WriteLog(logPath, text);
                return ExitFailed;
            }

            string file = Path.GetFullPath(output);
            var info = new FileInfo(file);

            Line(text, "snapshot=" + file);
            Line(text, "format=" + SnapshotFormat.Name + " v" + snapshot.Header.Version);
            Line(text, "scope=" + snapshot.Header.ScopeTokens);
            Line(text, "depth=files:" + scope.FileDepth + " keys:" + scope.KeyDepth);
            Line(text, "files=" + snapshot.Files.Count);
            Line(text, "directories=" + snapshot.Directories.Count);
            Line(text, "keys=" + snapshot.Keys.Count);
            Line(text, "values=" + snapshot.Values.Count);
            Line(text, "skipped=" + snapshot.TotalSkips);
            Line(text, "bytes=" + info.Length);

            var reasons = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var skip in snapshot.Skips)
            {
                int count;
                reasons.TryGetValue(skip.Reason, out count);
                reasons[skip.Reason] = count + 1;
            }
            foreach (var pair in reasons)
            {
                Line(text, "skipped-" + pair.Key + "=" + pair.Value);
            }

            Line(text, "SNAPSHOT OK");
            WriteLog(logPath, text);
            return ExitOk;
        }

        // ---- --snapshot-diff -------------------------------------------------

        private static int RunDiff(string[] args)
        {
            string beforePath = null;
            string afterPath = null;
            string outputPath = null;
            string inputExe = null;
            string logPath = null;

            for (int i = 1; i < args.Length; i++)
            {
                string arg = args[i];
                if (IsSwitch(arg, "--output") && i + 1 < args.Length) outputPath = args[++i];
                else if (IsSwitch(arg, "--input") && i + 1 < args.Length) inputExe = args[++i];
                else if (IsSwitch(arg, "--log") && i + 1 < args.Length) logPath = args[++i];
                else if (arg.StartsWith("-", StringComparison.Ordinal)) return Usage("unexpected option: " + arg);
                else if (beforePath == null) beforePath = arg;
                else if (afterPath == null) afterPath = arg;
                else return Usage("unexpected argument: " + arg);
            }

            if (string.IsNullOrEmpty(beforePath) || string.IsNullOrEmpty(afterPath) || string.IsNullOrEmpty(outputPath))
            {
                return Usage("--snapshot-diff needs <before> <after> --output <project.oaproj>");
            }

            var text = new StringBuilder();

            SnapshotDocument before;
            SnapshotDocument after;
            try
            {
                before = SnapshotFormat.Load(beforePath);
                after = SnapshotFormat.Load(afterPath);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("error: " + ex.Message);
                text.AppendLine("error: " + ex.Message);
                WriteLog(logPath, text);
                return ExitFailed;
            }

            var diff = SnapshotDiff.Compare(before, after);
            var built = SnapshotProjectBuilder.Build(diff, null, inputExe);

            try
            {
                ProjectFile.Save(built.Project, outputPath);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("error: " + ex.Message);
                text.AppendLine("error: " + ex.Message);
                WriteLog(logPath, text);
                return ExitFailed;
            }

            Line(text, "before=" + Path.GetFullPath(beforePath));
            Line(text, "after=" + Path.GetFullPath(afterPath));
            Line(text, "output=" + Path.GetFullPath(outputPath));
            Line(text, "scope-differs=" + (diff.ScopeDiffers ? "yes" : "no"));
            Line(text, "truncated=" + (diff.Truncated ? "yes" : "no"));
            Line(text, "added-files=" + diff.AddedFiles.Count);
            Line(text, "added-file-bytes=" + diff.AddedFileBytes);
            Line(text, "changed-files=" + diff.ChangedFiles.Count);
            Line(text, "removed-files=" + diff.RemovedFiles.Count);
            Line(text, "added-keys=" + diff.AddedKeys.Count);
            Line(text, "added-values=" + diff.AddedValues.Count);
            Line(text, "changed-values=" + diff.ChangedValues.Count);
            Line(text, "removed-values=" + diff.RemovedValues.Count);
            Line(text, "project-files=" + built.FilesAdded);
            Line(text, "project-directories=" + built.DirectoriesAdded);
            Line(text, "project-keys=" + built.KeysAdded);
            Line(text, "project-values=" + built.ValuesAdded);
            Line(text, "project-values-skipped=" + built.ValuesSkipped);
            Line(text, "project-files-unmapped=" + built.FilesUnmapped);
            Line(text, "project-files-missing=" + built.FilesMissing);

            foreach (var note in built.Notes)
            {
                Line(text, "note=" + note);
            }

            foreach (var problem in built.Problems)
            {
                Line(text, "problem=" + problem);
            }

            foreach (var file in BiggestFiles(diff, 10))
            {
                Line(text, "biggest=" + file.Size + " " + file.Path);
            }

            Line(text, "SNAPSHOT DIFF OK");
            WriteLog(logPath, text);
            return ExitOk;
        }

        // ---- helpers ---------------------------------------------------------

        public static List<SnapshotFileEntry> BiggestFiles(SnapshotDiffResult diff, int count)
        {
            var copy = new List<SnapshotFileEntry>(diff.AddedFiles);
            copy.Sort(delegate(SnapshotFileEntry a, SnapshotFileEntry b)
            {
                int bySize = b.Size.CompareTo(a.Size);
                return bySize != 0 ? bySize : string.Compare(a.Path, b.Path, StringComparison.OrdinalIgnoreCase);
            });
            if (copy.Count > count) copy.RemoveRange(count, copy.Count - count);
            return copy;
        }

        private static void Line(StringBuilder text, string line)
        {
            Console.WriteLine(line);
            text.AppendLine(line);
        }

        private static void WriteLog(string path, StringBuilder text)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                File.WriteAllText(path, text.ToString());
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("cannot write the log: " + ex.Message);
            }
        }

        private static int Usage(string message)
        {
            Console.Error.WriteLine("error: " + message);
            Console.Error.WriteLine("usage: OpenAppPacker.exe --snapshot <file.oasnap> [--scope <list>] [--depth <n>] [--max-entries <n>] [--log <file>]");
            Console.Error.WriteLine("       OpenAppPacker.exe --snapshot-diff <before.oasnap> <after.oasnap> --output <project.oaproj> [--input <exe>] [--log <file>]");
            return ExitUsage;
        }

        private static bool IsSwitch(string arg, string name)
        {
            return string.Equals(arg, name, StringComparison.OrdinalIgnoreCase);
        }

        private static int ParseInt(string text, string name)
        {
            int value;
            if (!int.TryParse(text, System.Globalization.NumberStyles.Integer,
                              System.Globalization.CultureInfo.InvariantCulture, out value) || value <= 0)
            {
                throw new ArgumentException(name + " needs a positive integer, got '" + text + "'");
            }
            return value;
        }

        private static long ParseLong(string text, string name)
        {
            long value;
            if (!long.TryParse(text, System.Globalization.NumberStyles.Integer,
                               System.Globalization.CultureInfo.InvariantCulture, out value) || value <= 0)
            {
                throw new ArgumentException(name + " needs a positive integer, got '" + text + "'");
            }
            return value;
        }

        /// <summary>One line per ~5,000 entries, so a scripted capture shows it is alive.</summary>
        private sealed class ConsoleProgress : IProgress<SnapshotProgress>
        {
            private long _next;

            public void Report(SnapshotProgress value)
            {
                if (value.Phase == SnapshotPhase.Starting)
                {
                    Console.WriteLine("capturing...");
                    _next = 5000;
                    return;
                }
                if (value.Phase == SnapshotPhase.Done)
                {
                    Console.WriteLine("captured " + value.Files + " file(s), " + value.Directories +
                                      " folder(s), " + value.Keys + " key(s), " + value.Values + " value(s)");
                    return;
                }

                long total = value.Files + value.Directories + value.Keys + value.Values;
                if (total < _next) return;
                _next = total + 5000;
                Console.WriteLine("  " + total + " entries... " + value.CurrentPath);
            }
        }
    }
}
