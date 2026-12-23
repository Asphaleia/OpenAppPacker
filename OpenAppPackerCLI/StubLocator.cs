using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace OpenAppPacker.Cli
{
    /// <summary>Finds cagent.exe: --stub first, then the build trees beside the CLI.</summary>
    internal static class StubLocator
    {
        public static string Resolve(string explicitPath, string payloadPath)
        {
            if (!string.IsNullOrEmpty(explicitPath))
            {
                string full;

                try
                {
                    full = Path.GetFullPath(explicitPath);
                }
                catch (Exception ex)
                {
                    throw new CliException(ExitCodes.Usage,
                                           "stub path '" + explicitPath + "' is not valid: " + ex.Message);
                }

                if (!File.Exists(full))
                {
                    throw new CliException(ExitCodes.Usage, "stub not found: " + full);
                }

                return full;
            }

            bool x86 = PeProbe.Is32Bit(payloadPath);
            var candidates = new List<string>();

            string configured = Environment.GetEnvironmentVariable("CAOP_CAGENT_DIR");

            if (!string.IsNullOrEmpty(configured))
            {
                candidates.Add(Path.Combine(configured, "cagent.exe"));
            }

            string baseDirectory = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');

            // A release ships both stubs side by side: stub\cagent.exe (x64) and
            // stub\x86\cagent.exe. Look for the one that matches the payload first,
            // then the single-stub layouts.
            if (x86)
            {
                candidates.Add(Path.Combine(baseDirectory, "stub", "x86", "cagent.exe"));
                candidates.Add(Path.Combine(baseDirectory, "stub32", "cagent.exe"));
            }
            else
            {
                candidates.Add(Path.Combine(baseDirectory, "stub", "x64", "cagent.exe"));
            }

            candidates.Add(Path.Combine(baseDirectory, "cagent.exe"));
            candidates.Add(Path.Combine(baseDirectory, "stub", "cagent.exe"));
            candidates.Add(Path.Combine(baseDirectory, "Stub", "cagent.exe"));

            string directory = baseDirectory;

            for (int depth = 0; depth < 8 && !string.IsNullOrEmpty(directory); depth++)
            {
                AddBuildTree(candidates, Path.Combine(directory, "Stub"), x86);
                directory = Path.GetDirectoryName(directory);
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string candidate in candidates)
            {
                if (seen.Add(candidate) && File.Exists(candidate))
                {
                    return Path.GetFullPath(candidate);
                }
            }

            // A missing Stub build must be a loud failure. Only the product's own
            // stub trees are searched; there is no fallback to the former combined
            // tree, whose cagent.exe predates every change the Stub tree carries.
            var unique = new List<string>(seen);
            throw new CliException(ExitCodes.Usage,
                                   "cannot find a cagent.exe stub. Pass --stub <path>, or build one: " +
                                   BuildCommand(x86) + ". Looked in: " +
                                   string.Join("; ", unique.ToArray()));
        }

        /// <summary>The exact command that produces the stub this search expects.</summary>
        private static string BuildCommand(bool x86)
        {
            string tree = x86 ? "build32" : "build";
            string arch = x86 ? "Win32" : "x64";

            return "cmake -S Stub -B Stub\\" + tree + " -G \"Visual Studio 17 2022\" -A " + arch +
                   " && cmake --build Stub\\" + tree + " --config Release (or Stub\\build.ps1 -Arch " +
                   arch + ")";
        }

        private static void AddBuildTree(List<string> candidates, string root, bool x86)
        {
            if (x86)
            {
                candidates.Add(Path.Combine(root, "build32", "bin", "Release", "cagent.exe"));
                candidates.Add(Path.Combine(root, "build32", "bin", "Debug", "cagent.exe"));
            }

            candidates.Add(Path.Combine(root, "build", "bin", "Release", "cagent.exe"));
            candidates.Add(Path.Combine(root, "build", "bin", "Debug", "cagent.exe"));
        }
    }

    /// <summary>
    /// Recognises the product's own stub. Every cagent.exe prints
    /// "CAgent packed stub" at startup, so the literal is in the image; an
    /// arbitrary executable passed as --stub does not carry it and would
    /// produce a packed file that never reads its container.
    /// </summary>
    internal static class StubMarker
    {
        private static readonly byte[] Marker = Encoding.ASCII.GetBytes("CAgent packed stub");

        public static bool Contains(byte[] image)
        {
            if (image == null || image.Length < Marker.Length)
            {
                return false;
            }

            for (int i = 0; i <= image.Length - Marker.Length; i++)
            {
                int j = 0;

                while (j < Marker.Length && image[i + j] == Marker[j])
                {
                    j++;
                }

                if (j == Marker.Length)
                {
                    return true;
                }
            }

            return false;
        }
    }

    /// <summary>Just enough PE parsing to tell 32-bit payloads from 64-bit ones.</summary>
    internal static class PeProbe
    {
        public static bool Is32Bit(string path)
        {
            try
            {
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var reader = new BinaryReader(stream))
                {
                    stream.Seek(0x3C, SeekOrigin.Begin);
                    int lfanew = reader.ReadInt32();

                    if (lfanew <= 0 || lfanew + 6 > stream.Length)
                    {
                        return false;
                    }

                    stream.Seek(lfanew + 4, SeekOrigin.Begin);
                    ushort machine = reader.ReadUInt16();

                    return machine != 0x8664;
                }
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}
