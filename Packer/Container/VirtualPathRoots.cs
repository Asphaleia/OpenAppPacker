/*
 * VirtualPathRoots.cs -- expansion of the project file's predefined roots.
 *
 * A project (or a command line) may name a virtual path through one of the
 * predefined roots: <ExeDir>, <SystemDrive>, <UserProfile>,
 * <AllUsers>, <ProgramFilesX86>, <ProgramFiles>. The expansion has to be the
 * same in both front ends or the same project would produce two different
 * containers, so it lives here rather than in either front end.
 */

using System;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>Expands the project's predefined virtual-path roots.</summary>
    public static class VirtualPathRoots
    {
        /// <summary>
        /// Expands <paramref name="raw"/> into a canonical, drive-rooted path.
        /// False means the path uses a root or shape the container cannot
        /// carry; <paramref name="problem"/> says which.
        /// </summary>
        public static bool TryExpand(string raw, out string expanded, out string problem)
        {
            expanded = null;
            problem = null;

            string rawText = raw ?? string.Empty;
            string path = rawText.Replace('/', '\\');

            if (path.StartsWith("\\\\", StringComparison.Ordinal))
            {
                problem = "is a UNC or device path; the container's entries must be drive-rooted " +
                          "paths such as C:\\dir\\file";
                return false;
            }

            if (path.StartsWith("\\", StringComparison.Ordinal))
            {
                problem = "is root-relative; the container's entries must be drive-rooted " +
                          "paths such as C:\\dir\\file";
                return false;
            }

            path = ReplaceRoot(path, "<ExeDir>", string.Empty);
            path = ReplaceRoot(path, "<SystemDrive>", "C:");
            path = ReplaceRoot(path, "<UserProfile>",
                               Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            path = ReplaceRoot(path, "<AllUsers>",
                               Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
            path = ReplaceRoot(path, "<ProgramFilesX86>",
                               Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
            path = ReplaceRoot(path, "<ProgramFiles>",
                               Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));

            if (path.StartsWith("\\", StringComparison.Ordinal))
                path = path.TrimStart('\\');

            int token = path.IndexOf('<');

            if (token >= 0)
            {
                int close = path.IndexOf('>', token);
                string unknown = close > token
                                     ? path.Substring(token, close - token + 1)
                                     : path.Substring(token);

                problem = "uses the unsupported root '" + unknown + "'";
                return false;
            }

            if (path.Length == 0)
            {
                problem = "has no path below its root";
                return false;
            }

            string candidate = ContainerPaths.IsDriveRooted(path) ? path : "C:\\" + path;
            string canonical;

            if (!ContainerPaths.TryCanonicalizeVirtualPath(candidate, out canonical, out problem))
                return false;

            expanded = canonical;
            return true;
        }

        private static string ReplaceRoot(string path, string token, string replacement)
        {
            if (!path.StartsWith(token, StringComparison.OrdinalIgnoreCase))
                return path;

            if (path.Length > token.Length && path[token.Length] != '\\' && path[token.Length] != '/')
                return path;

            string rest = path.Substring(token.Length).TrimStart('\\', '/');

            if (replacement.Length == 0)
                return rest;

            return rest.Length == 0 ? replacement : replacement.TrimEnd('\\') + "\\" + rest;
        }
    }
}
