/*
 * FileSource.cs -- one legible answer to "can this file be packed?".
 *
 * A path a customer selected can be gone, locked, a directory, longer than
 * MAX_PATH, or simply mistyped. Each of those used to surface as a raw
 * FileNotFoundException from File.ReadAllBytes, sometimes after the stub had
 * already been rewritten in memory. This type checks a source path up front
 * and returns a sentence fragment that names the reason, and it reads the
 * bytes with the same rules, so both front ends report identical wording.
 */

using System;
using System.IO;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>Checks and reads pack-time input files.</summary>
    public static class FileSource
    {
        /// <summary>Longest path the .NET Framework file APIs open without long-path support.</summary>
        public const int MaxLegacyPathLength = 259;

        /// <summary>
        /// Returns null when <paramref name="path"/> is a readable file no
        /// larger than <paramref name="maxBytes"/>; otherwise a sentence
        /// fragment such as "is in use by another process".
        /// </summary>
        public static string Check(string path, long maxBytes)
        {
            if (string.IsNullOrEmpty(path))
                return "has no path";

            if (path.IndexOf('\0') >= 0)
                return "path contains a NUL character";

            char last = path[path.Length - 1];

            if (last == ' ' || last == '.')
            {
                return "ends with a " + (last == ' ' ? "space" : "dot") +
                       ", which Windows strips; no file can be opened under that name";
            }

            if (path.Length > MaxLegacyPathLength)
                return "path is " + path.Length + " characters long; this build opens paths up to " +
                       MaxLegacyPathLength + " characters (MAX_PATH). Move the file to a shorter path";

            FileInfo file;

            try
            {
                file = new FileInfo(path);
            }
            catch (Exception ex)
            {
                return "has an invalid path (" + ex.Message + ")";
            }

            if (!file.Exists)
                return Directory.Exists(path) ? "is a directory, not a file" : "does not exist";

            if (maxBytes > 0 && file.Length > maxBytes)
                return "is " + file.Length + " bytes; the limit is " + maxBytes + " bytes";

            try
            {
                /* Opening with full sharing tells us the file is readable
                 * without keeping a handle: a payload another process holds
                 * open for reading is fine; an exclusive lock is not. */
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                                                   FileShare.ReadWrite | FileShare.Delete))
                {
                    if (stream.Length != file.Length)
                        return "changed while it was being read; try again";
                }
            }
            catch (UnauthorizedAccessException)
            {
                return "cannot be read: access denied";
            }
            catch (IOException ex)
            {
                return "is in use by another process or cannot be read (" + ex.Message + ")";
            }

            return null;
        }

        /// <summary>
        /// Reads the whole file. On failure <paramref name="problem"/> is the
        /// same kind of fragment <see cref="Check"/> returns.
        /// </summary>
        public static byte[] TryReadAllBytes(string path, long maxBytes, out string problem)
        {
            problem = Check(path, maxBytes);

            if (problem != null)
                return null;

            try
            {
                return File.ReadAllBytes(path);
            }
            catch (FileNotFoundException)
            {
                problem = "disappeared before it could be read";
                return null;
            }
            catch (DirectoryNotFoundException)
            {
                problem = "disappeared before it could be read";
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                problem = "cannot be read: access denied";
                return null;
            }
            catch (IOException ex)
            {
                problem = "could not be read (" + ex.Message + ")";
                return null;
            }
        }
    }
}
