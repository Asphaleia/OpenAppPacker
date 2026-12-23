/*
 * CacheDirectory.cs -- the one place a cache directory is validated.
 *
 * The directory travels inside the container (kind 9) and the packed
 * application writes payload-derived cache files there, so pack time is the
 * last moment a person can be told that what they typed cannot work. The
 * shape rules mirror the stub's own (src/vfs_cache.c, cache_dir_shape_problem)
 * so a pack this library accepts is one the stub can use -- the stub still
 * re-validates at run time, because a container can come from anywhere.
 *
 * Two limits bind, and both are checked here rather than left to a silent
 * fallback:
 *
 *   - the container's path field holds at most 32766 characters plus the
 *     terminating NUL (CAG_CONT_MAX_PATH_CHARS). One character more and the
 *     reader rejects the whole container, not just this entry;
 *   - the stub copies the directory into CAG_CACHE_DIR_CHARS (520) characters
 *     including the NUL. A longer directory is accepted by the reader but can
 *     never be used: the stub would fall back to %LOCALAPPDATA%. Refusing it
 *     here keeps "the pack runs the way it was built" true.
 *
 * A directory is never created at pack time: the pack may be built on this
 * machine and run on another one, where the path is the user's to create.
 */

using System;
using System.Collections.Generic;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>Validation and canonicalisation for the kind-9 cache directory.</summary>
    public static class CacheDirectory
    {
        /// <summary>
        /// Longest directory that can be stored, in characters: the stub's
        /// CAG_CACHE_DIR_CHARS (520) minus the terminating NUL.
        /// </summary>
        public const int MaxChars = 519;

        /// <summary>
        /// Validates a cache directory and returns its canonical form:
        /// separators normalised to backslashes, empty and "." components
        /// dropped, no trailing separator. Throws
        /// <see cref="ArgumentException"/> naming the problem.
        /// </summary>
        public static string Validate(string path, string parameterName)
        {
            string canonical;
            string problem;

            if (!TryValidate(path, out canonical, out problem))
                throw new ArgumentException(problem, parameterName);

            return canonical;
        }

        /// <summary>
        /// Non-throwing form of <see cref="Validate"/>. On failure
        /// <paramref name="problem"/> is a sentence naming the offending path
        /// (or the reason it cannot be used) so the caller can prefix it with
        /// "the cache directory".
        /// </summary>
        public static bool TryValidate(string path, out string canonical, out string problem)
        {
            canonical = null;
            problem = null;

            if (path == null || path.Length == 0)
            {
                problem = "is empty; leave it blank to use the default " +
                          @"(%LOCALAPPDATA%\OpenAppPacker\cache)";
                return false;
            }

            if (path.IndexOf('\0') >= 0)
            {
                problem = "contains a NUL character";
                return false;
            }

            if (path.Length > ContainerFormat.MaxPathLength)
            {
                problem = "is " + path.Length + " characters; the container's entry path field holds at most " +
                          ContainerFormat.MaxPathLength + " characters plus its terminating NUL " +
                          "(CAG_CONT_MAX_PATH_CHARS), so this cannot be written into a container at all";
                return false;
            }

            if (path.Length > MaxChars)
            {
                problem = "is " + path.Length + " characters; the stub holds the cache directory in " + MaxChars +
                          " characters (CAG_CACHE_DIR_CHARS, NUL included), so it would ignore this one and fall " +
                          @"back to %LOCALAPPDATA%\OpenAppPacker\cache";
                return false;
            }

            string normalized = path.Replace('/', '\\');

            if (normalized.Length >= 2 && normalized[0] == '\\')
            {
                problem = "is a device or UNC path ('" + path + "'). A cache directory must be a local drive path " +
                          @"such as C:\Users\you\AppData\Local\Acme\cache, so the packed application writes only " +
                          "where the user chose";
                return false;
            }

            if (normalized.Length < 3 || normalized[1] != ':' || normalized[2] != '\\' ||
                !IsAsciiLetter(normalized[0]))
            {
                problem = "is not an absolute drive path ('" + path + "'). A relative path would resolve against " +
                          "whatever directory the packed application happens to be started from; use a path such " +
                          @"as C:\Users\you\AppData\Local\Acme\cache";
                return false;
            }

            string root = normalized.Substring(0, 3);
            string[] segments = normalized.Substring(3).Split('\\');
            var built = new List<string>();

            for (int i = 0; i < segments.Length; i++)
            {
                string segment = segments[i];

                if (segment.Length == 0 || segment == ".")
                    continue;

                if (segment == "..")
                {
                    problem = "contains a '..' component ('" + path + "'). The cache directory must not climb " +
                              "out of itself: the path in the container is exactly where the packed application " +
                              "writes";
                    return false;
                }

                string bad = DescribeSegmentProblem(segment);

                if (bad != null)
                {
                    problem = "has a component '" + segment + "' that " + bad + " ('" + path + "')";
                    return false;
                }

                built.Add(segment);
            }

            if (built.Count == 0)
            {
                problem = "names a drive root ('" + path + "'), which would scatter cache files over the whole " +
                          @"volume; choose a directory such as C:\Acme\cache";
                return false;
            }

            canonical = root + string.Join("\\", built.ToArray());

            if (canonical.Length > MaxChars)
            {
                problem = "becomes " + canonical.Length + " characters once canonicalised; the stub holds the " +
                          "cache directory in " + MaxChars + " characters (CAG_CACHE_DIR_CHARS, NUL included)";
                return false;
            }

            return true;
        }

        /// <summary>
        /// Why one path component cannot be a Windows directory name, or null
        /// when it can. A component Windows would refuse (or silently rewrite,
        /// such as a trailing dot or space) can never become the directory the
        /// user meant, so it is refused rather than packed.
        /// </summary>
        private static string DescribeSegmentProblem(string segment)
        {
            if (segment.Length > ContainerPaths.MaxComponentLength)
                return "is longer than " + ContainerPaths.MaxComponentLength + " characters";

            for (int i = 0; i < segment.Length; i++)
            {
                char c = segment[i];

                if (c < ' ')
                    return "contains a control character";
                if (c == '<' || c == '>' || c == ':' || c == '"' || c == '|' || c == '?' || c == '*')
                    return "contains the character '" + c + "', which Windows does not allow in a directory name";
            }

            char last = segment[segment.Length - 1];

            if (last == '.' || last == ' ')
                return "ends with a " + (last == '.' ? "dot" : "space") +
                       ", which Windows strips (the directory would not be the one written)";

            return null;
        }

        private static bool IsAsciiLetter(char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }
    }
}
