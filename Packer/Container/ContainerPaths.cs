/*
 * ContainerPaths.cs -- the one place a virtual path is validated.
 *
 * The container stores a path as text; the stub later hands that text to the
 * Windows file APIs. A path that climbs out of the virtual drive (..\), names a
 * drive root, or carries a character Win32 cannot open would either resolve
 * outside the virtual root or fail at run time inside the customer's
 * executable. Both are unacceptable, so every writer entry point funnels
 * through this type. Validation is deterministic: the same input always
 * produces the same canonical string, or the same rejection.
 */

using System;
using System.Collections.Generic;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>Validation and canonicalisation for the strings the container stores.</summary>
    public static class ContainerPaths
    {
        /// <summary>Longest component Win32 accepts in a file name.</summary>
        public const int MaxComponentLength = 255;

        /// <summary>
        /// Longest registry key path the stub's store can hold, in characters:
        /// CAG_REG_MAX_PATH in Stub/src/reg_internal.h. The store copies the
        /// expanded key path into a buffer of this size, NUL included, and
        /// refuses anything longer; Stub/src/main.c then prints "cannot seed
        /// registry value" and the packed executable exits at startup.
        /// </summary>
        public const int MaxRegistryKeyLength = 1024;

        /// <summary>
        /// Most components the stub's store accepts in an expanded key path:
        /// CAG_REG_MAX_COMPONENTS in Stub/src/reg_internal.h. The store skips
        /// "Registry" and then counts every component, so the hive expansion
        /// and the key's own components share the budget; one more makes
        /// cag_path_parse fail and the seed print "cannot seed registry value".
        /// </summary>
        public const int MaxRegistryComponents = 96;

        /// <summary>
        /// Longest SID string Windows can produce: "S-", a three-digit
        /// revision, a 48-bit identifier authority and up to 15 sub-authorities
        /// of 10 digits each. The stub expands HKEY_CURRENT_USER to
        /// "\Registry\User\<SID>", and that SID belongs to the machine running
        /// the packed application, so the writer has to assume the longest one.
        /// </summary>
        private const int MaxSidStringLength = 186;

        /// <summary>
        /// One hive root, and the number of characters the stub's store
        /// substitutes for it (Stub/src/reg_store.c, cag_reg_canonicalize).
        /// HKEY_CURRENT_USER is not a fixed string: its expansion contains the
        /// running user's SID, so it carries the worst-case length.
        /// </summary>
        private sealed class HivePrefix
        {
            public HivePrefix(string hive, int ntLength, int ntComponents)
            {
                Hive = hive;
                NtLength = ntLength;
                NtComponents = ntComponents;
            }

            public string Hive { get; private set; }

            public int NtLength { get; private set; }

            public int NtComponents { get; private set; }
        }

        private static readonly HivePrefix[] Hives =
        {
            new HivePrefix("HKEY_LOCAL_MACHINE", @"\Registry\Machine".Length, 1),
            new HivePrefix("HKEY_CURRENT_USER", @"\Registry\User\".Length + MaxSidStringLength, 2),
            new HivePrefix("HKEY_CLASSES_ROOT", @"\Registry\Machine\Software\Classes".Length, 3),
            new HivePrefix("HKEY_USERS", @"\Registry\User".Length, 1),
            new HivePrefix("HKEY_CURRENT_CONFIG",
                           @"\Registry\Machine\System\CurrentControlSet\Hardware Profiles\Current".Length, 5),
            new HivePrefix("HKLM", @"\Registry\Machine".Length, 1),
            new HivePrefix("HKCU", @"\Registry\User\".Length + MaxSidStringLength, 2),
            new HivePrefix("HKCR", @"\Registry\Machine\Software\Classes".Length, 3),
            new HivePrefix("HKU", @"\Registry\User".Length, 1),
            new HivePrefix("HKCC",
                           @"\Registry\Machine\System\CurrentControlSet\Hardware Profiles\Current".Length, 5)
        };

        /// <summary>
        /// True for "X:\..." or "X:/..." with at least one character after the
        /// separator, the shape the container's file entries must have.
        /// </summary>
        public static bool IsDriveRooted(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 4)
                return false;

            char drive = path[0];

            if (!((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')))
                return false;
            if (path[1] != ':')
                return false;
            if (path[2] != '\\' && path[2] != '/')
                return false;

            return path[3] != '\0';
        }

        /// <summary>Normalizes separators to backslashes; null stays null.</summary>
        public static string NormalizeSeparators(string path)
        {
            return path == null ? null : path.Replace('/', '\\');
        }

        /// <summary>
        /// Canonicalizes a virtual file path: separators become backslashes,
        /// empty and "." segments disappear, ".." is resolved, and the result
        /// is drive-rooted. Throws <see cref="ArgumentException"/> when the
        /// path cannot be represented safely.
        /// </summary>
        public static string CanonicalizeVirtualPath(string path, string parameterName)
        {
            string canonical;
            string problem;

            if (!TryCanonicalizeVirtualPath(path, out canonical, out problem))
                throw new ArgumentException(problem, parameterName);

            return canonical;
        }

        /// <summary>
        /// Non-throwing form of <see cref="CanonicalizeVirtualPath"/>. On
        /// failure <paramref name="problem"/> is a sentence fragment that names
        /// the offending path and the reason.
        /// </summary>
        public static bool TryCanonicalizeVirtualPath(string path, out string canonical, out string problem)
        {
            canonical = null;
            problem = null;

            if (path == null)
            {
                problem = "path is null";
                return false;
            }

            if (path.Length == 0)
            {
                problem = "path is empty";
                return false;
            }

            if (path.Length > ContainerFormat.MaxPathLength)
            {
                problem = "path is " + path.Length + " characters; the container limit is " +
                          ContainerFormat.MaxPathLength;
                return false;
            }

            if (path.IndexOf('\0') >= 0)
            {
                problem = "path contains a NUL character";
                return false;
            }

            string normalized = path.Replace('/', '\\');

            if (normalized.Length < 3 || normalized[1] != ':' || normalized[2] != '\\' ||
                !IsAsciiLetter(normalized[0]))
            {
                problem = "path '" + path + "' is not drive-rooted (expected a path such as C:\\dir\\file)";
                return false;
            }

            string root = normalized.Substring(0, 3);
            string rest = normalized.Substring(3);
            string[] segments = rest.Split('\\');
            var built = new List<string>();

            for (int i = 0; i < segments.Length; i++)
            {
                string segment = segments[i];

                if (segment.Length == 0 || segment == ".")
                    continue;

                if (segment == "..")
                {
                    if (built.Count == 0)
                    {
                        problem = "path '" + path + "' uses '..' to climb above the drive root";
                        return false;
                    }

                    built.RemoveAt(built.Count - 1);
                    continue;
                }

                string bad = DescribeSegmentProblem(segment);

                if (bad != null)
                {
                    problem = "path '" + path + "' has a component '" + segment + "' that " + bad;
                    return false;
                }

                built.Add(segment);
            }

            if (built.Count == 0)
            {
                problem = "path '" + path + "' names a drive root, not a file";
                return false;
            }

            canonical = root + string.Join("\\", built.ToArray());

            if (canonical.Length > ContainerFormat.MaxPathLength)
            {
                problem = "the canonical path is longer than " + ContainerFormat.MaxPathLength + " characters";
                return false;
            }

            return true;
        }

        /// <summary>
        /// Validates a bare label stored in the path field of a splash or
        /// command-line entry. Those are diagnostics, not file paths, so a
        /// separator or a Win32-illegal character is rejected rather than
        /// normalised.
        /// </summary>
        public static string ValidateLabel(string label, string parameterName)
        {
            if (label == null)
                throw new ArgumentNullException(parameterName);
            if (label.Length == 0)
                throw new ArgumentException("label is empty", parameterName);
            if (label.Length > MaxComponentLength)
                throw new ArgumentException("label is longer than " + MaxComponentLength + " characters",
                                            parameterName);
            if (label.IndexOf('\0') >= 0)
                throw new ArgumentException("label contains a NUL", parameterName);
            if (label.IndexOf('\\') >= 0 || label.IndexOf('/') >= 0)
                throw new ArgumentException("label '" + label + "' must be a bare name, not a path", parameterName);

            string bad = DescribeSegmentProblem(label);

            if (bad != null)
                throw new ArgumentException("label '" + label + "' " + bad, parameterName);

            return label;
        }

        /// <summary>
        /// Validates a registry key path: at least one component, no empty
        /// component, no control character, no leading or trailing separator.
        /// Registry names may legitimately contain dots, so no traversal rule
        /// applies here.
        ///
        /// The key must also fit the stub's registry store. The store expands
        /// a hive root to its full "\Registry\..." path, copies the result into
        /// CAG_REG_MAX_PATH characters (NUL included) and refuses a longer key
        /// at run time, so a key the writer accepts but the store cannot hold
        /// would produce a packed executable that exits at startup with
        /// "cannot seed registry value".
        /// </summary>
        public static string ValidateRegistryKey(string keyPath, string parameterName)
        {
            if (keyPath == null)
                throw new ArgumentNullException(parameterName);
            if (keyPath.Length == 0)
                throw new ArgumentException("registry key path is empty", parameterName);
            if (keyPath.Length > MaxRegistryKeyLength)
                throw new ArgumentException("registry key path " + DescribeKey(keyPath) + " is " +
                                            keyPath.Length + " characters; the stub's registry store accepts " +
                                            "at most " + MaxRegistryKeyLength + " characters for a key path " +
                                            "(CAG_REG_MAX_PATH, NUL included), so the packed application would " +
                                            "exit at startup with 'cannot seed registry value'", parameterName);

            if (keyPath.IndexOf('\0') >= 0)
                throw new ArgumentException("registry key path contains a NUL", parameterName);
            if (keyPath[0] == '\\' || keyPath[keyPath.Length - 1] == '\\')
                throw new ArgumentException("registry key path '" + keyPath +
                                            "' has a leading or trailing separator", parameterName);
            if (keyPath.IndexOf("\\\\", StringComparison.Ordinal) >= 0)
                throw new ArgumentException("registry key path '" + keyPath +
                                            "' has an empty component", parameterName);

            for (int i = 0; i < keyPath.Length; i++)
            {
                if (IsControlChar(keyPath[i]))
                    throw new ArgumentException("registry key path contains a control character", parameterName);
            }

            int expanded;
            int expandedComponents;

            if (!TryMeasureExpandedKey(keyPath, out expanded, out expandedComponents))
                throw new ArgumentException("registry key path " + DescribeKey(keyPath) +
                                            " does not start with a hive the stub's registry store knows " +
                                            "(HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT, " +
                                            "HKEY_USERS, HKEY_CURRENT_CONFIG, or the HKLM/HKCU/HKCR/HKU/HKCC " +
                                            "aliases), so the packed application could not seed it", parameterName);

            if (expanded >= MaxRegistryKeyLength)
                throw new ArgumentException("registry key path " + DescribeKey(keyPath) + " becomes " + expanded +
                                            " characters once the stub's registry store expands its hive root " +
                                            "(a hive root becomes its full \\Registry\\... path, and " +
                                            "HKEY_CURRENT_USER also carries the running user's SID); the store " +
                                            "holds a key path in " + MaxRegistryKeyLength + " characters " +
                                            "including the terminating NUL (CAG_REG_MAX_PATH), so the packed " +
                                            "application would exit at startup with 'cannot seed registry value'",
                                            parameterName);

            if (expandedComponents > MaxRegistryComponents)
                throw new ArgumentException("registry key path " + DescribeKey(keyPath) + " has " +
                                            expandedComponents + " components once the stub's registry store " +
                                            "expands its hive root; the store accepts at most " +
                                            MaxRegistryComponents + " components (CAG_REG_MAX_COMPONENTS), " +
                                            "counting the hive's own, so the packed application would exit at " +
                                            "startup with 'cannot seed registry value'", parameterName);

            return keyPath;
        }

        /// <summary>
        /// The key, shortened for an error message. A key at the store's limit
        /// is a thousand characters; quoting it whole would bury the sentence
        /// that explains the problem.
        /// </summary>
        private static string DescribeKey(string keyPath)
        {
            const int MaxQuoted = 64;

            if (keyPath.Length <= MaxQuoted)
                return "'" + keyPath + "'";

            return "'" + keyPath.Substring(0, MaxQuoted) + "...'";
        }

        /// <summary>
        /// Measures the path the stub's store builds for this key: the expanded
        /// character count and the component count, which share the store's
        /// limits with the hive expansion. False when the path does not begin
        /// with a known hive. The store builds "\Registry\Machine" + "\" + rest
        /// (and the analogous forms), so the separators the expansion adds are
        /// counted here; "." and ".." are counted as ordinary components, which
        /// can only make the check stricter.
        /// </summary>
        private static bool TryMeasureExpandedKey(string keyPath, out int length, out int components)
        {
            length = 0;
            components = 0;

            for (int i = 0; i < Hives.Length; i++)
            {
                string hive = Hives[i].Hive;

                if (keyPath.Length < hive.Length)
                    continue;
                if (string.Compare(keyPath, 0, hive, 0, hive.Length, StringComparison.OrdinalIgnoreCase) != 0)
                    continue;
                if (keyPath.Length > hive.Length && keyPath[hive.Length] != '\\')
                    continue;

                int restStart = keyPath.Length <= hive.Length ? keyPath.Length : hive.Length + 1;
                int rest = keyPath.Length - restStart;
                int restComponents = 0;

                for (int c = restStart; c < keyPath.Length; c++)
                {
                    if (keyPath[c] == '\\')
                        restComponents++;
                }

                if (rest != 0)
                    restComponents++;

                length = Hives[i].NtLength + (rest == 0 ? 0 : 1 + rest);
                components = Hives[i].NtComponents + restComponents;

                return true;
            }

            return false;
        }

        /// <summary>
        /// Validates a registry value name (null/empty means the default value).
        /// The name is stored as a NUL-terminated wide field, so its length is
        /// capped at <see cref="ContainerFormat.MaxPathLength"/> -- one less
        /// than the 32767-unit ceiling the reader applies to the byte count,
        /// exactly as an entry path is. A name one character longer serializes
        /// to 65536 bytes and the stub rejects the whole container.
        /// </summary>
        public static string ValidateRegistryValueName(string name, string parameterName)
        {
            if (string.IsNullOrEmpty(name))
                return name;
            if (name.Length > ContainerFormat.MaxPathLength)
                throw new ArgumentException("registry value name is " + name.Length +
                                            " characters; the container limit is " +
                                            ContainerFormat.MaxPathLength +
                                            " characters (the field stores a terminating NUL, so one less " +
                                            "than the " + ContainerFormat.MaxPathChars + "-unit string ceiling)",
                                            parameterName);
            if (name.IndexOf('\0') >= 0)
                throw new ArgumentException("registry value name contains a NUL", parameterName);
            if (name.IndexOf('\\') >= 0)
                throw new ArgumentException("registry value name '" + name + "' contains a separator",
                                            parameterName);

            for (int i = 0; i < name.Length; i++)
            {
                if (IsControlChar(name[i]))
                    throw new ArgumentException("registry value name contains a control character",
                                                parameterName);
            }

            return name;
        }

        /// <summary>
        /// Why one path component cannot be a Windows file name, or null when
        /// it is fine. The caller adds the surrounding sentence.
        /// </summary>
        private static string DescribeSegmentProblem(string segment)
        {
            if (segment.Length > MaxComponentLength)
                return "is longer than " + MaxComponentLength + " characters";

            for (int i = 0; i < segment.Length; i++)
            {
                char c = segment[i];

                if (IsControlChar(c))
                    return "contains a control character";
                if (c == '<' || c == '>' || c == ':' || c == '"' || c == '|' || c == '?' || c == '*')
                    return "contains the character '" + c + "', which Windows does not allow in a file name";
            }

            char last = segment[segment.Length - 1];

            if (last == '.' || last == ' ')
                return "ends with a " + (last == '.' ? "dot" : "space") +
                       ", which Windows strips (the container entry could never be opened)";

            return null;
        }

        private static bool IsControlChar(char c)
        {
            return c < ' ';
        }

        private static bool IsAsciiLetter(char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }
    }
}
