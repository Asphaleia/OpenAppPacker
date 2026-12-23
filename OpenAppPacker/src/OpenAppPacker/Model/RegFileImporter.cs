using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace OpenAppPacker.Model
{
    /// <summary>
    /// Reads a Windows registration file (.reg) into the project's virtual registry.
    /// Supports both "Windows Registry Editor Version 5.00" and "REGEDIT4" headers.
    /// </summary>
    internal static class RegFileImporter
    {
        /// <summary>What one .reg file contributed to the project.</summary>
        internal sealed class Result
        {
            /// <summary>Keys the file opened or created.</summary>
            public int Keys;

            /// <summary>Value assignments (a value set or replaced).</summary>
            public int Values;

            /// <summary>[-HKEY...] blocks: keys the packed application must not see.</summary>
            public int DeletedKeys;

            /// <summary>"Name"=- entries: values the packed application must not see.</summary>
            public int DeletedValues;
        }

        public static Result Import(PackProject project, string path)
        {
            var result = new Result();
            if (project == null) throw new ArgumentNullException("project");
            if (string.IsNullOrEmpty(path)) throw new ArgumentNullException("path");

            string text;
            using (var reader = new StreamReader(path, Encoding.Default, true))
            {
                text = reader.ReadToEnd();
            }

            string[] rawLines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
            List<string> lines = JoinContinuations(rawLines);

            if (!HasHeader(lines))
            {
                throw new InvalidDataException("The file is not a registration file: no Windows Registry Editor Version 5.00 or REGEDIT4 header was found.");
            }

            var touched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            // Deletions this file set and later undid: the summary reports the net effect.
            var deletedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var deletedValues = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            VirtualKeyNode current = null;

            foreach (var rawLine in lines)
            {
                string line = rawLine.Trim();
                if (line.Length == 0) continue;
                if (line[0] == ';') continue;

                if (line[0] == '[' && line[line.Length - 1] == ']')
                {
                    string keyPath = line.Substring(1, line.Length - 2).Trim();

                    // [-HKEY_...] is a delete: the key and everything under it are hidden
                    // from the packed application. It becomes a virtual-delete entry, the
                    // same one the page's "Virtually Deleted" property produces, instead of
                    // being parsed and then dropped.
                    bool delete = keyPath.StartsWith("-", StringComparison.Ordinal);
                    if (delete) keyPath = keyPath.Substring(1).Trim();

                    if (keyPath.Length == 0)
                    {
                        current = null;
                        continue;
                    }

                    current = project.EnsureKeyPath(keyPath);
                    if (current == null) continue;

                    touched.Add(keyPath);

                    if (delete)
                    {
                        if (!current.VirtuallyDeleted)
                        {
                            result.DeletedKeys++;
                            deletedKeys.Add(keyPath);
                        }
                        current.VirtuallyDeleted = true;
                    }
                    else
                    {
                        // Opening a key clears a tombstone the file set earlier, exactly as
                        // RegCreateKeyEx does on a real machine.
                        if (current.VirtuallyDeleted && deletedKeys.Remove(keyPath)) result.DeletedKeys--;
                        current.VirtuallyDeleted = false;
                    }
                    continue;
                }

                if (current == null) continue;

                string name;
                string data;
                if (!SplitValue(line, out name, out data)) continue;

                if (data == "-")
                {
                    // "Name"=- removes one value without touching the key. It is stored as
                    // a virtually deleted value so the container can carry the deletion.
                    VirtualValueNode tombstone = current.FindValue(name);
                    if (tombstone == null)
                    {
                        tombstone = new VirtualValueNode
                        {
                            Name = name ?? string.Empty,
                            Parent = current,
                            Kind = RegValueKind.String,
                            Type = EntryType.Embedded
                        };
                        current.Values.Add(tombstone);
                    }
                    if (!tombstone.VirtuallyDeleted)
                    {
                        result.DeletedValues++;
                        deletedValues.Add(current.FullPath + "\u0000" + (name ?? string.Empty));
                    }
                    tombstone.VirtuallyDeleted = true;
                    continue;
                }

                VirtualValueNode value;
                if (!TryParseValue(name, data, out value)) continue;

                value.Parent = current;
                value.VirtuallyDeleted = false;
                VirtualValueNode existing = current.FindValue(name);
                if (existing != null)
                {
                    if (existing.VirtuallyDeleted &&
                        deletedValues.Remove(current.FullPath + "\u0000" + (name ?? string.Empty)))
                    {
                        result.DeletedValues--;
                    }
                    current.Values.Remove(existing);
                }
                current.Values.Add(value);
                result.Values++;
            }

            result.Keys = touched.Count;
            return result;
        }

        // ---- line handling ------------------------------------------------------

        private static List<string> JoinContinuations(string[] rawLines)
        {
            var result = new List<string>(rawLines.Length);
            var pending = new StringBuilder();

            foreach (var raw in rawLines)
            {
                string line = pending.Length == 0 ? raw : pending.ToString() + raw.TrimStart();
                pending.Length = 0;

                string trimmedEnd = line.TrimEnd();
                if (trimmedEnd.EndsWith("\\", StringComparison.Ordinal))
                {
                    pending.Append(trimmedEnd.Substring(0, trimmedEnd.Length - 1));
                    continue;
                }

                result.Add(line);
            }

            if (pending.Length > 0) result.Add(pending.ToString());
            return result;
        }

        private static bool HasHeader(List<string> lines)
        {
            foreach (var raw in lines)
            {
                string line = raw.Trim();
                if (line.Length == 0 || line[0] == ';') continue;
                return string.Equals(line, "Windows Registry Editor Version 5.00", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(line, "REGEDIT4", StringComparison.OrdinalIgnoreCase);
            }
            return false;
        }

        /// <summary>Splits <c>"Name"=data</c> or <c>@=data</c> into the value name and the raw data text.</summary>
        private static bool SplitValue(string line, out string name, out string data)
        {
            name = null;
            data = null;

            int i;
            if (line[0] == '@')
            {
                name = string.Empty;
                i = 1;
            }
            else if (line[0] == '"')
            {
                var sb = new StringBuilder();
                bool closed = false;
                i = 1;
                while (i < line.Length)
                {
                    char c = line[i];
                    if (c == '\\' && i + 1 < line.Length)
                    {
                        char next = line[i + 1];
                        if (next == '\\' || next == '"')
                        {
                            sb.Append(next);
                            i += 2;
                            continue;
                        }
                        sb.Append(c);
                        i++;
                        continue;
                    }
                    if (c == '"')
                    {
                        closed = true;
                        i++;
                        break;
                    }
                    sb.Append(c);
                    i++;
                }

                if (!closed) return false;
                name = sb.ToString();
            }
            else
            {
                return false;
            }

            while (i < line.Length && char.IsWhiteSpace(line[i])) i++;
            if (i >= line.Length || line[i] != '=') return false;
            i++;
            data = line.Substring(i).Trim();
            return true;
        }

        // ---- data parsing -------------------------------------------------------

        private static bool TryParseValue(string name, string data, out VirtualValueNode value)
        {
            value = new VirtualValueNode { Name = name };
            if (data.Length == 0) return false;

            if (data[0] == '"')
            {
                string unescaped = UnescapeString(data);
                if (unescaped == null) return false;
                value.Kind = RegValueKind.String;
                value.StringData = unescaped;
                return true;
            }

            if (data.StartsWith("dword:", StringComparison.OrdinalIgnoreCase))
            {
                uint dword;
                if (!uint.TryParse(data.Substring(6).Trim(), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out dword)) return false;
                value.Kind = RegValueKind.DWord;
                value.DwordData = dword;
                return true;
            }

            if (!data.StartsWith("hex", StringComparison.OrdinalIgnoreCase)) return false;

            int colon = data.IndexOf(':');
            if (colon < 0) return false;

            string tag = data.Substring(0, colon).Trim().ToLowerInvariant();
            byte[] bytes = ParseHexBytes(data.Substring(colon + 1));
            if (bytes == null) return false;

            switch (tag)
            {
                case "hex(0)":
                    value.Kind = RegValueKind.None;
                    value.BinaryData = bytes;
                    return true;

                case "hex(1)":
                    value.Kind = RegValueKind.String;
                    value.StringData = DecodeUtf16(bytes).TrimEnd('\0');
                    return true;

                case "hex(2)":
                    value.Kind = RegValueKind.ExpandString;
                    value.StringData = DecodeUtf16(bytes).TrimEnd('\0');
                    return true;

                case "hex(4)":
                    value.Kind = RegValueKind.DWord;
                    value.DwordData = DecodeDWord(bytes);
                    return true;

                case "hex(5)":
                    value.Kind = RegValueKind.DWordBigEndian;
                    value.DwordData = RegValueTypes.DecodeBigEndianDWord(bytes);
                    return true;

                case "hex(6)":
                    // REG_LINK cannot be carried with REG_OPTION_CREATE_LINK or resolved on
                    // NtOpenKey/NtCreateKey by the stub.
                    return false;

                case "hex(7)":
                    value.Kind = RegValueKind.MultiString;
                    value.StringData = DecodeMultiString(bytes);
                    return true;

                case "hex(8)":
                    value.Kind = RegValueKind.ResourceList;
                    value.BinaryData = bytes;
                    return true;

                case "hex(9)":
                    value.Kind = RegValueKind.FullResourceDescriptor;
                    value.BinaryData = bytes;
                    return true;

                case "hex(a)":
                    value.Kind = RegValueKind.ResourceRequirementsList;
                    value.BinaryData = bytes;
                    return true;

                case "hex(b)":
                    value.Kind = RegValueKind.QWord;
                    value.QwordData = DecodeQWord(bytes);
                    return true;

                default:
                    value.Kind = RegValueKind.Binary;
                    value.BinaryData = bytes;
                    return true;
            }
        }

        private static string UnescapeString(string data)
        {
            if (data.Length < 2 || data[0] != '"') return null;

            var sb = new StringBuilder(data.Length);
            int i = 1;
            while (i < data.Length)
            {
                char c = data[i];
                if (c == '\\' && i + 1 < data.Length)
                {
                    char next = data[i + 1];
                    if (next == '\\' || next == '"')
                    {
                        sb.Append(next);
                        i += 2;
                        continue;
                    }
                    sb.Append(c);
                    i++;
                    continue;
                }
                if (c == '"') return sb.ToString();
                sb.Append(c);
                i++;
            }

            return null;
        }

        private static byte[] ParseHexBytes(string text)
        {
            string trimmed = text.Trim();
            if (trimmed.Length == 0) return new byte[0];

            string[] parts = trimmed.Split(',');
            var bytes = new List<byte>(parts.Length);
            foreach (var part in parts)
            {
                string token = part.Trim();
                if (token.Length == 0) continue;

                byte b;
                if (!byte.TryParse(token, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out b)) return null;
                bytes.Add(b);
            }

            return bytes.ToArray();
        }

        private static string DecodeUtf16(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return string.Empty;
            int count = bytes.Length & ~1;
            return Encoding.Unicode.GetString(bytes, 0, count);
        }

        private static string DecodeMultiString(byte[] bytes)
        {
            string decoded = DecodeUtf16(bytes);
            string[] parts = decoded.Split('\0');
            var items = new List<string>(parts.Length);
            foreach (var part in parts)
            {
                if (part.Length > 0) items.Add(part);
            }
            return string.Join("\n", items);
        }

        private static ulong DecodeQWord(byte[] bytes)
        {
            ulong result = 0;
            int count = Math.Min(bytes.Length, 8);
            for (int i = 0; i < count; i++)
            {
                result |= (ulong)bytes[i] << (8 * i);
            }
            return result;
        }

        private static uint DecodeDWord(byte[] bytes)
        {
            uint result = 0;
            int count = Math.Min(bytes.Length, 4);
            for (int i = 0; i < count; i++)
            {
                result |= (uint)bytes[i] << (8 * i);
            }
            return result;
        }
    }
}
