using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>The 52-byte VS_FIXEDFILEINFO block at the root of a version resource.</summary>
    internal struct FixedFileInfo
    {
        internal const int Size = 52;
        internal const uint SignatureValue = 0xFEEF04BD;

        internal uint Signature;
        internal uint StrucVersion;
        internal uint FileVersionMS;
        internal uint FileVersionLS;
        internal uint ProductVersionMS;
        internal uint ProductVersionLS;
        internal uint FileFlagsMask;
        internal uint FileFlags;
        internal uint FileOS;
        internal uint FileType;
        internal uint FileSubtype;
        internal uint FileDateMS;
        internal uint FileDateLS;

        internal static FixedFileInfo Read(byte[] data, int offset)
        {
            FixedFileInfo info;
            info.Signature = ByteOps.ReadU32(data, offset);
            info.StrucVersion = ByteOps.ReadU32(data, offset + 4);
            info.FileVersionMS = ByteOps.ReadU32(data, offset + 8);
            info.FileVersionLS = ByteOps.ReadU32(data, offset + 12);
            info.ProductVersionMS = ByteOps.ReadU32(data, offset + 16);
            info.ProductVersionLS = ByteOps.ReadU32(data, offset + 20);
            info.FileFlagsMask = ByteOps.ReadU32(data, offset + 24);
            info.FileFlags = ByteOps.ReadU32(data, offset + 28);
            info.FileOS = ByteOps.ReadU32(data, offset + 32);
            info.FileType = ByteOps.ReadU32(data, offset + 36);
            info.FileSubtype = ByteOps.ReadU32(data, offset + 40);
            info.FileDateMS = ByteOps.ReadU32(data, offset + 44);
            info.FileDateLS = ByteOps.ReadU32(data, offset + 48);
            return info;
        }

        internal void WriteTo(ByteBuilder builder)
        {
            builder.WriteU32(Signature);
            builder.WriteU32(StrucVersion);
            builder.WriteU32(FileVersionMS);
            builder.WriteU32(FileVersionLS);
            builder.WriteU32(ProductVersionMS);
            builder.WriteU32(ProductVersionLS);
            builder.WriteU32(FileFlagsMask);
            builder.WriteU32(FileFlags);
            builder.WriteU32(FileOS);
            builder.WriteU32(FileType);
            builder.WriteU32(FileSubtype);
            builder.WriteU32(FileDateMS);
            builder.WriteU32(FileDateLS);
        }

        internal static FixedFileInfo CreateDefault()
        {
            FixedFileInfo info = new FixedFileInfo();
            info.FileFlagsMask = 0x3F;
            info.FileOS = 0x00040004; // VOS_NT_WINDOWS32
            info.FileType = 0x00000001; // VFT_APP
            return info;
        }
    }

    /// <summary>
    /// Order-preserving string table with the case-insensitive replace
    /// semantics of the C implementation: fields read out of an existing
    /// resource keep their value and spelling unless the caller overrides
    /// them, and fields this library does not know about survive verbatim.
    /// </summary>
    internal sealed class VersionFieldSet
    {
        private readonly List<string> _names = new List<string>();
        private readonly List<string> _values = new List<string>();

        internal int Count
        {
            get { return _names.Count; }
        }

        internal string NameAt(int index)
        {
            return _names[index];
        }

        internal string ValueAt(int index)
        {
            return _values[index];
        }

        internal string Get(string name)
        {
            for (int i = 0; i < _names.Count; i++)
            {
                if (string.Equals(_names[i], name, StringComparison.OrdinalIgnoreCase))
                    return _values[i];
            }
            return null;
        }

        internal void Put(string name, string value)
        {
            if (string.IsNullOrEmpty(name))
                throw new ArgumentException("a version field needs a name", "name");
            if (value == null)
                throw new ArgumentException("version field '" + name + "' has no value", "value");

            for (int i = 0; i < _names.Count; i++)
            {
                if (string.Equals(_names[i], name, StringComparison.OrdinalIgnoreCase))
                {
                    _values[i] = value;
                    return;
                }
            }
            _names.Add(name);
            _values.Add(value);
        }
    }

    /// <summary>
    /// Reads and writes the VS_VERSIONINFO resource.
    ///
    /// Offsets inside the structure are not relative to the parent, but the
    /// blocks are contiguous: a child starts where the previous child's
    /// wLength ends. Every length is bounds checked against the parent before
    /// it is used, because a malformed resource must not be able to steer a
    /// read outside the buffer.
    /// </summary>
    internal static class VersionResource
    {
        internal const uint Language = 0x0409; // en-US
        internal const uint CodePage = 0x04B0; // 1200, Unicode

        private static readonly string[] CanonicalFields =
        {
            "CompanyName",
            "FileDescription",
            "FileVersion",
            "InternalName",
            "LegalCopyright",
            "LegalTrademarks",
            "OriginalFilename",
            "ProductName",
            "ProductVersion",
            "Comments"
        };

        // ------------------------------------------------------------ reading

        /// <summary>Pulls the string table and the fixed block out of an existing RT_VERSION.</summary>
        internal static void Collect(byte[] data, VersionFieldSet fields,
                                     out FixedFileInfo fixedInfo, out bool hasFixed)
        {
            fixedInfo = new FixedFileInfo();
            hasFixed = false;
            if (data == null || data.Length == 0)
                return;

            int valueLength;
            int type;
            string key;
            int valueOffset;
            int childrenOffset;
            int endOffset;
            if (!TryReadBlock(data, data.Length, 0, data.Length, out valueLength, out type,
                              out key, out valueOffset, out childrenOffset, out endOffset))
                return;
            if (!string.Equals(key, "VS_VERSION_INFO", StringComparison.OrdinalIgnoreCase))
                return;

            if (type == 0 && valueLength >= FixedFileInfo.Size
                && valueOffset + FixedFileInfo.Size <= endOffset)
            {
                FixedFileInfo info = FixedFileInfo.Read(data, valueOffset);
                if (info.Signature == FixedFileInfo.SignatureValue)
                {
                    fixedInfo = info;
                    hasFixed = true;
                }
            }

            // root -> StringFileInfo -> string table -> strings
            int child = childrenOffset;
            while (child + 6 <= endOffset)
            {
                int fileInfoLength;
                int fileInfoType;
                string fileInfoKey;
                int fileInfoValue;
                int fileInfoChildren;
                int fileInfoEnd;
                if (!TryReadBlock(data, data.Length, child, endOffset, out fileInfoLength,
                                  out fileInfoType, out fileInfoKey, out fileInfoValue,
                                  out fileInfoChildren, out fileInfoEnd))
                    break;
                if (!string.Equals(fileInfoKey, "StringFileInfo", StringComparison.OrdinalIgnoreCase))
                {
                    child = ByteOps.Align4(fileInfoEnd);
                    continue;
                }

                int table = fileInfoChildren;
                while (table + 6 <= fileInfoEnd)
                {
                    int tableLength;
                    int tableType;
                    string tableKey;
                    int tableValue;
                    int tableChildren;
                    int tableEnd;
                    if (!TryReadBlock(data, data.Length, table, fileInfoEnd, out tableLength,
                                      out tableType, out tableKey, out tableValue,
                                      out tableChildren, out tableEnd))
                        break;

                    int stringOffset = tableChildren;
                    while (stringOffset + 6 <= tableEnd)
                    {
                        int stringLength;
                        int stringType;
                        string name;
                        int stringValue;
                        int stringChildren;
                        int stringEnd;
                        if (!TryReadBlock(data, data.Length, stringOffset, tableEnd,
                                          out stringLength, out stringType, out name,
                                          out stringValue, out stringChildren, out stringEnd))
                            break;

                        if (stringType == 1 && stringLength > 0
                            && stringValue + stringLength * 2 <= stringEnd)
                        {
                            string text = Encoding.Unicode.GetString(
                                data, stringValue, stringLength * 2);
                            int terminator = text.IndexOf('\0');
                            if (terminator >= 0)
                                text = text.Substring(0, terminator);
                            if (name.Length != 0)
                                fields.Put(name, text);
                        }
                        stringOffset = ByteOps.Align4(stringEnd);
                    }
                    table = ByteOps.Align4(tableEnd);
                }
                child = ByteOps.Align4(fileInfoEnd);
            }
        }

        /// <summary>
        /// Reads one length-prefixed block. The key is NUL-terminated inside the
        /// block; a block that runs out of room before the terminator is
        /// malformed and is skipped by the caller.
        /// </summary>
        private static bool TryReadBlock(byte[] data, int size, int offset, int limit,
                                         out int valueLength, out int type, out string key,
                                         out int valueOffset, out int childrenOffset,
                                         out int endOffset)
        {
            valueLength = 0;
            type = 0;
            key = null;
            valueOffset = 0;
            childrenOffset = 0;
            endOffset = 0;

            if (offset > limit || limit - offset < 6 || offset + 6 > size)
                return false;

            int length = ByteOps.ReadU16(data, offset);
            valueLength = ByteOps.ReadU16(data, offset + 2);
            type = ByteOps.ReadU16(data, offset + 4);
            if (length < 6 || offset + length > limit)
                return false;

            int keyCapacity = (length - 6) / 2;
            char[] characters = new char[keyCapacity];
            int found = -1;
            for (int i = 0; i < keyCapacity; i++)
            {
                char character = (char)ByteOps.ReadU16(data, offset + 6 + i * 2);
                characters[i] = character;
                if (character == '\0')
                {
                    found = i;
                    break;
                }
            }
            if (found < 0)
                return false;
            key = new string(characters, 0, found);

            valueOffset = ByteOps.Align4(offset + 6 + (found + 1) * 2);
            long valueBytes = type == 1 ? (long)valueLength * 2 : valueLength;
            if (valueOffset > offset + length)
                valueOffset = offset + length;
            else if (valueOffset + valueBytes > offset + length)
                valueBytes = offset + length - valueOffset;

            childrenOffset = ByteOps.Align4((int)(valueOffset + valueBytes));
            endOffset = offset + length;
            return true;
        }

        /// <summary>"2.3.4.5" -> two packed 16-bit pairs; missing parts are zero.</summary>
        internal static void ParseVersionNumber(string text, out uint mostSignificant,
                                                out uint leastSignificant)
        {
            uint[] parts = new uint[4];
            int index = 0;
            int at = 0;
            while (index < 4 && text != null && at < text.Length)
            {
                while (at < text.Length && char.IsWhiteSpace(text[at]))
                    at++;

                bool negative = false;
                if (at < text.Length && (text[at] == '+' || text[at] == '-'))
                {
                    negative = text[at] == '-';
                    at++;
                }

                int digits = at;
                ulong value = 0;
                while (at < text.Length && text[at] >= '0' && text[at] <= '9')
                {
                    value = value * 10 + (ulong)(text[at] - '0');
                    if (value > uint.MaxValue)
                        value = uint.MaxValue;
                    at++;
                }
                if (at == digits)
                    break;

                parts[index++] = negative ? unchecked((uint)(0UL - value)) : (uint)value;
                if (at < text.Length && text[at] == '.')
                    at++;
                else
                    break;
            }

            mostSignificant = ((parts[0] & 0xFFFF) << 16) | (parts[1] & 0xFFFF);
            leastSignificant = ((parts[2] & 0xFFFF) << 16) | (parts[3] & 0xFFFF);
        }

        // ------------------------------------------------------------ writing

        internal static byte[] Build(VersionFieldSet fields, FixedFileInfo previous,
                                     bool hasPrevious)
        {
            ByteBuilder builder = new ByteBuilder();
            FixedFileInfo info = FixedInfoFor(fields, previous, hasPrevious);

            int root = builder.OpenBlock(FixedFileInfo.Size, 0, "VS_VERSION_INFO");
            info.WriteTo(builder);

            int fileInfo = builder.OpenBlock(0, 1, "StringFileInfo");
            int table = builder.OpenBlock(0, 1, "040904B0");

            for (int i = 0; i < CanonicalFields.Length; i++)
            {
                string name = CanonicalFields[i];
                string value = fields.Get(name);

                // The shell's version property provider discards the whole
                // string table when 'FileVersion' is missing, so a file packed
                // with only e.g. FileDescription would show no version page at
                // all. Emit the fixed version as its own string in that case:
                // it says the same thing VS_FIXEDFILEINFO already declares.
                if (value == null && string.Equals(name, "FileVersion",
                                                   StringComparison.OrdinalIgnoreCase))
                    value = FormatNumber(info.FileVersionMS, info.FileVersionLS);
                else if (value == null && string.Equals(name, "ProductVersion",
                                                        StringComparison.OrdinalIgnoreCase))
                    value = FormatNumber(info.ProductVersionMS, info.ProductVersionLS);

                if (value != null)
                    WriteString(builder, name, value);
            }

            // Keep fields this library does not know about (PrivateBuild...).
            for (int i = 0; i < fields.Count; i++)
            {
                if (IsCanonical(fields.NameAt(i)))
                    continue;
                WriteString(builder, fields.NameAt(i), fields.ValueAt(i));
            }

            builder.CloseBlock(table);
            builder.CloseBlock(fileInfo);

            int varFileInfo = builder.OpenBlock(0, 1, "VarFileInfo");
            int translation = builder.OpenBlock(4, 0, "Translation");
            builder.WriteU16((ushort)Language);
            builder.WriteU16((ushort)CodePage);
            builder.CloseBlock(translation);
            builder.CloseBlock(varFileInfo);

            // The root is patched last: its length covers every child above.
            builder.Align4();
            builder.PatchLength(root);
            return builder.ToArray();
        }

        private static FixedFileInfo FixedInfoFor(VersionFieldSet fields, FixedFileInfo previous,
                                                  bool hasPrevious)
        {
            FixedFileInfo info = hasPrevious ? previous : FixedFileInfo.CreateDefault();
            info.Signature = FixedFileInfo.SignatureValue;
            info.StrucVersion = 0x00010000;

            string text = fields.Get("FileVersion");
            if (text != null)
                ParseVersionNumber(text, out info.FileVersionMS, out info.FileVersionLS);
            text = fields.Get("ProductVersion");
            if (text != null)
                ParseVersionNumber(text, out info.ProductVersionMS, out info.ProductVersionLS);
            return info;
        }

        private static void WriteString(ByteBuilder builder, string name, string value)
        {
            int characters = value.Length + 1;
            if (characters > 0xFFFF)
                throw new InvalidDataException("error: version field '" + name + "' is too long");

            // wValueLength of a text block counts characters, the NUL included.
            int start = builder.OpenBlock((ushort)characters, 1, name);
            builder.WriteUtf16Z(value);
            builder.CloseBlock(start);
        }

        private static bool IsCanonical(string name)
        {
            for (int i = 0; i < CanonicalFields.Length; i++)
            {
                if (string.Equals(name, CanonicalFields[i], StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static string FormatNumber(uint mostSignificant, uint leastSignificant)
        {
            return string.Format(CultureInfo.InvariantCulture, "{0}.{1}.{2}.{3}",
                                 (mostSignificant >> 16) & 0xFFFF, mostSignificant & 0xFFFF,
                                 (leastSignificant >> 16) & 0xFFFF, leastSignificant & 0xFFFF);
        }
    }
}
