using System;
using System.Globalization;
using System.Text;
using OpenAppPacker.Packing.Container;

namespace OpenAppPacker.Cli
{
    /// <summary>Human-readable rendering of registry kinds and data, shared by pack and info.</summary>
    internal static class RegistryText
    {
        public static string KindName(RegKind kind)
        {
            switch (kind)
            {
                case RegKind.None: return "REG_NONE";
                case RegKind.String: return "REG_SZ";
                case RegKind.ExpandString: return "REG_EXPAND_SZ";
                case RegKind.Binary: return "REG_BINARY";
                case RegKind.DWord: return "REG_DWORD";
                case RegKind.DWordBigEndian: return "REG_DWORD_BIG_ENDIAN";
                case RegKind.MultiString: return "REG_MULTI_SZ";
                case RegKind.ResourceList: return "REG_RESOURCE_LIST";
                case RegKind.FullResourceDescriptor: return "REG_FULL_RESOURCE_DESCRIPTOR";
                case RegKind.ResourceRequirementsList: return "REG_RESOURCE_REQUIREMENTS_LIST";
                case RegKind.QWord: return "REG_QWORD";
                default: return (uint)kind == 6u ? "REG_LINK" : "REG_" + ((uint)kind).ToString(CultureInfo.InvariantCulture);
            }
        }

        /// <summary>"key [name] REG_SZ = \"text\"" for one value.</summary>
        public static string Describe(string keyPath, string valueName, RegKind kind, byte[] data)
        {
            string label = string.IsNullOrEmpty(valueName) ? "(default)" : valueName;

            return keyPath + " [" + label + "] " + KindName(kind) + " = " + Value(kind, data);
        }

        public static string Value(RegKind kind, byte[] data)
        {
            switch (kind)
            {
                case RegKind.String:
                case RegKind.ExpandString:
                    return Quote(Utf16(data));
                case RegKind.MultiString:
                    return MultiString(data);
                case RegKind.DWord:
                    if (data.Length == 4)
                    {
                        return FormatDWord(BitConverter.ToUInt32(data, 0));
                    }
                    break;
                case RegKind.DWordBigEndian:
                    if (data.Length == 4)
                    {
                        uint bigEndian = ((uint)data[0] << 24) | ((uint)data[1] << 16) | ((uint)data[2] << 8) | data[3];
                        return FormatDWord(bigEndian);
                    }
                    break;
                case RegKind.QWord:
                    if (data.Length == 8)
                    {
                        return BitConverter.ToUInt64(data, 0).ToString(CultureInfo.InvariantCulture);
                    }
                    break;
            }

            return Hex(data);
        }

        private static string FormatDWord(uint value)
        {
            return "0x" + value.ToString("x8", CultureInfo.InvariantCulture) +
                   " (" + value.ToString(CultureInfo.InvariantCulture) + ")";
        }

        public static string Quote(string text)
        {
            return "\"" + text.Replace("\"", "\\\"") + "\"";
        }

        public static string Utf16(byte[] data)
        {
            if (data == null || data.Length == 0)
            {
                return string.Empty;
            }

            int length = data.Length & ~1;

            if (length >= 2 && data[length - 1] == 0 && data[length - 2] == 0)
            {
                length -= 2;
            }

            return Encoding.Unicode.GetString(data, 0, length);
        }

        public static string Hex(byte[] data)
        {
            if (data == null || data.Length == 0)
            {
                return "(empty)";
            }

            var builder = new StringBuilder();
            int shown = Math.Min(data.Length, 32);

            for (int i = 0; i < shown; i++)
            {
                if (i != 0)
                {
                    builder.Append(' ');
                }

                builder.Append(data[i].ToString("x2", CultureInfo.InvariantCulture));
            }

            if (data.Length > shown)
            {
                builder.Append(" ... (").Append(data.Length.ToString(CultureInfo.InvariantCulture))
                       .Append(" bytes)");
            }

            return builder.ToString();
        }

        private static string MultiString(byte[] data)
        {
            if (data == null || data.Length == 0)
            {
                return "(empty)";
            }

            var parts = new StringBuilder();
            int start = 0;

            while (start + 1 < data.Length)
            {
                int end = start;

                while (end + 1 < data.Length && (data[end] != 0 || data[end + 1] != 0))
                {
                    end += 2;
                }

                if (end == start)
                {
                    break;
                }

                if (parts.Length != 0)
                {
                    parts.Append(", ");
                }

                parts.Append(Quote(Encoding.Unicode.GetString(data, start, end - start)));
                start = end + 2;
            }

            return parts.Length == 0 ? "(empty)" : parts.ToString();
        }
    }
}
