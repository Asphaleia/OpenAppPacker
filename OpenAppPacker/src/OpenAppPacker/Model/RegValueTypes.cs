using System;
using Microsoft.Win32;

namespace OpenAppPacker.Model
{
    /// <summary>
    /// The registry value types the page can create: the common types first in the
    /// New submenu, followed by the remaining Win32 value types that the container and
    /// stub carry and serve verbatim.
    /// REG_LINK is excluded: the container carries no REG_OPTION_CREATE_LINK key flag and
    /// Stub/src/reg_hooks.c does not follow symlink targets on NtOpenKey/NtCreateKey.
    /// </summary>
    internal static class RegValueTypes
    {
        /// <summary>Common types first, then the remaining Windows value types the stub serves.</summary>
        public static readonly RegValueKind[] Creatable =
        {
            RegValueKind.String,
            RegValueKind.Binary,
            RegValueKind.DWord,
            RegValueKind.QWord,
            RegValueKind.MultiString,
            RegValueKind.ExpandString,
            RegValueKind.DWordBigEndian,
            RegValueKind.None,
            RegValueKind.ResourceList,
            RegValueKind.FullResourceDescriptor,
            RegValueKind.ResourceRequirementsList
        };

        /// <summary>Caption of a type in the New submenu and type dropdown.</summary>
        public static string MenuText(RegValueKind kind)
        {
            switch (kind)
            {
                case RegValueKind.None: return "None Value (REG_NONE)";
                case RegValueKind.String: return "String Value";
                case RegValueKind.Binary: return "Binary Value";
                case RegValueKind.DWord: return "DWORD (32-bit) Value";
                case RegValueKind.DWordBigEndian: return "DWORD (32-bit Big-Endian) Value";
                case RegValueKind.QWord: return "QWORD (64-bit) Value";
                case RegValueKind.MultiString: return "Multi-String Value";
                case RegValueKind.ExpandString: return "Expandable String Value";
                case RegValueKind.ResourceList: return "Resource List Value (REG_RESOURCE_LIST)";
                case RegValueKind.FullResourceDescriptor: return "Full Resource Descriptor (REG_FULL_RESOURCE_DESCRIPTOR)";
                case RegValueKind.ResourceRequirementsList: return "Resource Requirements List (REG_RESOURCE_REQUIREMENTS_LIST)";
                case RegValueKind.Link: return "Symbolic Link Value (Unsupported)";
                default: return kind.ToString();
            }
        }

        /// <summary>True for the value kinds the page can create and edit.</summary>
        public static bool IsCreatable(RegValueKind kind)
        {
            for (int i = 0; i < Creatable.Length; i++)
            {
                if (Creatable[i] == kind) return true;
            }
            return false;
        }

        /// <summary>The empty value a new entry starts with before the user edits it.</summary>
        public static void SetDefaultData(VirtualValueNode value)
        {
            if (value == null) return;
            value.StringData = string.Empty;
            value.DwordData = 0;
            value.QwordData = 0;
            value.BinaryData = new byte[0];
        }

        /// <summary>True when the value carries its text in StringData.</summary>
        public static bool IsText(RegValueKind kind)
        {
            return kind == RegValueKind.String || kind == RegValueKind.ExpandString ||
                   kind == RegValueKind.MultiString;
        }

        /// <summary>True when the value carries a 32-bit integer in DwordData.</summary>
        public static bool IsDWord(RegValueKind kind)
        {
            return kind == RegValueKind.DWord || kind == RegValueKind.DWordBigEndian;
        }

        /// <summary>True when the value stores raw byte data in BinaryData.</summary>
        public static bool IsBinary(RegValueKind kind)
        {
            return kind == RegValueKind.None ||
                   kind == RegValueKind.Binary ||
                   kind == RegValueKind.ResourceList ||
                   kind == RegValueKind.FullResourceDescriptor ||
                   kind == RegValueKind.ResourceRequirementsList;
        }

        /// <summary>Maps Windows raw byte-blob registry value kinds to project value kinds.</summary>
        public static bool TryMapBinaryKind(RegistryValueKind kind, out RegValueKind mapped)
        {
            switch (kind)
            {
                case RegistryValueKind.None:
                    mapped = RegValueKind.None;
                    return true;
                case RegistryValueKind.Binary:
                    mapped = RegValueKind.Binary;
                    return true;
                case (RegistryValueKind)8: // REG_RESOURCE_LIST
                    mapped = RegValueKind.ResourceList;
                    return true;
                case (RegistryValueKind)9: // REG_FULL_RESOURCE_DESCRIPTOR
                    mapped = RegValueKind.FullResourceDescriptor;
                    return true;
                case (RegistryValueKind)10: // REG_RESOURCE_REQUIREMENTS_LIST
                    mapped = RegValueKind.ResourceRequirementsList;
                    return true;
                default:
                    mapped = RegValueKind.Binary;
                    return false;
            }
        }

        /// <summary>Encodes a 32-bit unsigned integer in big-endian byte order for REG_DWORD_BIG_ENDIAN.</summary>
        public static byte[] EncodeBigEndianDWord(uint value)
        {
            return new byte[]
            {
                (byte)(value >> 24),
                (byte)(value >> 16),
                (byte)(value >> 8),
                (byte)value
            };
        }

        /// <summary>Decodes big-endian bytes (up to four) into a 32-bit unsigned integer.</summary>
        public static uint DecodeBigEndianDWord(byte[] data)
        {
            if (data == null || data.Length == 0) return 0;

            uint value = 0;
            int count = Math.Min(data.Length, 4);
            for (int i = 0; i < count; i++)
            {
                value = (value << 8) | data[i];
            }
            return value;
        }
    }

    /// <summary>
    /// Key-name rules shared by the New Key command, inline renames and the property grid.
    /// The registry allows almost anything in a key name except a separator, so that is
    /// the only character the page refuses outright; empty and control characters are
    /// rejected because the tree cannot show them.
    /// </summary>
    internal static class RegKeyNames
    {
        /// <summary>Returns a message describing why <paramref name="name"/> is not a key name, or null.</summary>
        public static string Validate(string name)
        {
            string trimmed = (name ?? string.Empty).Trim();
            if (trimmed.Length == 0) return Strings.RegKeyNameRequired;
            if (trimmed.IndexOf('\\') >= 0) return Strings.RegKeyNameContainsSeparator;
            for (int i = 0; i < trimmed.Length; i++)
            {
                if (char.IsControl(trimmed[i])) return Strings.RegKeyNameContainsControl;
            }
            return null;
        }
    }
}
