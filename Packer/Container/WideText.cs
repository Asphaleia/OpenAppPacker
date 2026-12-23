/*
 * WideText.cs -- UTF-16LE serialization for container strings.
 *
 * wchar_t is two bytes on Windows and the format stores those code units
 * verbatim, so this deliberately copies char values one at a time rather than
 * going through Encoding.Unicode: a lone surrogate in a path is preserved
 * exactly as the C builder would have written it, instead of being replaced
 * with U+FFFD.
 */

using System;

namespace OpenAppPacker.Packing.Container
{
    internal static class WideText
    {
        /// <summary>Serializes a string as UTF-16LE code units, optionally with a trailing NUL.</summary>
        public static byte[] GetBytes(string value, bool terminate)
        {
            int chars = value.Length + (terminate ? 1 : 0);
            byte[] bytes = new byte[chars * 2];

            for (int i = 0; i < value.Length; i++)
            {
                char ch = value[i];

                bytes[i * 2] = (byte)ch;
                bytes[i * 2 + 1] = (byte)(ch >> 8);
            }

            return bytes;
        }

        /// <summary>Writes the code units of <paramref name="value"/> at <paramref name="offset"/>.</summary>
        public static void Write(byte[] buffer, int offset, string value, bool terminate)
        {
            for (int i = 0; i < value.Length; i++)
            {
                char ch = value[i];

                buffer[offset + i * 2] = (byte)ch;
                buffer[offset + i * 2 + 1] = (byte)(ch >> 8);
            }

            if (terminate)
            {
                buffer[offset + value.Length * 2] = 0;
                buffer[offset + value.Length * 2 + 1] = 0;
            }
        }

        /// <summary>
        /// Reads a NUL-terminated wide field. Rejects an odd length, an empty
        /// field, an embedded NUL and a missing terminator -- the same rules the
        /// stub's valid_wide_field() enforces before it hands out a path.
        /// </summary>
        public static string ReadField(byte[] buffer, int offset, int byteLength)
        {
            int chars = CheckField(buffer, offset, byteLength);

            return new string(DecodeChars(buffer, offset, chars - 1));
        }

        /// <summary>Checks a wide field and returns its character count including the NUL.</summary>
        public static int CheckField(byte[] buffer, int offset, int byteLength)
        {
            if (byteLength < 2 || (byteLength & 1) != 0)
                throw new InvalidOperationException("wide field length is not a positive even byte count");

            int chars = byteLength / 2;

            for (int i = 0; i < chars; i++)
            {
                char ch = ReadChar(buffer, offset + i * 2);

                if (ch == '\0')
                {
                    if (i != chars - 1)
                        throw new InvalidOperationException("wide field contains an embedded NUL");
                    return chars;
                }
            }

            throw new InvalidOperationException("wide field is not NUL-terminated");
        }

        /// <summary>
        /// Reads a bare wide run (no terminator). Rejects an odd byte count, an
        /// over-long run and any NUL, mirroring valid_wide_run() in container.c.
        /// </summary>
        public static string ReadRun(byte[] buffer, int offset, int byteLength)
        {
            if (byteLength == 0)
                return string.Empty;
            if ((byteLength & 1) != 0 || byteLength > ContainerFormat.MaxExtraChars * 2)
                throw new InvalidOperationException("wide run has an invalid byte length");

            int chars = byteLength / 2;

            for (int i = 0; i < chars; i++)
            {
                if (ReadChar(buffer, offset + i * 2) == '\0')
                    throw new InvalidOperationException("wide run contains a NUL");
            }

            return new string(DecodeChars(buffer, offset, chars));
        }

        private static char[] DecodeChars(byte[] buffer, int offset, int charCount)
        {
            char[] chars = new char[charCount];

            for (int i = 0; i < charCount; i++)
                chars[i] = ReadChar(buffer, offset + i * 2);
            return chars;
        }

        private static char ReadChar(byte[] buffer, int offset)
        {
            return (char)(buffer[offset] | (buffer[offset + 1] << 8));
        }
    }
}
