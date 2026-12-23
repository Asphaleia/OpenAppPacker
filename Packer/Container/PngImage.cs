/*
 * PngImage.cs -- the splash-image gate both front ends share.
 *
 * The container's splash block is a PNG by definition (Stub\docs describes the
 * decoder), so a splash has to be a real PNG and nothing else. The size and
 * dimension caps are deliberately generous for a startup image but finite:
 * they keep a hand-edited project from making the GUI allocate a gigabyte
 * bitmap or the packer embed an unbounded file.
 */

using System;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>Validates the PNG a splash entry carries.</summary>
    public static class PngImage
    {
        /// <summary>Largest splash file accepted, in bytes.</summary>
        public const int MaxBytes = 32 * 1024 * 1024;

        /// <summary>Largest width or height accepted, in pixels.</summary>
        public const int MaxDimension = 8192;

        private static readonly byte[] Signature =
        {
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a
        };

        /// <summary>True when the bytes start with the eight-byte PNG signature.</summary>
        public static bool HasSignature(byte[] bytes)
        {
            if (bytes == null || bytes.Length < Signature.Length)
                return false;

            for (int i = 0; i < Signature.Length; i++)
            {
                if (bytes[i] != Signature[i])
                    return false;
            }

            return true;
        }

        /// <summary>
        /// Validates a splash image. On failure <paramref name="problem"/> is a
        /// sentence fragment suitable for "Splash image 'x' " + problem.
        /// </summary>
        public static bool TryValidate(byte[] bytes, out string problem)
        {
            problem = null;

            if (bytes == null || bytes.Length == 0)
            {
                problem = "is empty";
                return false;
            }

            if (bytes.Length > MaxBytes)
            {
                problem = "is " + bytes.Length + " bytes; the maximum splash size is " + MaxBytes + " bytes";
                return false;
            }

            if (!HasSignature(bytes))
            {
                problem = "is not a PNG (bad signature); save the splash as a .png file";
                return false;
            }

            /* signature (8) + chunk length (4) + "IHDR" (4) + 13 data bytes */
            if (bytes.Length < 8 + 4 + 4 + 13 ||
                bytes[12] != (byte)'I' || bytes[13] != (byte)'H' || bytes[14] != (byte)'D' ||
                bytes[15] != (byte)'R')
            {
                problem = "is not a valid PNG (no IHDR header)";
                return false;
            }

            uint width = ReadBigEndianU32(bytes, 16);
            uint height = ReadBigEndianU32(bytes, 20);

            if (width == 0 || height == 0)
            {
                problem = "has a zero width or height";
                return false;
            }

            if (width > MaxDimension || height > MaxDimension)
            {
                problem = "is " + width + "x" + height +
                          "; the maximum splash dimension is " + MaxDimension + "x" + MaxDimension;
                return false;
            }

            return true;
        }

        private static uint ReadBigEndianU32(byte[] bytes, int offset)
        {
            return ((uint)bytes[offset] << 24) | ((uint)bytes[offset + 1] << 16) |
                   ((uint)bytes[offset + 2] << 8) | bytes[offset + 3];
        }
    }
}
