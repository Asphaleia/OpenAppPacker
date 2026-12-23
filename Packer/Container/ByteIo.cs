/*
 * ByteIo.cs -- little-endian primitives.
 *
 * The container is byte-oriented and its records are not naturally aligned
 * inside the file, so every access goes through these helpers instead of
 * BitConverter (which is host-endian) or struct overlays.
 */

using System;

namespace OpenAppPacker.Packing.Container
{
    internal static class ByteIo
    {
        public static uint ReadU32(byte[] buffer, int offset)
        {
            return (uint)(buffer[offset] |
                          (buffer[offset + 1] << 8) |
                          (buffer[offset + 2] << 16) |
                          (buffer[offset + 3] << 24));
        }

        public static ulong ReadU64(byte[] buffer, int offset)
        {
            return (ulong)ReadU32(buffer, offset) |
                   ((ulong)ReadU32(buffer, offset + 4) << 32);
        }

        public static void WriteU32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
            buffer[offset + 2] = (byte)(value >> 16);
            buffer[offset + 3] = (byte)(value >> 24);
        }

        public static void WriteU64(byte[] buffer, int offset, ulong value)
        {
            WriteU32(buffer, offset, (uint)value);
            WriteU32(buffer, offset + 4, (uint)(value >> 32));
        }
    }
}
