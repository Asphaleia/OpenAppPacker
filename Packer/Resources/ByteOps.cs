using System;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>
    /// Little-endian reads and writes plus the alignment arithmetic the PE
    /// headers use. Everything works on plain byte arrays so the resource
    /// rewriter carries no dependency on a third-party PE library.
    /// </summary>
    internal static class ByteOps
    {
        internal static ushort ReadU16(byte[] buffer, int offset)
        {
            return (ushort)(buffer[offset] | (buffer[offset + 1] << 8));
        }

        internal static uint ReadU32(byte[] buffer, int offset)
        {
            return (uint)(buffer[offset]
                          | (buffer[offset + 1] << 8)
                          | (buffer[offset + 2] << 16)
                          | (buffer[offset + 3] << 24));
        }

        internal static void WriteU16(byte[] buffer, int offset, ushort value)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
        }

        internal static void WriteU32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
            buffer[offset + 2] = (byte)(value >> 16);
            buffer[offset + 3] = (byte)(value >> 24);
        }

        /// <summary>Rounds up to the next multiple of four; resource blocks are DWORD aligned.</summary>
        internal static int Align4(int value)
        {
            return (value + 3) & ~3;
        }

        internal static long AlignUp(long value, long alignment)
        {
            return (value + alignment - 1) & ~(alignment - 1);
        }

        internal static bool IsPowerOfTwo(uint value)
        {
            return value != 0 && (value & (value - 1)) == 0;
        }
    }
}
