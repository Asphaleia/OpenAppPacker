using System;
using System.IO;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>
    /// Growable little-endian buffer used to serialise VS_VERSIONINFO. That
    /// structure is a tree of blocks that each carry their own byte length, so
    /// a block is opened with a placeholder length and patched once all of its
    /// children have been written.
    /// </summary>
    internal sealed class ByteBuilder
    {
        private byte[] _data = new byte[256];
        private int _length;

        internal int Length
        {
            get { return _length; }
        }

        internal void WriteU16(ushort value)
        {
            Ensure(2);
            ByteOps.WriteU16(_data, _length, value);
            _length += 2;
        }

        internal void WriteU32(uint value)
        {
            Ensure(4);
            ByteOps.WriteU32(_data, _length, value);
            _length += 4;
        }

        internal void WriteBytes(byte[] source, int offset, int count)
        {
            if (count <= 0)
                return;
            Ensure(count);
            Buffer.BlockCopy(source, offset, _data, _length, count);
            _length += count;
        }

        /// <summary>UTF-16LE characters followed by the mandatory NUL terminator.</summary>
        internal void WriteUtf16Z(string text)
        {
            Ensure(text.Length * 2 + 2);
            for (int i = 0; i < text.Length; i++)
            {
                _data[_length++] = (byte)text[i];
                _data[_length++] = (byte)(text[i] >> 8);
            }
            _data[_length++] = 0;
            _data[_length++] = 0;
        }

        internal void Align4()
        {
            while ((_length & 3) != 0)
            {
                Ensure(1);
                _data[_length++] = 0;
            }
        }

        /// <summary>
        /// Writes a block header plus its NUL-terminated key and returns the
        /// offset whose length field must be patched when the block closes.
        /// </summary>
        internal int OpenBlock(ushort valueLength, ushort type, string key)
        {
            int start = _length;
            WriteU16(0);
            WriteU16(valueLength);
            WriteU16(type);
            WriteUtf16Z(key);
            Align4();
            return start;
        }

        internal void PatchLength(int start)
        {
            int length = _length - start;
            if (length < 0 || length > 0xFFFF)
                throw new InvalidDataException("error: the version resource block exceeds 64 KiB");
            ByteOps.WriteU16(_data, start, (ushort)length);
        }

        internal void CloseBlock(int start)
        {
            Align4();
            PatchLength(start);
        }

        internal byte[] ToArray()
        {
            byte[] copy = new byte[_length];
            Buffer.BlockCopy(_data, 0, copy, 0, _length);
            return copy;
        }

        private void Ensure(int extra)
        {
            int needed = _length + extra;
            if (needed <= _data.Length)
                return;
            int capacity = _data.Length;
            while (capacity < needed)
                capacity *= 2;
            byte[] grown = new byte[capacity];
            Buffer.BlockCopy(_data, 0, grown, 0, _length);
            _data = grown;
        }
    }
}
