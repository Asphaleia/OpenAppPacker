/*
 * ZlibCodec.cs -- zlib (RFC 1950) framing around System.IO.Compression.
 *
 * The stub only ever inflates: cag_inflate_zlib() in inflate.c requires a
 * 0x78 0x9C header, rejects a preset dictionary, inflates the raw DEFLATE body
 * and verifies the big-endian Adler-32 trailer over the *uncompressed* bytes.
 *
 * On .NET Framework, DeflateStream emits raw DEFLATE (RFC 1951) -- no zlib
 * header, no checksum. So the framing is added here: the 0x78 0x9C header that
 * also selects the 32 KiB window and the "default" level, and the Adler-32
 * trailer. DeflateStream's output is byte-aligned at the end of the final
 * block, which is exactly where the stub's reader expects the trailer.
 *
 * Compress uses CompressionLevel.Optimal. Byte-identity with the C deflater is
 * not a goal (different LZ77 parsers); readability by the stub is.
 */

using System;
using System.IO;
using System.IO.Compression;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>zlib-framed DEFLATE, the only compression the stub's reader accepts.</summary>
    public static class ZlibCodec
    {
        private const byte HeaderCm = 0x78; /* CM = deflate, CINFO = 32 KiB window */
        private const byte HeaderFlg = 0x9C; /* FLEVEL = default, FCHECK makes 0x789C % 31 == 0 */

        /// <summary>
        /// Compresses <paramref name="data"/> into a zlib stream the stub can
        /// decode: 0x78 0x9C, raw DEFLATE, Adler-32 of the input.
        /// </summary>
        public static byte[] Compress(byte[] data)
        {
            if (data == null)
                throw new ArgumentNullException("data");

            using (MemoryStream output = new MemoryStream(data.Length / 2 + 64))
            {
                output.WriteByte(HeaderCm);
                output.WriteByte(HeaderFlg);

                using (DeflateStream deflate = new DeflateStream(output, CompressionLevel.Optimal, true))
                    deflate.Write(data, 0, data.Length);

                uint adler = Adler32(data, 0, data.Length);

                output.WriteByte((byte)(adler >> 24));
                output.WriteByte((byte)(adler >> 16));
                output.WriteByte((byte)(adler >> 8));
                output.WriteByte((byte)adler);

                return output.ToArray();
            }
        }

        /// <summary>
        /// Inflates a zlib stream that must expand to exactly
        /// <paramref name="expectedSize"/> bytes, verifying the header and the
        /// Adler-32 trailer. Used by the reader so a packer bug surfaces at pack
        /// time rather than inside the stub.
        /// </summary>
        public static byte[] Decompress(byte[] stream, int expectedSize)
        {
            if (stream == null)
                throw new ArgumentNullException("stream");
            if (stream.Length < 6)
                throw new InvalidDataException("zlib stream is shorter than its header and trailer");
            if ((stream[0] & 0x0f) != 8)
                throw new InvalidDataException("zlib stream does not use DEFLATE");
            if (((stream[0] << 8) | stream[1]) % 31 != 0)
                throw new InvalidDataException("zlib header checksum is wrong");
            if ((stream[1] & 0x20) != 0)
                throw new InvalidDataException("zlib stream asks for a preset dictionary");
            if (expectedSize <= 0)
                throw new InvalidDataException("compressed entry has no logical size");

            byte[] result = new byte[expectedSize];
            int written = 0;

            using (MemoryStream input = new MemoryStream(stream, 2, stream.Length - 6, false))
            using (DeflateStream deflate = new DeflateStream(input, CompressionMode.Decompress))
            {
                while (written < expectedSize)
                {
                    int read = deflate.Read(result, written, expectedSize - written);

                    if (read <= 0)
                        break;
                    written += read;
                }

                if (written == expectedSize)
                {
                    /* A stream that keeps producing bytes after the promised
                     * size is corrupt, not merely padded. */
                    byte[] extra = new byte[1];

                    if (deflate.Read(extra, 0, 1) > 0)
                        throw new InvalidDataException("zlib stream expands past the entry's logical size");
                }
            }

            if (written != expectedSize)
                throw new InvalidDataException("zlib stream expands to " + written + " bytes, expected " + expectedSize);

            uint stored = ((uint)stream[stream.Length - 4] << 24) |
                          ((uint)stream[stream.Length - 3] << 16) |
                          ((uint)stream[stream.Length - 2] << 8) |
                          stream[stream.Length - 1];

            if (stored != Adler32(result, 0, result.Length))
                throw new InvalidDataException("zlib Adler-32 trailer does not match the inflated bytes");

            return result;
        }

        /// <summary>Adler-32 over a byte range, the checksum every zlib stream carries.</summary>
        public static uint Adler32(byte[] data, int offset, int count)
        {
            if (data == null)
                throw new ArgumentNullException("data");
            if (offset < 0 || count < 0 || offset > data.Length - count)
                throw new ArgumentOutOfRangeException("count");

            const uint ModAdler = 65521u;
            const int NMax = 5552; /* largest n such that 255n(n+1)/2 + (n+1)(65520) fits in 32 bits */

            uint a = 1;
            uint b = 0;
            int end = offset + count;
            int position = offset;

            while (position < end)
            {
                int chunk = end - position;

                if (chunk > NMax)
                    chunk = NMax;
                for (int i = 0; i < chunk; i++)
                {
                    a += data[position + i];
                    b += a;
                }
                a %= ModAdler;
                b %= ModAdler;
                position += chunk;
            }

            return (b << 16) | a;
        }
    }
}
