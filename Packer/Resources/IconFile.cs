using System;
using System.Collections.Generic;
using System.IO;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>One image inside an .ico container.</summary>
    internal sealed class IconImage
    {
        internal byte[] Data;
        internal byte Width;
        internal byte Height;
        internal byte ColorCount;
        internal byte Reserved;
        internal ushort Planes;
        internal ushort BitCount;
    }

    /// <summary>
    /// Reads an .ico container (ICONDIR + ICONDIRENTRY per image).
    ///
    /// Each image is kept verbatim: a DIB entry already starts with its
    /// BITMAPINFOHEADER, which is exactly the RT_ICON payload, and a PNG entry
    /// is stored as the PNG stream. A 256-pixel image carries 0 in the
    /// width/height byte, which is also what GRPICONDIR expects.
    /// </summary>
    internal static class IconFile
    {
        private const int MaxImages = 64;
        private const long MaxImageBytes = 32L * 1024L * 1024L;

        internal static List<IconImage> Parse(byte[] ico)
        {
            if (ico == null)
                throw new ArgumentNullException("ico");
            if (ico.Length < 6)
                throw new InvalidDataException("error: the icon is not an .ico file (too short)");

            ushort reserved = ByteOps.ReadU16(ico, 0);
            ushort type = ByteOps.ReadU16(ico, 2);
            ushort count = ByteOps.ReadU16(ico, 4);
            if (reserved != 0 || type != 1 || count == 0)
                throw new InvalidDataException("error: the icon is not an .ico file (bad header)");
            if (count > MaxImages)
                throw new InvalidDataException("error: the icon holds more than " + MaxImages + " images");
            if (ico.Length < 6 + count * 16)
                throw new InvalidDataException("error: the icon ends before its image directory");

            List<IconImage> images = new List<IconImage>(count);
            long total = 0;
            for (int i = 0; i < count; i++)
            {
                int entry = 6 + i * 16;
                uint bytes = ByteOps.ReadU32(ico, entry + 8);
                uint offset = ByteOps.ReadU32(ico, entry + 12);
                if (bytes == 0 || (ulong)offset + bytes > (ulong)ico.Length)
                    throw new InvalidDataException("error: icon image " + i + " points outside the file");

                total += bytes;
                if (total > MaxImageBytes)
                    throw new InvalidDataException("error: the icon holds more than 32 MiB of image data");

                IconImage image = new IconImage();
                image.Data = new byte[bytes];
                Buffer.BlockCopy(ico, (int)offset, image.Data, 0, (int)bytes);
                image.Width = ico[entry];
                image.Height = ico[entry + 1];
                image.ColorCount = ico[entry + 2];
                image.Reserved = ico[entry + 3];
                image.Planes = ByteOps.ReadU16(ico, entry + 4);
                image.BitCount = ByteOps.ReadU16(ico, entry + 6);
                images.Add(image);
            }
            return images;
        }

        /// <summary>
        /// Builds the RT_GROUP_ICON payload (GRPICONDIR) that names images
        /// 1..n, matching the ids <see cref="PeResourcePatcher"/> assigns to the
        /// RT_ICON entries.
        /// </summary>
        internal static byte[] BuildGroupIcon(IList<IconImage> images)
        {
            byte[] group = new byte[6 + images.Count * 14];
            ByteOps.WriteU16(group, 0, 0);                       // reserved
            ByteOps.WriteU16(group, 2, 1);                       // type: icon
            ByteOps.WriteU16(group, 4, (ushort)images.Count);
            for (int i = 0; i < images.Count; i++)
            {
                int entry = 6 + i * 14;
                group[entry] = images[i].Width;
                group[entry + 1] = images[i].Height;
                group[entry + 2] = images[i].ColorCount;
                group[entry + 3] = images[i].Reserved;
                ByteOps.WriteU16(group, entry + 4, images[i].Planes);
                ByteOps.WriteU16(group, entry + 6, images[i].BitCount);
                ByteOps.WriteU32(group, entry + 8, (uint)images[i].Data.Length);
                ByteOps.WriteU16(group, entry + 12, (ushort)(i + 1));
            }
            return group;
        }
    }
}
