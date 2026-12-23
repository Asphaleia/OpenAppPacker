using System;
using System.IO;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>
    /// A mutable view over one PE32 / PE32+ image. Only the handful of header
    /// fields the resource writer touches are interpreted; every offset is
    /// bounds checked against the buffer before it is used.
    ///
    /// The instance works on the array it is handed: <see cref="StripRsrc2"/>
    /// and <see cref="AddSection"/> patch the copy's headers in place, and
    /// <see cref="AddSection"/> returns a brand new image so the caller can
    /// keep the original bytes untouched until every step has succeeded.
    /// </summary>
    internal sealed class PeImage
    {
        internal const int SectionHeaderBytes = 40;
        internal const int ResourceDirectoryIndex = 2;
        internal const int MaxSections = 96;
        internal const string ResourceSectionName = ".rsrc2";

        private const int OptionalHeader32Magic = 0x10B;
        private const int OptionalHeader64Magic = 0x20B;

        private readonly byte[] _buffer;
        private int _length;

        private PeImage(byte[] buffer)
        {
            _buffer = buffer;
            _length = buffer.Length;
        }

        internal byte[] Bytes
        {
            get { return _buffer; }
        }

        /// <summary>Logical file length; shrinks when a stale '.rsrc2' is stripped.</summary>
        internal int Length
        {
            get { return _length; }
        }

        internal int NtOffset { get; private set; }
        internal int OptionalHeaderOffset { get; private set; }
        internal int OptionalHeaderSize { get; private set; }
        internal int SectionTableOffset { get; private set; }
        internal ushort OptionalHeaderMagic { get; private set; }
        internal ushort NumberOfSections { get; private set; }
        internal uint SectionAlignment { get; private set; }
        internal uint FileAlignment { get; private set; }
        internal uint SizeOfImage { get; private set; }
        internal uint SizeOfHeaders { get; private set; }
        internal uint ResourceRva { get; private set; }
        internal uint ResourceSize { get; private set; }

        internal int DataDirectoryOffset
        {
            get
            {
                return OptionalHeaderOffset
                       + (OptionalHeaderMagic == OptionalHeader64Magic ? 112 : 96);
            }
        }

        internal int ResourceDirectoryOffset
        {
            get { return DataDirectoryOffset + ResourceDirectoryIndex * 8; }
        }

        internal static PeImage Parse(byte[] data)
        {
            PeImage image;
            if (!TryParse(data, out image))
                throw new InvalidDataException("error: the stub is not a PE32 or PE32+ image");
            return image;
        }

        internal static bool TryParse(byte[] data, out PeImage image)
        {
            image = null;
            if (data == null)
                return false;
            PeImage pe = new PeImage(data);
            if (!pe.ReadHeaders())
                return false;
            image = pe;
            return true;
        }

        private bool ReadHeaders()
        {
            if (_buffer.Length < 64)
                return false;
            if (_buffer[0] != (byte)'M' || _buffer[1] != (byte)'Z')
                return false;

            uint lfanew = ByteOps.ReadU32(_buffer, 0x3C);
            if (lfanew == 0 || lfanew > (uint)(_buffer.Length - 4 - 20))
                return false;
            int nt = (int)lfanew;
            if (_buffer[nt] != (byte)'P' || _buffer[nt + 1] != (byte)'E'
                || _buffer[nt + 2] != 0 || _buffer[nt + 3] != 0)
                return false;

            ushort numberOfSections = ByteOps.ReadU16(_buffer, nt + 6);
            ushort optionalSize = ByteOps.ReadU16(_buffer, nt + 20);
            int optionalOffset = nt + 24;
            if (optionalSize < 64 || optionalOffset + optionalSize > _buffer.Length)
                return false;

            ushort magic = ByteOps.ReadU16(_buffer, optionalOffset);
            if (magic != OptionalHeader32Magic && magic != OptionalHeader64Magic)
                return false;

            uint sectionAlignment = ByteOps.ReadU32(_buffer, optionalOffset + 32);
            uint fileAlignment = ByteOps.ReadU32(_buffer, optionalOffset + 36);
            uint sizeOfImage = ByteOps.ReadU32(_buffer, optionalOffset + 56);
            uint sizeOfHeaders = ByteOps.ReadU32(_buffer, optionalOffset + 60);
            int sectionTable = optionalOffset + optionalSize;

            // The writer appends a section header and file-aligned data, so the
            // alignment rules it relies on have to hold for the input as well.
            if (numberOfSections > MaxSections)
                return false;
            if (!ByteOps.IsPowerOfTwo(sectionAlignment) || !ByteOps.IsPowerOfTwo(fileAlignment))
                return false;
            if (sectionAlignment < fileAlignment)
                return false;
            if (sectionTable + numberOfSections * SectionHeaderBytes > sizeOfHeaders)
                return false;
            if (sectionTable + numberOfSections * SectionHeaderBytes > _buffer.Length)
                return false;

            int dataDirectories = optionalOffset + (magic == OptionalHeader64Magic ? 112 : 96);
            if (dataDirectories + 3 * 8 > optionalOffset + optionalSize)
                return false;

            NtOffset = nt;
            OptionalHeaderOffset = optionalOffset;
            OptionalHeaderSize = optionalSize;
            SectionTableOffset = sectionTable;
            OptionalHeaderMagic = magic;
            NumberOfSections = numberOfSections;
            SectionAlignment = sectionAlignment;
            FileAlignment = fileAlignment;
            SizeOfImage = sizeOfImage;
            SizeOfHeaders = sizeOfHeaders;
            ResourceRva = ByteOps.ReadU32(_buffer, dataDirectories + ResourceDirectoryIndex * 8);
            ResourceSize = ByteOps.ReadU32(_buffer, dataDirectories + ResourceDirectoryIndex * 8 + 4);
            return true;
        }

        /// <summary>Section header as it sits in the file; only the fields we need.</summary>
        internal struct SectionHeader
        {
            internal uint VirtualSize;
            internal uint VirtualAddress;
            internal uint SizeOfRawData;
            internal uint PointerToRawData;
            internal uint Characteristics;
        }

        internal SectionHeader GetSection(int index)
        {
            int offset = SectionTableOffset + index * SectionHeaderBytes;
            SectionHeader section;
            section.VirtualSize = ByteOps.ReadU32(_buffer, offset + 8);
            section.VirtualAddress = ByteOps.ReadU32(_buffer, offset + 12);
            section.SizeOfRawData = ByteOps.ReadU32(_buffer, offset + 16);
            section.PointerToRawData = ByteOps.ReadU32(_buffer, offset + 20);
            section.Characteristics = ByteOps.ReadU32(_buffer, offset + 36);
            return section;
        }

        internal bool HasSectionName(int index, string name)
        {
            // A section name is eight bytes and is not required to be NUL
            // terminated when it fills them, so compare the text and demand the
            // terminator the way the C implementation did.
            if (name.Length >= 8)
                return false;
            int offset = SectionTableOffset + index * SectionHeaderBytes;
            for (int i = 0; i < name.Length; i++)
            {
                if (_buffer[offset + i] != (byte)name[i])
                    return false;
            }
            return _buffer[offset + name.Length] == 0;
        }

        internal int FindSection(string name)
        {
            int found = -1;
            for (int i = 0; i < NumberOfSections; i++)
            {
                if (HasSectionName(i, name))
                    found = i;
            }
            return found;
        }

        /// <summary>Maps an RVA to a file offset through the section table.</summary>
        internal bool TryRvaToOffset(uint rva, out int offset)
        {
            offset = 0;
            if (rva < SizeOfHeaders && rva < (uint)_length)
            {
                offset = (int)rva;
                return true;
            }

            for (int i = 0; i < NumberOfSections; i++)
            {
                SectionHeader section = GetSection(i);
                uint span = Math.Max(section.VirtualSize, section.SizeOfRawData);
                if (rva < section.VirtualAddress)
                    continue;
                if ((ulong)rva >= (ulong)section.VirtualAddress + span)
                    continue;

                ulong fileOffset = (ulong)section.PointerToRawData + (rva - section.VirtualAddress);
                if (fileOffset >= (ulong)_length)
                    return false;
                offset = (int)fileOffset;
                return true;
            }
            return false;
        }

        /// <summary>RVA the new '.rsrc2' section will be mapped at.</summary>
        internal uint NextSectionRva()
        {
            long end = SizeOfHeaders;
            for (int i = 0; i < NumberOfSections; i++)
            {
                SectionHeader section = GetSection(i);
                uint span = section.VirtualSize != 0 ? section.VirtualSize : section.SizeOfRawData;
                long sectionEnd = (long)section.VirtualAddress + span;
                if (sectionEnd > end)
                    end = sectionEnd;
            }

            long aligned = ByteOps.AlignUp(end, SectionAlignment);
            if (aligned > uint.MaxValue)
                throw new InvalidDataException("error: the image has no room for a new section");
            return (uint)aligned;
        }

        /// <summary>
        /// Drops a '.rsrc2' left by an earlier pack so the image is back to its
        /// pre-patch shape before a new one is appended. The kernel rejects an
        /// image whose section virtual addresses are not laid out back to back
        /// (STATUS_INVALID_IMAGE_FORMAT), so a patched file cannot simply grow
        /// a second resource section above the old one.
        /// </summary>
        internal void StripRsrc2()
        {
            int index = FindSection(ResourceSectionName);

            // Only the last section can be dropped by shortening the table;
            // anything else would leave the table unsorted.
            if (index < 0 || index + 1 != NumberOfSections)
                return;

            SectionHeader section = GetSection(index);
            if (section.PointerToRawData > (uint)_length)
                return;

            NumberOfSections--;
            if ((ulong)section.PointerToRawData + section.SizeOfRawData == (ulong)_length)
                _length = (int)section.PointerToRawData; // the stale data is the file tail
            ByteOps.WriteU16(_buffer, NtOffset + 6, NumberOfSections);
        }

        /// <summary>
        /// Writes <paramref name="data"/> as a new section and returns a freshly
        /// allocated image. The section is placed after the last section's raw
        /// data, so an overlay the caller already has stays behind it.
        /// </summary>
        internal byte[] AddSection(byte[] data, string name)
        {
            if (data == null)
                throw new ArgumentNullException("data");
            if (name.Length >= 8)
                throw new ArgumentException("a section name is at most eight bytes", "name");

            long maxRawEnd = 0;
            for (int i = 0; i < NumberOfSections; i++)
            {
                SectionHeader section = GetSection(i);
                if (section.SizeOfRawData == 0)
                    continue;
                long end = (long)section.PointerToRawData + section.SizeOfRawData;
                if (end > maxRawEnd)
                    maxRawEnd = end;
            }

            long rawOffset = ByteOps.AlignUp(maxRawEnd, FileAlignment);
            if (rawOffset < SizeOfHeaders)
                rawOffset = SizeOfHeaders;
            long rawSize = ByteOps.AlignUp(data.Length, FileAlignment);
            if (rawSize == 0)
                rawSize = FileAlignment;

            int index = NumberOfSections;
            long tableEnd = SectionTableOffset + (NumberOfSections + 1) * SectionHeaderBytes;
            if (NumberOfSections >= MaxSections || tableEnd > SizeOfHeaders)
                throw new InvalidDataException("error: the image has no room for another section header");

            uint virtualAddress = NextSectionRva();
            long tail = _length > rawOffset ? _length - rawOffset : 0;
            long total = rawOffset + rawSize + tail;
            if (total > int.MaxValue)
                throw new InvalidDataException("error: the image would exceed 2 GiB");

            byte[] image = new byte[total];
            int prefix = rawOffset < _length ? (int)rawOffset : _length;
            Buffer.BlockCopy(_buffer, 0, image, 0, prefix);
            if (data.Length != 0)
                Buffer.BlockCopy(data, 0, image, (int)rawOffset, data.Length);
            if (tail > 0)
                Buffer.BlockCopy(_buffer, (int)rawOffset, image, (int)(rawOffset + rawSize), (int)tail);

            long sizeOfImage = ByteOps.AlignUp((long)virtualAddress + rawSize, SectionAlignment);
            if (sizeOfImage > uint.MaxValue)
                throw new InvalidDataException("error: the image would exceed 4 GiB of virtual address space");

            int header = SectionTableOffset + index * SectionHeaderBytes;
            for (int i = 0; i < SectionHeaderBytes; i++)
                image[header + i] = 0;
            for (int i = 0; i < name.Length; i++)
                image[header + i] = (byte)name[i];
            ByteOps.WriteU32(image, header + 8, (uint)rawSize);              // VirtualSize
            ByteOps.WriteU32(image, header + 12, virtualAddress);           // VirtualAddress
            ByteOps.WriteU32(image, header + 16, (uint)rawSize);            // SizeOfRawData
            ByteOps.WriteU32(image, header + 20, (uint)rawOffset);          // PointerToRawData
            ByteOps.WriteU32(image, header + 36, 0x40000040);               // initialized data, read

            NumberOfSections++;
            ByteOps.WriteU16(image, NtOffset + 6, NumberOfSections);
            ByteOps.WriteU32(image, OptionalHeaderOffset + 56, (uint)sizeOfImage);

            int directory = DataDirectoryOffset + ResourceDirectoryIndex * 8;
            ByteOps.WriteU32(image, directory, virtualAddress);
            ByteOps.WriteU32(image, directory + 4, (uint)rawSize);

            return image;
        }
    }
}
