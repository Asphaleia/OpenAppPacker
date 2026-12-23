/*
 * PayloadImage.cs -- is this file something the stub can actually run?
 *
 * Both front ends used to answer that question with their own two-byte check,
 * so a 16-bit NE binary, a DLL, or an MZ stub without a PE header sailed into
 * the container and failed inside the customer's executable. This type reads
 * only the headers (never the whole payload) and returns a sentence fragment
 * that names the problem, so the packer can refuse before it writes anything.
 *
 * A packed or encrypted payload is the same class of failure: its sections are
 * ciphertext on disk and its own stub decrypts them at run time, after the
 * container has already mapped and relocated the image. That cannot work, so it
 * is refused by name here. Detection has two signals: a section table that
 * names a known packer, and -- for packers with no recognizable name -- a
 * writable, executable section that is both high-entropy and substantial.
 */

using System;
using System.Globalization;
using System.IO;
using System.Text;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>The header facts a packer needs about an executable image.</summary>
    public sealed class PayloadInfo
    {
        public long Length { get; internal set; }

        /// <summary>True when the image carries a PE32 or PE32+ header.</summary>
        public bool IsPe { get; internal set; }

        /// <summary>True for a 16-bit New Executable (Windows 3.x) image.</summary>
        public bool Is16Bit { get; internal set; }

        /// <summary>True when the PE's COFF characteristics mark it as a DLL.</summary>
        public bool IsDll { get; internal set; }

        /// <summary>True when the CLR runtime header data directory is non-empty.</summary>
        public bool IsManaged { get; internal set; }

        public ushort Machine { get; internal set; }
        public ushort OptionalHeaderMagic { get; internal set; }
        public bool HasEntryPoint { get; internal set; }

        /// <summary>
        /// Non-null when the image looks packed or encrypted. Set even when the
        /// caller allowed the input, so the front end can log what it saw.
        /// </summary>
        public PackedInput Packed { get; internal set; }

        /// <summary>
        /// Non-null when packed-input detection could not inspect the section
        /// table. The front end logs it, so "nothing was found" is never
        /// confused with "nothing was looked for".
        /// </summary>
        public string InspectionNote { get; internal set; }
    }

    /// <summary>
    /// What made <see cref="PayloadImage"/> believe an image is packed, and the
    /// exact sentences the front ends print. One instance backs both the
    /// refusal and the override notice, so the CLI and the GUI cannot drift
    /// apart in wording.
    /// </summary>
    public sealed class PackedInput
    {
        /// <summary>Packer name from a section signature; null for the entropy signal.</summary>
        public string Packer { get; private set; }

        /// <summary>The section whose name or contents fired the signal.</summary>
        public string SectionName { get; private set; }

        /// <summary>Shannon entropy of the section, in bits per byte; 0 for a signature.</summary>
        public double Entropy { get; private set; }

        /// <summary>True when the signal was section contents rather than a name.</summary>
        public bool IsEntropySignal
        {
            get { return Packer == null; }
        }

        /// <summary>The signal alone, such as "UPX (section \"UPX0\")".</summary>
        public string Signal
        {
            get
            {
                if (!IsEntropySignal)
                {
                    return Packer + " (section \"" + SectionName + "\")";
                }

                return "writable, executable section \"" + SectionName + "\" at " +
                       Entropy.ToString("0.00", CultureInfo.InvariantCulture) + " bits/byte";
            }
        }

        /// <summary>
        /// The fragment both front ends append to "payload '&lt;path&gt;' ". It
        /// names the signal, explains why the container cannot carry the image,
        /// and names the explicit opt-in.
        /// </summary>
        public string Refusal
        {
            get
            {
                string cause = IsEntropySignal
                                   ? "has a " + Signal + ", which is characteristic of packed or encrypted code"
                                   : "is packed with " + Signal;

                return cause +
                       "; a packed or encrypted image is decrypted by its own stub at run time, so it cannot " +
                       "be virtualised: the container cannot map or relocate ciphertext; re-run with " +
                       "--allow-packed-input, or tick \"Allow packed or encrypted input\" in the project's " +
                       "options, to pack it anyway";
            }
        }

        /// <summary>The line a build log records when the override let the image through.</summary>
        public string OverrideNotice
        {
            get
            {
                return "detected packed input: " + Signal +
                       "; --allow-packed-input / Options/AllowPackedInput is on, packing anyway";
            }
        }

        internal PackedInput(string packer, string sectionName, double entropy)
        {
            Packer = packer;
            SectionName = sectionName;
            Entropy = entropy;
        }
    }

    /// <summary>Reads and classifies an executable image's headers.</summary>
    public static class PayloadImage
    {
        /// <summary>Header bytes read from disk; covers e_lfanew plus both header shapes.</summary>
        private const int HeaderBytes = 64 * 1024;

        /// <summary>
        /// Largest header the reader will pull before giving up. A legal image
        /// can put its section table well past the 64 KiB window (a large DOS
        /// stub or a large SizeOfOptionalHeader); this cap is far beyond any
        /// linker-produced image, and a table past it is reported rather than
        /// silently accepted.
        /// </summary>
        private const int MaxHeaderBytes = 1024 * 1024;

        /// <summary>Largest image the container can carry (the writer allocates one array).</summary>
        public const long MaxImageBytes = int.MaxValue;

        /// <summary>
        /// Reads <paramref name="path"/>'s headers and returns null when it is a
        /// runnable PE executable, else a sentence fragment such as
        /// "is a DLL, not an executable". File-level failures (missing, locked,
        /// too large) are reported the same way.
        ///
        /// A packed or encrypted image is refused by default; see
        /// <see cref="ReadProblem(string, bool, out PayloadInfo)"/> for the
        /// explicit opt-in.
        /// </summary>
        public static string ReadProblem(string path, out PayloadInfo info)
        {
            return ReadProblem(path, false, out info);
        }

        /// <summary>
        /// As <see cref="ReadProblem(string, out PayloadInfo)"/>, but
        /// <paramref name="allowPacked"/> lets a packed or encrypted image
        /// through. Detection still runs, so <see cref="PayloadInfo.Packed"/> is
        /// set either way and the caller can name what it overrode.
        /// </summary>
        public static string ReadProblem(string path, bool allowPacked, out PayloadInfo info)
        {
            info = null;

            string problem = FileSource.Check(path, 0);

            if (problem != null)
                return problem;

            FileInfo file;

            try
            {
                file = new FileInfo(path);
            }
            catch (Exception ex)
            {
                return "has an invalid path (" + ex.Message + ")";
            }

            if (file.Length == 0)
                return "is empty";

            if (file.Length > MaxImageBytes)
                return "is " + file.Length + " bytes; the container limit is 2 GiB";

            byte[] header;

            try
            {
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                                                   FileShare.ReadWrite | FileShare.Delete))
                {
                    header = ReadHeader(stream, file.Length);
                }
            }
            catch (UnauthorizedAccessException)
            {
                return "cannot be read: access denied";
            }
            catch (IOException ex)
            {
                return "is in use by another process or cannot be read (" + ex.Message + ")";
            }

            problem = DescribeProblem(header, file.Length, out info);

            if (info != null)
                info.Length = file.Length;

            if (problem != null)
                return problem;

            PackedInput packed;
            string inspectionNote;

            packed = DetectPacked(path, header, file.Length, out inspectionNote);

            if (inspectionNote != null)
                info.InspectionNote = inspectionNote;

            if (packed != null)
            {
                info.Packed = packed;

                if (!allowPacked)
                    return packed.Refusal;
            }

            return null;
        }

        /// <summary>
        /// Reads the DOS/NT headers and, when the section table sits beyond the
        /// initial <see cref="HeaderBytes"/> window, extends the buffer up to
        /// <see cref="MaxHeaderBytes"/> so a legal image with a large DOS stub
        /// or a large optional header is still classified instead of being
        /// mistaken for a damaged one.
        /// </summary>
        private static byte[] ReadHeader(Stream stream, long length)
        {
            byte[] header = ReadRange(stream, 0, (int)Math.Min(length, HeaderBytes));

            if (header.Length < 64)
                return header;

            uint lfanew = ReadU32(header, 0x3C);

            if (lfanew < 64 || (long)lfanew + 24 > length)
                return header;

            int nt = (int)lfanew;

            if ((long)nt + 24 > header.Length)
                header = GrowHeader(stream, header, (long)nt + 24, length);

            if ((long)nt + 24 > header.Length)
                return header;

            ushort optionalSize = ReadU16(header, nt + 20);
            long optionalEnd = (long)nt + 24 + optionalSize;

            if (optionalEnd > header.Length)
                header = GrowHeader(stream, header, optionalEnd, length);

            if (optionalEnd > header.Length)
                return header;

            ushort sections = ReadU16(header, nt + 6);

            if (sections > 0 && sections <= 96)
            {
                long tableEnd = optionalEnd + (long)sections * 40;

                if (tableEnd > header.Length)
                    header = GrowHeader(stream, header, tableEnd, length);
            }

            return header;
        }

        /// <summary>
        /// Extends <paramref name="header"/> to <paramref name="needed"/> bytes
        /// when that is inside both the file and <see cref="MaxHeaderBytes"/>;
        /// otherwise returns it unchanged, leaving the caller to report that the
        /// table is out of reach.
        /// </summary>
        private static byte[] GrowHeader(Stream stream, byte[] header, long needed, long length)
        {
            if (needed <= header.Length || needed > MaxHeaderBytes || needed > length)
                return header;

            var bigger = new byte[(int)needed];

            Buffer.BlockCopy(header, 0, bigger, 0, header.Length);

            stream.Position = header.Length;
            int read = ReadFully(stream, bigger, header.Length, bigger.Length - header.Length);

            if (read != bigger.Length - header.Length)
                Array.Resize(ref bigger, header.Length + read);

            return bigger;
        }

        private static byte[] ReadRange(Stream stream, long offset, int count)
        {
            var buffer = new byte[count];

            stream.Position = offset;
            int read = ReadFully(stream, buffer, 0, count);

            if (read != count)
                Array.Resize(ref buffer, read);

            return buffer;
        }

        /// <summary>
        /// Classifies an image that is already in memory. <paramref name="length"/>
        /// is the logical file length; the buffer may hold only the header.
        /// </summary>
        public static string DescribeProblem(byte[] image, long length, out PayloadInfo info)
        {
            info = new PayloadInfo { Length = length };

            if (image == null || image.Length < 2 || length < 2)
                return "is only " + length + " bytes; not a Windows executable";

            if (image[0] != (byte)'M' || image[1] != (byte)'Z')
                return "is not a Windows executable (no MZ header)";

            if (length < 64 || image.Length < 64)
                return "is a truncated DOS header";

            uint lfanew = ReadU32(image, 0x3C);

            if (lfanew < 64 || (long)lfanew + 4 > length || (long)lfanew + 4 > image.Length)
                return "has a DOS header that points outside the file";

            int nt = (int)lfanew;

            if (image[nt] == (byte)'N' && image[nt + 1] == (byte)'E')
            {
                info.Is16Bit = true;
                return "is a 16-bit NE (Windows 3.x) executable, not a PE32/PE32+ image";
            }

            if ((image[nt] == (byte)'L' && image[nt + 1] == (byte)'E') ||
                (image[nt] == (byte)'L' && image[nt + 1] == (byte)'X'))
                return "is a 16-bit linear executable, not a PE32/PE32+ image";

            if (image[nt] != (byte)'P' || image[nt + 1] != (byte)'E' ||
                image[nt + 2] != 0 || image[nt + 3] != 0)
                return "is an MZ/DOS executable without a PE header";

            if ((long)nt + 24 > length || nt + 24 > image.Length)
                return "has a truncated PE header";

            ushort machine = ReadU16(image, nt + 4);
            ushort characteristics = ReadU16(image, nt + 22);
            ushort optionalSize = ReadU16(image, nt + 20);
            int optional = nt + 24;

            info.Machine = machine;

            if (optionalSize < 2 || (long)optional + optionalSize > length ||
                (long)optional + 2 > image.Length)
                return "has a truncated optional header";

            ushort magic = ReadU16(image, optional);

            info.OptionalHeaderMagic = magic;

            if (magic != 0x10B && magic != 0x20B)
                return "has an unknown optional-header magic (0x" + magic.ToString("x4") +
                       "); not a PE32/PE32+ image";

            if ((characteristics & 0x0002) == 0)
                return "is not an executable image (IMAGE_FILE_EXECUTABLE_IMAGE is clear)";

            if ((characteristics & 0x2000) != 0)
            {
                info.IsDll = true;
                return "is a DLL, not an executable; choose the .exe that loads it";
            }

            info.IsPe = true;

            /* AddressOfEntryPoint is at optional + 16; zero means the image has
             * no entry point, which CreateProcess refuses. */
            if (optionalSize >= 20 && optional + 20 <= image.Length)
                info.HasEntryPoint = ReadU32(image, optional + 16) != 0;

            int directories = optional + (magic == 0x20B ? 112 : 96);
            int clr = directories + 14 * 8;

            if (optionalSize >= (magic == 0x20B ? 112 : 96) + 15 * 8 &&
                clr + 8 <= optional + optionalSize && clr + 8 <= image.Length)
            {
                info.IsManaged = ReadU32(image, clr) != 0 || ReadU32(image, clr + 4) != 0;
            }

            return null;
        }

        // ---- packed / encrypted payload detection -------------------------

        /// <summary>
        /// Smallest section worth an entropy verdict. A few hundred bytes of
        /// random padding is not evidence of a packer, and the floor keeps the
        /// per-file read bounded for small images.
        /// </summary>
        private const int MinPackedSectionBytes = 16 * 1024;

        /// <summary>
        /// Bits per byte at which a writable, executable section is treated as
        /// ciphertext. Normal compiled code sits at 6.0-6.6; encryption and
        /// compression sit at 7.9 or above. 7.2 leaves a wide margin on both
        /// sides of the gap.
        /// </summary>
        private const double PackedEntropyThreshold = 7.2;

        /// <summary>
        /// Bytes read from each end of a section. Entropy over a 1 MiB sample is
        /// the same as over the whole section to within a thousandth of a bit,
        /// and keeps this check cheap on a multi-hundred-megabyte image.
        /// </summary>
        private const int EntropySampleBytes = 512 * 1024;

        /// <summary>
        /// A high-entropy section must be at least a tenth of the image unless
        /// it is the entry-point section and clears the absolute floor below.
        /// This is what keeps the rule honest: MinGW-built binaries (ffmpeg is
        /// the canonical case) mark a 200 KB '.rodata' as writable and
        /// executable, and its 7.69 bits/byte would otherwise be a false
        /// positive in a 141 MB image. A packer's encrypted body is the bulk of
        /// its file, not a fifteenth of a percent of it.
        /// </summary>
        private const long PackedSectionDivisor = 10;

        /// <summary>
        /// Absolute floor for the entry-point clause. Execution starting in a
        /// writable, executable section is a stronger hint than size alone, but
        /// a 16 KiB self-patching stub at the entry point of a 100 MiB image is
        /// not a crypter body. 256 KiB is sixteen times that stub and four
        /// times the smallest section worth an entropy verdict; below it, an
        /// encrypted body can only dominate a small image, where the
        /// tenth-of-the-image test already applies.
        /// </summary>
        private const long MinEntryPointSectionBytes = 256 * 1024;

        /// <summary>
        /// Section names published by common packers and protectors. Names are
        /// eight bytes, case-insensitive, and are compared after trimming NUL
        /// and space padding, so a match is exact rather than a prefix search.
        /// </summary>
        private static string PackerFor(string name)
        {
            switch (name.ToLowerInvariant())
            {
                case "upx0":
                case "upx1":
                case "upx2":
                case "upx!":
                    return "UPX";
                case ".aspack":
                case ".adata":
                    return "ASPack";
                case ".themida":
                    return "Themida";
                case ".winlice":
                    return "WinLicense";
                case ".vmp0":
                case ".vmp1":
                    return "VMProtect";
                case ".mpress1":
                case ".mpress2":
                    return "MPRESS";
                case ".enigma1":
                case ".enigma2":
                    return "Enigma Protector";
                case ".petite":
                    return "Petite";
                case ".nsp0":
                    return "NsPack";
                case ".neolite":
                case ".neolit":
                    return "NeoLite";
                case ".pklst":
                    return "PELock";
                case ".yp":
                case ".y0da":
                    return "Y0da Crypter";
            }

            return null;
        }

        /// <summary>
        /// Looks for a packer signature first, then for an unnamed packer's
        /// fingerprint. Returns null when the image looks ordinary or when the
        /// section table cannot be inspected; <paramref name="note"/> is set in
        /// that second case, so the caller can say detection did not run rather
        /// than let silence read as a clean bill of health. A read failure on a
        /// section never turns a readable payload into an unreadable one.
        /// </summary>
        private static PackedInput DetectPacked(string path, byte[] header, long length, out string note)
        {
            note = null;

            if (header == null || header.Length < 64)
                return null;

            uint lfanew = ReadU32(header, 0x3C);
            int nt = (int)lfanew;

            if (lfanew < 64 || (long)nt + 24 > length)
                return null;

            if ((long)nt + 24 > header.Length)
            {
                note = NotInspected("the PE header lies past the " + header.Length + "-byte header window");
                return null;
            }

            if (header[nt] != (byte)'P' || header[nt + 1] != (byte)'E' ||
                header[nt + 2] != 0 || header[nt + 3] != 0)
                return null;

            ushort sections = ReadU16(header, nt + 6);
            ushort optionalSize = ReadU16(header, nt + 20);
            int optional = nt + 24;

            if (optionalSize < 20)
                return null;

            if ((long)optional + optionalSize > header.Length)
            {
                note = NotInspected("the optional header does not fit the " + header.Length + "-byte header window");
                return null;
            }

            ushort magic = ReadU16(header, optional);

            if (magic != 0x10B && magic != 0x20B)
                return null;

            int table = optional + optionalSize;

            if (sections == 0)
                return null;

            if (sections > 96)
            {
                note = NotInspected("it declares " + sections + " sections, more than the 96 a PE image may contain");
                return null;
            }

            long tableEnd = (long)table + (long)sections * 40;

            if (tableEnd > length)
            {
                note = NotInspected("its section table ends at " + tableEnd + " bytes in a " + length + "-byte file");
                return null;
            }

            if (tableEnd > header.Length)
            {
                note = NotInspected("its section table ends at " + tableEnd + " bytes, past the " +
                                    MaxHeaderBytes + "-byte header limit");
                return null;
            }

            uint entryPoint = ReadU32(header, optional + 16);

            // A named packer is precise, so one match anywhere is decisive;
            // UPX0 in particular usually has no raw data at all.
            for (int i = 0; i < sections; i++)
            {
                string name = TrimmedSectionName(header, table + i * 40);
                string packer = PackerFor(name);

                if (packer != null)
                    return new PackedInput(packer, name, 0.0);
            }

            /* Sum only sections whose declared raw extent lies inside the file.
             * A section claiming 4 GiB of raw data is not part of the image and
             * must not inflate the denominator until a real packed body falls
             * below the tenth-of-the-image bar. */
            long totalRaw = 0;

            for (int i = 0; i < sections; i++)
            {
                int at = table + i * 40;
                uint rawSize = ReadU32(header, at + 16);
                uint rawPointer = ReadU32(header, at + 20);

                if (rawSize == 0 || (ulong)rawPointer + rawSize > (ulong)length)
                    continue;

                totalRaw += rawSize;
            }

            /* Sections can be made to overlap; their declared extents then sum
             * to more than the file. The file is the largest an image can be,
             * so it is also the largest honest denominator. */
            if (totalRaw > length)
                totalRaw = length;

            if (totalRaw == 0)
                return null;

            PackedInput best = null;
            double bestEntropy = 0.0;

            try
            {
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                                                   FileShare.ReadWrite | FileShare.Delete))
                {
                    for (int i = 0; i < sections; i++)
                    {
                        int at = table + i * 40;
                        string name = TrimmedSectionName(header, at);
                        uint rawSize = ReadU32(header, at + 16);
                        uint rawPointer = ReadU32(header, at + 20);
                        uint characteristics = ReadU32(header, at + 36);

                        if (rawSize < MinPackedSectionBytes ||
                            (characteristics & 0x80000000) == 0 ||   // IMAGE_SCN_MEM_WRITE
                            (characteristics & 0x20000000) == 0)     // IMAGE_SCN_MEM_EXECUTE
                            continue;

                        if ((ulong)rawPointer + rawSize > (ulong)length)
                            continue;

                        uint virtualAddress = ReadU32(header, at + 12);
                        uint virtualSize = ReadU32(header, at + 8);
                        uint span = Math.Max(virtualSize, rawSize);
                        bool holdsEntryPoint = span != 0 && entryPoint >= virtualAddress &&
                                               (ulong)entryPoint < (ulong)virtualAddress + span;

                        /* A small RWX island inside an otherwise ordinary image is
                         * what a JIT table, a self-patching stub or a MinGW data
                         * section looks like. Execution starting in one is a
                         * hint, not proof: the section must also be large enough
                         * to hold an image, or dominate the file. A 16 KiB
                         * entry stub in a 100 MiB binary is neither. */
                        bool dominant = (long)rawSize * PackedSectionDivisor >= totalRaw;
                        bool largeEntryPoint = holdsEntryPoint && rawSize >= MinEntryPointSectionBytes;

                        if (!dominant && !largeEntryPoint)
                            continue;

                        double entropy = MeasureEntropy(stream, rawPointer, rawSize);

                        if (entropy > PackedEntropyThreshold && entropy > bestEntropy)
                        {
                            bestEntropy = entropy;
                            best = new PackedInput(null, name, entropy);
                        }
                    }
                }
            }
            catch (IOException)
            {
                if (best != null)
                    return best;

                note = NotInspected("the file could not be re-read for the section scan");
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                if (best != null)
                    return best;

                note = NotInspected("the file could not be re-read for the section scan");
                return null;
            }

            return best;
        }

        private static string NotInspected(string why)
        {
            return "packed-input detection did not run: " + why +
                   "; the image was not scanned for packer sections";
        }

        /// <summary>
        /// The section name as the loader reads it: eight bytes, NUL-padded, so
        /// everything from the first NUL on is padding and not part of the
        /// name. Trailing spaces are trimmed too, because some linkers pad with
        /// them instead.
        /// </summary>
        private static string TrimmedSectionName(byte[] bytes, int offset)
        {
            int end = offset;

            while (end < offset + 8 && bytes[end] != 0)
                end++;

            return Encoding.ASCII.GetString(bytes, offset, end - offset).Trim(' ');
        }

        /// <summary>
        /// Shannon entropy of up to the first and last 512 KiB of a section.
        /// Returns -1 when the bytes cannot be read, so a short or locked file
        /// produces no verdict rather than a wrong one.
        /// </summary>
        private static double MeasureEntropy(FileStream stream, long offset, long size)
        {
            int wanted = (int)Math.Min(size, (long)EntropySampleBytes * 2);

            if (wanted < MinPackedSectionBytes)
                return -1;

            var bytes = new byte[wanted];
            int read;

            try
            {
                if (size <= (long)EntropySampleBytes * 2)
                {
                    stream.Position = offset;
                    read = ReadFully(stream, bytes, 0, wanted);
                }
                else
                {
                    stream.Position = offset;
                    int head = ReadFully(stream, bytes, 0, EntropySampleBytes);

                    stream.Position = offset + size - EntropySampleBytes;
                    int tail = ReadFully(stream, bytes, head, EntropySampleBytes);

                    read = head + tail;
                }
            }
            catch (IOException)
            {
                return -1;
            }

            if (read < MinPackedSectionBytes)
                return -1;

            var counts = new int[256];

            for (int i = 0; i < read; i++)
                counts[bytes[i]]++;

            double entropy = 0.0;

            for (int i = 0; i < counts.Length; i++)
            {
                if (counts[i] == 0)
                    continue;

                double share = counts[i] / (double)read;
                entropy -= share * Math.Log(share, 2.0);
            }

            return entropy;
        }

        private static int ReadFully(Stream stream, byte[] buffer, int offset, int count)
        {
            int read = 0;

            while (read < count)
            {
                int chunk = stream.Read(buffer, offset + read, count - read);

                if (chunk <= 0)
                    break;

                read += chunk;
            }

            return read;
        }

        private static ushort ReadU16(byte[] bytes, int offset)
        {
            return (ushort)(bytes[offset] | (bytes[offset + 1] << 8));
        }

        private static uint ReadU32(byte[] bytes, int offset)
        {
            return (uint)(bytes[offset] | (bytes[offset + 1] << 8) |
                          (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24));
        }
    }
}
