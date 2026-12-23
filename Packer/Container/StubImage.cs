/*
 * StubImage.cs -- one policy for a stub that already carries a container.
 *
 * There is no "already packed" refusal and no force switch: repacking a
 * packed stub replaces its overlay. Both front ends used to
 * reimplement that decision (and the damaged-container refusal); keeping it
 * here means a project packed by the GUI and by the CLI can never disagree
 * about which bytes of the stub survive.
 */

using System;
using System.IO;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>The part of a stub the new container is appended to.</summary>
    public sealed class StubPrefix
    {
        internal StubPrefix(byte[] image, bool replacedExisting, int keptBytes)
        {
            Image = image;
            ReplacedExisting = replacedExisting;
            KeptBytes = keptBytes;
        }

        /// <summary>The PE image the container is appended to.</summary>
        public byte[] Image { get; }

        /// <summary>True when an existing container was found and dropped.</summary>
        public bool ReplacedExisting { get; }

        /// <summary>Bytes of the original stub that were kept.</summary>
        public int KeptBytes { get; }
    }

    /// <summary>Prepares a stub for a new container.</summary>
    public static class StubImage
    {
        /// <summary>
        /// Returns the stub's PE image, dropping any container an earlier pack
        /// appended. Throws <see cref="InvalidDataException"/> when the stub
        /// ends in a container marker the reader cannot validate: appending to
        /// that would preserve a container the stub would reject.
        /// </summary>
        public static StubPrefix Prepare(byte[] stubBytes, string stubPath)
        {
            if (stubBytes == null)
                throw new ArgumentNullException("stubBytes");

            ContainerImage existing;
            string error;

            if (ContainerReader.TryRead(stubBytes, out existing, out error))
                return new StubPrefix(Take(stubBytes, existing.PrefixSize), true, existing.PrefixSize);

            if (HasContainerEnd(stubBytes))
                throw new InvalidDataException("'" + stubPath + "' carries a damaged container (" + error +
                                               "); repair or replace the stub");

            return new StubPrefix(stubBytes, false, stubBytes.Length);
        }

        private static bool HasContainerEnd(byte[] image)
        {
            return image.Length >= ContainerFormat.EndSize &&
                   ByteIo.ReadU32(image, image.Length - ContainerFormat.EndSize) == ContainerFormat.EndMagic;
        }

        private static byte[] Take(byte[] image, int length)
        {
            if (length == image.Length)
                return image;

            byte[] prefix = new byte[length];

            Buffer.BlockCopy(image, 0, prefix, 0, length);
            return prefix;
        }
    }
}
