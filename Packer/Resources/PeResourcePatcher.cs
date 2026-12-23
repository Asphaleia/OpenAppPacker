using System;
using System.Collections.Generic;
using System.IO;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>
    /// Rewrites a PE image's icon and version resources.
    ///
    /// <para>
    /// The Windows loader only maps bytes that belong to a section, so the new
    /// resources are written into one additional section, '.rsrc2', appended to
    /// the image; the resource data directory (index 2) is then repointed at it.
    /// The previous '.rsrc' section is left byte for byte in place and simply
    /// becomes unreferenced - nothing in it is needed any more because the new
    /// resource tree is complete.
    /// </para>
    /// <para>
    /// A '.rsrc2' left by an earlier pack is stripped before the new one is
    /// appended. The kernel rejects an image whose section virtual addresses are
    /// not laid out back to back (STATUS_INVALID_IMAGE_FORMAT), so a patched
    /// file can never simply grow a second resource section above the old one.
    /// </para>
    /// <para>
    /// Nothing is written back into the caller's buffer: the new image is built
    /// in memory and only returned once every step has succeeded, so a failure
    /// can never leave a half-written executable behind.
    /// </para>
    /// </summary>
    public sealed class PeResourcePatcher
    {
        private const uint RtIcon = 3;
        private const uint RtGroupIcon = 14;
        private const uint RtVersion = 16;

        /// <summary>True when the image carries a non-empty resource directory.</summary>
        public static bool HasResources(byte[] pe)
        {
            if (pe == null)
                return false;
            PeImage image;
            if (!PeImage.TryParse(pe, out image))
                return false;
            return image.ResourceRva != 0 && image.ResourceSize != 0;
        }

        /// <summary>
        /// Replaces every RT_ICON (3) and RT_GROUP_ICON (14) entry with the
        /// images in <paramref name="icoBytes"/>. Every other resource type is
        /// copied forward unchanged.
        /// </summary>
        public byte[] ApplyIcon(byte[] pe, byte[] icoBytes)
        {
            return Apply(pe, icoBytes, null);
        }

        /// <summary>
        /// Replaces RT_VERSION (16), keeping the string fields that are not
        /// overridden and preserving the fixed-file flags of the existing
        /// resource when it has one. Every other resource type is copied
        /// forward unchanged.
        /// </summary>
        public byte[] ApplyVersion(byte[] pe, IDictionary<string, string> fields)
        {
            return Apply(pe, null, fields);
        }

        /// <summary>
        /// Applies the icon and version in one rebuild. Both arguments may be
        /// null; when neither asks for a change the input is returned as an
        /// identical copy.
        /// </summary>
        public byte[] Apply(byte[] pe, byte[] icoBytes, IDictionary<string, string> fields)
        {
            if (pe == null)
                throw new ArgumentNullException("pe");

            bool applyIcon = icoBytes != null;
            bool applyVersion = fields != null && fields.Count > 0;
            if (!applyIcon && !applyVersion)
                return (byte[])pe.Clone();

            PeImage image = PeImage.Parse((byte[])pe.Clone());
            List<ResourceItem> existing = ResourceDirectory.Read(image);

            // Everything that is not being replaced was copied into `existing`
            // above, so the old section is now dead weight and must go before a
            // new one is appended.
            image.StripRsrc2();

            VersionFieldSet versionFields = null;
            FixedFileInfo previous = new FixedFileInfo();
            bool hasPrevious = false;
            if (applyVersion)
            {
                versionFields = new VersionFieldSet();
                ResourceItem version = FindType(existing, RtVersion);
                if (version != null && version.Data != null)
                {
                    VersionResource.Collect(version.Data, versionFields,
                                            out previous, out hasPrevious);
                }
                foreach (KeyValuePair<string, string> field in fields)
                    versionFields.Put(field.Key, field.Value);
            }

            List<IconImage> icons = applyIcon ? IconFile.Parse(icoBytes) : null;

            // Everything that is not being replaced is copied, so the manifest
            // and any other resource of the stub survive the rewrite.
            List<ResourceItem> final = new List<ResourceItem>(existing.Count + 16);
            for (int i = 0; i < existing.Count; i++)
            {
                ResourceItem item = existing[i];
                if (!item.Type.IsString)
                {
                    if (applyIcon
                        && (item.Type.Id == RtIcon || item.Type.Id == RtGroupIcon))
                        continue;
                    if (applyVersion && item.Type.Id == RtVersion)
                        continue;
                }
                final.Add(item);
            }

            if (icons != null)
                AddIcons(final, icons);
            if (applyVersion)
            {
                byte[] blob = VersionResource.Build(versionFields, previous, hasPrevious);
                final.Add(ResourceItem.FromId(RtVersion, 1, VersionResource.Language,
                                              VersionResource.CodePage, blob));
            }

            if (final.Count == 0)
                throw new InvalidDataException("error: the new resource table would be empty");

            uint sectionRva = image.NextSectionRva();
            byte[] section = ResourceDirectory.Build(final, sectionRva);
            return image.AddSection(section, PeImage.ResourceSectionName);
        }

        private static void AddIcons(List<ResourceItem> final, List<IconImage> icons)
        {
            for (int i = 0; i < icons.Count; i++)
            {
                final.Add(ResourceItem.FromId(RtIcon, (uint)(i + 1), VersionResource.Language,
                                              0, icons[i].Data));
            }
            final.Add(ResourceItem.FromId(RtGroupIcon, 1, VersionResource.Language, 0,
                                          IconFile.BuildGroupIcon(icons)));
        }

        private static ResourceItem FindType(List<ResourceItem> items, uint type)
        {
            for (int i = 0; i < items.Count; i++)
            {
                if (!items[i].Type.IsString && items[i].Type.Id == type)
                    return items[i];
            }
            return null;
        }
    }
}
