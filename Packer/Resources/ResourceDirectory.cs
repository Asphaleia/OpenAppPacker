using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>
    /// Reads an existing resource tree into a flat list and serialises a list
    /// back into one resource section body.
    ///
    /// The tree is rebuilt rather than edited in place: every type / name /
    /// language leaf is copied out with its data, the overridden types are
    /// dropped by the patcher, and the remainder plus the new entries is laid
    /// out with the ordering the loader's binary search expects (named keys
    /// before numeric ids, ids ascending). Duplicate (type, name, language)
    /// triples are dropped because a directory that repeated a key could never
    /// be searched reliably.
    /// </summary>
    internal static class ResourceDirectory
    {
        private const int DirectoryBytes = 16;
        private const int EntryBytes = 8;
        private const int DataEntryBytes = 16;
        private const int MaxItems = 8192;

        // ------------------------------------------------------------ reading

        internal static List<ResourceItem> Read(PeImage pe)
        {
            List<ResourceItem> items = new List<ResourceItem>();
            if (pe.ResourceRva == 0 || pe.ResourceSize == 0)
                return items;

            int root;
            if (!pe.TryRvaToOffset(pe.ResourceRva, out root))
                throw new InvalidDataException(
                    "error: cannot read the stub's existing resource directory");

            int total = pe.Length - root;
            if ((uint)total > pe.ResourceSize)
                total = (int)pe.ResourceSize;

            int named;
            int ids;
            int entries;
            if (!ReadDirectory(pe.Bytes, root, total, 0, out named, out ids, out entries))
                throw new InvalidDataException(
                    "error: cannot read the stub's existing resource directory");

            int typeCount = named + ids;
            if (typeCount > MaxItems)
                throw new InvalidDataException("error: the resource directory holds too many types");

            for (int t = 0; t < typeCount; t++)
            {
                ResourceKey type;
                uint typeOffset;
                bool typeIsDirectory;
                if (!ReadEntry(pe.Bytes, root, total, entries + t * EntryBytes,
                               out type, out typeOffset, out typeIsDirectory))
                    throw new InvalidDataException(
                        "error: cannot read the stub's existing resource directory");
                if (!typeIsDirectory)
                    throw new InvalidDataException(
                        "error: cannot read the stub's existing resource directory");

                int nameNamed;
                int nameIds;
                int nameEntries;
                if (!ReadDirectory(pe.Bytes, root, total, (int)typeOffset,
                                   out nameNamed, out nameIds, out nameEntries))
                    throw new InvalidDataException(
                        "error: cannot read the stub's existing resource directory");

                int nameCount = nameNamed + nameIds;
                for (int n = 0; n < nameCount; n++)
                {
                    ResourceKey name;
                    uint nameOffset;
                    bool nameIsDirectory;
                    if (!ReadEntry(pe.Bytes, root, total, nameEntries + n * EntryBytes,
                                   out name, out nameOffset, out nameIsDirectory))
                        throw new InvalidDataException(
                            "error: cannot read the stub's existing resource directory");
                    if (!nameIsDirectory)
                        throw new InvalidDataException(
                            "error: cannot read the stub's existing resource directory");

                    int langNamed;
                    int langIds;
                    int langEntries;
                    if (!ReadDirectory(pe.Bytes, root, total, (int)nameOffset,
                                       out langNamed, out langIds, out langEntries))
                        throw new InvalidDataException(
                            "error: cannot read the stub's existing resource directory");

                    int langCount = langNamed + langIds;
                    for (int l = 0; l < langCount; l++)
                    {
                        ResourceKey language;
                        uint leafOffset;
                        bool leafIsDirectory;
                        if (!ReadEntry(pe.Bytes, root, total, langEntries + l * EntryBytes,
                                       out language, out leafOffset, out leafIsDirectory))
                            throw new InvalidDataException(
                                "error: cannot read the stub's existing resource directory");

                        // A language key is always numeric; a string there is a
                        // tree this writer could not faithfully reproduce.
                        if (!leafIsDirectory && !language.IsString)
                        {
                            AddLeaf(pe, root, total, items, type, name, language.Id,
                                    (int)leafOffset);
                        }
                    }
                }
            }

            return items;
        }

        private static void AddLeaf(PeImage pe, int root, int total, List<ResourceItem> items,
                                    ResourceKey type, ResourceKey name, uint language, int leafOffset)
        {
            if (leafOffset > total || total - leafOffset < DataEntryBytes)
                return;
            if (items.Count >= MaxItems)
                throw new InvalidDataException("error: the resource directory holds too many entries");

            int entry = root + leafOffset;
            uint dataRva = ByteOps.ReadU32(pe.Bytes, entry);
            uint size = ByteOps.ReadU32(pe.Bytes, entry + 4);
            uint codePage = ByteOps.ReadU32(pe.Bytes, entry + 8);

            if (size == 0)
            {
                items.Add(new ResourceItem(type, name, language, codePage, null));
                return;
            }

            int dataOffset;
            if (!pe.TryRvaToOffset(dataRva, out dataOffset))
                return;
            if ((ulong)dataOffset + size > (ulong)pe.Length)
                return;

            byte[] copy = new byte[size];
            Buffer.BlockCopy(pe.Bytes, dataOffset, copy, 0, copy.Length);
            items.Add(new ResourceItem(type, name, language, codePage, copy));
        }

        private static bool ReadDirectory(byte[] buffer, int root, int total, int offset,
                                          out int named, out int ids, out int entriesOffset)
        {
            named = 0;
            ids = 0;
            entriesOffset = 0;
            if (offset > total || total - offset < DirectoryBytes)
                return false;

            int at = root + offset;
            named = ByteOps.ReadU16(buffer, at + 12);
            ids = ByteOps.ReadU16(buffer, at + 14);
            int count = named + ids;
            if (count > MaxItems)
                return false;
            if (total - offset - DirectoryBytes < count * EntryBytes)
                return false;

            entriesOffset = offset + DirectoryBytes;
            return true;
        }

        private static bool ReadEntry(byte[] buffer, int root, int total, int offset,
                                      out ResourceKey key, out uint target, out bool isDirectory)
        {
            key = null;
            target = 0;
            isDirectory = false;
            if (offset > total || total - offset < EntryBytes)
                return false;

            int at = root + offset;
            uint nameField = ByteOps.ReadU32(buffer, at);
            uint dataField = ByteOps.ReadU32(buffer, at + 4);

            if ((nameField & 0x80000000u) != 0)
            {
                int stringOffset = (int)(nameField & 0x7FFFFFFFu);
                if (stringOffset > total || total - stringOffset < 2)
                    return false;
                int stringAt = root + stringOffset;
                int length = ByteOps.ReadU16(buffer, stringAt);
                if (length == 0 || total - stringOffset - 2 < length * 2)
                    return false;
                key = ResourceKey.FromString(
                    Encoding.Unicode.GetString(buffer, stringAt + 2, length * 2));
            }
            else
            {
                key = ResourceKey.FromId(nameField);
            }

            target = dataField & 0x7FFFFFFFu;
            isDirectory = (dataField & 0x80000000u) != 0;
            return true;
        }

        // ------------------------------------------------------------ writing

        private sealed class TypeGroup
        {
            internal ResourceKey Key;
            internal int FirstName;
            internal int NameCount;
            internal int DirectoryOffset;
            internal int StringOffset;
        }

        private sealed class NameGroup
        {
            internal ResourceKey Key;
            internal int FirstLanguage;
            internal int LanguageCount;
            internal int DirectoryOffset;
            internal int StringOffset;
        }

        private struct LanguageSlot
        {
            internal uint Language;
            internal int ItemIndex;
        }

        /// <summary>
        /// Serialises the list into one resource section body. The section RVA
        /// is needed because IMAGE_RESOURCE_DATA_ENTRY stores RVAs, not file
        /// offsets.
        /// </summary>
        internal static byte[] Build(IList<ResourceItem> items, uint sectionRva)
        {
            int count = items.Count;
            if (count == 0)
                throw new InvalidDataException("error: refusing to write an empty resource section");

            ResourceItem[] order = Sort(items);

            List<TypeGroup> types = new List<TypeGroup>();
            List<NameGroup> names = new List<NameGroup>();
            List<LanguageSlot> languages = new List<LanguageSlot>();

            for (int i = 0; i < count; i++)
            {
                ResourceItem item = order[i];
                bool newType = types.Count == 0
                               || ResourceKey.Compare(item.Type, types[types.Count - 1].Key) != 0;
                if (newType)
                {
                    TypeGroup group = new TypeGroup();
                    group.Key = item.Type;
                    group.FirstName = names.Count;
                    types.Add(group);
                }

                // A new type always opens a new name directory, even when the
                // first name id repeats the previous type's last one (every
                // type starts at id 1 in a typical executable).
                if (newType || names.Count == 0
                    || ResourceKey.Compare(item.Name, names[names.Count - 1].Key) != 0)
                {
                    NameGroup group = new NameGroup();
                    group.Key = item.Name;
                    group.FirstLanguage = languages.Count;
                    names.Add(group);
                    types[types.Count - 1].NameCount++;
                }

                NameGroup current = names[names.Count - 1];
                if (current.LanguageCount > 0
                    && languages[current.FirstLanguage + current.LanguageCount - 1].Language
                       == item.Language)
                    continue;

                LanguageSlot slot;
                slot.Language = item.Language;
                slot.ItemIndex = i;
                languages.Add(slot);
                current.LanguageCount++;
            }

            int cursor = DirectoryBytes + types.Count * EntryBytes;
            for (int t = 0; t < types.Count; t++)
            {
                types[t].DirectoryOffset = cursor;
                cursor += DirectoryBytes + types[t].NameCount * EntryBytes;
            }
            for (int n = 0; n < names.Count; n++)
            {
                names[n].DirectoryOffset = cursor;
                cursor += DirectoryBytes + names[n].LanguageCount * EntryBytes;
            }

            int dataOffset = cursor;
            int stringCursor = dataOffset + count * DataEntryBytes;
            for (int t = 0; t < types.Count; t++)
            {
                if (!types[t].Key.IsString)
                    continue;
                types[t].StringOffset = stringCursor;
                stringCursor += ByteOps.Align4(2 + types[t].Key.Text.Length * 2);
            }
            for (int n = 0; n < names.Count; n++)
            {
                if (!names[n].Key.IsString)
                    continue;
                names[n].StringOffset = stringCursor;
                stringCursor += ByteOps.Align4(2 + names[n].Key.Text.Length * 2);
            }

            int blobCursor = ByteOps.Align4(stringCursor);
            int[] blobOffsets = new int[count];
            for (int i = 0; i < count; i++)
            {
                blobOffsets[i] = blobCursor;
                blobCursor = ByteOps.Align4(blobCursor + order[i].Size);
            }
            int total = ByteOps.Align4(blobCursor);

            byte[] buffer = new byte[total];

            // root directory: one entry per type, named types first
            int namedTypes = CountNamed(types);
            WriteDirectory(buffer, 0, namedTypes, types.Count - namedTypes);
            int entryOffset = DirectoryBytes;
            for (int t = 0; t < types.Count; t++)
            {
                uint nameField = types[t].Key.IsString
                                     ? 0x80000000u | (uint)types[t].StringOffset
                                     : types[t].Key.Id;
                WriteEntry(buffer, entryOffset, nameField,
                           0x80000000u | (uint)types[t].DirectoryOffset);
                entryOffset += EntryBytes;
            }

            // one directory per type, holding its name entries
            for (int t = 0; t < types.Count; t++)
            {
                TypeGroup group = types[t];
                int namedNames = 0;
                for (int n = 0; n < group.NameCount; n++)
                {
                    if (names[group.FirstName + n].Key.IsString)
                        namedNames++;
                }
                WriteDirectory(buffer, group.DirectoryOffset, namedNames,
                               group.NameCount - namedNames);

                int at = group.DirectoryOffset + DirectoryBytes;
                for (int n = 0; n < group.NameCount; n++)
                {
                    NameGroup nameGroup = names[group.FirstName + n];
                    uint nameField = nameGroup.Key.IsString
                                         ? 0x80000000u | (uint)nameGroup.StringOffset
                                         : nameGroup.Key.Id;
                    WriteEntry(buffer, at, nameField,
                               0x80000000u | (uint)nameGroup.DirectoryOffset);
                    at += EntryBytes;
                }
            }

            // one directory per name, holding its language entries (always ids)
            for (int n = 0; n < names.Count; n++)
            {
                NameGroup group = names[n];
                WriteDirectory(buffer, group.DirectoryOffset, 0, group.LanguageCount);
                int at = group.DirectoryOffset + DirectoryBytes;
                for (int l = 0; l < group.LanguageCount; l++)
                {
                    LanguageSlot slot = languages[group.FirstLanguage + l];
                    WriteEntry(buffer, at, slot.Language,
                               (uint)(dataOffset + slot.ItemIndex * DataEntryBytes));
                    at += EntryBytes;
                }
            }

            for (int i = 0; i < count; i++)
            {
                int at = dataOffset + i * DataEntryBytes;
                ByteOps.WriteU32(buffer, at, sectionRva + (uint)blobOffsets[i]);
                ByteOps.WriteU32(buffer, at + 4, (uint)order[i].Size);
                ByteOps.WriteU32(buffer, at + 8, order[i].CodePage);
                ByteOps.WriteU32(buffer, at + 12, 0);
                if (order[i].Size != 0)
                    Buffer.BlockCopy(order[i].Data, 0, buffer, blobOffsets[i], order[i].Size);
            }

            // resource key strings: 16-bit character count, then the characters
            for (int t = 0; t < types.Count; t++)
            {
                if (!types[t].Key.IsString)
                    continue;
                WriteString(buffer, types[t].StringOffset, types[t].Key.Text);
            }
            for (int n = 0; n < names.Count; n++)
            {
                if (!names[n].Key.IsString)
                    continue;
                WriteString(buffer, names[n].StringOffset, names[n].Key.Text);
            }

            return buffer;
        }

        private static ResourceItem[] Sort(IList<ResourceItem> items)
        {
            int count = items.Count;
            ResourceItem[] order = new ResourceItem[count];
            int[] indices = new int[count];
            for (int i = 0; i < count; i++)
            {
                order[i] = items[i];
                indices[i] = i;
            }

            Array.Sort(indices, delegate(int a, int b)
            {
                int compare = ResourceKey.Compare(order[a].Type, order[b].Type);
                if (compare != 0)
                    return compare;
                compare = ResourceKey.Compare(order[a].Name, order[b].Name);
                if (compare != 0)
                    return compare;
                if (order[a].Language != order[b].Language)
                    return order[a].Language < order[b].Language ? -1 : 1;
                return a.CompareTo(b); // keep the sort deterministic for duplicate triples
            });

            ResourceItem[] sorted = new ResourceItem[count];
            for (int i = 0; i < count; i++)
                sorted[i] = order[indices[i]];
            return sorted;
        }

        private static int CountNamed(List<TypeGroup> types)
        {
            int named = 0;
            for (int i = 0; i < types.Count; i++)
            {
                if (types[i].Key.IsString)
                    named++;
            }
            return named;
        }

        private static void WriteDirectory(byte[] buffer, int offset, int named, int ids)
        {
            for (int i = 0; i < DirectoryBytes; i++)
                buffer[offset + i] = 0;
            ByteOps.WriteU16(buffer, offset + 12, (ushort)named);
            ByteOps.WriteU16(buffer, offset + 14, (ushort)ids);
        }

        private static void WriteEntry(byte[] buffer, int offset, uint name, uint data)
        {
            ByteOps.WriteU32(buffer, offset, name);
            ByteOps.WriteU32(buffer, offset + 4, data);
        }

        private static void WriteString(byte[] buffer, int offset, string text)
        {
            ByteOps.WriteU16(buffer, offset, (ushort)text.Length);
            for (int i = 0; i < text.Length; i++)
            {
                buffer[offset + 2 + i * 2] = (byte)text[i];
                buffer[offset + 3 + i * 2] = (byte)(text[i] >> 8);
            }
        }
    }
}
