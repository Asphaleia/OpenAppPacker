using System;

namespace OpenAppPacker.Packing.Resources
{
    /// <summary>
    /// One key of a resource directory: either a numeric id or a named entry.
    /// Named entries sort before numeric ones because that is the order the
    /// loader's binary search over a directory expects.
    /// </summary>
    internal sealed class ResourceKey
    {
        private ResourceKey()
        {
        }

        internal bool IsString { get; private set; }
        internal uint Id { get; private set; }
        internal string Text { get; private set; }

        internal static ResourceKey FromId(uint id)
        {
            ResourceKey key = new ResourceKey();
            key.Id = id;
            return key;
        }

        internal static ResourceKey FromString(string text)
        {
            ResourceKey key = new ResourceKey();
            key.IsString = true;
            key.Text = text;
            return key;
        }

        internal static int Compare(ResourceKey a, ResourceKey b)
        {
            if (a.IsString != b.IsString)
                return a.IsString ? -1 : 1; // named keys first: the loader searches them first
            if (a.IsString)
            {
                int compare = string.Compare(a.Text, b.Text, StringComparison.OrdinalIgnoreCase);
                if (compare != 0)
                    return compare;
                return string.CompareOrdinal(a.Text, b.Text);
            }
            if (a.Id == b.Id)
                return 0;
            return a.Id < b.Id ? -1 : 1;
        }
    }

    /// <summary>
    /// One type / name / language leaf of a resource tree together with the
    /// bytes it points at. Instances are immutable once built, so the patcher
    /// can carry existing entries forward by reference.
    /// </summary>
    internal sealed class ResourceItem
    {
        internal ResourceItem(ResourceKey type, ResourceKey name, uint language, uint codePage,
                              byte[] data)
        {
            Type = type;
            Name = name;
            Language = language;
            CodePage = codePage;
            Data = data;
        }

        internal ResourceKey Type { get; private set; }
        internal ResourceKey Name { get; private set; }
        internal uint Language { get; private set; }
        internal uint CodePage { get; private set; }
        internal byte[] Data { get; private set; }

        internal int Size
        {
            get { return Data == null ? 0 : Data.Length; }
        }

        internal static ResourceItem FromId(uint type, uint name, uint language, uint codePage,
                                            byte[] data)
        {
            return new ResourceItem(ResourceKey.FromId(type), ResourceKey.FromId(name),
                                    language, codePage, data);
        }
    }
}
