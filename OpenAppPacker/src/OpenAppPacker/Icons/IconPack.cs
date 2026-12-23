using System;
using System.Collections.Generic;
using System.Drawing;
using System.Reflection;

namespace OpenAppPacker.Icons
{
    /// <summary>
    /// The application's icon vocabulary. Every glyph the shell needs is named here, so the
    /// layout layer never refers to an icon by picture or by file — only by role.
    /// </summary>
    internal enum IconId
    {
        Files,
        Registry,
        Options,
        Picture,
        Version,
        Splash,
        Log,
        NewProject,
        OpenProject,
        SaveProject,
        Build,
        AddFiles,
        AddDirectory,
        ImportDirectory,
        Delete,
        Help,
        Key,
        RegValue,
        Folder,
        FolderOpen,
        Package,
        Drive,
        File,
        Clear,
        Copy,
        Warning,
        Error,
        Save,
        Plus,
        Minus,
        Info
    }

    /// <summary>
    /// Loads icons from the embedded asset pack, falling back to the built-in vector glyphs
    /// when an asset is missing. Callers ask for a role and a pixel size; nothing else.
    /// </summary>
    internal static class IconPack
    {
        private static readonly Dictionary<string, Image> Cache = new Dictionary<string, Image>();
        private static readonly Assembly Self = typeof(IconPack).Assembly;
        private static readonly string[] ResourceNames = Self.GetManifestResourceNames();

        /// <summary>The sizes the asset pack is built for.</summary>
        public static readonly int[] Sizes = { 16, 20, 24, 32, 48 };

        public static Image Get(IconId id, int size)
        {
            int snapped = Snap(size);
            string key = id + "|" + snapped;
            Image cached;
            if (Cache.TryGetValue(key, out cached)) return cached;

            Image image = Load(id, snapped);
            Cache[key] = image;
            return image;
        }

        /// <summary>
        /// The icon drawn in one flat colour, keeping its alpha. The header band and the
        /// active tab need light and accent inks; the pack itself ships one dark ink.
        /// </summary>
        public static Image Tinted(IconId id, int size, Color color)
        {
            int snapped = Snap(size);
            string key = id + "|" + snapped + "|" + color.ToArgb();
            Image cached;
            if (Cache.TryGetValue(key, out cached)) return cached;

            Image source = Get(id, snapped);
            var tinted = new Bitmap(snapped, snapped);
            using (var g = Graphics.FromImage(tinted))
            using (var attributes = new System.Drawing.Imaging.ImageAttributes())
            {
                g.Clear(Color.Transparent);
                var matrix = new System.Drawing.Imaging.ColorMatrix(new[]
                {
                    new[] { 0f, 0f, 0f, 0f, 0f },
                    new[] { 0f, 0f, 0f, 0f, 0f },
                    new[] { 0f, 0f, 0f, 0f, 0f },
                    new[] { 0f, 0f, 0f, 1f, 0f },
                    new[] { color.R / 255f, color.G / 255f, color.B / 255f, 0f, 1f }
                });
                attributes.SetColorMatrix(matrix);
                g.DrawImage(source, new Rectangle(0, 0, snapped, snapped),
                    0, 0, source.Width, source.Height, GraphicsUnit.Pixel, attributes);
            }

            Cache[key] = tinted;
            return tinted;
        }

        /// <summary>Returns the nearest size the pack actually ships.</summary>
        public static int Snap(int size)
        {
            int best = Sizes[0];
            int bestDelta = Math.Abs(size - Sizes[0]);
            foreach (int candidate in Sizes)
            {
                int delta = Math.Abs(size - candidate);
                if (delta < bestDelta)
                {
                    best = candidate;
                    bestDelta = delta;
                }
            }
            return best;
        }

        private static Image Load(IconId id, int size)
        {
            string name = ResourceName(id, size);
            if (name != null)
            {
                try
                {
                    using (var stream = Self.GetManifestResourceStream(name))
                    {
                        if (stream != null)
                        {
                            // Copy into a bitmap so the file handle is released immediately and the
                            // image survives even if the assembly stays locked.
                            using (var loaded = Image.FromStream(stream))
                            {
                                return new Bitmap(loaded);
                            }
                        }
                    }
                }
                catch
                {
                    // fall through to the vector fallback
                }
            }
            return FlatIcons.Get(Fallback(id), size, Theme.Ink);
        }

        private static string ResourceName(IconId id, int size)
        {
            string leaf = FileLeaf(id) + "." + size + ".png";
            foreach (var candidate in ResourceNames)
            {
                if (candidate.EndsWith(leaf, StringComparison.OrdinalIgnoreCase)) return candidate;
            }
            return null;
        }

        /// <summary>Asset file name for a role; the asset pack uses these exact names.</summary>
        public static string FileLeaf(IconId id)
        {
            switch (id)
            {
                case IconId.Files: return "files";
                case IconId.Registry: return "registry";
                case IconId.Options: return "options";
                case IconId.Picture: return "picture";
                case IconId.Version: return "version";
                case IconId.Splash: return "splash";
                case IconId.Log: return "log";
                case IconId.NewProject: return "new-project";
                case IconId.OpenProject: return "open-project";
                case IconId.SaveProject: return "save-project";
                case IconId.Build: return "build";
                case IconId.AddFiles: return "add-files";
                case IconId.AddDirectory: return "add-directory";
                case IconId.ImportDirectory: return "import-directory";
                case IconId.Delete: return "delete";
                case IconId.Help: return "help";
                case IconId.Key: return "key";
                case IconId.RegValue: return "reg-value";
                case IconId.Folder: return "folder";
                case IconId.FolderOpen: return "folder-open";
                case IconId.Package: return "package";
                case IconId.Drive: return "drive";
                case IconId.File: return "file";
                case IconId.Clear: return "clear";
                case IconId.Copy: return "copy";
                case IconId.Warning: return "warning";
                case IconId.Error: return "error";
                case IconId.Save: return "save";
                case IconId.Plus: return "plus";
                case IconId.Minus: return "minus";
                default: return "info";
            }
        }

        /// <summary>Vector glyph used when the asset pack has no entry for a role.</summary>
        public static Glyph Fallback(IconId id)
        {
            switch (id)
            {
                case IconId.Files: return Glyph.FileSystem;
                case IconId.Registry: return Glyph.Registry;
                case IconId.Options: return Glyph.Gear;
                case IconId.Picture: return Glyph.Picture;
                case IconId.Version: return Glyph.Version;
                case IconId.Splash: return Glyph.Splash;
                case IconId.Log: return Glyph.Log;
                case IconId.NewProject: return Glyph.NewProject;
                case IconId.OpenProject: return Glyph.OpenProject;
                case IconId.SaveProject: return Glyph.SaveProject;
                case IconId.Build: return Glyph.Build;
                case IconId.AddFiles: return Glyph.AddFiles;
                case IconId.AddDirectory: return Glyph.AddDirectory;
                case IconId.ImportDirectory: return Glyph.ImportDirectory;
                case IconId.Delete: return Glyph.Delete;
                case IconId.Help: return Glyph.Help;
                case IconId.Key: return Glyph.Key;
                case IconId.RegValue: return Glyph.RegValue;
                case IconId.Folder: return Glyph.FolderClosed;
                case IconId.FolderOpen: return Glyph.FolderOpen;
                case IconId.Package: return Glyph.Package;
                case IconId.Drive: return Glyph.Drive;
                case IconId.File: return Glyph.File;
                case IconId.Clear: return Glyph.Clear;
                case IconId.Copy: return Glyph.Copy;
                case IconId.Warning: return Glyph.Warning;
                case IconId.Error: return Glyph.Error;
                case IconId.Save: return Glyph.Save;
                case IconId.Plus: return Glyph.Plus;
                default: return Glyph.Info;
            }
        }
    }
}
