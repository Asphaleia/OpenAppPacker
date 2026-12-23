using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Text;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

namespace OpenAppPacker
{
    /// <summary>
    /// The application's type scale. The face is shipped inside the assembly and loaded
    /// through a <see cref="PrivateFontCollection"/>, so the app looks the same on a machine
    /// that has never had the font installed. If that ever fails, every member silently
    /// falls back to a system sans at the same sizes — the UI never throws over a typeface.
    /// </summary>
    internal static class UiFont
    {
        private const float BaseSize = 9f;
        private const float ToolSize = 9.5f;
        private const float NavSize = 9.5f;
        private const float TitleSize = 12.5f;
        private const float SectionSize = 11f;
        private const float SmallSize = 8f;

        /// <summary>Fonts shipped in Assets\fonts. Inter is one variable file; GDI+ exposes
        /// each of its named instances as a family ("Inter", "Inter SemiBold", ...).</summary>
        private static readonly PrivateFontCollection Pack = new PrivateFontCollection();
        private static readonly List<GCHandle> Pinned = new List<GCHandle>();

        private static FontFamily[] _families;
        private static FontFamily _body;
        private static FontFamily _heavy;
        private static FontFamily _system;

        private static Font _base;
        private static Font _tool;
        private static Font _nav;
        private static Font _bold;
        private static Font _mono;
        private static Font _title;
        private static Font _section;
        private static Font _small;

        static UiFont()
        {
            try
            {
                LoadPack();
                _families = Pack.Families;
                _body = PickFamily("Inter", "Inter Medium", "IBM Plex Sans", "IBMPlexSans");
                if (_body == null) return;

                // Prefer a real drawn weight over GDI+ emboldening: the variable face
                // exposes SemiBold as its own family, and faux bold smears at 9 pt.
                _heavy = PickFamily("Inter SemiBold", "IBM Plex Sans SemiBold", "IBM Plex Sans Bold");
            }
            catch
            {
                _body = null;
                _heavy = null;
            }
        }

        /// <summary>Family for body copy — the shipped face, or Segoe UI if it failed.</summary>
        private static FontFamily Body
        {
            get { return _body ?? SystemFamily; }
        }

        private static FontFamily SystemFamily
        {
            get
            {
                if (_system != null) return _system;
                try
                {
                    _system = new FontFamily("Segoe UI");
                }
                catch
                {
                    _system = FontFamily.GenericSansSerif;
                }
                return _system;
            }
        }

        public static Font Base
        {
            get { return _base ?? (_base = Make(Body, BaseSize, FontStyle.Regular)); }
        }

        public static Font Bold
        {
            get { return _bold ?? (_bold = _heavy != null ? Make(_heavy, BaseSize, FontStyle.Regular) : Make(Body, BaseSize, FontStyle.Bold)); }
        }

        public static Font Tool
        {
            get { return _tool ?? (_tool = Make(Body, ToolSize, FontStyle.Regular)); }
        }

        public static Font Nav
        {
            get { return _nav ?? (_nav = Make(Body, NavSize, FontStyle.Regular)); }
        }

        public static Font Mono
        {
            get { return _mono ?? (_mono = new Font("Consolas", BaseSize, FontStyle.Regular, GraphicsUnit.Point)); }
        }

        /// <summary>Product wordmark in the header band.</summary>
        public static Font Title
        {
            get { return _title ?? (_title = Heavy(TitleSize)); }
        }

        /// <summary>Page headings and dialog headings.</summary>
        public static Font Section
        {
            get { return _section ?? (_section = Heavy(SectionSize)); }
        }

        /// <summary>Secondary captions and eyebrow labels.</summary>
        public static Font Small
        {
            get { return _small ?? (_small = Make(Body, SmallSize, FontStyle.Regular)); }
        }

        private static Font Heavy(float size)
        {
            return _heavy != null ? Make(_heavy, size, FontStyle.Regular) : Make(Body, size, FontStyle.Bold);
        }

        private static Font Make(FontFamily family, float size, FontStyle style)
        {
            try
            {
                return new Font(family, size, style, GraphicsUnit.Point);
            }
            catch
            {
                // A family that cannot honour the requested style still has a regular face.
                return new Font(family, size, FontStyle.Regular, GraphicsUnit.Point);
            }
        }

        /// <summary>Copies every embedded .ttf into the private collection. The buffers stay
        /// pinned for the life of the process: GDI+ reads family data through that pointer.</summary>
        private static void LoadPack()
        {
            Assembly self = typeof(UiFont).Assembly;
            foreach (string name in self.GetManifestResourceNames())
            {
                if (!name.EndsWith(".ttf", StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    using (Stream stream = self.GetManifestResourceStream(name))
                    {
                        if (stream == null) continue;
                        var bytes = new byte[stream.Length];
                        int read = 0;
                        while (read < bytes.Length)
                        {
                            int chunk = stream.Read(bytes, read, bytes.Length - read);
                            if (chunk <= 0) break;
                            read += chunk;
                        }
                        if (read == 0) continue;

                        GCHandle pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
                        try
                        {
                            Pack.AddMemoryFont(pin.AddrOfPinnedObject(), bytes.Length);
                            Pinned.Add(pin); // deliberately never freed
                        }
                        catch
                        {
                            pin.Free();
                        }
                    }
                }
                catch
                {
                    // A single unreadable resource must not take the type scale down.
                }
            }
        }

        private static FontFamily PickFamily(params string[] names)
        {
            FontFamily[] families = _families;
            if (families == null) return null;
            foreach (string wanted in names)
            {
                foreach (FontFamily family in families)
                {
                    if (string.Equals(family.Name, wanted, StringComparison.OrdinalIgnoreCase) && Usable(family))
                        return family;
                }
            }
            return null;
        }

        /// <summary>Confirms the family exposes a regular face instead of shaping a probe string.</summary>
        private static bool Usable(FontFamily family)
        {
            try
            {
                return family.IsStyleAvailable(FontStyle.Regular);
            }
            catch
            {
                return false;
            }
        }
    }
}
