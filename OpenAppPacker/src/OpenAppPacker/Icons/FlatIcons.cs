using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;

namespace OpenAppPacker.Icons
{
    /// <summary>
    /// The application glyph set. Every icon is drawn at runtime from geometry in a
    /// 24x24 design box, so the UI ships no borrowed image resources and every glyph
    /// stays crisp at any size or DPI. The style is flat, single-ink and dark.
    /// </summary>
    internal enum Glyph
    {
        FileSystem,
        Registry,
        Gear,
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
        FolderClosed,
        FolderOpen,
        Package,
        Drive,
        File,
        Clear,
        Copy,
        Warning,
        Error,
        Info,
        Save,
        ArrowDown,
        Plus
    }

    internal static class FlatIcons
    {
        /// <summary>Default ink: the dark pine-slate used across the shell.</summary>
        public static readonly Color Ink = Color.FromArgb(0x17, 0x30, 0x2E);

        /// <summary>Secondary ink for backgrounds and fills.</summary>
        public static readonly Color Muted = Color.FromArgb(0x5E, 0x74, 0x71);

        /// <summary>Accent used sparingly for attention states.</summary>
        public static readonly Color Accent = Color.FromArgb(0xC0, 0x49, 0x3D);

        private const float Design = 24f;
        private static readonly Dictionary<string, Bitmap> Cache = new Dictionary<string, Bitmap>();

        public static Bitmap Get(Glyph glyph, int size)
        {
            return Get(glyph, size, Ink);
        }

        public static Bitmap Get(Glyph glyph, int size, Color ink)
        {
            if (size < 8) size = 8;
            string key = glyph + "|" + size + "|" + ink.ToArgb();
            Bitmap cached;
            if (Cache.TryGetValue(key, out cached)) return cached;

            Bitmap bmp = Render(glyph, size, ink);
            Cache[key] = bmp;
            return bmp;
        }

        private static Bitmap Render(Glyph glyph, int size, Color ink)
        {
            var bmp = new Bitmap(size, size, PixelFormat.Format32bppPArgb);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.Clear(Color.Transparent);

                float scale = size / Design;
                g.ScaleTransform(scale, scale);
                // Centre the 24x24 design box in the requested square.
                g.TranslateTransform((Design - Design) / 2f, 0f);

                using (var pen = MakePen(ink, 1.7f))
                using (var thin = MakePen(ink, 1.3f))
                using (var fill = new SolidBrush(Tint(ink, 0.12f)))
                using (var solid = new SolidBrush(ink))
                {
                    DrawGlyph(glyph, g, pen, thin, fill, solid, ink);
                }
            }
            return bmp;
        }

        private static Pen MakePen(Color c, float width)
        {
            var p = new Pen(c, width);
            p.StartCap = LineCap.Round;
            p.EndCap = LineCap.Round;
            p.LineJoin = LineJoin.Round;
            return p;
        }

        private static Color Tint(Color c, float alpha)
        {
            return Color.FromArgb((int)Math.Round(alpha * 255), c.R, c.G, c.B);
        }

        private static void DrawGlyph(Glyph glyph, Graphics g, Pen pen, Pen thin, Brush fill, Brush solid, Color ink)
        {
            switch (glyph)
            {
                case Glyph.FileSystem:
                    Page(g, pen, fill, 7.5f, 2.5f, 11f, 14f);
                    Page(g, pen, fill, 4.5f, 6.0f, 11f, 15.5f);
                    g.DrawLine(thin, 7f, 10.5f, 13f, 10.5f);
                    g.DrawLine(thin, 7f, 13.5f, 13f, 13.5f);
                    g.DrawLine(thin, 7f, 16.5f, 11f, 16.5f);
                    break;

                case Glyph.Registry:
                    g.DrawLine(pen, 6f, 4.5f, 6f, 19.5f);
                    g.DrawLine(thin, 6f, 8f, 10f, 8f);
                    g.DrawLine(thin, 6f, 16f, 10f, 16f);
                    g.DrawRectangle(pen, 10.5f, 5.5f, 8f, 5f);
                    g.DrawRectangle(pen, 10.5f, 13.5f, 8f, 5f);
                    g.FillRectangle(fill, 11.5f, 6.5f, 6f, 3f);
                    g.FillRectangle(fill, 11.5f, 14.5f, 6f, 3f);
                    break;

                case Glyph.Gear:
                    GearPath(g, pen, fill, 12f, 12f, 8.2f, 3.4f);
                    break;

                case Glyph.Picture:
                    g.DrawRectangle(pen, 3.5f, 5f, 17f, 14f);
                    g.FillRectangle(fill, 4.3f, 5.8f, 15.4f, 12.4f);
                    g.DrawEllipse(thin, 7f, 8f, 3.2f, 3.2f);
                    g.DrawLines(thin, new[]
                    {
                        new PointF(4.6f, 17.6f), new PointF(10f, 12.4f),
                        new PointF(13.6f, 15.6f), new PointF(16.4f, 13.4f),
                        new PointF(19.4f, 17.4f)
                    });
                    break;

                case Glyph.Version:
                    g.DrawRectangle(pen, 3.5f, 4.5f, 17f, 15f);
                    g.DrawLine(thin, 3.5f, 9f, 20.5f, 9f);
                    g.DrawLine(thin, 8f, 9f, 8f, 19.5f);
                    g.FillRectangle(fill, 4.3f, 10f, 3f, 1.8f);
                    g.DrawLine(thin, 11f, 12f, 18.5f, 12f);
                    g.DrawLine(thin, 11f, 15.5f, 16.5f, 15.5f);
                    break;

                case Glyph.Splash:
                    g.DrawRectangle(pen, 2.8f, 4f, 18.4f, 12.5f);
                    g.FillRectangle(fill, 3.6f, 4.8f, 16.8f, 10.9f);
                    g.DrawLine(pen, 9f, 19.5f, 15f, 19.5f);
                    g.DrawLine(thin, 12f, 16.5f, 12f, 19.5f);
                    break;

                case Glyph.Log:
                    Page(g, pen, fill, 4.5f, 2.5f, 15f, 19f);
                    for (int i = 0; i < 4; i++)
                    {
                        float y = 7.5f + i * 3.2f;
                        g.DrawLine(thin, 7.5f, y, i == 3 ? 12f : 16.5f, y);
                    }
                    break;

                case Glyph.NewProject:
                    Page(g, pen, fill, 3.5f, 2.5f, 14f, 17f);
                    g.DrawLine(thin, 6.5f, 8f, 14.5f, 8f);
                    g.DrawLine(thin, 6.5f, 11.5f, 12f, 11.5f);
                    PlusBadge(g, solid, fill, 17.5f, 17.5f);
                    break;

                case Glyph.OpenProject:
                    FolderOpenPath(g, pen, fill);
                    break;

                case Glyph.SaveProject:
                    g.DrawRectangle(pen, 3.5f, 3.5f, 17f, 17f);
                    g.FillRectangle(fill, 4.3f, 4.3f, 15.4f, 15.4f);
                    g.DrawRectangle(thin, 7.5f, 4.5f, 9f, 5.5f);
                    g.DrawRectangle(thin, 6.5f, 13f, 11f, 7f);
                    g.FillRectangle(solid, 8.2f, 5.2f, 7.6f, 1.4f);
                    break;

                case Glyph.Build:
                    g.DrawRectangle(pen, 3.5f, 6.5f, 17f, 14f);
                    g.DrawLine(pen, 3.5f, 11f, 20.5f, 11f);
                    g.DrawLine(thin, 12f, 6.5f, 12f, 20.5f);
                    g.DrawLine(thin, 7f, 3f, 17f, 3f);
                    g.FillRectangle(fill, 4.3f, 7.3f, 15.4f, 3f);
                    g.FillRectangle(fill, 4.3f, 11.8f, 7f, 8f);
                    break;

                case Glyph.AddFiles:
                    Page(g, pen, fill, 3f, 2f, 13.5f, 17f);
                    g.DrawLine(thin, 6f, 8f, 13.5f, 8f);
                    g.DrawLine(thin, 6f, 11.5f, 11f, 11.5f);
                    PlusBadge(g, solid, fill, 18f, 17.5f);
                    break;

                case Glyph.AddDirectory:
                    FolderPath(g, pen, fill, 2.5f, 5f, 15f, 12.5f);
                    PlusBadge(g, solid, fill, 18f, 17.5f);
                    break;

                case Glyph.ImportDirectory:
                    FolderPath(g, pen, fill, 2.5f, 5f, 15f, 12.5f);
                    g.DrawLine(pen, 20f, 10f, 20f, 18f);
                    g.DrawLines(pen, new[]
                    {
                        new PointF(16.6f, 14.8f), new PointF(20f, 18.2f), new PointF(23.4f, 14.8f)
                    });
                    break;

                case Glyph.Delete:
                    g.DrawLine(pen, 4f, 6.5f, 20f, 6.5f);
                    g.DrawLines(pen, new[]
                    {
                        new PointF(7.5f, 6.5f), new PointF(7.5f, 20.5f), new PointF(16.5f, 20.5f),
                        new PointF(16.5f, 6.5f)
                    });
                    g.DrawLines(pen, new[]
                    {
                        new PointF(9.5f, 6.2f), new PointF(9.5f, 3.6f), new PointF(14.5f, 3.6f),
                        new PointF(14.5f, 6.2f)
                    });
                    g.DrawLine(thin, 10.6f, 9.5f, 10.6f, 17.5f);
                    g.DrawLine(thin, 13.4f, 9.5f, 13.4f, 17.5f);
                    break;

                case Glyph.Help:
                    g.DrawEllipse(pen, 3.2f, 3.2f, 17.6f, 17.6f);
                    g.FillEllipse(fill, 4f, 4f, 16f, 16f);
                    g.DrawArc(pen, 8.8f, 6.6f, 6.4f, 6.4f, 190f, 200f);
                    g.DrawLines(pen, new[]
                    {
                        new PointF(12f, 12.9f), new PointF(12f, 14.6f)
                    });
                    g.FillEllipse(solid, 11.05f, 16.1f, 1.9f, 1.9f);
                    break;

                case Glyph.Key:
                    g.DrawEllipse(pen, 3f, 8f, 8.5f, 8.5f);
                    g.DrawLine(pen, 11.2f, 12.25f, 21f, 12.25f);
                    g.DrawLine(pen, 17.4f, 12.25f, 17.4f, 16.2f);
                    g.DrawLine(pen, 20.2f, 12.25f, 20.2f, 15.2f);
                    break;

                case Glyph.RegValue:
                    g.DrawRectangle(pen, 3.5f, 6f, 17f, 12f);
                    g.FillRectangle(fill, 4.3f, 6.8f, 15.4f, 10.4f);
                    g.DrawLine(thin, 9.5f, 6f, 9.5f, 18f);
                    g.DrawLine(thin, 12.5f, 9.4f, 18f, 9.4f);
                    g.DrawLine(thin, 12.5f, 12f, 16.5f, 12f);
                    g.DrawLine(thin, 12.5f, 14.6f, 18f, 14.6f);
                    break;

                case Glyph.FolderClosed:
                    FolderPath(g, pen, fill, 2.8f, 4.5f, 18.4f, 14f);
                    break;

                case Glyph.FolderOpen:
                    FolderOpenPath(g, pen, fill);
                    break;

                case Glyph.Package:
                    g.DrawRectangle(pen, 3.5f, 5.5f, 17f, 15f);
                    g.DrawLine(pen, 3.5f, 10.5f, 20.5f, 10.5f);
                    g.DrawLine(thin, 12f, 5.5f, 12f, 20.5f);
                    g.FillRectangle(fill, 4.3f, 6.3f, 15.4f, 3.4f);
                    g.DrawLine(pen, 3.5f, 15.5f, 20.5f, 15.5f);
                    break;

                case Glyph.Drive:
                    g.DrawRectangle(pen, 2.8f, 7f, 18.4f, 11f);
                    g.FillRectangle(fill, 3.6f, 7.8f, 16.8f, 9.4f);
                    g.DrawLine(thin, 2.8f, 12f, 21.2f, 12f);
                    g.FillEllipse(solid, 17.4f, 13.6f, 1.8f, 1.8f);
                    break;

                case Glyph.File:
                    Page(g, pen, fill, 5f, 2.5f, 14f, 19f);
                    break;

                case Glyph.Clear:
                    g.DrawRectangle(pen, 3.5f, 5.5f, 12f, 13.5f);
                    g.DrawLine(pen, 18.5f, 5.5f, 18.5f, 19f);
                    g.DrawLine(thin, 1f, 1f, 1f, 1f);
                    break;

                case Glyph.Copy:
                    g.DrawRectangle(thin, 3.5f, 3.5f, 11f, 13f);
                    g.DrawRectangle(pen, 9.5f, 7.5f, 11f, 13f);
                    g.FillRectangle(fill, 10.3f, 8.3f, 9.4f, 11.4f);
                    break;

                case Glyph.Warning:
                    g.DrawLines(pen, new[]
                    {
                        new PointF(12f, 3.8f), new PointF(21.2f, 19.6f), new PointF(2.8f, 19.6f),
                        new PointF(12f, 3.8f)
                    });
                    g.FillPolygon(fill, new[]
                    {
                        new PointF(12f, 5.8f), new PointF(19.6f, 18.9f), new PointF(4.4f, 18.9f)
                    });
                    g.DrawLine(pen, 12f, 9.5f, 12f, 14f);
                    g.FillEllipse(solid, 11.1f, 15.8f, 1.8f, 1.8f);
                    break;

                case Glyph.Error:
                    g.DrawEllipse(pen, 3.2f, 3.2f, 17.6f, 17.6f);
                    g.FillEllipse(fill, 4f, 4f, 16f, 16f);
                    g.DrawLine(pen, 8.6f, 8.6f, 15.4f, 15.4f);
                    g.DrawLine(pen, 15.4f, 8.6f, 8.6f, 15.4f);
                    break;

                case Glyph.Info:
                    g.DrawEllipse(pen, 3.2f, 3.2f, 17.6f, 17.6f);
                    g.FillEllipse(fill, 4f, 4f, 16f, 16f);
                    g.FillEllipse(solid, 11.1f, 7.2f, 1.9f, 1.9f);
                    g.DrawLine(pen, 12f, 11f, 12f, 16.6f);
                    break;

                case Glyph.Save:
                    g.DrawRectangle(pen, 3.5f, 3.5f, 17f, 17f);
                    g.DrawRectangle(thin, 6.5f, 13f, 11f, 7f);
                    g.DrawRectangle(thin, 7.5f, 4.5f, 9f, 5.5f);
                    break;

                case Glyph.ArrowDown:
                    g.DrawLine(pen, 12f, 3f, 12f, 19f);
                    g.DrawLines(pen, new[]
                    {
                        new PointF(5.6f, 12.8f), new PointF(12f, 19.2f), new PointF(18.4f, 12.8f)
                    });
                    break;

                case Glyph.Plus:
                    g.DrawLine(pen, 12f, 4f, 12f, 20f);
                    g.DrawLine(pen, 4f, 12f, 20f, 12f);
                    break;
            }
        }

        // ---- shared sub-shapes -------------------------------------------------

        private static void Page(Graphics g, Pen pen, Brush fill, float x, float y, float w, float h)
        {
            const float fold = 4f;
            using (var path = new GraphicsPath())
            {
                path.AddPolygon(new[]
                {
                    new PointF(x, y),
                    new PointF(x + w - fold, y),
                    new PointF(x + w, y + fold),
                    new PointF(x + w, y + h),
                    new PointF(x, y + h)
                });
                g.DrawPath(pen, path);
                g.FillPath(fill, path);
                g.DrawLines(pen, new[]
                {
                    new PointF(x + w - fold, y),
                    new PointF(x + w - fold, y + fold),
                    new PointF(x + w, y + fold)
                });
            }
        }

        private static void FolderPath(Graphics g, Pen pen, Brush fill, float x, float y, float w, float h)
        {
            using (var path = new GraphicsPath())
            {
                float tabW = w * 0.42f, tabH = 2.6f;
                path.AddPolygon(new[]
                {
                    new PointF(x, y),
                    new PointF(x + tabW, y),
                    new PointF(x + tabW + 1.6f, y + tabH),
                    new PointF(x + w, y + tabH),
                    new PointF(x + w, y + h),
                    new PointF(x, y + h)
                });
                g.FillPath(fill, path);
                g.DrawPath(pen, path);
            }
        }

        private static void FolderOpenPath(Graphics g, Pen pen, Brush fill)
        {
            using (var back = new GraphicsPath())
            {
                back.AddPolygon(new[]
                {
                    new PointF(3f, 6f), new PointF(10f, 6f), new PointF(11.6f, 8.6f),
                    new PointF(21f, 8.6f), new PointF(21f, 19f), new PointF(3f, 19f)
                });
                g.FillPath(fill, back);
                g.DrawLines(pen, new[]
                {
                    new PointF(3f, 19f), new PointF(3f, 6f), new PointF(10f, 6f),
                    new PointF(11.6f, 8.6f), new PointF(21f, 8.6f)
                });
            }
            using (var front = new GraphicsPath())
            {
                front.AddPolygon(new[]
                {
                    new PointF(3.6f, 10.4f), new PointF(23f, 10.4f),
                    new PointF(20.2f, 19.4f), new PointF(0.8f, 19.4f)
                });
                g.FillPath(fill, front);
                g.DrawPath(pen, front);
            }
        }

        private static void GearPath(Graphics g, Pen pen, Brush fill, float cx, float cy, float outer, float tooth)
        {
            const int teeth = 8;
            using (var path = new GraphicsPath())
            {
                var pts = new List<PointF>();
                for (int i = 0; i < teeth * 4; i++)
                {
                    int phase = i % 4;
                    float radius = (phase == 0 || phase == 1) ? outer : outer - tooth;
                    double a = (Math.PI * 2.0 * i) / (teeth * 4.0) - Math.PI / 2.0;
                    pts.Add(new PointF(
                        cx + (float)(Math.Cos(a) * radius),
                        cy + (float)(Math.Sin(a) * radius)));
                }
                path.AddPolygon(pts.ToArray());
                g.FillPath(fill, path);
                g.DrawPath(pen, path);
            }
            g.DrawEllipse(pen, cx - 3.1f, cy - 3.1f, 6.2f, 6.2f);
        }

        private static void PlusBadge(Graphics g, Brush solid, Brush fill, float cx, float cy)
        {
            g.FillEllipse(solid, cx - 6.2f, cy - 6.2f, 12.4f, 12.4f);
            using (var bg = new SolidBrush(Color.White))
            {
                g.FillEllipse(bg, cx - 5.1f, cy - 5.1f, 10.2f, 10.2f);
            }
            using (var pen = MakePen(solid is SolidBrush ? ((SolidBrush)solid).Color : Ink, 1.9f))
            {
                g.DrawLine(pen, cx - 3.1f, cy, cx + 3.1f, cy);
                g.DrawLine(pen, cx, cy - 3.1f, cx, cy + 3.1f);
            }
        }
    }
}
