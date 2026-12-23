using System.Drawing;
using System.Drawing.Drawing2D;

namespace OpenAppPacker
{
    /// <summary>
    /// OpenAppPacker's own dark palette: near-black slate surfaces, one step lighter
    /// cards, a deep pine header band and a bright teal accent. Every page, dialog and
    /// custom control takes its colours from here.
    /// </summary>
    internal static class Theme
    {
        public static readonly Color Window = Color.FromArgb(0x13, 0x17, 0x1B);
        public static readonly Color Surface = Color.FromArgb(0x1A, 0x20, 0x25);
        public static readonly Color SurfaceAlt = Color.FromArgb(0x23, 0x2B, 0x32);
        public static readonly Color Input = Color.FromArgb(0x0F, 0x14, 0x18);
        public static readonly Color Card = Surface;

        public static readonly Color Header = Color.FromArgb(0x0B, 0x25, 0x22);
        public static readonly Color HeaderDark = Color.FromArgb(0x07, 0x1B, 0x19);
        public static readonly Color HeaderHover = Color.FromArgb(0x14, 0x3B, 0x36);
        public static readonly Color HeaderDivider = Color.FromArgb(0x27, 0x53, 0x4D);
        public static readonly Color HeaderInk = Color.FromArgb(0xF2, 0xF7, 0xF6);
        public static readonly Color HeaderMuted = Color.FromArgb(0x9C, 0xC5, 0xBF);

        public static readonly Color Accent = Color.FromArgb(0x2D, 0xD4, 0xBF);
        public static readonly Color AccentHover = Color.FromArgb(0x5E, 0xEA, 0xD4);
        public static readonly Color AccentPressed = Color.FromArgb(0x14, 0xB8, 0xA6);
        public static readonly Color AccentSoft = Color.FromArgb(0x16, 0x3F, 0x3B);
        public static readonly Color AccentSoftBorder = Color.FromArgb(0x2A, 0x6F, 0x68);
        public static readonly Color OnAccent = Color.FromArgb(0x04, 0x21, 0x1E);

        public static readonly Color Ink = Color.FromArgb(0xE6, 0xEA, 0xED);
        public static readonly Color Muted = Color.FromArgb(0x9C, 0xAA, 0xB5);
        public static readonly Color Disabled = Color.FromArgb(0x8A, 0x98, 0xA3);
        public static readonly Color Danger = Color.FromArgb(0xF8, 0x71, 0x71);
        public static readonly Color Warning = Color.FromArgb(0xFB, 0xBF, 0x24);

        public static readonly Color Border = Color.FromArgb(0x2B, 0x34, 0x3C);
        public static readonly Color BorderStrong = Color.FromArgb(0x4A, 0x59, 0x65);

        // Shared GDI+ objects: paints reuse these so a repaint does not allocate a
        // brush or a pen per call. None of them may be mutated once constructed.
        public static readonly SolidBrush WindowBrush = new SolidBrush(Window);
        public static readonly SolidBrush SurfaceBrush = new SolidBrush(Surface);
        public static readonly SolidBrush SurfaceAltBrush = new SolidBrush(SurfaceAlt);
        public static readonly SolidBrush InputBrush = new SolidBrush(Input);
        public static readonly SolidBrush AccentBrush = new SolidBrush(Accent);
        public static readonly SolidBrush AccentSoftBrush = new SolidBrush(AccentSoft);
        public static readonly SolidBrush BorderStrongBrush = new SolidBrush(BorderStrong);
        public static readonly SolidBrush OnAccentBrush = new SolidBrush(OnAccent);

        public static readonly Pen BorderPen = new Pen(Border);
        public static readonly Pen BorderStrongPen = new Pen(BorderStrong);
        public static readonly Pen BorderStrongThinPen = new Pen(BorderStrong, 1.4f);
        public static readonly Pen AccentSoftBorderPen = new Pen(AccentSoftBorder);
        public static readonly Pen AccentPen = new Pen(Accent, 2f);
        public static readonly Pen AccentHoverPen = new Pen(Accent, 1.4f);
        public static readonly Pen AccentRoundPen = MakeRoundPen(Accent, 1.6f);
        public static readonly Pen MutedRoundPen = MakeRoundPen(Muted, 1.6f);
        public static readonly Pen InkRoundPen = MakeRoundPen(Ink, 1.6f);
        public static readonly Pen CheckPen = MakeRoundPen(OnAccent, 2f);
        public static readonly Pen CheckDisabledPen = MakeRoundPen(Window, 2f);

        private static Pen MakeRoundPen(Color color, float width)
        {
            var pen = new Pen(color, width);
            pen.StartCap = LineCap.Round;
            pen.EndCap = LineCap.Round;
            pen.LineJoin = LineJoin.Round;
            return pen;
        }
    }
}
