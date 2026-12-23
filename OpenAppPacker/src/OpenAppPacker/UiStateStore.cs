using System;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows.Forms;
using System.Xml;

namespace OpenAppPacker
{
    /// <summary>
    /// Remembers the shell's window between runs. The file lives in the per-user
    /// %LOCALAPPDATA%\OpenAppPacker directory the product already uses for its pack cache,
    /// never beside the exe. Every failure is non-fatal: a missing or damaged file simply
    /// means the window opens at its default geometry.
    /// </summary>
    internal static class UiStateStore
    {
        public const string DirectoryName = "OpenAppPacker";
        public const string FileName = "ui-state.xml";

        public static string DirectoryPath
        {
            get
            {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                    DirectoryName);
            }
        }

        public static string FilePath
        {
            get { return Path.Combine(DirectoryPath, FileName); }
        }

        internal sealed class WindowState
        {
            public Rectangle Bounds;
            public bool Maximized;
        }

        /// <summary>The saved geometry, or null when nothing usable has been written yet.</summary>
        public static WindowState LoadWindow()
        {
            try
            {
                if (!File.Exists(FilePath)) return null;

                var document = new XmlDocument();
                document.Load(FilePath);

                XmlElement window = document.DocumentElement == null
                    ? null
                    : document.DocumentElement.SelectSingleNode("Window") as XmlElement;
                if (window == null) return null;

                int left, top, width, height;
                if (!ReadInt(window, "left", out left) || !ReadInt(window, "top", out top) ||
                    !ReadInt(window, "width", out width) || !ReadInt(window, "height", out height))
                {
                    return null;
                }
                if (width <= 0 || height <= 0) return null;

                return new WindowState
                {
                    Bounds = new Rectangle(left, top, width, height),
                    Maximized = string.Equals(window.GetAttribute("maximized"), "true", StringComparison.OrdinalIgnoreCase)
                };
            }
            catch
            {
                return null;
            }
        }

        /// <summary>Writes the normal (restored) bounds plus the maximised flag.</summary>
        public static void SaveWindow(Form form)
        {
            if (form == null) return;

            try
            {
                Rectangle bounds = form.WindowState == FormWindowState.Normal ? form.Bounds : form.RestoreBounds;
                if (bounds.Width <= 0 || bounds.Height <= 0) return;

                // A restored window can be smaller than the form's minimum (for example after a
                // maximised round-trip through RestoreBounds). Never persist a size the shell
                // will refuse to reopen at; the restore path clamps position to the monitor.
                if (form.WindowState == FormWindowState.Normal)
                {
                    Size minimum = form.MinimumSize;
                    if (bounds.Width < minimum.Width) bounds.Width = minimum.Width;
                    if (bounds.Height < minimum.Height) bounds.Height = minimum.Height;
                }

                Directory.CreateDirectory(DirectoryPath);

                var settings = new XmlWriterSettings
                {
                    Indent = true,
                    IndentChars = "  ",
                    Encoding = new UTF8Encoding(false),
                    NewLineChars = "\r\n"
                };

                using (var writer = XmlWriter.Create(FilePath, settings))
                {
                    writer.WriteStartDocument();
                    writer.WriteStartElement("OpenAppPackerUiState");
                    writer.WriteStartElement("Window");
                    writer.WriteAttributeString("left", bounds.Left.ToString(CultureInfo.InvariantCulture));
                    writer.WriteAttributeString("top", bounds.Top.ToString(CultureInfo.InvariantCulture));
                    writer.WriteAttributeString("width", bounds.Width.ToString(CultureInfo.InvariantCulture));
                    writer.WriteAttributeString("height", bounds.Height.ToString(CultureInfo.InvariantCulture));
                    writer.WriteAttributeString("maximized",
                        form.WindowState == FormWindowState.Maximized ? "true" : "false");
                    writer.WriteEndElement();
                    writer.WriteEndElement();
                    writer.WriteEndDocument();
                }
            }
            catch
            {
                // Geometry is a convenience; a read-only profile must not block closing.
            }
        }

        /// <summary>
        /// Puts a saved outer rectangle on the working area of the monitor it is nearest to,
        /// growing it to <paramref name="minimumOuter"/> first (so an old saved size cannot
        /// reopen below the form's minimum) and moving it back inside the work area when the
        /// growth would push it off the edge. Never larger than the work area itself: a small
        /// screen keeps its own size and the form's pages scroll instead.
        /// </summary>
        public static Rectangle ClampToScreen(Rectangle bounds, Size minimumOuter)
        {
            Rectangle work = Screen.PrimaryScreen.WorkingArea;
            int bestArea = 0;
            foreach (Screen screen in Screen.AllScreens)
            {
                Rectangle candidate = screen.WorkingArea;
                Rectangle overlap = Rectangle.Intersect(candidate, bounds);
                int area = overlap.Width > 0 && overlap.Height > 0 ? overlap.Width * overlap.Height : 0;
                if (area > bestArea)
                {
                    bestArea = area;
                    work = candidate;
                }
            }
            if (bestArea == 0)
            {
                // Nothing overlaps: fall back to the monitor closest to the saved top-left.
                long bestDistance = long.MaxValue;
                foreach (Screen screen in Screen.AllScreens)
                {
                    Rectangle candidate = screen.WorkingArea;
                    long dx = bounds.Left < candidate.Left ? candidate.Left - bounds.Left
                             : bounds.Left > candidate.Right ? bounds.Left - candidate.Right : 0;
                    long dy = bounds.Top < candidate.Top ? candidate.Top - bounds.Top
                             : bounds.Top > candidate.Bottom ? bounds.Top - candidate.Bottom : 0;
                    long distance = dx * dx + dy * dy;
                    if (distance < bestDistance)
                    {
                        bestDistance = distance;
                        work = candidate;
                    }
                }
            }

            int minW = Math.Min(Math.Max(0, minimumOuter.Width), work.Width);
            int minH = Math.Min(Math.Max(0, minimumOuter.Height), work.Height);
            int width = Math.Min(Math.Max(bounds.Width, minW), work.Width);
            int height = Math.Min(Math.Max(bounds.Height, minH), work.Height);
            int left = Math.Min(Math.Max(bounds.Left, work.Left), work.Right - width);
            int top = Math.Min(Math.Max(bounds.Top, work.Top), work.Bottom - height);
            return new Rectangle(left, top, width, height);
        }

        /// <summary>
        /// Puts a saved rectangle fully on the current virtual screen. Kept for callers that
        /// have no minimum size; the form restore uses the overload with the work-area clamp.
        /// </summary>
        public static Rectangle ClampToScreen(Rectangle bounds)
        {
            return ClampToScreen(bounds, new Size(480, 360));
        }

        private static bool ReadInt(XmlElement element, string name, out int value)
        {
            value = 0;
            string text = element.GetAttribute(name);
            if (text.Length == 0) return false;
            return int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
        }
    }
}
