using System;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Design;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using System.Windows.Forms.Design;
using OpenAppPacker.Icons;

namespace OpenAppPacker.Controls
{
    /// <summary>Shared geometry helpers for the flat, rounded cards the shell is built from.</summary>
    internal static class UiShape
    {
        public static GraphicsPath RoundRect(Rectangle bounds, int radius)
        {
            var path = new GraphicsPath();
            if (bounds.Width <= 1 || bounds.Height <= 1) return path;

            int diameter = Math.Min(radius * 2, Math.Min(bounds.Width, bounds.Height));
            if (diameter <= 1)
            {
                path.AddRectangle(bounds);
                return path;
            }

            var arc = new Rectangle(bounds.Location, new Size(diameter, diameter));
            path.AddArc(arc, 180, 90);

            arc.X = bounds.Right - diameter;
            path.AddArc(arc, 270, 90);

            arc.Y = bounds.Bottom - diameter;
            path.AddArc(arc, 0, 90);

            arc.X = bounds.Left;
            path.AddArc(arc, 90, 90);

            path.CloseFigure();
            return path;
        }

        public static void ClipRounded(Control control, int radius)
        {
            if (control.Width <= 0 || control.Height <= 0) return;
            using (GraphicsPath path = RoundRect(new Rectangle(0, 0, control.Width, control.Height), radius))
            {
                Region old = control.Region;
                control.Region = new Region(path);
                if (old != null) old.Dispose();
            }
        }

        public static void FillRounded(Graphics graphics, Rectangle bounds, int radius, Color color)
        {
            using (var brush = new SolidBrush(color))
            {
                FillRounded(graphics, bounds, radius, brush);
            }
        }

        public static void FillRounded(Graphics graphics, Rectangle bounds, int radius, Brush brush)
        {
            using (GraphicsPath path = RoundRect(bounds, radius))
            {
                graphics.FillPath(brush, path);
            }
        }

        public static void DrawRounded(Graphics graphics, Rectangle bounds, int radius, Color color, float width)
        {
            using (var pen = new Pen(color, width))
            {
                DrawRounded(graphics, bounds, radius, pen);
            }
        }

        public static void DrawRounded(Graphics graphics, Rectangle bounds, int radius, Pen pen)
        {
            using (GraphicsPath path = RoundRect(bounds, radius))
            {
                graphics.DrawPath(pen, path);
            }
        }
    }

    /// <summary>
    /// Keeps one rounded-rectangle path alive for a fixed size so repeated paints (every
    /// list row, every hover) do not rebuild a GraphicsPath. The path sits at the origin;
    /// callers pass real bounds and the cache translates for the call.
    /// </summary>
    internal sealed class RoundedPathCache : IDisposable
    {
        private GraphicsPath _path;
        private int _width;
        private int _height;
        private int _radius;

        private GraphicsPath PathFor(Rectangle bounds, int radius)
        {
            if (_path == null || _width != bounds.Width || _height != bounds.Height || _radius != radius)
            {
                if (_path != null) _path.Dispose();
                _path = UiShape.RoundRect(new Rectangle(0, 0, bounds.Width, bounds.Height), radius);
                _width = bounds.Width;
                _height = bounds.Height;
                _radius = radius;
            }
            return _path;
        }

        public void Fill(Graphics graphics, Rectangle bounds, int radius, Brush brush)
        {
            if (bounds.Width <= 1 || bounds.Height <= 1) return;
            GraphicsPath path = PathFor(bounds, radius);
            if (path.PointCount == 0) return;
            GraphicsState state = graphics.Save();
            graphics.TranslateTransform(bounds.X, bounds.Y);
            graphics.FillPath(brush, path);
            graphics.Restore(state);
        }

        public void Draw(Graphics graphics, Rectangle bounds, int radius, Pen pen)
        {
            if (bounds.Width <= 1 || bounds.Height <= 1) return;
            GraphicsPath path = PathFor(bounds, radius);
            if (path.PointCount == 0) return;
            GraphicsState state = graphics.Save();
            graphics.TranslateTransform(bounds.X, bounds.Y);
            graphics.DrawPath(pen, path);
            graphics.Restore(state);
        }

        /// <summary>Intersects the graphics clip with the rounded rectangle; caller saves/restores.</summary>
        public void ApplyClip(Graphics graphics, Rectangle bounds, int radius)
        {
            if (bounds.Width <= 1 || bounds.Height <= 1) return;
            GraphicsPath path = PathFor(bounds, radius);
            if (path.PointCount == 0) return;
            graphics.TranslateTransform(bounds.X, bounds.Y);
            graphics.SetClip(path, CombineMode.Replace);
        }

        public void Dispose()
        {
            if (_path != null)
            {
                _path.Dispose();
                _path = null;
            }
        }
    }

    /// <summary>
    /// An elevated dark surface with a subtle border and rounded corners. Page bodies
    /// and the target card use it; children live inside the panel as usual.
    /// </summary>
    internal sealed class CardPanel : Panel
    {
        private readonly Timer _clipDelay = new Timer();
        private readonly RoundedPathCache _borderCache = new RoundedPathCache();
        private int _radius = 12;
        private Color _borderColor = Theme.Border;
        private Pen _borderPen;
        private bool _clippedValid;
        private Size _clipped;

        public CardPanel()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer, true);
            BackColor = Theme.Card;
            Padding = new Padding(1);
            _borderPen = Theme.BorderPen;
            _clipDelay.Interval = 120;
            _clipDelay.Tick += OnClipDelayTick;
        }

        public int Radius
        {
            get { return _radius; }
            set
            {
                _radius = value;
                _clipDelay.Stop();
                ClipNow();
                Invalidate();
            }
        }

        public Color BorderColor
        {
            get { return _borderColor; }
            set
            {
                if (_borderColor == value) return;
                _borderColor = value;
                if (_borderPen != null && !ReferenceEquals(_borderPen, Theme.BorderPen)) _borderPen.Dispose();
                _borderPen = value == Theme.Border ? Theme.BorderPen : new Pen(value);
                Invalidate();
            }
        }

        protected override void OnResize(EventArgs eventargs)
        {
            base.OnResize(eventargs);
            if (!IsHandleCreated)
            {
                ClipNow();
                return;
            }
            // Release the old clip once per drag so a growing card is never cut off, then
            // re-clip after the drag settles instead of rebuilding the Region on every WM_SIZE.
            if (Region != null)
            {
                Region old = Region;
                Region = null;
                if (old != null) old.Dispose();
            }
            _clippedValid = false;
            _clipDelay.Stop();
            _clipDelay.Start();
        }

        private void OnClipDelayTick(object sender, EventArgs e)
        {
            _clipDelay.Stop();
            if (Width > 0 && Height > 0 && (!_clippedValid || _clipped != ClientSize)) ClipNow();
        }

        private void ClipNow()
        {
            if (Width <= 0 || Height <= 0) return;
            using (GraphicsPath path = UiShape.RoundRect(new Rectangle(0, 0, Width, Height), _radius))
            {
                Region old = Region;
                Region = new Region(path);
                _clipped = ClientSize;
                _clippedValid = true;
                if (old != null) old.Dispose();
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (Width < 2 || Height < 2) return;

            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            var bounds = new Rectangle(0, 0, Width - 1, Height - 1);
            _borderCache.Draw(e.Graphics, bounds, _radius, _borderPen);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _clipDelay.Stop();
                _clipDelay.Dispose();
                _borderCache.Dispose();
                if (_borderPen != null && !ReferenceEquals(_borderPen, Theme.BorderPen)) _borderPen.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// One horizontal navigation tab: icon, label and an accent bar under the active
    /// entry. Painted as a single control so the look does not depend on the system
    /// toolstrip theme.
    /// </summary>
    internal sealed class NavTabButton : Control
    {
        private const int IconSize = 18;
        private const int IconGap = 8;
        private const int SidePadding = 12;

        private readonly RoundedPathCache _fillCache = new RoundedPathCache();
        private readonly RoundedPathCache _strokeCache = new RoundedPathCache();
        private bool _active;
        private bool _hover;
        private IconId _icon;
        private Image _iconImage;
        private Color _iconInk = Color.Empty;
        private SolidBrush _backBrush;

        public NavTabButton()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                     ControlStyles.Selectable | ControlStyles.Opaque, true);
            SetStyle(ControlStyles.StandardClick | ControlStyles.StandardDoubleClick, true);
            TabStop = true;
            Cursor = Cursors.Hand;
            Font = UiFont.Nav;
            BackColor = Theme.Surface;
            Height = 42;
        }

        private Brush BackBrush
        {
            get
            {
                Color color = BackColor;
                if (color == Theme.Surface) return Theme.SurfaceBrush;
                if (_backBrush == null || _backBrush.Color != color)
                {
                    if (_backBrush != null) _backBrush.Dispose();
                    _backBrush = new SolidBrush(color);
                }
                return _backBrush;
            }
        }

        protected override void OnBackColorChanged(EventArgs e)
        {
            base.OnBackColorChanged(e);
            Invalidate();
        }

        protected override void OnPaintBackground(PaintEventArgs pevent)
        {
            // OnPaint fills the whole client area with the solid palette colour.
        }

        public IconId Icon
        {
            get { return _icon; }
            set
            {
                _icon = value;
                _iconImage = null;
                _iconInk = Color.Empty;
                Invalidate();
            }
        }

        public bool Checked
        {
            get { return _active; }
            set
            {
                if (_active == value) return;
                _active = value;
                Invalidate();
            }
        }

        public void SizeToText()
        {
            int textWidth = TextRenderer.MeasureText(Text, Font, new Size(int.MaxValue, Height),
                TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
            Width = SidePadding + IconSize + IconGap + textWidth + SidePadding;
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            _hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            _hover = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnGotFocus(EventArgs e)
        {
            Invalidate();
            base.OnGotFocus(e);
        }

        protected override void OnLostFocus(EventArgs e)
        {
            Invalidate();
            base.OnLostFocus(e);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter)
            {
                e.Handled = true;
                OnClick(EventArgs.Empty);
            }
            base.OnKeyDown(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics graphics = e.Graphics;
            graphics.SmoothingMode = SmoothingMode.AntiAlias;
            graphics.FillRectangle(BackBrush, ClientRectangle);

            if (_hover && !_active)
            {
                _fillCache.Fill(graphics, new Rectangle(3, 5, Width - 6, Height - 10), 7, Theme.SurfaceAltBrush);
            }
            else if (_active)
            {
                _fillCache.Fill(graphics, new Rectangle(3, 4, Width - 6, Height - 8), 7, Theme.AccentSoftBrush);
            }

            Color ink = _active ? Theme.Accent : Theme.Muted;
            if (_iconImage == null || _iconInk != ink)
            {
                _iconInk = ink;
                _iconImage = IconPack.Tinted(_icon, IconSize, ink);
            }
            int iconX = SidePadding;
            int iconY = (Height - IconSize) / 2 - 1;
            if (_iconImage != null) graphics.DrawImageUnscaled(_iconImage, iconX, iconY);

            var textBounds = new Rectangle(iconX + IconSize + IconGap, 0,
                                           Math.Max(0, Width - (iconX + IconSize + IconGap) - 4), Height - 3);
            TextRenderer.DrawText(graphics, Text, Font, textBounds, ink,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.NoPadding);

            if (_active)
            {
                _strokeCache.Draw(graphics, new Rectangle(3, 4, Width - 7, Height - 9), 7, Theme.AccentSoftBorderPen);
            }

            if (Focused)
            {
                _strokeCache.Draw(graphics, new Rectangle(3, 4, Width - 7, Height - 10), 7, Theme.AccentSoftBorderPen);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _fillCache.Dispose();
                _strokeCache.Dispose();
                if (_backBrush != null) _backBrush.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>Checked box painted in the app palette: teal fill for on, dark field for off.</summary>
    internal sealed class DarkCheckBox : CheckBox
    {
        private static readonly Point[] CheckPoints = new Point[3];

        private readonly RoundedPathCache _boxCache = new RoundedPathCache();
        private readonly RoundedPathCache _boxBorderCache = new RoundedPathCache();
        private bool _hover;
        private SolidBrush _backBrush;

        public DarkCheckBox()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                     ControlStyles.Opaque | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Theme.Surface;
            ForeColor = Theme.Ink;
            Font = UiFont.Base;
        }

        public override Size GetPreferredSize(Size proposedSize)
        {
            Size text = TextRenderer.MeasureText(Text ?? string.Empty, Font);
            return new Size(24 + text.Width + 2, Math.Max(20, text.Height + 4));
        }

        private Color ResolvedBackColor
        {
            get
            {
                Color color = BackColor;
                if (color.A == 0)
                {
                    color = Parent != null ? Parent.BackColor : Theme.Surface;
                    if (color.A == 0) color = Theme.Surface;
                }
                return color;
            }
        }

        private Brush BackBrush
        {
            get
            {
                Color color = ResolvedBackColor;
                if (color == Theme.Surface) return Theme.SurfaceBrush;
                if (color == Theme.Input) return Theme.InputBrush;
                if (_backBrush == null || _backBrush.Color != color)
                {
                    if (_backBrush != null) _backBrush.Dispose();
                    _backBrush = new SolidBrush(color);
                }
                return _backBrush;
            }
        }

        protected override void OnBackColorChanged(EventArgs e)
        {
            base.OnBackColorChanged(e);
            Invalidate();
        }

        protected override void OnPaintBackground(PaintEventArgs pevent)
        {
            // OnPaint fills the whole client area with the resolved solid colour.
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnCheckedChanged(EventArgs e) { Invalidate(); base.OnCheckedChanged(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
        protected override void OnTextChanged(EventArgs e) { Invalidate(); base.OnTextChanged(e); }

        protected override void OnPaint(PaintEventArgs pevent)
        {
            Graphics g = pevent.Graphics;
            Color background = ResolvedBackColor;
            g.FillRectangle(BackBrush, ClientRectangle);

            bool enabled = Enabled;
            bool on = Checked || CheckState == CheckState.Indeterminate;
            int boxTop = (Height - 16) / 2;
            var box = new Rectangle(1, boxTop, 16, 16);

            if (on)
            {
                _boxCache.Fill(g, box, 4, enabled ? Theme.AccentBrush : Theme.BorderStrongBrush);
                Pen pen = enabled ? Theme.CheckPen : Theme.CheckDisabledPen;
                if (CheckState == CheckState.Indeterminate)
                {
                    g.DrawLine(pen, box.Left + 4, box.Top + 8, box.Right - 4, box.Top + 8);
                }
                else
                {
                    CheckPoints[0] = new Point(box.Left + 4, box.Top + 8);
                    CheckPoints[1] = new Point(box.Left + 7, box.Top + 11);
                    CheckPoints[2] = new Point(box.Left + 12, box.Top + 5);
                    g.DrawLines(pen, CheckPoints);
                }
            }
            else
            {
                _boxCache.Fill(g, box, 4, enabled ? Theme.InputBrush : Theme.SurfaceBrush);
                _boxBorderCache.Draw(g, new Rectangle(box.X, box.Y, box.Width - 1, box.Height - 1), 4,
                    enabled && _hover ? Theme.AccentSoftBorderPen : Theme.BorderStrongPen);
            }

            var textRect = new Rectangle(22, 0, Math.Max(0, Width - 22), Height);
            TextRenderer.DrawText(g, Text, Font, textRect, enabled ? ForeColor : Theme.Disabled,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);

            if (Focused && ShowFocusCues)
            {
                ControlPaint.DrawFocusRectangle(g, textRect, ForeColor, background);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _boxCache.Dispose();
                _boxBorderCache.Dispose();
                if (_backBrush != null) _backBrush.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>Radio button painted in the app palette: teal dot inside a dark ring.</summary>
    internal sealed class DarkRadioButton : RadioButton
    {
        private bool _hover;
        private SolidBrush _backBrush;

        public DarkRadioButton()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                     ControlStyles.Opaque | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Theme.Surface;
            ForeColor = Theme.Ink;
            Font = UiFont.Base;
        }

        public override Size GetPreferredSize(Size proposedSize)
        {
            Size text = TextRenderer.MeasureText(Text ?? string.Empty, Font);
            return new Size(24 + text.Width + 2, Math.Max(20, text.Height + 4));
        }

        private Color ResolvedBackColor
        {
            get
            {
                Color color = BackColor;
                if (color.A == 0)
                {
                    color = Parent != null ? Parent.BackColor : Theme.Surface;
                    if (color.A == 0) color = Theme.Surface;
                }
                return color;
            }
        }

        private Brush BackBrush
        {
            get
            {
                Color color = ResolvedBackColor;
                if (color == Theme.Surface) return Theme.SurfaceBrush;
                if (color == Theme.Input) return Theme.InputBrush;
                if (_backBrush == null || _backBrush.Color != color)
                {
                    if (_backBrush != null) _backBrush.Dispose();
                    _backBrush = new SolidBrush(color);
                }
                return _backBrush;
            }
        }

        protected override void OnBackColorChanged(EventArgs e)
        {
            base.OnBackColorChanged(e);
            Invalidate();
        }

        protected override void OnPaintBackground(PaintEventArgs pevent)
        {
            // OnPaint fills the whole client area with the resolved solid colour.
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnCheckedChanged(EventArgs e) { Invalidate(); base.OnCheckedChanged(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }

        protected override void OnPaint(PaintEventArgs pevent)
        {
            Graphics g = pevent.Graphics;
            Color background = ResolvedBackColor;
            g.FillRectangle(BackBrush, ClientRectangle);
            g.SmoothingMode = SmoothingMode.AntiAlias;

            bool enabled = Enabled;
            int top = (Height - 16) / 2;
            var ring = new Rectangle(1, top, 16, 16);
            g.FillEllipse(enabled ? Theme.InputBrush : Theme.SurfaceBrush, ring);
            Pen ringPen = Checked ? Theme.AccentPen : (_hover ? Theme.AccentHoverPen : Theme.BorderStrongThinPen);
            g.DrawEllipse(ringPen, ring);
            if (Checked && enabled)
            {
                g.FillEllipse(Theme.AccentBrush, ring.X + 5, ring.Y + 5, 6, 6);
            }

            var textRect = new Rectangle(22, 0, Math.Max(0, Width - 22), Height);
            TextRenderer.DrawText(g, Text, Font, textRect, enabled ? ForeColor : Theme.Disabled,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);

            if (Focused && ShowFocusCues)
            {
                ControlPaint.DrawFocusRectangle(g, textRect, ForeColor, background);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _backBrush != null) _backBrush.Dispose();
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// Tree view that paints its own rows on the dark palette, with teal-tinted selection
    /// and small chevrons instead of the system plus/minus boxes.
    /// </summary>
    internal class DarkTreeView : TreeView
    {
        private static readonly Point[] ChevronExpanded = new Point[3];
        private static readonly Point[] ChevronCollapsed = new Point[3];

        private readonly RoundedPathCache _selectionCache = new RoundedPathCache();

        public DarkTreeView()
        {
            DrawMode = TreeViewDrawMode.OwnerDrawAll;
            BackColor = Theme.Surface;
            ForeColor = Theme.Ink;
            BorderStyle = BorderStyle.None;
            Font = UiFont.Base;
            ItemHeight = 26;
            FullRowSelect = true;
            HideSelection = false;
            ShowLines = false;
            ShowRootLines = false;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeDark.DoubleBufferTree(Handle);
            NativeDark.DarkScrollbars(Handle);
        }

        protected override void OnDrawNode(DrawTreeNodeEventArgs e)
        {
            if (e.Node == null) return;
            Graphics g = e.Graphics;
            int rowHeight = e.Bounds.Height > 0 ? e.Bounds.Height : ItemHeight;
            var row = new Rectangle(0, e.Bounds.Y, ClientSize.Width, rowHeight);

            bool selected = ReferenceEquals(e.Node, SelectedNode);
            if (selected)
            {
                _selectionCache.Fill(g, new Rectangle(2, row.Y + 1, Math.Max(0, row.Width - 4), row.Height - 2), 6,
                    Theme.AccentSoftBrush);
            }

            int indent = e.Node.Level * Indent + 6;
            if (e.Node.Nodes.Count > 0)
            {
                int cx = indent + 4;
                int cy = row.Y + row.Height / 2;
                Point[] chevron;
                if (e.Node.IsExpanded)
                {
                    chevron = ChevronExpanded;
                    chevron[0] = new Point(cx - 3, cy - 2);
                    chevron[1] = new Point(cx, cy + 2);
                    chevron[2] = new Point(cx + 3, cy - 2);
                }
                else
                {
                    chevron = ChevronCollapsed;
                    chevron[0] = new Point(cx - 2, cy - 3);
                    chevron[1] = new Point(cx + 2, cy);
                    chevron[2] = new Point(cx - 2, cy + 3);
                }
                g.DrawLines(selected ? Theme.AccentRoundPen : Theme.MutedRoundPen, chevron);
            }

            int textX = indent + 14;
            if (ImageList != null)
            {
                int index = e.Node.ImageIndex;
                if (index < 0 && !string.IsNullOrEmpty(e.Node.ImageKey))
                {
                    index = ImageList.Images.IndexOfKey(e.Node.ImageKey);
                }
                if (index >= 0 && index < ImageList.Images.Count)
                {
                    Image image = ImageList.Images[index];
                    if (image != null)
                    {
                        g.DrawImageUnscaled(image, textX, row.Y + Math.Max(0, (row.Height - image.Height) / 2));
                        textX += image.Width + 6;
                    }
                }
            }

            var textBounds = new Rectangle(textX, row.Y, Math.Max(0, row.Width - textX - 6), row.Height);
            Color textColor = Enabled ? ((selected || e.Node.ForeColor == Color.Empty) ? ForeColor : e.Node.ForeColor)
                                      : Theme.Disabled;
            TextRenderer.DrawText(g, e.Node.Text, Font, textBounds, textColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis |
                (e.Node.IsEditing ? TextFormatFlags.NoPrefix : 0));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _selectionCache.Dispose();
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// List view in details mode that paints its own header, rows and selection on the
    /// dark palette so nothing falls back to the system highlight colour.
    /// </summary>
    internal class DarkListView : ListView
    {
        private readonly RoundedPathCache _selectionCache = new RoundedPathCache();
        private int _lastStretchWidth = -1;

        public DarkListView()
        {
            OwnerDraw = true;
            BackColor = Theme.Surface;
            ForeColor = Theme.Ink;
            BorderStyle = BorderStyle.None;
            Font = UiFont.Base;
            View = View.Details;
            FullRowSelect = true;
            HideSelection = false;

            DrawColumnHeader += OnDrawColumnHeader;
            DrawItem += OnDrawItem;
            DrawSubItem += OnDrawSubItem;
        }

        private const int WmEraseBackground = 0x0014;

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeDark.DoubleBufferList(Handle);
            if (Enabled) NativeDark.DarkScrollbars(Handle); else NativeDark.ResetTheme(Handle);
            _lastStretchWidth = -1;
            StretchLastColumn();
        }

        protected override void OnEnabledChanged(EventArgs e)
        {
            base.OnEnabledChanged(e);
            if (IsHandleCreated)
            {
                if (Enabled) NativeDark.DarkScrollbars(Handle); else NativeDark.ResetTheme(Handle);
            }
            Invalidate();
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WmEraseBackground)
            {
                using (Graphics g = Graphics.FromHdc(m.WParam))
                {
                    g.FillRectangle(Theme.SurfaceBrush, ClientRectangle);
                }
                m.Result = (IntPtr)1;
                return;
            }
            base.WndProc(ref m);
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            StretchLastColumn();
        }

        /// <summary>
        /// Makes the last column fill the remaining width so the owner-drawn header
        /// never leaves an unpainted strip to the right of the columns. A small
        /// allowance for the control border keeps a spurious horizontal scrollbar
        /// from appearing when the columns exactly fill the client area. The last
        /// width is cached so repeated resizes at the same width do nothing.
        /// </summary>
        protected void StretchLastColumn()
        {
            StretchLastColumn(false);
        }

        protected void StretchLastColumn(bool force)
        {
            int width = ClientSize.Width;
            if (Columns.Count == 0 || width <= 0) return;
            if (!force && width == _lastStretchWidth) return;
            int used = 0;
            for (int i = 0; i < Columns.Count - 1; i++) used += Columns[i].Width;
            int last = Math.Max(48, width - used - 1);
            _lastStretchWidth = width;
            if (Columns[Columns.Count - 1].Width != last) Columns[Columns.Count - 1].Width = last;
        }

        private void OnDrawColumnHeader(object sender, DrawListViewColumnHeaderEventArgs e)
        {
            Graphics g = e.Graphics;
            g.FillRectangle(Theme.SurfaceAltBrush, e.Bounds);
            Pen pen = Theme.BorderPen;
            g.DrawLine(pen, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
            if (e.ColumnIndex > 0)
            {
                g.DrawLine(pen, e.Bounds.Left, e.Bounds.Top + 6, e.Bounds.Left, e.Bounds.Bottom - 6);
            }
            var textRect = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(0, e.Bounds.Width - 14), e.Bounds.Height);
            TextRenderer.DrawText(g, e.Header.Text, Font, textRect, Theme.Muted,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }

        private void OnDrawItem(object sender, DrawListViewItemEventArgs e)
        {
            if (View != View.Details)
            {
                e.DrawDefault = true;
                return;
            }
            var row = new Rectangle(0, e.Bounds.Top, ClientSize.Width, e.Bounds.Height);
            e.Graphics.FillRectangle(Theme.SurfaceBrush, row);
            if ((e.State & ListViewItemStates.Selected) != 0)
            {
                _selectionCache.Fill(e.Graphics,
                    new Rectangle(2, row.Top + 1, Math.Max(0, row.Width - 4), row.Height - 2), 6, Theme.AccentSoftBrush);
            }
        }

        private void OnDrawSubItem(object sender, DrawListViewSubItemEventArgs e)
        {
            if (e.ColumnIndex < 0) return;
            Graphics g = e.Graphics;
            Color textColor = Theme.Ink;

            if (e.ColumnIndex == 0)
            {
                int x = e.Bounds.X + 4;
                int index = -1;
                if (SmallImageList != null)
                {
                    index = e.Item.ImageIndex;
                    if (index < 0 && !string.IsNullOrEmpty(e.Item.ImageKey))
                    {
                        index = SmallImageList.Images.IndexOfKey(e.Item.ImageKey);
                    }
                }
                if (index >= 0 && SmallImageList != null && index < SmallImageList.Images.Count)
                {
                    Image image = SmallImageList.Images[index];
                    if (image != null)
                    {
                        g.DrawImageUnscaled(image, x, e.Bounds.Y + Math.Max(0, (e.Bounds.Height - image.Height) / 2));
                        x += image.Width + 6;
                    }
                }
                var textRect = new Rectangle(x, e.Bounds.Y, Math.Max(0, e.Bounds.Right - x - 4), e.Bounds.Height);
                TextRenderer.DrawText(g, e.SubItem.Text, Font, textRect, textColor,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                    TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
            }
            else
            {
                var textRect = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(0, e.Bounds.Width - 12), e.Bounds.Height);
                TextRenderer.DrawText(g, e.SubItem.Text, Font, textRect, Theme.Muted,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                    TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _selectionCache.Dispose();
            base.Dispose(disposing);
        }
    }

    /// <summary>Drop-down list painted on the dark palette instead of the system colours.</summary>
    internal sealed class DarkComboBox : ComboBox
    {
        public DarkComboBox()
        {
            DropDownStyle = ComboBoxStyle.DropDownList;
            FlatStyle = FlatStyle.Flat;
            DrawMode = DrawMode.OwnerDrawFixed;
            BackColor = Theme.Input;
            ForeColor = Theme.Ink;
            Font = UiFont.Base;
            ItemHeight = 22;
        }

        private const int WmPaint = 0x000F;
        private static readonly Point[] ArrowPoints = new Point[3];

        protected override void OnDropDown(EventArgs e)
        {
            base.OnDropDown(e);
            int rows = Math.Max(1, Math.Min(9, Items.Count));
            int wanted = rows * ItemHeight + 2;
            if (DropDownHeight != wanted) DropDownHeight = wanted;
            NativeDark.DarkComboList(Handle);
        }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg == WmPaint && IsHandleCreated && Width > 30 && Height > 8)
            {
                using (Graphics g = Graphics.FromHwnd(Handle))
                {
                    var arrow = new Rectangle(Width - 22, 1, 21, Height - 2);
                    g.FillRectangle(Theme.SurfaceAltBrush, arrow);
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    int cx = arrow.X + arrow.Width / 2;
                    int cy = arrow.Y + arrow.Height / 2;
                    ArrowPoints[0] = new Point(cx - 4, cy - 2);
                    ArrowPoints[1] = new Point(cx, cy + 2);
                    ArrowPoints[2] = new Point(cx + 4, cy - 2);
                    g.DrawLines(Theme.InkRoundPen, ArrowPoints);
                }
            }
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Index < 0)
            {
                e.Graphics.FillRectangle(Theme.InputBrush, e.Bounds);
                return;
            }

            bool selected = (e.State & DrawItemState.Selected) != 0;
            e.Graphics.FillRectangle(selected ? Theme.AccentSoftBrush : Theme.InputBrush, e.Bounds);
            string text = GetItemText(Items[e.Index]);
            var textRect = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(0, e.Bounds.Width - 12), e.Bounds.Height);
            TextRenderer.DrawText(e.Graphics, text, Font, textRect, Theme.Ink,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }
    }

    /// <summary>Thin rounded progress bar with a teal segment that slides across the track.</summary>
    internal sealed class AccentProgressBar : Control
    {
        private readonly Timer _timer = new Timer();
        private readonly RoundedPathCache _trackCache = new RoundedPathCache();
        private readonly RoundedPathCache _clipCache = new RoundedPathCache();
        private readonly RoundedPathCache _barCache = new RoundedPathCache();
        private int _phase;

        public AccentProgressBar()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Height = 14;
            _timer.Interval = 60;
            _timer.Tick += (s, e) =>
            {
                _phase = (_phase + 6) % 100;
                Invalidate();
            };
        }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            if (Visible && IsHandleCreated) _timer.Start(); else _timer.Stop();
            Invalidate();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            if (Visible) _timer.Start();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _timer.Dispose();
                _trackCache.Dispose();
                _clipCache.Dispose();
                _barCache.Dispose();
            }
            base.Dispose(disposing);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var track = new Rectangle(0, 0, Width - 1, Height - 1);
            _trackCache.Fill(g, track, Height / 2, Theme.SurfaceAltBrush);
            _trackCache.Draw(g, track, Height / 2, Theme.BorderPen);

            int segment = Math.Max(24, Width / 4);
            int span = Width + segment;
            int x = (int)((long)span * _phase / 100) - segment;
            var bar = new Rectangle(x, 3, segment, Height - 7);
            var clip = new Rectangle(2, 2, Width - 4, Height - 4);
            GraphicsState state = g.Save();
            _clipCache.ApplyClip(g, clip, (Height - 4) / 2);
            _barCache.Fill(g, bar, (Height - 7) / 2, Theme.AccentBrush);
            g.Restore(state);
        }
    }

    /// <summary>Palette for tool strips and toolbars inside cards: dark surface, teal selection.</summary>
    internal sealed class ShellColorTable : ProfessionalColorTable
    {
        public override Color ToolStripGradientBegin { get { return Theme.Surface; } }
        public override Color ToolStripGradientMiddle { get { return Theme.Surface; } }
        public override Color ToolStripGradientEnd { get { return Theme.Surface; } }
        public override Color ToolStripBorder { get { return Theme.Border; } }
        public override Color ToolStripContentPanelGradientBegin { get { return Theme.Surface; } }
        public override Color ToolStripContentPanelGradientEnd { get { return Theme.Surface; } }
        public override Color ButtonSelectedGradientBegin { get { return Theme.AccentSoft; } }
        public override Color ButtonSelectedGradientMiddle { get { return Theme.AccentSoft; } }
        public override Color ButtonSelectedGradientEnd { get { return Theme.AccentSoft; } }
        public override Color ButtonSelectedBorder { get { return Theme.AccentSoftBorder; } }
        public override Color ButtonSelectedHighlight { get { return Theme.AccentSoft; } }
        public override Color ButtonSelectedHighlightBorder { get { return Theme.AccentSoftBorder; } }
        public override Color ButtonPressedGradientBegin { get { return Theme.SurfaceAlt; } }
        public override Color ButtonPressedGradientMiddle { get { return Theme.SurfaceAlt; } }
        public override Color ButtonPressedGradientEnd { get { return Theme.SurfaceAlt; } }
        public override Color ButtonPressedBorder { get { return Theme.Border; } }
        public override Color ButtonCheckedGradientBegin { get { return Theme.AccentSoft; } }
        public override Color ButtonCheckedGradientMiddle { get { return Theme.AccentSoft; } }
        public override Color ButtonCheckedGradientEnd { get { return Theme.AccentSoft; } }
        public override Color ButtonCheckedHighlight { get { return Theme.AccentSoft; } }
        public override Color ButtonCheckedHighlightBorder { get { return Theme.AccentSoftBorder; } }
        public override Color SeparatorDark { get { return Theme.BorderStrong; } }
        public override Color SeparatorLight { get { return Theme.BorderStrong; } }
        public override Color MenuBorder { get { return Theme.BorderStrong; } }
        public override Color MenuItemBorder { get { return Theme.AccentSoftBorder; } }
        public override Color MenuItemSelected { get { return Theme.AccentSoft; } }
        public override Color MenuItemSelectedGradientBegin { get { return Theme.AccentSoft; } }
        public override Color MenuItemSelectedGradientEnd { get { return Theme.AccentSoft; } }
        public override Color ToolStripDropDownBackground { get { return Theme.Surface; } }
        public override Color ImageMarginGradientBegin { get { return Theme.SurfaceAlt; } }
        public override Color ImageMarginGradientMiddle { get { return Theme.SurfaceAlt; } }
        public override Color ImageMarginGradientEnd { get { return Theme.SurfaceAlt; } }
    }

    /// <summary>Draws tool strips on the dark palette: flat surface, bottom divider, teal selected state.</summary>
    internal sealed class ShellToolStripRenderer : ToolStripProfessionalRenderer
    {
        public ShellToolStripRenderer() : base(new ShellColorTable())
        {
            RoundedEdges = false;
        }

        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
        {
            e.Graphics.FillRectangle(Theme.SurfaceBrush, e.AffectedBounds);
        }

        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            if (e.ToolStrip is ToolStripDropDown)
            {
                e.Graphics.DrawRectangle(Theme.BorderStrongPen, 0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
                return;
            }
            e.Graphics.DrawLine(Theme.BorderPen, 0, e.ToolStrip.Height - 1, e.ToolStrip.Width, e.ToolStrip.Height - 1);
        }

        protected override void OnRenderButtonBackground(ToolStripItemRenderEventArgs e)
        {
            var button = e.Item as ToolStripButton;
            if (button == null)
            {
                base.OnRenderButtonBackground(e);
                return;
            }

            var bounds = new Rectangle(0, 1, button.Width, button.Height - 2);
            if (button.Checked)
            {
                UiShape.FillRounded(e.Graphics, bounds, 6, Theme.AccentSoftBrush);
                UiShape.DrawRounded(e.Graphics, new Rectangle(0, 1, bounds.Width - 1, bounds.Height - 1), 6,
                    Theme.AccentSoftBorderPen);
            }
            else if (button.Pressed || button.Selected)
            {
                UiShape.FillRounded(e.Graphics, bounds, 6, Theme.SurfaceAltBrush);
            }
        }
    }

    /// <summary>Palette for the header band menu: pine bar, dark drop-down panels, light text.</summary>
    internal sealed class HeaderMenuColorTable : ProfessionalColorTable
    {
        public override Color MenuStripGradientBegin { get { return Theme.Header; } }
        public override Color MenuStripGradientEnd { get { return Theme.Header; } }
        public override Color ToolStripGradientBegin { get { return Theme.Header; } }
        public override Color ToolStripGradientMiddle { get { return Theme.Header; } }
        public override Color ToolStripGradientEnd { get { return Theme.Header; } }
        public override Color ToolStripBorder { get { return Theme.Header; } }
        public override Color MenuItemSelected { get { return Theme.HeaderHover; } }
        public override Color MenuItemSelectedGradientBegin { get { return Theme.AccentSoft; } }
        public override Color MenuItemSelectedGradientEnd { get { return Theme.AccentSoft; } }
        public override Color MenuItemPressedGradientBegin { get { return Theme.HeaderDark; } }
        public override Color MenuItemPressedGradientMiddle { get { return Theme.HeaderDark; } }
        public override Color MenuItemPressedGradientEnd { get { return Theme.HeaderDark; } }
        public override Color MenuItemBorder { get { return Theme.HeaderHover; } }
        public override Color MenuBorder { get { return Theme.BorderStrong; } }
        public override Color ToolStripDropDownBackground { get { return Theme.Surface; } }
        public override Color ImageMarginGradientBegin { get { return Theme.SurfaceAlt; } }
        public override Color ImageMarginGradientMiddle { get { return Theme.SurfaceAlt; } }
        public override Color ImageMarginGradientEnd { get { return Theme.SurfaceAlt; } }
        public override Color SeparatorDark { get { return Theme.BorderStrong; } }
        public override Color SeparatorLight { get { return Theme.BorderStrong; } }
    }

    internal sealed class HeaderMenuRenderer : ToolStripProfessionalRenderer
    {
        public HeaderMenuRenderer() : base(new HeaderMenuColorTable())
        {
            RoundedEdges = false;
        }

        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            if (e.ToolStrip is MenuStrip) return;
            base.OnRenderToolStripBorder(e);
        }
    }


    /// <summary>Optional Windows dark-mode helpers; silently ignored on builds without them.</summary>
    internal static class NativeDark
    {
        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);

        private const int LvmSetExtendedListViewStyle = 0x1036;
        private const int LvsExDoubleBuffer = 0x00010000;
        private const int TvmSetExtendedStyle = 0x1100 + 44;
        private const int TvsExDoubleBuffer = 0x0004;

        /// <summary>Asks comctl32 to double-buffer a list view; ControlStyles is ignored there.</summary>
        public static void DoubleBufferList(IntPtr handle)
        {
            if (handle == IntPtr.Zero) return;
            SendMessage(handle, LvmSetExtendedListViewStyle, (IntPtr)LvsExDoubleBuffer, (IntPtr)LvsExDoubleBuffer);
        }

        /// <summary>Asks comctl32 to double-buffer a tree view; ControlStyles is ignored there.</summary>
        public static void DoubleBufferTree(IntPtr handle)
        {
            if (handle == IntPtr.Zero) return;
            SendMessage(handle, TvmSetExtendedStyle, (IntPtr)TvsExDoubleBuffer, (IntPtr)TvsExDoubleBuffer);
        }

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeRect
        {
            public int Left, Top, Right, Bottom;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ComboBoxInfo
        {
            public int cbSize;
            public NativeRect rcItem;
            public NativeRect rcButton;
            public int stateButton;
            public IntPtr hwndCombo;
            public IntPtr hwndItem;
            public IntPtr hwndList;
        }

        [DllImport("user32.dll")]
        private static extern bool GetComboBoxInfo(IntPtr hwnd, ref ComboBoxInfo info);

        /// <summary>Themes the popup list of an open combo box so its border and scrollbar are dark.</summary>
        public static void DarkComboList(IntPtr comboHandle)
        {
            if (comboHandle == IntPtr.Zero) return;
            try
            {
                var info = new ComboBoxInfo();
                info.cbSize = Marshal.SizeOf(typeof(ComboBoxInfo));
                if (GetComboBoxInfo(comboHandle, ref info) && info.hwndList != IntPtr.Zero)
                {
                    EnableAppDarkMode();
                    SetWindowTheme(info.hwndList, "DarkMode_Explorer", null);
                }
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }

        public static void TitleBar(IntPtr handle)
        {
            if (handle == IntPtr.Zero) return;
            try
            {
                int on = 1;
                if (DwmSetWindowAttribute(handle, 20, ref on, 4) != 0)
                {
                    DwmSetWindowAttribute(handle, 19, ref on, 4);
                }
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }

        public static void Apply(Form form)
        {
            if (form == null) return;
            if (form.IsHandleCreated) TitleBar(form.Handle);
            form.HandleCreated += delegate { TitleBar(form.Handle); };
        }

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr hwnd, string subAppName, string subIdList);

        [DllImport("uxtheme.dll", EntryPoint = "#135")]
        private static extern int SetPreferredAppMode(int mode);

        private static bool _preferredModeSet;

        /// <summary>Opts the process into Windows dark mode once, before any window exists.</summary>
        public static void EnableAppDarkMode()
        {
            if (_preferredModeSet) return;
            _preferredModeSet = true;
            try
            {
                SetPreferredAppMode(2);
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }

        /// <summary>Asks Windows for dark scrollbars on a control; ignored where unsupported.</summary>
        public static void DarkScrollbars(IntPtr handle)
        {
            if (handle == IntPtr.Zero) return;
            try
            {
                EnableAppDarkMode();
                SetWindowTheme(handle, "DarkMode_Explorer", null);
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }

        /// <summary>Clears a control's theme override (used for disabled list views).</summary>
        public static void ResetTheme(IntPtr handle)
        {
            if (handle == IntPtr.Zero) return;
            try
            {
                SetWindowTheme(handle, "", "");
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }

        /// <summary>Applies the dark combo-box theme so the drop-down list and arrow follow the shell.</summary>
        public static void ComboTheme(IntPtr handle)
        {
            if (handle == IntPtr.Zero) return;
            try
            {
                EnableAppDarkMode();
                SetWindowTheme(handle, "DarkMode_CFD", null);
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }

        /// <summary>Wires a control's handle creation to the dark-scrollbar theme.</summary>
        public static void Attach(Control control)
        {
            if (control == null) return;
            if (control.IsHandleCreated) DarkScrollbars(control.Handle);
            control.HandleCreated += delegate { DarkScrollbars(control.Handle); };
        }
    }

    /// <summary>
    /// Drop-down editor for enum properties in the property grid. The stock enum editor
    /// opens a white system list, so the grid uses this dark one instead.
    /// </summary>
    internal sealed class DarkEnumEditor : UITypeEditor
    {
        public override UITypeEditorEditStyle GetEditStyle(ITypeDescriptorContext context)
        {
            return UITypeEditorEditStyle.DropDown;
        }

        public override object EditValue(ITypeDescriptorContext context, IServiceProvider provider, object value)
        {
            if (context == null || provider == null) return value;
            var service = provider.GetService(typeof(IWindowsFormsEditorService)) as IWindowsFormsEditorService;
            if (service == null) return value;

            var list = new ListBox
            {
                DrawMode = DrawMode.OwnerDrawFixed,
                ItemHeight = 22,
                BorderStyle = BorderStyle.None,
                BackColor = Theme.Input,
                ForeColor = Theme.Ink,
                Font = UiFont.Base,
                IntegralHeight = false
            };
            foreach (object option in Enum.GetValues(context.PropertyDescriptor.PropertyType))
            {
                list.Items.Add(option);
            }
            list.SelectedItem = value;
            list.DrawItem += delegate(object s, DrawItemEventArgs e)
            {
                if (e.Index < 0) return;
                bool selected = (e.State & DrawItemState.Selected) != 0;
                e.Graphics.FillRectangle(selected ? Theme.AccentSoftBrush : Theme.InputBrush, e.Bounds);
                TextRenderer.DrawText(e.Graphics, list.Items[e.Index].ToString(), list.Font,
                    new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(0, e.Bounds.Width - 12), e.Bounds.Height),
                    Theme.Ink,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
            };
            list.Click += delegate { service.CloseDropDown(); };
            list.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter || e.KeyCode == Keys.Escape) service.CloseDropDown();
            };
            int rows = Math.Max(1, Math.Min(7, list.Items.Count));
            list.Size = new Size(180, rows * 22 + 2);
            service.DropDownControl(list);
            return list.SelectedItem ?? value;
        }
    }

    /// <summary>Small styling recipes shared by the shell and its dialogs.</summary>
    internal static class UiStyle
    {
        public static void PrimaryButton(Button button)
        {
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 0;
            button.FlatAppearance.MouseOverBackColor = Theme.AccentHover;
            button.FlatAppearance.MouseDownBackColor = Theme.AccentPressed;
            button.BackColor = Theme.Accent;
            button.ForeColor = Theme.OnAccent;
            button.Font = UiFont.Bold;
            button.UseVisualStyleBackColor = false;
            button.Cursor = Cursors.Hand;
        }

        public static void SecondaryButton(Button button)
        {
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 1;
            button.FlatAppearance.BorderColor = Theme.BorderStrong;
            button.FlatAppearance.MouseOverBackColor = Theme.AccentSoft;
            button.FlatAppearance.MouseDownBackColor = Theme.Border;
            button.BackColor = Theme.SurfaceAlt;
            button.ForeColor = Theme.Ink;
            button.Font = UiFont.Base;
            button.UseVisualStyleBackColor = false;
            button.Cursor = Cursors.Hand;
        }

        public static void Field(TextBox box)
        {
            box.BorderStyle = BorderStyle.FixedSingle;
            box.BackColor = Theme.Input;
            box.ForeColor = Theme.Ink;
            box.Font = UiFont.Base;
        }

        /// <summary>Applies the dark palette and recursive item colours to a context menu.</summary>
        public static void DarkMenu(ContextMenuStrip menu)
        {
            menu.BackColor = Theme.Surface;
            menu.ForeColor = Theme.Ink;
            menu.Font = UiFont.Base;
            menu.Renderer = new ShellToolStripRenderer();
            StyleMenuItems(menu.Items);
        }

        /// <summary>Colours the items of a header drop-down so they read on the dark panel.</summary>
        public static void DarkDropDown(ToolStripMenuItem parent)
        {
            StyleMenuItems(parent.DropDownItems);
        }

        private static void StyleMenuItems(ToolStripItemCollection items)
        {
            foreach (ToolStripItem item in items)
            {
                item.ForeColor = Theme.Ink;
                if (item is ToolStripSeparator) continue;
                item.Font = UiFont.Base;
                var sub = item as ToolStripMenuItem;
                if (sub != null && sub.HasDropDownItems) StyleMenuItems(sub.DropDownItems);
            }
        }

        public static void DarkDialog(Form form)
        {
            form.BackColor = Theme.Window;
            form.ForeColor = Theme.Ink;
            form.Font = UiFont.Base;
        }

        public static Label InkLabel(Label label)
        {
            return InkLabel(label, Theme.Surface);
        }

        public static Label InkLabel(Label label, Color back)
        {
            label.ForeColor = Theme.Ink;
            label.BackColor = back;
            label.Font = UiFont.Base;
            return label;
        }

        public static Label MutedLabel(Label label)
        {
            return MutedLabel(label, Theme.Surface);
        }

        public static Label MutedLabel(Label label, Color back)
        {
            label.ForeColor = Theme.Muted;
            label.BackColor = back;
            label.Font = UiFont.Small;
            return label;
        }
    }
}
