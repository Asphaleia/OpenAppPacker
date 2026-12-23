using System.Drawing;
using System.Windows.Forms;

namespace OpenAppPacker.Controls
{
    /// <summary>
    /// Base for the shell's plain containers. Double-buffered so resizing and page
    /// switches do not flicker, and resize-redrawn so a painted rule (the tab rail)
    /// never smears at the right edge while the window is dragged.
    /// </summary>
    internal class BufferedPanel : Panel
    {
        public BufferedPanel()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            UpdateStyles();
        }

        /// <summary>
        /// UserPaint means the control owns its background. A Panel has no background
        /// painting of its own, so fill with BackColor (or the parent's colour when the
        /// panel inherits a transparent one) like the default window class would.
        /// </summary>
        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Color back = BackColor;
            if (back.A < 255 && Parent != null) back = Parent.BackColor;
            if (back.A == 255)
            {
                using (var brush = new SolidBrush(back))
                {
                    e.Graphics.FillRectangle(brush, ClientRectangle);
                }
                return;
            }
            base.OnPaintBackground(e);
        }
    }

    internal sealed class BufferedTable : TableLayoutPanel
    {
        public BufferedTable()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            UpdateStyles();
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Color back = BackColor;
            if (back.A < 255 && Parent != null) back = Parent.BackColor;
            if (back.A == 255)
            {
                using (var brush = new SolidBrush(back))
                {
                    e.Graphics.FillRectangle(brush, ClientRectangle);
                }
                return;
            }
            base.OnPaintBackground(e);
        }
    }

    internal sealed class BufferedFlow : FlowLayoutPanel
    {
        public BufferedFlow()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            UpdateStyles();
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Color back = BackColor;
            if (back.A < 255 && Parent != null) back = Parent.BackColor;
            if (back.A == 255)
            {
                using (var brush = new SolidBrush(back))
                {
                    e.Graphics.FillRectangle(brush, ClientRectangle);
                }
                return;
            }
            base.OnPaintBackground(e);
        }
    }
}
