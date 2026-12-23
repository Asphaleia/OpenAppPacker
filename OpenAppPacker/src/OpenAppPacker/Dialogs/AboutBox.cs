using System;
using System.Drawing;
using System.Reflection;
using System.Windows.Forms;
using OpenAppPacker.Controls;
using OpenAppPacker.Icons;

namespace OpenAppPacker.Dialogs
{
    /// <summary>
    /// The About box: a tinted crown with the product mark and name, the version, a
    /// one-line summary and the MIT license notice, with one close button.
    /// </summary>
    internal sealed class AboutBox : Form
    {
        public AboutBox()
        {
            Text = Strings.AboutTitle;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            Font = UiFont.Base;
            AutoScaleMode = AutoScaleMode.None;
            BackColor = Theme.Window;
            ClientSize = new Size(492, 312);
            ForeColor = Theme.Ink;
            NativeDark.Apply(this);

            var crown = new Panel
            {
                Location = new Point(0, 0),
                Size = new Size(492, 112),
                BackColor = Theme.Header
            };

            var plate = new Panel
            {
                Location = new Point(28, 26),
                Size = new Size(60, 60),
                BackColor = Color.White
            };
            UiShape.ClipRounded(plate, 14);

            var mark = new PictureBox
            {
                Location = new Point(6, 6),
                Size = new Size(48, 48),
                SizeMode = PictureBoxSizeMode.CenterImage,
                BackColor = Color.White,
                Image = Brand.Get(48) ?? IconPack.Get(IconId.Package, 48)
            };
            plate.Controls.Add(mark);

            var product = new Label
            {
                Text = Strings.ProductName,
                AutoSize = true,
                Location = new Point(104, 30),
                Font = UiFont.Title,
                ForeColor = Color.White,
                BackColor = Theme.Header
            };

            Version version = Assembly.GetExecutingAssembly().GetName().Version;
            var versionLabel = new Label
            {
                Text = "Version " + (version == null ? "1.0.0.0" : version.ToString()),
                AutoSize = true,
                Location = new Point(106, 62),
                Font = UiFont.Base,
                ForeColor = Theme.HeaderMuted,
                BackColor = Theme.Header
            };

            crown.Controls.Add(plate);
            crown.Controls.Add(product);
            crown.Controls.Add(versionLabel);

            var description = new Label
            {
                Text = Strings.ProductDescription,
                AutoSize = false,
                Location = new Point(28, 136),
                Size = new Size(436, 44),
                Font = UiFont.Base,
                ForeColor = Theme.Ink
            };

            var license = new Label
            {
                Text = "MIT License",
                AutoSize = true,
                Location = new Point(28, 192),
                Font = UiFont.Bold,
                ForeColor = Theme.Ink
            };

            var copyright = new Label
            {
                Text = "Copyright (c) 2026 OpenAppPacker contributors",
                AutoSize = true,
                Location = new Point(28, 214),
                Font = UiFont.Base,
                ForeColor = Theme.Muted
            };

            var runtime = new Label
            {
                Text = "Built for Windows with .NET Framework 4.8.",
                AutoSize = true,
                Location = new Point(28, 236),
                Font = UiFont.Base,
                ForeColor = Theme.Muted
            };

            var rule = new Panel
            {
                Location = new Point(0, 268),
                Size = new Size(492, 1),
                BackColor = Theme.Border
            };

            var ok = new Button
            {
                Text = "Close",
                Location = new Point(384, 276),
                Size = new Size(88, 28),
                DialogResult = DialogResult.OK
            };
            UiStyle.PrimaryButton(ok);

            // Measured layout: the description wraps to as many lines as its text needs at
            // this DPI, the follow-up lines and button flow beneath it, and the dialog grows
            // rather than clipping. Copyright/runtime get the same full-width box so their
            // text ellipsizes instead of running past the right edge at 125 %/150 %.
            const int textWidth = 436;
            description.Size = new Size(textWidth, Math.Max(44, MeasureWrapped(description.Text, description.Font, textWidth) + 4));
            license.AutoSize = false;
            license.AutoEllipsis = true;
            license.Location = new Point(28, description.Bottom + 10);
            license.Size = new Size(textWidth, MeasureLine(license.Text, license.Font) + 4);
            copyright.AutoSize = false;
            copyright.AutoEllipsis = true;
            copyright.Location = new Point(28, license.Bottom + 6);
            copyright.Size = new Size(textWidth, MeasureLine(copyright.Text, copyright.Font) + 4);
            runtime.AutoSize = false;
            runtime.AutoEllipsis = true;
            runtime.Location = new Point(28, copyright.Bottom + 4);
            runtime.Size = new Size(textWidth, MeasureLine(runtime.Text, runtime.Font) + 4);
            rule.Location = new Point(0, runtime.Bottom + 14);
            ok.Location = new Point(ClientSize.Width - 20 - ok.Width, rule.Bottom + 8);
            ClientSize = new Size(ClientSize.Width, Math.Max(312, ok.Bottom + 8));

            AcceptButton = ok;
            CancelButton = ok;

            Controls.Add(crown);
            Controls.Add(description);
            Controls.Add(license);
            Controls.Add(copyright);
            Controls.Add(runtime);
            Controls.Add(rule);
            Controls.Add(ok);
        }

        private static int MeasureWrapped(string text, Font font, int width)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            return TextRenderer.MeasureText(text, font, new Size(width, int.MaxValue),
                TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl).Height;
        }

        private static int MeasureLine(string text, Font font)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            return TextRenderer.MeasureText(text, font, new Size(int.MaxValue, 200),
                TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Height;
        }
    }
}
