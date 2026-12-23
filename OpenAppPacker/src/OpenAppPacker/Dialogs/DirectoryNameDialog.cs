using System;
using System.Drawing;
using System.Windows.Forms;
using OpenAppPacker.Controls;

namespace OpenAppPacker.Dialogs
{
    /// <summary>Asks for the name of a new virtual directory.</summary>
    internal sealed class DirectoryNameDialog : Form
    {
        private readonly TextBox _textBox;

        public DirectoryNameDialog()
        {
            Text = "New Folder";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(340, 150);
            Font = UiFont.Base;
            BackColor = Theme.Window;
            ForeColor = Theme.Ink;
            NativeDark.Apply(this);

            var label = new Label
            {
                Text = "Folder name",
                AutoSize = true,
                Location = new Point(14, 14),
                Font = UiFont.Base,
                ForeColor = Theme.Ink
            };

            _textBox = new TextBox
            {
                Location = new Point(14, 38),
                Width = 312,
                Font = UiFont.Base
            };

            var ok = new Button
            {
                Text = "Create",
                Location = new Point(158, 102),
                Size = new Size(82, 28),
                Font = UiFont.Base
            };
            UiStyle.PrimaryButton(ok);
            ok.Click += Ok_Click;

            var cancel = new Button
            {
                Text = "Cancel",
                Location = new Point(246, 102),
                Size = new Size(80, 28),
                DialogResult = DialogResult.Cancel,
                Font = UiFont.Base
            };
            UiStyle.SecondaryButton(cancel);

            AcceptButton = ok;
            CancelButton = cancel;

            UiStyle.Field(_textBox);
            Controls.Add(label);
            Controls.Add(_textBox);
            Controls.Add(ok);
            Controls.Add(cancel);
        }

        /// <summary>The trimmed directory name the user entered.</summary>
        public string DirectoryName
        {
            get { return _textBox.Text.Trim(); }
        }

        private void Ok_Click(object sender, EventArgs e)
        {
            if (DirectoryName.Length == 0)
            {
                MessageBox.Show("Enter a folder name first.", Strings.ProductName,
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                _textBox.Focus();
                return;
            }

            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
