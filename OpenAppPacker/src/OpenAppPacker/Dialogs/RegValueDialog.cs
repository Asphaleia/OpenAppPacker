using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.Text;
using System.Windows.Forms;
using OpenAppPacker.Controls;
using OpenAppPacker.Model;

namespace OpenAppPacker.Dialogs
{
    /// <summary>
    /// Creates or edits one virtual registry value in a single dialog, whatever its
    /// type, so the type can be changed in place. Every editor validates before the
    /// dialog accepts, so nothing is silently truncated.
    /// </summary>
    internal sealed class RegValueDialog : Form
    {
        private readonly bool _allowEmptyName;
        private readonly bool _isNew;

        private readonly Label _keyLabel = new Label();
        private readonly TextBox _keyPath = new TextBox();
        private readonly Label _nameLabel = new Label();
        private readonly TextBox _name = new TextBox();
        private readonly Label _typeLabel = new Label();
        private readonly ComboBox _type = new DarkComboBox();
        private readonly Label _dataLabel = new Label();
        private readonly Label _hint = new Label();
        private readonly TextBox _text = new TextBox();
        private readonly TextBox _number = new TextBox();
        private readonly GroupBox _baseGroup = new GroupBox();
        private readonly RadioButton _hex = new DarkRadioButton();
        private readonly RadioButton _decimal = new DarkRadioButton();
        private readonly TextBox _binary = new TextBox();

        private bool _loading;
        private bool _hexBase = true;
        private RegValueKind _kind;
        private uint _dword;
        private ulong _qword;
        private byte[] _bytes = new byte[0];

        public RegValueDialog(VirtualValueNode source, bool isNew, string keyPath)
        {
            _isNew = isNew;
            _allowEmptyName = !isNew && source != null && string.IsNullOrEmpty(source.Name);
            _kind = source == null ? RegValueKind.String : source.Kind;
            // Non-creatable legacy kinds (only REG_LINK) cannot be packed/served as symlinks.
            if (!RegValueTypes.IsCreatable(_kind)) _kind = RegValueKind.String;

            Text = isNew ? "New Registry Value" : EditTitle(_kind);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(472, 376);
            Font = UiFont.Base;
            AutoScaleMode = AutoScaleMode.None;
            BackColor = Theme.Window;
            ForeColor = Theme.Ink;
            NativeDark.Apply(this);

            var heading = new Label
            {
                Text = isNew ? "New value" : "Edit value",
                AutoSize = true,
                Location = new Point(12, 12),
                Font = UiFont.Section,
                ForeColor = Theme.Ink
            };

            _keyLabel.Text = "Registry key";
            _keyLabel.AutoSize = true;
            _keyLabel.Location = new Point(12, 46);
            _keyLabel.Font = UiFont.Base;
            _keyLabel.ForeColor = Theme.Muted;

            _keyPath.Location = new Point(12, 65);
            _keyPath.Size = new Size(448, 22);
            _keyPath.ReadOnly = true;
            _keyPath.TabStop = false;
            _keyPath.Text = keyPath ?? string.Empty;
            UiStyle.Field(_keyPath);
            _keyPath.BackColor = Theme.SurfaceAlt;

            _nameLabel.Text = "Value name";
            _nameLabel.AutoSize = true;
            _nameLabel.Location = new Point(12, 98);
            _nameLabel.Font = UiFont.Base;
            _nameLabel.ForeColor = Theme.Muted;

            _name.Location = new Point(12, 117);
            _name.Size = new Size(448, 22);
            UiStyle.Field(_name);
            _name.Text = source == null ? string.Empty : (source.Name ?? string.Empty);

            _typeLabel.Text = "Value type";
            _typeLabel.AutoSize = true;
            _typeLabel.Location = new Point(12, 150);
            _typeLabel.Font = UiFont.Base;
            _typeLabel.ForeColor = Theme.Muted;

            _type.Location = new Point(12, 169);
            _type.Size = new Size(260, 22);
            _type.Font = UiFont.Base;
            foreach (var kind in RegValueTypes.Creatable)
            {
                _type.Items.Add(new TypeItem(kind));
            }

            _dataLabel.Text = "Value data";
            _dataLabel.AutoSize = true;
            _dataLabel.Location = new Point(12, 203);
            _dataLabel.Font = UiFont.Base;
            _dataLabel.ForeColor = Theme.Muted;

            _hint.AutoSize = false;
            _hint.AutoEllipsis = true;
            _hint.ForeColor = Theme.Muted;
            _hint.Font = UiFont.Base;
            int hintLeft = 12 + TextRenderer.MeasureText(_dataLabel.Text, UiFont.Base).Width + 8;
            _hint.Location = new Point(hintLeft, 205);
            _hint.Size = new Size(Math.Max(40, ClientSize.Width - 12 - hintLeft), 18);

            _text.Location = new Point(12, 222);
            // Kept above the OK/Cancel row (y 334): the editor must never paint over them.
            _text.Size = new Size(448, 100);
            _text.Multiline = true;
            _text.ScrollBars = ScrollBars.Vertical;
            _text.AcceptsReturn = true;
            UiStyle.Field(_text);

            _number.Location = new Point(12, 222);
            _number.Size = new Size(260, 22);
            UiStyle.Field(_number);

            _baseGroup.Text = "Number base";
            _baseGroup.Location = new Point(296, 212);
            _baseGroup.Size = new Size(164, 76);
            _baseGroup.TabStop = false;
            _baseGroup.Font = UiFont.Base;
            _baseGroup.ForeColor = Theme.Ink;
            _baseGroup.BackColor = Theme.Window;

            _hex.Text = "&Hexadecimal";
            _hex.AutoSize = true;
            _hex.Location = new Point(14, 20);
            _hex.Checked = true;
            _hex.Font = UiFont.Base;
            _hex.BackColor = Theme.Window;

            _decimal.Text = "&Decimal";
            _decimal.AutoSize = true;
            _decimal.Location = new Point(14, 44);
            _decimal.Font = UiFont.Base;
            _decimal.BackColor = Theme.Window;

            _baseGroup.Controls.Add(_hex);
            _baseGroup.Controls.Add(_decimal);

            _binary.Location = new Point(12, 222);
            _binary.Size = new Size(448, 100);
            _binary.Multiline = true;
            _binary.ScrollBars = ScrollBars.Vertical;
            _binary.AcceptsReturn = true;
            UiStyle.Field(_binary);
            _binary.Font = UiFont.Mono;
            NativeDark.Attach(_binary);

            var ok = new Button
            {
                Text = "OK",
                Location = new Point(288, 334),
                Size = new Size(80, 28),
                Font = UiFont.Base
            };
            UiStyle.PrimaryButton(ok);
            ok.Click += Ok_Click;

            var cancel = new Button
            {
                Text = "Cancel",
                Location = new Point(380, 334),
                Size = new Size(80, 28),
                DialogResult = DialogResult.Cancel,
                Font = UiFont.Base
            };
            UiStyle.SecondaryButton(cancel);

            AcceptButton = ok;
            CancelButton = cancel;

            Controls.Add(heading);
            Controls.Add(_keyLabel);
            Controls.Add(_keyPath);
            Controls.Add(_nameLabel);
            Controls.Add(_name);
            Controls.Add(_typeLabel);
            Controls.Add(_type);
            Controls.Add(_dataLabel);
            Controls.Add(_hint);
            Controls.Add(_text);
            Controls.Add(_number);
            Controls.Add(_baseGroup);
            Controls.Add(_binary);
            Controls.Add(ok);
            Controls.Add(cancel);
            ok.BringToFront();
            cancel.BringToFront();

            _type.SelectedIndexChanged += Type_SelectedIndexChanged;
            _hex.CheckedChanged += Base_CheckedChanged;
            _decimal.CheckedChanged += Base_CheckedChanged;

            _loading = true;
            try
            {
                SelectKind(_kind);
                LoadData(source);
            }
            finally
            {
                _loading = false;
            }

            SyncEditors();
            _name.Select();
        }

        /// <summary>The trimmed name the user entered; empty means the key's default value.</summary>
        public string ValueName
        {
            get { return _name.Text.Trim(); }
        }

        public RegValueKind Kind
        {
            get { return _kind; }
        }

        /// <summary>Copies the validated dialog state onto a value node.</summary>
        public void ApplyTo(VirtualValueNode value)
        {
            if (value == null) return;

            value.Name = ValueName;
            value.Kind = _kind;

            if (_kind == RegValueKind.MultiString)
                value.StringData = MultiStringText(_text.Lines);
            else if (RegValueTypes.IsText(_kind))
                value.StringData = _text.Text;
            else if (RegValueTypes.IsDWord(_kind))
                value.DwordData = _dword;
            else if (_kind == RegValueKind.QWord)
                value.QwordData = _qword;
            else if (RegValueTypes.IsBinary(_kind))
                value.BinaryData = (byte[])_bytes.Clone();
        }

        // ---- editing ---------------------------------------------------------

        private void SelectKind(RegValueKind kind)
        {
            for (int i = 0; i < _type.Items.Count; i++)
            {
                var item = _type.Items[i] as TypeItem;
                if (item != null && item.Kind == kind)
                {
                    _type.SelectedIndex = i;
                    return;
                }
            }
            _type.SelectedIndex = 0;
        }

        private void LoadData(VirtualValueNode source)
        {
            if (source == null) return;

            if (RegValueTypes.IsText(_kind))
            {
                _text.Text = source.StringData ?? string.Empty;
            }
            else if (RegValueTypes.IsDWord(_kind))
            {
                _dword = source.DwordData;
                _number.Text = _dword.ToString("x", CultureInfo.InvariantCulture);
            }
            else if (_kind == RegValueKind.QWord)
            {
                _qword = source.QwordData;
                _number.Text = _qword.ToString("x", CultureInfo.InvariantCulture);
            }
            else if (RegValueTypes.IsBinary(_kind))
            {
                _bytes = source.BinaryData ?? new byte[0];
                _binary.Text = FormatHexBytes(_bytes);
            }
        }

        private void Type_SelectedIndexChanged(object sender, EventArgs e)
        {
            if (_loading) return;

            var item = _type.SelectedItem as TypeItem;
            if (item == null) return;

            _kind = item.Kind;
            if (!_isNew) Text = EditTitle(_kind);
            SyncEditors();
        }

        /// <summary>Shows the editor that belongs to the selected type and hides the others.</summary>
        private void SyncEditors()
        {
            bool text = RegValueTypes.IsText(_kind);
            bool multi = _kind == RegValueKind.MultiString;
            bool number = RegValueTypes.IsDWord(_kind) || _kind == RegValueKind.QWord;
            bool binary = RegValueTypes.IsBinary(_kind);

            _text.Visible = text;
            _number.Visible = number;
            _baseGroup.Visible = number;
            _binary.Visible = binary;

            if (text)
            {
                _text.Multiline = multi;
                _text.AcceptsReturn = multi;
                _text.ScrollBars = multi ? ScrollBars.Vertical : ScrollBars.None;
                _text.Height = multi ? 150 : 22;
            }

            if (_kind == RegValueKind.MultiString) _hint.Text = "One string per line.";
            else if (binary) _hint.Text = "Hex bytes, for example: 01 02 0A FF";
            else if (number) _hint.Text = "0x is accepted; the base applies to the text below.";
            else _hint.Text = string.Empty;
        }

        private void Base_CheckedChanged(object sender, EventArgs e)
        {
            if (_loading) return;
            if (!_hex.Checked && !_decimal.Checked) return;

            bool wantHex = _hex.Checked;
            if (wantHex == _hexBase) return;

            ulong value;
            bool range;
            if (TryParseNumber(_number.Text, _hexBase, ulong.MaxValue, out value, out range))
            {
                _number.Text = wantHex
                    ? value.ToString("x", CultureInfo.InvariantCulture)
                    : value.ToString(CultureInfo.InvariantCulture);
            }

            _hexBase = wantHex;
        }

        // ---- validation ------------------------------------------------------

        private void Ok_Click(object sender, EventArgs e)
        {
            string name = ValueName;
            if (name.Length == 0 && !_allowEmptyName)
            {
                Warn(Strings.RegValueNameRequired);
                _name.Focus();
                return;
            }

            if (RegValueTypes.IsDWord(_kind))
            {
                ulong value;
                bool range;
                if (!TryParseNumber(_number.Text, _hexBase, uint.MaxValue, out value, out range))
                {
                    WarnNumber(_kind == RegValueKind.DWordBigEndian ? "DWORD (Big-Endian)" : "DWORD",
                               "4294967295 (0xFFFFFFFF)", range);
                    return;
                }
                _dword = (uint)value;
            }
            else if (_kind == RegValueKind.QWord)
            {
                ulong value;
                bool range;
                if (!TryParseNumber(_number.Text, _hexBase, ulong.MaxValue, out value, out range))
                {
                    WarnNumber("QWORD", "18446744073709551615 (0xFFFFFFFFFFFFFFFF)", range);
                    return;
                }
                _qword = value;
            }
            else if (RegValueTypes.IsBinary(_kind))
            {
                byte[] bytes;
                string problem;
                if (!TryParseHexBytes(_binary.Text, out bytes, out problem))
                {
                    Warn(Strings.RegValueBadHex + "\r\n\r\n" + problem);
                    _binary.Focus();
                    return;
                }
                _bytes = bytes;
            }

            DialogResult = DialogResult.OK;
            Close();
        }

        private void WarnNumber(string type, string maximum, bool range)
        {
            if (range)
            {
                Warn(string.Format(Strings.RegValueOutOfRange, type, maximum));
            }
            else
            {
                Warn(string.Format(Strings.RegValueNotAnInteger,
                    _hexBase ? Strings.StringIsNotHexadecimal : Strings.NeedDecimalDigits));
            }
            _number.Focus();
            _number.SelectAll();
        }

        private static void Warn(string message)
        {
            MessageBox.Show(message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        /// <summary>
        /// Parses one integer in the selected base. <paramref name="range"/> tells the
        /// caller whether the text was a number the type cannot hold, which deserves a
        /// different message from text that is not a number at all.
        /// </summary>
        private static bool TryParseNumber(string text, bool hex, ulong maximum, out ulong value, out bool range)
        {
            value = 0;
            range = false;

            string trimmed = (text ?? string.Empty).Trim();
            if (trimmed.Length == 0) return false;

            if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                trimmed = trimmed.Substring(2);
                hex = true;
            }

            if (trimmed.Length == 0) return false;

            bool parsed = hex
                ? ulong.TryParse(trimmed, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value)
                : ulong.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);

            if (!parsed) return false;
            if (value > maximum)
            {
                range = true;
                return false;
            }
            return true;
        }

        /// <summary>
        /// Reads the hex byte editor. Every token must be exactly two hex digits, so a
        /// typo is reported instead of being skipped or truncated the way a lenient
        /// parser would.
        /// </summary>
        internal static bool TryParseHexBytes(string text, out byte[] bytes, out string problem)
        {
            bytes = null;
            problem = null;

            string trimmed = (text ?? string.Empty).Trim();
            if (trimmed.Length == 0)
            {
                bytes = new byte[0];
                return true;
            }

            string[] tokens = trimmed.Split(new[] { ' ', '\t', '\r', '\n', ',' },
                                            StringSplitOptions.RemoveEmptyEntries);
            var list = new List<byte>(tokens.Length);

            foreach (string raw in tokens)
            {
                string token = raw.Trim();
                if (token.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) token = token.Substring(2);

                if (token.Length != 2)
                {
                    problem = "'" + raw + "' is not two hex digits.";
                    return false;
                }

                byte b;
                if (!byte.TryParse(token, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out b))
                {
                    problem = "'" + raw + "' is not a hexadecimal byte.";
                    return false;
                }

                list.Add(b);
            }

            bytes = list.ToArray();
            return true;
        }

        private static string FormatHexBytes(byte[] data)
        {
            if (data == null || data.Length == 0) return string.Empty;

            var sb = new StringBuilder(data.Length * 3);
            for (int i = 0; i < data.Length; i++)
            {
                if (i > 0)
                {
                    sb.Append(i % 16 == 0 ? "\r\n" : " ");
                }
                sb.Append(data[i].ToString("X2", CultureInfo.InvariantCulture));
            }
            return sb.ToString();
        }

        /// <summary>REG_MULTI_SZ is the non-empty lines, in order; blank lines are dropped.</summary>
        private static string MultiStringText(string[] lines)
        {
            if (lines == null) return string.Empty;

            var kept = new List<string>(lines.Length);
            foreach (string line in lines)
            {
                if (line != null && line.Length != 0) kept.Add(line);
            }
            return string.Join("\n", kept.ToArray());
        }

        private static string EditTitle(RegValueKind kind)
        {
            if (RegValueTypes.IsDWord(kind) || kind == RegValueKind.QWord) return "Edit Number Value";
            if (RegValueTypes.IsBinary(kind)) return "Edit Binary Value";
            if (kind == RegValueKind.MultiString) return "Edit Multi-String Value";
            return "Edit Text Value";
        }

        private sealed class TypeItem
        {
            public readonly RegValueKind Kind;

            public TypeItem(RegValueKind kind)
            {
                Kind = kind;
            }

            public override string ToString()
            {
                return RegValueTypes.MenuText(Kind);
            }
        }
    }
}
