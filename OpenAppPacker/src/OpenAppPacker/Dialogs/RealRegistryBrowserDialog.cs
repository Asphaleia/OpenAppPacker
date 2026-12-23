using System;
using System.Drawing;
using System.IO;
using System.Security;
using System.Windows.Forms;
using Microsoft.Win32;
using OpenAppPacker.Controls;

namespace OpenAppPacker.Dialogs
{
    /// <summary>
    /// Browses the real registry and returns the full path of the selected key.
    /// Subkeys are populated lazily when a node is expanded.
    /// </summary>
    internal sealed class MachineRegistryDialog : Form
    {
        private static readonly object DummyTag = new object();

        private readonly DarkTreeView _tree;
        private readonly Button _ok;
        private readonly Panel _buttons;
        private readonly Button _cancel;

        public MachineRegistryDialog()
        {
            Text = "Pick a Registry Key";
            FormBorderStyle = FormBorderStyle.Sizable;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(440, 490);
            MinimumSize = new Size(340, 300);
            Font = UiFont.Base;
            BackColor = Theme.Window;
            ForeColor = Theme.Ink;
            NativeDark.Apply(this);

            _tree = new DarkTreeView
            {
                Dock = DockStyle.Fill,
                HideSelection = false,
                ShowLines = false,
                ShowPlusMinus = true,
                FullRowSelect = true,
                Font = UiFont.Base,
                BorderStyle = BorderStyle.None,
                ItemHeight = 26
            };
            _tree.BeforeExpand += Tree_BeforeExpand;
            _tree.AfterSelect += Tree_AfterSelect;
            _tree.DoubleClick += Tree_DoubleClick;

            _buttons = new Panel
            {
                Dock = DockStyle.Bottom,
                Height = 52,
                BackColor = Theme.Surface
            };

            _ok = new Button
            {
                Text = "OK",
                Enabled = false,
                Size = new Size(80, 28),
                Font = UiFont.Base
            };
            UiStyle.PrimaryButton(_ok);
            _ok.Click += Ok_Click;

            _cancel = new Button
            {
                Text = "Cancel",
                Size = new Size(80, 28),
                DialogResult = DialogResult.Cancel,
                Font = UiFont.Base
            };
            UiStyle.SecondaryButton(_cancel);

            _buttons.Controls.Add(_ok);
            _buttons.Controls.Add(_cancel);
            // Positions are computed from the live panel width whenever it is laid out:
            // reading buttons.Width before it is parented (default 200) plus Right anchors
            // pushed both buttons off the right edge once the panel docked at 440.
            _buttons.Resize += delegate { LayoutButtons(); };
            _buttons.Layout += delegate { LayoutButtons(); };

            AcceptButton = _ok;
            CancelButton = _cancel;

            Controls.Add(_tree);
            Controls.Add(_buttons);
            LayoutButtons();

            string[] roots = { "HKEY_CLASSES_ROOT", "HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE", "HKEY_USERS" };
            foreach (var root in roots)
            {
                var node = new TreeNode(root) { Tag = root };
                node.Nodes.Add(new TreeNode(string.Empty) { Tag = DummyTag });
                _tree.Nodes.Add(node);
            }
        }

        private void LayoutButtons()
        {
            if (_buttons == null || _ok == null || _cancel == null) return;
            int width = _buttons.ClientSize.Width;
            if (width <= 0) width = ClientSize.Width;
            _cancel.Location = new Point(Math.Max(0, width - 16 - _cancel.Width), 12);
            _ok.Location = new Point(Math.Max(0, _cancel.Left - 12 - _ok.Width), 12);
        }

        /// <summary>Full path of the selected key, e.g. HKEY_LOCAL_MACHINE\Software\Microsoft.</summary>
        public string SelectedKeyPath
        {
            get
            {
                TreeNode node = _tree.SelectedNode;
                if (node == null) return null;
                return node.Tag as string;
            }
        }

        private static bool HasDummy(TreeNode node)
        {
            return node.Nodes.Count == 1 && ReferenceEquals(node.Nodes[0].Tag, DummyTag);
        }

        private void Tree_BeforeExpand(object sender, TreeViewCancelEventArgs e)
        {
            if (e.Node == null || !HasDummy(e.Node)) return;
            Populate(e.Node);
        }

        private void Populate(TreeNode node)
        {
            node.Nodes.Clear();
            string path = node.Tag as string;
            if (string.IsNullOrEmpty(path)) return;

            string[] names;
            try
            {
                names = GetSubKeyNames(path);
            }
            catch (SecurityException)
            {
                names = new string[0];
            }
            catch (UnauthorizedAccessException)
            {
                names = new string[0];
            }
            catch (IOException)
            {
                names = new string[0];
            }

            Array.Sort(names, StringComparer.OrdinalIgnoreCase);
            foreach (var name in names)
            {
                var child = new TreeNode(name) { Tag = path + "\\" + name };
                child.Nodes.Add(new TreeNode(string.Empty) { Tag = DummyTag });
                node.Nodes.Add(child);
            }
        }

        private void Tree_AfterSelect(object sender, TreeViewEventArgs e)
        {
            _ok.Enabled = SelectedKeyPath != null;
        }

        private void Tree_DoubleClick(object sender, EventArgs e)
        {
            if (SelectedKeyPath != null)
            {
                DialogResult = DialogResult.OK;
                Close();
            }
        }

        private void Ok_Click(object sender, EventArgs e)
        {
            if (SelectedKeyPath == null)
            {
                MessageBox.Show(Strings.RegValueRequiresKey, Strings.ProductName,
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            DialogResult = DialogResult.OK;
            Close();
        }

        private static RegistryKey RootFor(string name)
        {
            switch (name)
            {
                case "HKEY_CLASSES_ROOT": return Registry.ClassesRoot;
                case "HKEY_CURRENT_USER": return Registry.CurrentUser;
                case "HKEY_LOCAL_MACHINE": return Registry.LocalMachine;
                case "HKEY_USERS": return Registry.Users;
                default: return null;
            }
        }

        private static string[] GetSubKeyNames(string path)
        {
            int slash = path.IndexOf('\\');
            string rootName = slash < 0 ? path : path.Substring(0, slash);
            string rest = slash < 0 ? string.Empty : path.Substring(slash + 1);

            RegistryKey root = RootFor(rootName);
            if (root == null) return new string[0];
            if (rest.Length == 0) return root.GetSubKeyNames();

            using (RegistryKey key = root.OpenSubKey(rest, false))
            {
                return key == null ? new string[0] : key.GetSubKeyNames();
            }
        }
    }
}
