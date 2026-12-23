using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.Linq;
using System.Windows.Forms;
using OpenAppPacker.Icons;
using OpenAppPacker.Model;

namespace OpenAppPacker.Controls
{
    internal static class ViewImages
    {
        // Positions in the two ImageLists below; trees and lists store these ints
        // directly so owner-draw never has to hash an image key per row.
        public const int FilePackage = 0;
        public const int FileFolder = 1;
        public const int FileFolderOpen = 2;
        public const int FileDrive = 3;
        public const int FileFile = 4;
        public const int FileDeleted = 5;
        public const int RegKey = 0;
        public const int RegKeyOpen = 1;
        public const int RegValue = 2;
        public const int RegDeleted = 3;

        private static ImageList _files;
        private static ImageList _registry;

        public static ImageList Files
        {
            get
            {
                if (_files == null)
                {
                    _files = new ImageList { ColorDepth = ColorDepth.Depth32Bit, ImageSize = new Size(16, 16), TransparentColor = Color.Transparent };
                    _files.Images.Add("package", IconPack.Tinted(IconId.Package, 16, Theme.Ink));
                    _files.Images.Add("folder", IconPack.Tinted(IconId.Folder, 16, Theme.Ink));
                    _files.Images.Add("folder-open", IconPack.Tinted(IconId.FolderOpen, 16, Theme.Accent));
                    _files.Images.Add("drive", IconPack.Tinted(IconId.Drive, 16, Theme.Ink));
                    _files.Images.Add("file", IconPack.Tinted(IconId.File, 16, Theme.Ink));
                    _files.Images.Add("deleted", Tint(IconPack.Get(IconId.Delete, 16), Theme.Danger));
                }
                return _files;
            }
        }

        public static ImageList Registry
        {
            get
            {
                if (_registry == null)
                {
                    _registry = new ImageList { ColorDepth = ColorDepth.Depth32Bit, ImageSize = new Size(16, 16), TransparentColor = Color.Transparent };
                    _registry.Images.Add("key", IconPack.Tinted(IconId.Registry, 16, Theme.Ink));
                    _registry.Images.Add("key-open", Tint(IconPack.Get(IconId.Registry, 16), Theme.Accent));
                    _registry.Images.Add("value", IconPack.Tinted(IconId.RegValue, 16, Theme.Ink));
                    // The same red delete glyph the file tree uses for a virtually deleted
                    // entry: a tombstoned key or value is shown, not hidden from the page.
                    _registry.Images.Add("deleted", Tint(IconPack.Get(IconId.Delete, 16), Theme.Danger));
                }
                return _registry;
            }
        }

        /// <summary>
        /// Recolours a monochrome pack icon while keeping its alpha. The pack ships one
        /// colour per role; red for a virtually deleted entry and teal for an open key are
        /// state cues the tree still needs.
        /// </summary>
        private static Image Tint(Image source, Color color)
        {
            var tinted = new Bitmap(source.Width, source.Height);
            using (var g = Graphics.FromImage(tinted))
            using (var attributes = new System.Drawing.Imaging.ImageAttributes())
            {
                var matrix = new System.Drawing.Imaging.ColorMatrix(new[]
                {
                    new[] { 0f, 0f, 0f, 0f, 0f },
                    new[] { 0f, 0f, 0f, 0f, 0f },
                    new[] { 0f, 0f, 0f, 0f, 0f },
                    new[] { 0f, 0f, 0f, 1f, 0f },
                    new[] { color.R / 255f, color.G / 255f, color.B / 255f, 0f, 1f }
                });
                attributes.SetColorMatrix(matrix);
                g.DrawImage(source, new Rectangle(0, 0, source.Width, source.Height),
                    0, 0, source.Width, source.Height, GraphicsUnit.Pixel, attributes);
            }
            return tinted;
        }
    }

    internal sealed class DirectorySelectedEventArgs : EventArgs
    {
        public DirectorySelectedEventArgs(VirtualFileNode node)
        {
            Node = node;
        }

        public VirtualFileNode Node { get; private set; }
    }

    internal sealed class FilesSelectedEventArgs : EventArgs
    {
        private readonly VirtualFileListView _owner;
        private IList<VirtualFileNode> _files;

        public FilesSelectedEventArgs(VirtualFileListView owner)
        {
            _owner = owner;
        }

        /// <summary>The selected files; materialized only when a handler asks for the list.</summary>
        public IList<VirtualFileNode> Files
        {
            get { return _files ?? (_files = _owner.SelectedFiles); }
        }
    }

    internal sealed class KeySelectedEventArgs : EventArgs
    {
        public KeySelectedEventArgs(VirtualKeyNode key)
        {
            Key = key;
        }

        public VirtualKeyNode Key { get; private set; }
    }

    internal sealed class ValuesSelectedEventArgs : EventArgs
    {
        private readonly VirtualRegistryValueList _owner;
        private IList<VirtualValueNode> _values;

        public ValuesSelectedEventArgs(VirtualRegistryValueList owner)
        {
            _owner = owner;
        }

        /// <summary>The selected values; materialized only when a handler asks for the list.</summary>
        public IList<VirtualValueNode> Values
        {
            get { return _values ?? (_values = _owner.SelectedValues); }
        }
    }

    /// <summary>Raised when the user asks for a new value of a given type.</summary>
    internal sealed class NewValueEventArgs : EventArgs
    {
        public NewValueEventArgs(RegValueKind kind)
        {
            Kind = kind;
        }

        public RegValueKind Kind { get; private set; }
    }

    /// <summary>Raised with the value a command applies to.</summary>
    internal sealed class RegValueEventArgs : EventArgs
    {
        public RegValueEventArgs(VirtualValueNode value)
        {
            Value = value;
        }

        public VirtualValueNode Value { get; private set; }
    }

    /// <summary>Tree of the virtual file system: the "Package" root and its directories.</summary>
    internal sealed class VirtualFileTreeView : DarkTreeView
    {
        private PackProject _project;

        public VirtualFileTreeView()
        {
            BackColor = Theme.Card;
            ForeColor = Theme.Ink;
            BorderStyle = BorderStyle.None;
            Font = UiFont.Base;
            FullRowSelect = true;
            HideSelection = false;
            ShowLines = false;
            ShowRootLines = false;
            Sorted = false;
            ImageList = ViewImages.Files;
            LabelEdit = true;
            ItemHeight = 24;
        }

        public event EventHandler<DirectorySelectedEventArgs> DirectorySelected;

        public PackProject Project
        {
            get { return _project; }
            set
            {
                _project = value;
                Rebuild();
            }
        }

        public void Rebuild()
        {
            var selected = SelectedNode == null ? null : SelectedNode.Tag as VirtualFileNode;

            BeginUpdate();
            try
            {
                Nodes.Clear();
                if (_project == null) return;
                var root = BuildNode(_project.PackageRoot);
                Nodes.Add(root);
                root.ExpandAll();
                SelectNode(root, selected);
            }
            finally
            {
                EndUpdate();
            }
        }

        /// <summary>
        /// Brings the TreeNode of one model node in line with its children in place: new
        /// children get a TreeNode, removed ones are dropped, text and icon are refreshed,
        /// and surviving TreeNodes keep their expansion state and the tree's selection.
        /// Returns false when the model node has no TreeNode (caller can fall back to Rebuild).
        /// </summary>
        internal bool SyncNode(VirtualFileNode node)
        {
            if (_project == null || node == null) return false;
            TreeNode tn = null;
            foreach (TreeNode root in Nodes)
            {
                tn = FindNode(root, node);
                if (tn != null) break;
            }
            if (tn == null) return false;

            BeginUpdate();
            try
            {
                SyncNodeInPlace(tn, node);
                // Reveal the edited directory and any new children, like the old rebuild did.
                for (TreeNode ancestor = tn; ancestor != null; ancestor = ancestor.Parent)
                {
                    ancestor.Expand();
                }
            }
            finally
            {
                EndUpdate();
            }
            return true;
        }

        private static void SyncNodeInPlace(TreeNode tn, VirtualFileNode node)
        {
            tn.Text = node.TreeText;
            int image = ImageIndexFor(node);
            tn.ImageIndex = image;
            tn.SelectedImageIndex = image;
            tn.ToolTipText = node.VirtualPath;

            var alive = new HashSet<VirtualFileNode>();
            foreach (var child in node.Children) alive.Add(child);

            var existing = new Dictionary<VirtualFileNode, TreeNode>();
            for (int i = tn.Nodes.Count - 1; i >= 0; i--)
            {
                var childTn = tn.Nodes[i];
                var child = childTn.Tag as VirtualFileNode;
                if (child == null || !alive.Contains(child) || existing.ContainsKey(child))
                {
                    tn.Nodes.RemoveAt(i);
                    continue;
                }
                existing.Add(child, childTn);
            }

            foreach (var child in node.Children)
            {
                TreeNode childTn;
                if (existing.TryGetValue(child, out childTn))
                {
                    SyncNodeInPlace(childTn, child);
                }
                else
                {
                    tn.Nodes.Add(BuildNode(child));
                }
            }
        }

        private void SelectNode(TreeNode root, VirtualFileNode target)
        {
            TreeNode found = target == null ? null : FindNode(root, target);
            if (found != null)
            {
                SelectedNode = found;
                return;
            }
            if (target == null && root.Nodes.Count > 0) SelectedNode = root.Nodes[0];
            else SelectedNode = root;
        }

        private static TreeNode FindNode(TreeNode node, VirtualFileNode target)
        {
            if (ReferenceEquals(node.Tag, target)) return node;
            foreach (TreeNode child in node.Nodes)
            {
                var hit = FindNode(child, target);
                if (hit != null) return hit;
            }
            return null;
        }

        private static TreeNode BuildNode(VirtualFileNode node)
        {
            int image = ImageIndexFor(node);
            var tn = new TreeNode(node.TreeText)
            {
                Name = node.VirtualPath,
                Tag = node,
                ImageIndex = image,
                SelectedImageIndex = image,
                ToolTipText = node.VirtualPath
            };
            foreach (var child in node.Children)
            {
                tn.Nodes.Add(BuildNode(child));
            }
            return tn;
        }

        private static int ImageIndexFor(VirtualFileNode node)
        {
            if (node.VirtuallyDeleted) return ViewImages.FileDeleted;
            if (node.Parent == null) return ViewImages.FilePackage;
            if (string.Equals(node.Name, "<SystemDrive>", StringComparison.OrdinalIgnoreCase)) return ViewImages.FileDrive;
            return node.IsDirectory ? ViewImages.FileFolder : ViewImages.FileFile;
        }

        protected override void OnAfterSelect(TreeViewEventArgs e)
        {
            base.OnAfterSelect(e);
            var node = e.Node == null ? null : e.Node.Tag as VirtualFileNode;
            var handler = DirectorySelected;
            if (handler != null) handler(this, new DirectorySelectedEventArgs(node));
        }

        protected override void OnBeforeLabelEdit(NodeLabelEditEventArgs e)
        {
            var node = e.Node == null ? null : e.Node.Tag as VirtualFileNode;
            if (node != null && node.IsPredefined)
            {
                e.CancelEdit = true;
                MessageBox.Show(CantRename(node), Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            base.OnBeforeLabelEdit(e);
        }

        private static string CantRename(VirtualFileNode node)
        {
            return Strings.BuiltinFolderLocked;
        }

        protected override void OnAfterLabelEdit(NodeLabelEditEventArgs e)
        {
            var node = e.Node == null ? null : e.Node.Tag as VirtualFileNode;
            if (node == null || e.Label == null)
            {
                base.OnAfterLabelEdit(e);
                return;
            }
            string name = e.Label.Trim();
            if (name.Length == 0)
            {
                e.CancelEdit = true;
                return;
            }
            if (node.Parent != null && node.Parent.FindChild(name) != null)
            {
                e.CancelEdit = true;
                MessageBox.Show(Strings.FolderNameInUse, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            node.Name = name;
            node.VirtualPath = VirtualFileNode.CombineVirtual(node.Parent == null ? null : node.Parent.VirtualPath, name);
            e.Node.Text = node.TreeText;
            if (_project != null) _project.MarkModified();
            base.OnAfterLabelEdit(e);
        }
    }

    /// <summary>How a list view orders its entries: model order or A-Z.</summary>
    internal enum ListViewSort
    {
        /// <summary>Model order: the order the entries were added in.</summary>
        Categorized,
        /// <summary>Names A-Z.</summary>
        Alphabetical
    }

    /// <summary>List of the files that live directly inside the selected virtual directory.</summary>
    internal sealed class VirtualFileListView : DarkListView
    {
        private readonly ColumnHeader _name = new ColumnHeader { Text = "Name", Width = 132 };
        private readonly ColumnHeader _source = new ColumnHeader { Text = "Source Path", Width = 180 };
        private VirtualFileNode _directory;
        private ListViewSort _sort = ListViewSort.Categorized;
        private int _lastWidth = -1;

        public VirtualFileListView()
        {
            BackColor = Theme.Card;
            ForeColor = Theme.Ink;
            BorderStyle = BorderStyle.None;
            Font = UiFont.Base;
            View = View.Details;
            FullRowSelect = true;
            HideSelection = false;
            LabelEdit = true;
            AllowColumnReorder = true;
            SmallImageList = ViewImages.Files;
            Columns.AddRange(new[] { _name, _source });
        }

        public event EventHandler<FilesSelectedEventArgs> SelectedFilesChanged;

        public VirtualFileNode Directory
        {
            get { return _directory; }
            set
            {
                if (ReferenceEquals(_directory, value)) return;
                _directory = value;
                Rebuild();
            }
        }

        /// <summary>Categorized keeps the model order; Alphabetical sorts A-Z, folders first.</summary>
        public ListViewSort SortMode
        {
            get { return _sort; }
            set
            {
                if (_sort == value) return;
                _sort = value;
                Rebuild();
            }
        }

        public IList<VirtualFileNode> SelectedFiles
        {
            get
            {
                var list = new List<VirtualFileNode>();
                foreach (ListViewItem item in SelectedItems)
                {
                    var node = item.Tag as VirtualFileNode;
                    if (node != null) list.Add(node);
                }
                return list;
            }
        }

        /// <summary>Number of selected rows that carry a model node; allocates nothing.</summary>
        public int SelectedFileCount
        {
            get
            {
                int count = 0;
                foreach (ListViewItem item in SelectedItems)
                {
                    if (item.Tag is VirtualFileNode) count++;
                }
                return count;
            }
        }

        /// <summary>The first selected row's model node, or null; allocates nothing.</summary>
        public VirtualFileNode FirstSelectedFile
        {
            get
            {
                foreach (ListViewItem item in SelectedItems)
                {
                    var node = item.Tag as VirtualFileNode;
                    if (node != null) return node;
                }
                return null;
            }
        }

        public void Rebuild()
        {
            BeginUpdate();
            try
            {
                Items.Clear();
                if (_directory == null) return;
                foreach (var child in Ordered(_directory))
                {
                    var item = new ListViewItem(child.TreeText)
                    {
                        Tag = child,
                        ImageIndex = child.VirtuallyDeleted
                            ? ViewImages.FileDeleted
                            : (child.IsDirectory ? ViewImages.FileFolder : ViewImages.FileFile),
                        ToolTipText = child.VirtualPath
                    };
                    item.SubItems.Add(child.SourcePath ?? string.Empty);
                    Items.Add(item);
                }
            }
            finally
            {
                EndUpdate();
                int width = ClientSize.Width;
                if (width > 0)
                {
                    _name.Width = Math.Max(100, width / 3);
                    _lastWidth = width;
                }
                // Fill column auto-size happens once per rebuild; resizes only adjust the
                // last column width through StretchLastColumn.
                _source.Width = -2;
            }
        }

        private IEnumerable<VirtualFileNode> Ordered(VirtualFileNode directory)
        {
            if (_sort == ListViewSort.Categorized) return directory.Children;
            return directory.Children
                .OrderBy(c => c.IsDirectory ? 0 : 1)
                .ThenBy(c => c.TreeText, StringComparer.CurrentCultureIgnoreCase);
        }

        private void ResizeColumns()
        {
            int width = ClientSize.Width;
            if (width <= 0 || width == _lastWidth) return;
            _lastWidth = width;
            _name.Width = Math.Max(100, width / 3);
            StretchLastColumn(true);
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            ResizeColumns();
        }

        protected override void OnSelectedIndexChanged(EventArgs e)
        {
            base.OnSelectedIndexChanged(e);
            var handler = SelectedFilesChanged;
            if (handler != null) handler(this, new FilesSelectedEventArgs(this));
        }

        protected override void OnAfterLabelEdit(LabelEditEventArgs e)
        {
            var node = e.Item >= 0 && e.Item < Items.Count ? Items[e.Item].Tag as VirtualFileNode : null;
            if (node == null || e.Label == null)
            {
                base.OnAfterLabelEdit(e);
                return;
            }
            string name = e.Label.Trim();
            if (name.Length == 0)
            {
                e.CancelEdit = true;
                return;
            }
            node.Name = name;
            node.VirtualPath = VirtualFileNode.CombineVirtual(_directory == null ? null : _directory.VirtualPath, name);
            base.OnAfterLabelEdit(e);
        }
    }

    /// <summary>Tree of the virtual registry. Its single root carries the active registry view.</summary>
    internal sealed class VirtualRegistryKeyTree : DarkTreeView
    {
        private PackProject _project;
        private bool _view64;

        private readonly ContextMenuStrip _menu = new ContextMenuStrip();
        private readonly ToolStripMenuItem _newMenu = new ToolStripMenuItem("New");
        private readonly ToolStripMenuItem _newKeyItem = new ToolStripMenuItem("Key");
        private readonly ToolStripMenuItem _importKeyItem = new ToolStripMenuItem("Import Key...");
        private readonly ToolStripMenuItem _deleteItem = new ToolStripMenuItem("Delete");
        private readonly ToolStripMenuItem _renameItem = new ToolStripMenuItem("Rename");
        private readonly ToolStripMenuItem _embeddedItem = new ToolStripMenuItem("Embedded");
        private readonly ToolStripMenuItem _externalItem = new ToolStripMenuItem("External");

        public VirtualRegistryKeyTree()
        {
            BackColor = Theme.Card;
            ForeColor = Theme.Ink;
            BorderStyle = BorderStyle.None;
            Font = UiFont.Base;
            FullRowSelect = true;
            HideSelection = false;
            ShowLines = false;
            ShowRootLines = false;
            ImageList = ViewImages.Registry;
            LabelEdit = true;
            ItemHeight = 24;
            BuildContextMenu();
        }

        public event EventHandler<KeySelectedEventArgs> KeySelected;

        /// <summary>A value of the given type was requested for the selected key.</summary>
        public event EventHandler<NewValueEventArgs> NewValueRequested;

        /// <summary>The user picked Import Key from the context menu.</summary>
        public event EventHandler ImportKeyRequested;

        /// <summary>Delete was picked for the selected key; the form owns the edit and its log line.</summary>
        public event EventHandler DeleteKeyRequested;

        /// <summary>A key was created and selected; the form logs it.</summary>
        public event EventHandler<KeySelectedEventArgs> KeyCreated;

        public PackProject Project
        {
            get { return _project; }
            set
            {
                _project = value;
                Rebuild();
            }
        }

        public bool View64
        {
            get { return _view64; }
            set
            {
                if (_view64 == value) return;
                _view64 = value;
                if (Nodes.Count > 0) Nodes[0].Text = RootText();
            }
        }

        private string RootText()
        {
            return "Registry [" + (_view64 ? Strings.RegistryView64 : Strings.RegistryView32) + "]";
        }

        // ---- context menu -----------------------------------------------------

        /// <summary>
        /// Key menu: New (a key, then the six value types), Import Key...,
        /// Delete, Rename, Embedded and External, with the usual shortcuts.
        /// </summary>
        private void BuildContextMenu()
        {
            _newMenu.DropDownItems.Add(_newKeyItem);
            _newMenu.DropDownItems.Add(new ToolStripSeparator());

            foreach (var kind in RegValueTypes.Creatable)
            {
                var item = new ToolStripMenuItem(RegValueTypes.MenuText(kind)) { Tag = kind };
                item.Click += NewValueItem_Click;
                _newMenu.DropDownItems.Add(item);
            }

            _newKeyItem.Click += delegate { CreateChildKey(); };
            _importKeyItem.Click += delegate
            {
                var handler = ImportKeyRequested;
                if (handler != null) handler(this, EventArgs.Empty);
            };

            _deleteItem.ShortcutKeys = Keys.Delete;
            _deleteItem.Click += delegate
            {
                var handler = DeleteKeyRequested;
                if (handler != null) handler(this, EventArgs.Empty);
            };

            _renameItem.ShortcutKeys = Keys.F2;
            _renameItem.Click += delegate { RenameSelectedKey(); };

            _embeddedItem.Click += delegate { SetSelectedType(EntryType.Embedded); };
            _externalItem.Click += delegate { SetSelectedType(EntryType.External); };

            _menu.Items.Add(_newMenu);
            _menu.Items.Add(_importKeyItem);
            _menu.Items.Add(new ToolStripSeparator());
            _menu.Items.Add(_deleteItem);
            _menu.Items.Add(_renameItem);
            _menu.Items.Add(new ToolStripSeparator());
            _menu.Items.Add(_embeddedItem);
            _menu.Items.Add(_externalItem);
            _menu.Opening += Menu_Opening;
            UiStyle.DarkMenu(_menu);

            ContextMenuStrip = _menu;
        }

        private void Menu_Opening(object sender, System.ComponentModel.CancelEventArgs e)
        {
            var key = SelectedNode == null ? null : SelectedNode.Tag as VirtualKeyNode;
            if (key == null)
            {
                e.Cancel = true;
                return;
            }

            bool editable = !key.IsPredefined && key.Parent != null;
            _deleteItem.Enabled = editable;
            _renameItem.Enabled = !key.IsPredefined;
            _embeddedItem.Enabled = key.Parent != null;
            _externalItem.Enabled = key.Parent != null;
            _embeddedItem.Checked = key.Parent != null && key.Type == EntryType.Embedded;
            _externalItem.Checked = key.Parent != null && key.Type == EntryType.External;
        }

        private void NewValueItem_Click(object sender, EventArgs e)
        {
            var item = sender as ToolStripMenuItem;
            if (item == null || !(item.Tag is RegValueKind)) return;

            var handler = NewValueRequested;
            if (handler != null) handler(this, new NewValueEventArgs((RegValueKind)item.Tag));
        }

        protected override void OnNodeMouseClick(TreeNodeMouseClickEventArgs e)
        {
            // A right-click selects the node it lands on before the menu opens.
            if (e.Button == MouseButtons.Right && e.Node != null) SelectedNode = e.Node;
            base.OnNodeMouseClick(e);
        }

        // ---- commands ---------------------------------------------------------

        /// <summary>
        /// New Key: adds a child of the selected key with the next free generated name
        /// and puts it straight into rename mode, the way a tree normally behaves.
        /// </summary>
        public void CreateChildKey()
        {
            var parent = SelectedNode == null ? null : SelectedNode.Tag as VirtualKeyNode;
            if (parent == null || _project == null) return;

            string name = "New Key #1";
            int number = 1;
            while (parent.FindChild(name) != null)
            {
                number++;
                name = "New Key #" + number.ToString(CultureInfo.InvariantCulture);
            }

            var child = parent.Add(new VirtualKeyNode { Name = name, Type = EntryType.Embedded });
            parent.Expanded = true;
            _project.MarkModified();

            Rebuild();

            var created = FindNode(child);
            if (created != null)
            {
                created.EnsureVisible();
                SelectedNode = created;
                created.BeginEdit();
            }

            var handler = KeyCreated;
            if (handler != null) handler(this, new KeySelectedEventArgs(child));
        }

        public void RenameSelectedKey()
        {
            var key = SelectedNode == null ? null : SelectedNode.Tag as VirtualKeyNode;
            if (key == null || key.IsPredefined) return;
            SelectedNode.BeginEdit();
        }

        public void DeleteSelectedKey()
        {
            var key = SelectedNode == null ? null : SelectedNode.Tag as VirtualKeyNode;
            if (key == null || key.Parent == null || key.IsPredefined || _project == null) return;

            var parent = key.Parent;
            parent.Children.Remove(key);
            _project.MarkModified();
            Rebuild();

            var node = FindNode(parent);
            if (node != null) SelectedNode = node;
        }

        private void SetSelectedType(EntryType type)
        {
            var key = SelectedNode == null ? null : SelectedNode.Tag as VirtualKeyNode;
            if (key == null || key.Parent == null || key.Type == type) return;
            key.Type = type;
            if (_project != null) _project.MarkModified();
        }

        // ---- tree -------------------------------------------------------------

        public void Rebuild()
        {
            var selected = SelectedNode == null ? null : SelectedNode.Tag as VirtualKeyNode;

            BeginUpdate();
            try
            {
                Nodes.Clear();
                if (_project == null) return;
                var root = new TreeNode(RootText())
                {
                    ImageIndex = ViewImages.RegKey,
                    SelectedImageIndex = ViewImages.RegKey
                };
                foreach (var key in _project.RegistryRoots)
                {
                    root.Nodes.Add(BuildNode(key));
                }
                Nodes.Add(root);
                root.Expand();

                TreeNode keep = selected == null ? null : FindNode(root, selected);
                if (keep == null) keep = root.Nodes.Count > 0 ? root.Nodes[0] : root;
                var keepKey = keep.Tag as VirtualKeyNode;
                if (keepKey != null && keepKey.Expanded) keep.Expand();
                for (TreeNode ancestor = keep.Parent; ancestor != null; ancestor = ancestor.Parent)
                {
                    ancestor.Expand();
                }
                SelectedNode = keep;
            }
            finally
            {
                EndUpdate();
            }
        }

        private TreeNode FindNode(VirtualKeyNode key)
        {
            foreach (TreeNode node in Nodes)
            {
                var hit = FindNode(node, key);
                if (hit != null) return hit;
            }
            return null;
        }

        private static TreeNode FindNode(TreeNode node, VirtualKeyNode key)
        {
            if (ReferenceEquals(node.Tag, key)) return node;
            foreach (TreeNode child in node.Nodes)
            {
                var hit = FindNode(child, key);
                if (hit != null) return hit;
            }
            return null;
        }

        private static TreeNode BuildNode(VirtualKeyNode key)
        {
            int image = key.VirtuallyDeleted ? ViewImages.RegDeleted : ViewImages.RegKey;
            var tn = new TreeNode(key.Name)
            {
                Tag = key,
                ImageIndex = image,
                SelectedImageIndex = image,
                ToolTipText = key.FullPath
            };
            foreach (var child in key.Children) tn.Nodes.Add(BuildNode(child));
            return tn;
        }

        protected override void OnAfterSelect(TreeViewEventArgs e)
        {
            base.OnAfterSelect(e);
            var key = e.Node == null ? null : e.Node.Tag as VirtualKeyNode;
            var handler = KeySelected;
            if (handler != null) handler(this, new KeySelectedEventArgs(key));
        }

        // Keep the model's Expanded flag in step with the tree so a collapsed key stays
        // collapsed across a rebuild and across a project round-trip.
        protected override void OnAfterExpand(TreeViewEventArgs e)
        {
            base.OnAfterExpand(e);
            var key = e.Node == null ? null : e.Node.Tag as VirtualKeyNode;
            if (key != null) key.Expanded = true;
        }

        protected override void OnAfterCollapse(TreeViewEventArgs e)
        {
            base.OnAfterCollapse(e);
            var key = e.Node == null ? null : e.Node.Tag as VirtualKeyNode;
            if (key != null) key.Expanded = false;
        }

        protected override void OnBeforeLabelEdit(NodeLabelEditEventArgs e)
        {
            var key = e.Node == null ? null : e.Node.Tag as VirtualKeyNode;
            if (key != null && key.IsPredefined)
            {
                e.CancelEdit = true;
                MessageBox.Show(Strings.BuiltinKeyLocked, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            base.OnBeforeLabelEdit(e);
        }

        protected override void OnAfterLabelEdit(NodeLabelEditEventArgs e)
        {
            var key = e.Node == null ? null : e.Node.Tag as VirtualKeyNode;
            if (key == null || e.Label == null)
            {
                base.OnAfterLabelEdit(e);
                return;
            }

            string name = e.Label.Trim();

            // Key path syntax: empty names, separators and control characters are refused
            // with a message rather than being written into the project.
            string problem = RegKeyNames.Validate(name);
            if (problem != null)
            {
                e.CancelEdit = true;
                MessageBox.Show(problem, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (key.Parent != null && !string.Equals(name, key.Name, StringComparison.OrdinalIgnoreCase) &&
                key.Parent.FindChild(name) != null)
            {
                e.CancelEdit = true;
                MessageBox.Show(Strings.KeyNameInUse, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            key.Name = name;
            e.Node.Text = name;
            if (_project != null) _project.MarkModified();
            base.OnAfterLabelEdit(e);
        }
    }

    /// <summary>Values that live directly in the selected virtual registry key.</summary>
    internal sealed class VirtualRegistryValueList : DarkListView
    {
        private readonly ColumnHeader _name = new ColumnHeader { Text = "Name", Width = 92 };
        private readonly ColumnHeader _type = new ColumnHeader { Text = "Type", Width = 98 };
        private readonly ColumnHeader _data = new ColumnHeader { Text = "Data", Width = 126 };
        private VirtualKeyNode _key;
        private ListViewSort _sort = ListViewSort.Categorized;

        private readonly ContextMenuStrip _menu = new ContextMenuStrip();
        private readonly ToolStripMenuItem _newMenu = new ToolStripMenuItem("New");
        private readonly ToolStripMenuItem _newKeyItem = new ToolStripMenuItem("Key");
        private readonly ToolStripMenuItem _modifyItem = new ToolStripMenuItem("Modify...");
        private readonly ToolStripMenuItem _modifyBinaryItem = new ToolStripMenuItem("Modify Binary Data...");
        private readonly ToolStripMenuItem _deleteItem = new ToolStripMenuItem("Delete");
        private readonly ToolStripMenuItem _renameItem = new ToolStripMenuItem("Rename");
        private readonly ToolStripMenuItem _embeddedItem = new ToolStripMenuItem("Embedded");
        private readonly ToolStripMenuItem _externalItem = new ToolStripMenuItem("External");

        public VirtualRegistryValueList()
        {
            BackColor = Theme.Card;
            ForeColor = Theme.Ink;
            BorderStyle = BorderStyle.None;
            Font = UiFont.Base;
            View = View.Details;
            FullRowSelect = true;
            HideSelection = false;
            LabelEdit = true;
            AllowColumnReorder = true;
            SmallImageList = ViewImages.Registry;
            Columns.AddRange(new[] { _name, _type, _data });
            BuildContextMenu();
        }

        public event EventHandler<ValuesSelectedEventArgs> SelectedValuesChanged;

        /// <summary>A value of the given type was requested for the current key.</summary>
        public event EventHandler<NewValueEventArgs> NewValueRequested;

        /// <summary>New Key was requested from this list's menu; the tree owns the command.</summary>
        public event EventHandler NewKeyRequested;

        /// <summary>Modify was requested for one value; the form owns the dialog.</summary>
        public event EventHandler<RegValueEventArgs> ModifyRequested;

        /// <summary>Delete was requested; the form owns the model edit and its log line.</summary>
        public event EventHandler DeleteRequested;

        /// <summary>The value list edited a value in place and the property pane should refresh.</summary>
        public event EventHandler Changed;

        public VirtualKeyNode Key
        {
            get { return _key; }
            set
            {
                if (ReferenceEquals(_key, value)) return;
                _key = value;
                Rebuild();
            }
        }

        /// <summary>Categorized keeps the model order; Alphabetical sorts the value names A-Z.</summary>
        public ListViewSort SortMode
        {
            get { return _sort; }
            set
            {
                if (_sort == value) return;
                _sort = value;
                Rebuild();
            }
        }

        public IList<VirtualValueNode> SelectedValues
        {
            get
            {
                var list = new List<VirtualValueNode>();
                foreach (ListViewItem item in SelectedItems)
                {
                    var v = item.Tag as VirtualValueNode;
                    if (v != null) list.Add(v);
                }
                return list;
            }
        }

        /// <summary>Number of selected rows that carry a model value; allocates nothing.</summary>
        public int SelectedValueCount
        {
            get
            {
                int count = 0;
                foreach (ListViewItem item in SelectedItems)
                {
                    if (item.Tag is VirtualValueNode) count++;
                }
                return count;
            }
        }

        /// <summary>The first selected row's model value, or null; allocates nothing.</summary>
        public VirtualValueNode FirstSelectedValue
        {
            get
            {
                foreach (ListViewItem item in SelectedItems)
                {
                    var value = item.Tag as VirtualValueNode;
                    if (value != null) return value;
                }
                return null;
            }
        }

        // ---- context menu -----------------------------------------------------

        /// <summary>
        /// Value menu: Modify..., Modify Binary Data..., Delete, Rename, Embedded and
        /// External, plus the same New submenu the key menu carries so a value can be
        /// created from the list the user is looking at.
        /// </summary>
        private void BuildContextMenu()
        {
            _newMenu.DropDownItems.Add(_newKeyItem);
            _newMenu.DropDownItems.Add(new ToolStripSeparator());

            foreach (var kind in RegValueTypes.Creatable)
            {
                var item = new ToolStripMenuItem(RegValueTypes.MenuText(kind)) { Tag = kind };
                item.Click += NewValueItem_Click;
                _newMenu.DropDownItems.Add(item);
            }

            _newKeyItem.Click += delegate
            {
                var handler = NewKeyRequested;
                if (handler != null) handler(this, EventArgs.Empty);
            };

            _modifyItem.Click += delegate { RequestModify(); };
            _modifyBinaryItem.Click += delegate { RequestModify(); };

            _deleteItem.ShortcutKeys = Keys.Delete;
            _deleteItem.Click += delegate
            {
                var handler = DeleteRequested;
                if (handler != null) handler(this, EventArgs.Empty);
            };

            _renameItem.ShortcutKeys = Keys.F2;
            _renameItem.Click += delegate { RequestRename(); };

            _embeddedItem.Click += delegate { SetSelectedType(EntryType.Embedded); };
            _externalItem.Click += delegate { SetSelectedType(EntryType.External); };

            _menu.Items.Add(_newMenu);
            _menu.Items.Add(new ToolStripSeparator());
            _menu.Items.Add(_modifyItem);
            _menu.Items.Add(_modifyBinaryItem);
            _menu.Items.Add(new ToolStripSeparator());
            _menu.Items.Add(_deleteItem);
            _menu.Items.Add(_renameItem);
            _menu.Items.Add(new ToolStripSeparator());
            _menu.Items.Add(_embeddedItem);
            _menu.Items.Add(_externalItem);
            _menu.Opening += Menu_Opening;

            _menu.Font = UiFont.Base;
            UiStyle.DarkMenu(_menu);
            // Modify is drawn in bold: it is the command this menu exists for. Applied
            // after DarkMenu so the shared menu styling does not overwrite it.
            _modifyItem.Font = UiFont.Bold;
            ContextMenuStrip = _menu;
        }

        private void Menu_Opening(object sender, System.ComponentModel.CancelEventArgs e)
        {
            if (_key == null)
            {
                e.Cancel = true;
                return;
            }

            int count = 0;
            VirtualValueNode first = null;
            bool allEmbedded = true;
            foreach (ListViewItem item in SelectedItems)
            {
                var value = item.Tag as VirtualValueNode;
                if (value == null) continue;
                count++;
                if (first == null) first = value;
                if (value.Type != EntryType.Embedded) allEmbedded = false;
            }

            bool one = count == 1;
            _modifyItem.Enabled = one;
            _modifyBinaryItem.Enabled = one && RegValueTypes.IsBinary(first.Kind);
            _deleteItem.Enabled = count > 0;
            _renameItem.Enabled = one;
            if (count == 0) allEmbedded = false;
            _embeddedItem.Enabled = count > 0;
            _externalItem.Enabled = count > 0;
            _embeddedItem.Checked = allEmbedded;
            _externalItem.Checked = count > 0 && !allEmbedded;
        }

        private void NewValueItem_Click(object sender, EventArgs e)
        {
            var item = sender as ToolStripMenuItem;
            if (item == null || !(item.Tag is RegValueKind)) return;

            var handler = NewValueRequested;
            if (handler != null) handler(this, new NewValueEventArgs((RegValueKind)item.Tag));
        }

        // ---- commands ---------------------------------------------------------

        /// <summary>Opens Modify for the one selected value.</summary>
        public void ModifySelected()
        {
            RequestModify();
        }

        private void RequestModify()
        {
            if (SelectedValueCount != 1) return;
            var value = FirstSelectedValue;
            if (value == null) return;

            var handler = ModifyRequested;
            if (handler != null) handler(this, new RegValueEventArgs(value));
        }

        private void RequestRename()
        {
            if (SelectedItems.Count != 1) return;
            SelectedItems[0].BeginEdit();
        }

        private void SetSelectedType(EntryType type)
        {
            bool changed = false;
            foreach (ListViewItem item in SelectedItems)
            {
                var value = item.Tag as VirtualValueNode;
                if (value == null || value.Type == type) continue;
                value.Type = type;
                changed = true;
            }
            if (changed && _key != null)
            {
                var handler = Changed;
                if (handler != null) handler(this, EventArgs.Empty);
            }
        }

        /// <summary>Selects and reveals a value after it was created or modified.</summary>
        public void SelectValue(VirtualValueNode value)
        {
            if (value == null) return;
            foreach (ListViewItem item in Items)
            {
                if (!ReferenceEquals(item.Tag, value)) continue;
                item.Selected = true;
                item.Focused = true;
                item.EnsureVisible();
                return;
            }
        }

        // ---- list -------------------------------------------------------------

        public void Rebuild()
        {
            BeginUpdate();
            try
            {
                Items.Clear();
                if (_key == null) return;
                foreach (var value in Ordered(_key))
                {
                    var item = new ListViewItem(value.DisplayName)
                    {
                        Tag = value,
                        ImageIndex = value.VirtuallyDeleted ? ViewImages.RegDeleted : ViewImages.RegValue,
                        ToolTipText = value.DataText
                    };
                    item.SubItems.Add(value.TypeText);
                    item.SubItems.Add(value.DataText);
                    Items.Add(item);
                }
            }
            finally
            {
                EndUpdate();
            }
        }

        private IEnumerable<VirtualValueNode> Ordered(VirtualKeyNode key)
        {
            if (_sort == ListViewSort.Categorized) return key.Values;
            return key.Values
                .OrderBy(v => v.DisplayName, StringComparer.CurrentCultureIgnoreCase);
        }

        protected override void OnSelectedIndexChanged(EventArgs e)
        {
            base.OnSelectedIndexChanged(e);
            var handler = SelectedValuesChanged;
            if (handler != null) handler(this, new ValuesSelectedEventArgs(this));
        }

        protected override void OnMouseDoubleClick(MouseEventArgs e)
        {
            base.OnMouseDoubleClick(e);
            ListViewItem item = GetItemAt(e.X, e.Y);
            if (item == null) return;

            var value = item.Tag as VirtualValueNode;
            if (value == null) return;

            var handler = ModifyRequested;
            if (handler != null) handler(this, new RegValueEventArgs(value));
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);

            // List shortcuts: Enter modifies, Delete removes, F2 renames.
            switch (e.KeyCode)
            {
                case Keys.Enter:
                    if (SelectedValueCount == 1)
                    {
                        e.Handled = true;
                        RequestModify();
                    }
                    break;
                case Keys.Delete:
                    if (SelectedValueCount > 0)
                    {
                        e.Handled = true;
                        var delete = DeleteRequested;
                        if (delete != null) delete(this, EventArgs.Empty);
                    }
                    break;
                case Keys.F2:
                    if (SelectedItems.Count == 1)
                    {
                        e.Handled = true;
                        RequestRename();
                    }
                    break;
            }
        }

        protected override void OnAfterLabelEdit(LabelEditEventArgs e)
        {
            base.OnAfterLabelEdit(e);

            if (e.Item < 0 || e.Item >= Items.Count || e.Label == null) return;

            var value = Items[e.Item].Tag as VirtualValueNode;
            if (value == null) return;

            string name = e.Label.Trim();

            // An empty name is the key's default value; the page refuses to rename a
            // named value onto it here, because two entries would share one slot.
            if (name.Length == 0)
            {
                e.CancelEdit = true;
                MessageBox.Show(Strings.RegValueNameRequired, Strings.CaptionError,
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (_key != null && !string.Equals(name, value.Name, StringComparison.OrdinalIgnoreCase) &&
                _key.FindValue(name) != null)
            {
                e.CancelEdit = true;
                MessageBox.Show(Strings.ValueNameInUse, Strings.CaptionError,
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            value.Name = name;
            if (value.Parent != null && _key != null && !ReferenceEquals(value.Parent, _key))
            {
                value.Parent = _key;
            }

            var handler = Changed;
            if (handler != null) handler(this, EventArgs.Empty);
        }
    }
}
