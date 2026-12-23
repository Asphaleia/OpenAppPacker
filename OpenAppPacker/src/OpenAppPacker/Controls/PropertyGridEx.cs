using System;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Design;
using System.Windows.Forms;
using OpenAppPacker.Model;

namespace OpenAppPacker.Controls
{
    /// <summary>
    /// A property grid that re-reads the selected object whenever the project changes,
    /// so values stay in sync with edits made elsewhere in the shell.
    /// </summary>
    internal sealed class LivePropertyGrid : PropertyGrid
    {
        private object _current;

        public LivePropertyGrid()
        {
            BackColor = Theme.Surface;
            ViewBackColor = Theme.Surface;
            ViewForeColor = Theme.Ink;
            ViewBorderColor = Theme.Border;
            HelpBackColor = Theme.SurfaceAlt;
            HelpForeColor = Theme.Muted;
            HelpBorderColor = Theme.Border;
            CategoryForeColor = Theme.Ink;
            CategorySplitterColor = Theme.Border;
            CommandsBackColor = Theme.SurfaceAlt;
            CommandsForeColor = Theme.Muted;
            CommandsBorderColor = Theme.Border;
            LineColor = Theme.Border;
            SelectedItemWithFocusBackColor = Theme.AccentSoft;
            SelectedItemWithFocusForeColor = Theme.Ink;
            DisabledItemForeColor = Theme.Disabled;
            HelpVisible = true;
            ToolbarVisible = false;
            PropertySort = PropertySort.CategorizedAlphabetical;
        }

        public PackProject Project { get; set; }

        public void ShowObject(object value)
        {
            if (ReferenceEquals(_current, value)) return;
            _current = value;
            SelectedObject = value;
        }
    }

    internal sealed class FileNodeProperties
    {
        private readonly VirtualFileNode _node;
        private readonly PackProject _project;
        private readonly Action _changed;

        public FileNodeProperties(VirtualFileNode node, PackProject project, Action changed)
        {
            _node = node;
            _project = project;
            _changed = changed;
        }

        [Category("Details")]
        [DisplayName("Folder")]
        [Description("Shows whether this entry is a folder rather than a file.")]
        [ReadOnly(true)]
        public bool IsFolder
        {
            get { return _node.IsDirectory; }
        }

        [Category("Details")]
        [DisplayName("Label")]
        [Description("Label the tree shows for a built-in folder.")]
        [ReadOnly(true)]
        public string DisplayNameText
        {
            get { return _node.TreeText; }
        }

        [Category("Details")]
        [DisplayName("Name")]
        [Description("Entry name inside the virtual file system.")]
        public string Name
        {
            get { return _node.Name; }
            set
            {
                if (string.IsNullOrEmpty(value)) return;
                if (string.Equals(value, _node.Name, StringComparison.Ordinal)) return;
                if (_node.IsPredefined)
                {
                    MessageBox.Show(Strings.BuiltinFolderLocked, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                _node.Name = value.Trim();
                _node.VirtualPath = VirtualFileNode.CombineVirtual(_node.Parent == null ? null : _node.Parent.VirtualPath, _node.Name);
                if (_project != null) _project.MarkModified();
                if (_changed != null) _changed();
            }
        }

        [Category("Details")]
        [DisplayName("Type")]
        [Description("Embedded entries are stored in the packed executable; external entries point at files that stay on disk.")]
        [Editor(typeof(DarkEnumEditor), typeof(UITypeEditor))]
        public EntryType Type
        {
            get { return _node.Type; }
            set
            {
                if (_node.Type == value) return;
                _node.Type = value;
                if (_project != null) _project.MarkModified();
                if (_changed != null) _changed();
            }
        }

        [Category("Details")]
        [DisplayName("Mount path")]
        [Description("Path this entry occupies while the packed application runs.")]
        [ReadOnly(true)]
        public string MountPath
        {
            get { return _node.VirtualPath; }
        }

        [Category("Details")]
        [DisplayName("Hidden from App")]
        [Description("When true, the real item is hidden from the packed application.")]
        public bool HiddenFromApp
        {
            get { return _node.VirtuallyDeleted; }
            set
            {
                if (_node.VirtuallyDeleted == value) return;
                _node.VirtuallyDeleted = value;
                if (_project != null) _project.MarkModified();
                if (_changed != null) _changed();
            }
        }

        [Category("Source")]
        [DisplayName("Source file")]
        [Description("File on this computer that supplies the entry's content.")]
        public string SourceFile
        {
            get { return _node.SourcePath ?? string.Empty; }
            set
            {
                string path = (value ?? string.Empty).Trim();
                if (string.Equals(path, _node.SourcePath ?? string.Empty, StringComparison.Ordinal)) return;
                _node.SourcePath = path;
                if (_project != null) _project.MarkModified();
                if (_changed != null) _changed();
            }
        }
    }

    internal sealed class KeyNodeProperties
    {
        private readonly VirtualKeyNode _key;
        private readonly PackProject _project;
        private readonly Action _changed;

        public KeyNodeProperties(VirtualKeyNode key, PackProject project, Action changed)
        {
            _key = key;
            _project = project;
            _changed = changed;
        }

        [Category("Details")]
        [DisplayName("Name")]
        [Description("Name of this registry key.")]
        public string Name
        {
            get { return _key.Name; }
            set
            {
                if (_key.IsPredefined) return;
                string name = (value ?? string.Empty).Trim();
                if (string.Equals(name, _key.Name, StringComparison.Ordinal)) return;

                string problem = RegKeyNames.Validate(name);
                if (problem != null)
                {
                    MessageBox.Show(problem, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    if (_changed != null) _changed();
                    return;
                }

                if (_key.Parent != null && _key.Parent.FindChild(name) != null)
                {
                    MessageBox.Show(Strings.KeyNameInUse, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    if (_changed != null) _changed();
                    return;
                }

                _key.Name = name;
                if (_project != null) _project.MarkModified();
                if (_changed != null) _changed();
            }
        }

        [Category("Details")]
        [DisplayName("Path")]
        [Description("Full path of the key in the virtual registry.")]
        [ReadOnly(true)]
        public string Path
        {
            get { return _key.FullPath; }
        }

        [Category("Details")]
        [DisplayName("Type")]
        [Description("Embedded keys are stored in the packed executable; external keys are read from this machine's registry at run time.")]
        [Editor(typeof(DarkEnumEditor), typeof(UITypeEditor))]
        public EntryType Type
        {
            get { return _key.Type; }
            set
            {
                if (_key.Type == value) return;
                _key.Type = value;
                if (_project != null) _project.MarkModified();
                if (_changed != null) _changed();
            }
        }

        [Category("Details")]
        [DisplayName("Hidden from App")]
        [Description("When true, the real key is hidden from the packed application.")]
        public bool HiddenFromApp
        {
            get { return _key.VirtuallyDeleted; }
            set
            {
                if (_key.VirtuallyDeleted == value) return;
                _key.VirtuallyDeleted = value;
                if (_project != null) _project.MarkModified();
                if (_changed != null) _changed();
            }
        }
    }

    internal sealed class ValueNodeProperties
    {
        private readonly VirtualValueNode _value;
        private readonly PackProject _project;
        private readonly Action _changed;

        public ValueNodeProperties(VirtualValueNode value, PackProject project, Action changed)
        {
            _value = value;
            _project = project;
            _changed = changed;
        }

        [Category("Details")]
        [DisplayName("Name")]
        [Description("Value name. An empty name addresses the key's default value.")]
        public string Name
        {
            get { return _value.Name; }
            set
            {
                string name = (value ?? string.Empty).Trim();
                if (string.Equals(name, _value.Name ?? string.Empty, StringComparison.Ordinal)) return;

                // An empty name is the key's default value, which only Modify may edit:
                // creating or renaming a value onto it would silently replace that slot.
                if (name.Length == 0)
                {
                    MessageBox.Show(Strings.RegValueNameRequired, Strings.CaptionError,
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    if (_changed != null) _changed();
                    return;
                }

                if (_value.Parent != null && _value.Parent.FindValue(name) != null)
                {
                    MessageBox.Show(Strings.ValueNameInUse, Strings.CaptionError,
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                    if (_changed != null) _changed();
                    return;
                }

                _value.Name = name;
                if (_project != null) _project.MarkModified();

                // The list draws the name, so it has to be rebuilt; this is the call the
                // previous pass found missing, which left the old text in the list.
                if (_changed != null) _changed();
            }
        }

        [Category("Details")]
        [DisplayName("Type")]
        [Description("Registry data type of this value.")]
        [ReadOnly(true)]
        public string TypeText
        {
            get { return _value.TypeText; }
        }

        [Category("Details")]
        [DisplayName("Data")]
        [Description("Value data as it is stored in the virtual registry.")]
        [ReadOnly(true)]
        public string Data
        {
            get { return _value.DataText; }
        }
    }
}
