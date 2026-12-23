using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using OpenAppPacker.Controls;
using OpenAppPacker.Dialogs;
using OpenAppPacker.Engine;
using OpenAppPacker.Icons;
using OpenAppPacker.Model;
using OpenAppPacker.Packing.Container;
using OpenAppPacker.Snapshots;

namespace OpenAppPacker
{
    internal partial class MainForm : Form
    {
        private readonly PackProject _project = new PackProject();
        private bool _updatingUi;
        private bool _building;
        private bool _buildNewProjectEnabled = true;
        private bool _buildOpenProjectEnabled = true;
        private bool _buildSaveProjectEnabled = true;
        private string _pendingProjectPath;
        private readonly NavTabButton[] _navButtons;
        private readonly CardPanel[] _pages;

        // ---- header layout constants (D audit §3.1) ----------------------------
        private const int HeaderPadRight = 20;
        private const int HeaderGapBrandDivider = 16;
        private const int HeaderGapDividerProject = 16;
        private const int HeaderGapProjectMenu = 16;
        private const int HeaderGapMenuActions = 16;
        private const int HeaderActionGap = 6;
        private const int HeaderActionGapPrimary = 14;
        private const int ProjectNameMinWidth = 96;

        private bool _layingHeader;
        private bool _headerReady;
        private int _currentPage = -1;
        private bool[] _pageVisited;
        private int _layingPages;
        private bool _suppressTreeSelection;
        private bool _registryTreeDirty;
        private int _warmIndex = -1;
        private const int FillPageMinHeight = 240;

        public MainForm(string projectPath)
        {
            _pendingProjectPath = projectPath;
            InitializeComponent();
            // The form paints through its docked/double-buffered children; ask for double
            // buffering on the form itself too so resize never flashes the window colour.
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
            NativeDark.Apply(this);
            WireNumericInput();

            // The product mark: title bar, Alt-Tab and taskbar all take the same
            // multi-resolution icon that ships in the exe's resources.
            Icon appIcon = Icons.Brand.AppIcon();
            if (appIcon != null) Icon = appIcon;

            _navButtons = new[]
            {
                navFileSystem, navRegistry, navOptions, navIcon,
                navVersionInfo, navSplash, navLog
            };

            _pages = new[]
            {
                pageFileSystem, pageRegistry, pageOptions, pageIcon,
                pageVersionInformation, pageSplashScreen, pageLog
            };
            _pageVisited = new bool[_pages.Length];

            // An AutoSize checkbox keeps the width it measured with the design-time font,
            // so the last glyph of a long label disappears once the UI font is applied.
            FitToText(optUseCommandLine);
            FitToText(checkBoxRegistryEnable);
            registryEnableHost.Size = new Size(checkBoxRegistryEnable.Width + 8, RegistryEnableHeight);

            for (int i = 0; i < _navButtons.Length; i++)
            {
                int index = i;
                _navButtons[i].Click += (s, e) => ShowPage(index);
            }

            regViewCombo.Items.Add(new RegistryViewItem(false));
            regViewCombo.Items.Add(new RegistryViewItem(true));

            fsGrid.Project = _project;
            regGrid.Project = _project;

            WireProject();

            // Font-driven page geometry, before the first paint. The tree rebuilds and
            // the final ApplyProjectStateToUi wait for HandleFormLoad so the ctor does not
            // build the same trees twice.
            LayoutSplashPage();
            LayoutOptionsPage();
            LayoutVersionPage();
            pageHost.Resize += delegate { LayoutPages(); };

            ApplyProjectStateToUi();
            ShowPage(0);

            _headerReady = true;
            LayoutHeader();
        }

        private void WireProject()
        {
            _project.Changed += delegate { UpdateTitle(); };

            // Registry commands live with the controls that draw the menu; the dialogs
            // and the log lines live here, like every other page's dialogs do.
            regKeyTree.NewValueRequested += delegate(object sender, NewValueEventArgs e) { OnNewRegValue(e.Kind); };
            regKeyTree.ImportKeyRequested += delegate { ImportRealKeyFromDialog(); };
            regKeyTree.DeleteKeyRequested += OnDeleteKey;
            regKeyTree.KeyCreated += delegate(object sender, KeySelectedEventArgs e)
            {
                Log(LogLevel.Info, string.Format(Strings.RegKeyAddedLog, e.Key.FullPath));
            };

            regValueList.NewValueRequested += delegate(object sender, NewValueEventArgs e) { OnNewRegValue(e.Kind); };
            regValueList.NewKeyRequested += delegate { regKeyTree.CreateChildKey(); };
            regValueList.ModifyRequested += delegate(object sender, RegValueEventArgs e) { OnModifyRegValue(e.Value); };
            regValueList.DeleteRequested += delegate { OnDeleteRegValues(); };
            regValueList.Changed += delegate { OnRegValueEdited(); };
        }

        // ---- numeric input ----------------------------------------------------

        /// <summary>
        /// Version digits and the splash delay are numbers, so the controls only
        /// accept digits: typing a letter is dropped, a paste is stripped, and
        /// leaving the field clamps it into range. Nothing here can throw on a
        /// value the user typed.
        /// </summary>
        private void WireNumericInput()
        {
            TextBox[] versionBoxes =
            {
                verPart1, verPart2, verPart3, verPart4
            };

            foreach (TextBox box in versionBoxes)
            {
                box.MaxLength = 5;
                box.KeyPress += OnNumericKeyPress;
                box.Leave += OnVersionFieldLeave;
            }

            splashSecondsEdit.MaxLength = 4;
            splashSecondsEdit.KeyPress += OnNumericKeyPress;
            splashSecondsEdit.Leave += OnDisplayTimeLeave;
        }

        private static void OnNumericKeyPress(object sender, KeyPressEventArgs e)
        {
            if (char.IsControl(e.KeyChar) || char.IsDigit(e.KeyChar)) return;

            e.Handled = true;
        }

        /// <summary>
        /// Strips anything a paste put into a numeric box. The assignment is
        /// guarded so it does not re-enter the project-update handler.
        /// </summary>
        private static bool IsAllDigits(string text)
        {
            for (int i = 0; i < text.Length; i++)
            {
                if (!char.IsDigit(text[i])) return false;
            }
            return true;
        }

        private void SanitizeNumericBox(TextBox box, int maxDigits)
        {
            string text = box.Text;
            string clean;

            // The common case is an all-digit field (every keystroke of a valid number);
            // avoid building a StringBuilder and comparing when nothing needs changing.
            if (IsAllDigits(text))
            {
                if (text.Length <= maxDigits) return;
                clean = text.Substring(0, maxDigits);
            }
            else
            {
                var digits = new StringBuilder(text.Length);

                foreach (char c in text)
                {
                    if (char.IsDigit(c)) digits.Append(c);
                }

                clean = digits.ToString();

                if (clean.Length > maxDigits) clean = clean.Substring(0, maxDigits);
            }

            if (clean == text) return;

            int caret = box.SelectionStart;

            _updatingUi = true;
            try
            {
                box.Text = clean;
                box.SelectionStart = Math.Min(caret, clean.Length);
            }
            finally
            {
                _updatingUi = false;
            }

            Log(LogLevel.Warning, "This field takes digits only; the value was adjusted.");
        }

        private void OnVersionFieldLeave(object sender, EventArgs e)
        {
            var box = sender as TextBox;

            if (box == null) return;

            int value;
            int original = 0;

            int.TryParse(box.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out original);

            if (!int.TryParse(box.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out value) ||
                value < 0)
            {
                value = 0;
            }
            else if (value > 65535)
            {
                value = 65535;
            }

            string normalized = value.ToString(CultureInfo.InvariantCulture);

            if (box.Text != normalized)
            {
                if (original > 65535)
                    Log(LogLevel.Warning, "Version parts cannot exceed 65535; " + original + " was capped.");

                _updatingUi = true;
                try
                {
                    box.Text = normalized;
                }
                finally
                {
                    _updatingUi = false;
                }

                VersionFieldsEdited(box, EventArgs.Empty);
            }
        }

        private void OnDisplayTimeLeave(object sender, EventArgs e)
        {
            int seconds = _project.Splash.Seconds;

            if (seconds < 0) seconds = 0;
            if (seconds > 3600) seconds = 3600;

            _project.Splash.Seconds = seconds;

            string text = seconds.ToString(CultureInfo.InvariantCulture);

            if (splashSecondsEdit.Text == text) return;

            _updatingUi = true;
            try
            {
                splashSecondsEdit.Text = text;
            }
            finally
            {
                _updatingUi = false;
            }
        }

        // ---- page navigation ---------------------------------------------------

        private void ShowPage(int index)
        {
            if (index < 0 || index >= _navButtons.Length) return;
            if (index == _currentPage) return;

            int old = _currentPage;
            _currentPage = index;

            // One page visible at a time. A plain panel host has no tab row, no border
            // frame and no focus cue to paint at the edge of the content area.
            pageHost.SuspendLayout();
            try
            {
                if (old < 0)
                {
                    for (int i = 0; i < _pages.Length; i++) _pages[i].Visible = i == index;
                }
                else
                {
                    _pages[old].Visible = false;
                    _pages[index].Visible = true;
                    // A different page starts at the top of the viewport, not at the previous
                    // page's scroll offset.
                    pageHost.AutoScrollPosition = Point.Empty;
                }

                bool firstVisit = !_pageVisited[index];
                _pageVisited[index] = true;

                if (index == 0 && firstVisit)
                {
                    SetSplitter(fsSplitTree, 248);
                    SetSplitter(fsSplitList, 331);
                }
                else if (index == 1)
                {
                    if (_registryTreeDirty) RebuildRegistryTreeNow();
                    if (firstVisit)
                    {
                        SetSplitter(regSplitKeys, 248);
                        SetSplitter(regSplitValues, 331);
                    }
                }

                if (old >= 0 && _navButtons[old].Checked) _navButtons[old].Checked = false;
                if (!_navButtons[index].Checked) _navButtons[index].Checked = true;
            }
            finally
            {
                pageHost.ResumeLayout(false);
            }

            LayoutPages();
        }

        /// <summary>
        /// Gives every page host an explicit size: the visible page is at least as tall as its
        /// own content (so a short window scrolls instead of clipping the Version or Splash
        /// page), hidden pages stay at the viewport height so they do not contribute to the
        /// scroll range. The page host's vertical scrollbar is accounted for in the width so
        /// showing it never creates a horizontal scrollbar.
        /// </summary>
        private void LayoutPages()
        {
            if (pageHost == null || _pages == null || _layingPages > 0) return;
            _layingPages++;
            bool sized = false;
            pageHost.SuspendLayout();
            try
            {
                int hostW = pageHost.ClientSize.Width;
                int hostH = pageHost.ClientSize.Height;
                if (hostW <= 0 || hostH <= 0) return;

                int visible = _currentPage >= 0 && _currentPage < _pages.Length ? _currentPage : 0;
                int required = RequiredPageHeight(_pages[visible]);
                bool needsScroll = hostH < required;
                int width = hostW;
                if (needsScroll && !pageHost.VerticalScroll.Visible)
                {
                    // Reserve the strip the scrollbar will take before it is shown.
                    width = Math.Max(1, hostW - SystemInformation.VerticalScrollBarWidth);
                }
                for (int i = 0; i < _pages.Length; i++)
                {
                    CardPanel page = _pages[i];
                    int height = i == visible ? Math.Max(hostH, required) : hostH;
                    if (page.Dock != DockStyle.None) page.Dock = DockStyle.None;
                    if (page.Location.X != 0 || page.Location.Y != 0) page.Location = Point.Empty;
                    if (page.Width != width || page.Height != height)
                    {
                        page.Size = new Size(width, height);
                    }
                }
                sized = true;
            }
            finally
            {
                pageHost.ResumeLayout(false);
                _layingPages--;
            }
            // A ScrollableControl only recomputes its scrollbars when it lays out; resizing
            // the pages under SuspendLayout does not do that on its own, so without this
            // pass a stale horizontal scrollbar (or a missing vertical one) stays put.
            if (sized) pageHost.PerformLayout();
        }

        /// <summary>The height a page needs to show all of its absolutely-positioned content.</summary>
        private static int RequiredPageHeight(Control page)
        {
            int bottom = 0;
            foreach (Control child in page.Controls)
            {
                if (child.Dock != DockStyle.None) continue;
                if (child.Bottom > bottom) bottom = child.Bottom;
            }
            if (bottom <= 0) return FillPageMinHeight;
            return bottom + 16;
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (_headerReady) LayoutHeader();
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            // Warm the hidden pages' handles one per message-loop turn once the shell is
            // up, so the first click on the Registry tab does not pay 130+ ms of handle
            // creation. The Registry page goes first; it is the slowest.
            if (_warmIndex < 0)
            {
                _warmIndex = 0;
                BeginInvoke((MethodInvoker)WarmNextPage);
            }
        }

        private Control WarmPageAt(int index)
        {
            switch (index)
            {
                case 0: return pageRegistry;
                case 1: return pageOptions;
                case 2: return pageVersionInformation;
                case 3: return pageIcon;
                case 4: return pageSplashScreen;
                case 5: return pageLog;
                default: return null;
            }
        }

        private void WarmNextPage()
        {
            if (IsDisposed || !IsHandleCreated)
            {
                _warmIndex = -1;
                return;
            }
            Control page = _warmIndex >= 0 ? WarmPageAt(_warmIndex) : null;
            if (page == null)
            {
                _warmIndex = -1;
                return;
            }
            WarmHandles(page);
            if (ReferenceEquals(page, pageRegistry) && _registryTreeDirty)
            {
                RebuildRegistryTreeNow();
            }
            _warmIndex++;
            if (WarmPageAt(_warmIndex) != null)
            {
                BeginInvoke((MethodInvoker)WarmNextPage);
            }
            else
            {
                _warmIndex = -1;
            }
        }

        /// <summary>Forces the handle chain of a control that is not visible yet.</summary>
        private static void WarmHandles(Control control)
        {
            IntPtr handle = control.Handle;
            foreach (Control child in control.Controls)
            {
                WarmHandles(child);
            }
        }

        private void UpdateTitle()
        {
            string title = _project.TitleName;
            Text = Strings.ProductName + " - " + title + (_project.IsModified ? " *" : string.Empty);
            labelProjectName.Text = title + (_project.IsModified ? "  *" : string.Empty);
        }

        private static void FitToText(CheckBox box)
        {
            box.AutoSize = false;
            // MeasureText without NoPadding includes the glyph overhang the check box will
            // actually paint; with NoPadding the trailing 'e' still fell outside the control.
            // 24 covers the check glyph, its gap and the label's right padding. The label
            // cannot be made wider than this: the command-line edit starts 6px later, which
            // is why that edit and the link below it are shifted right in the header block.
            box.Width = 24 + TextRenderer.MeasureText(box.Text, box.Font).Width;
            box.Height = Math.Max(box.Height, box.GetPreferredSize(Size.Empty).Height);
        }

        // ---- responsive header ---------------------------------------------------

        private static int MeasureHeaderText(string text, Font font)
        {
            return TextRenderer.MeasureText(text ?? string.Empty, font,
                new Size(int.MaxValue, 200), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
        }

        private int MeasureHeaderMenuWidth()
        {
            int width = appMenu.Padding.Horizontal;
            foreach (ToolStripItem item in appMenu.Items)
            {
                width += item.GetPreferredSize(Size.Empty).Width + item.Margin.Horizontal;
            }
            return Math.Max(1, width);
        }

        private int MeasureHeaderMenuHeight()
        {
            int inner = 0;
            foreach (ToolStripItem item in appMenu.Items)
            {
                int height = item.GetPreferredSize(Size.Empty).Height + item.Margin.Vertical;
                if (height > inner) inner = height;
            }
            return Math.Max(32, inner + appMenu.Padding.Vertical);
        }

        /// <summary>
        /// Owns the horizontal (and measured vertical) geometry of everything in the header
        /// band: the brand block is measured from the live fonts, the menu strip is sized to
        /// its items, the action buttons are right-aligned, and the project name takes what
        /// is left and ellipsizes. It also raises MinimumSize so no DPI can squeeze the menu
        /// into the buttons, clamped to the current monitor's work area.
        /// </summary>
        private void LayoutHeader()
        {
            if (_layingHeader || headerBand == null || appMenu == null) return;

            int clientW = headerBand.ClientSize.Width;
            if (clientW <= 0) return;
            _layingHeader = true;
            try
            {
                // 1. brand block (left, measured)
                int titleW = MeasureHeaderText(labelBrand.Text, UiFont.Title);
                int tagW = MeasureHeaderText(labelTagline.Text, UiFont.Small);
                int brandRight = Math.Max(labelBrand.Left + titleW, labelTagline.Left + tagW) + 2;
                int dividerX = brandRight + HeaderGapBrandDivider;
                int projectX = dividerX + 1 + HeaderGapDividerProject;

                // 2. measured menu and action block widths
                int menuW = MeasureHeaderMenuWidth();
                int actionW = actionBuild.Width + HeaderActionGapPrimary + actionSaveProject.Width +
                              HeaderActionGap + actionOpenProject.Width +
                              HeaderActionGap + actionNewProject.Width;

                // 3. minimum client width that fits the whole header with the smallest
                //    allowed project-name slot; clamped so a small monitor can still show it
                int requiredClient = projectX + ProjectNameMinWidth + HeaderGapProjectMenu + menuW +
                                     HeaderGapMenuActions + actionW + HeaderPadRight;
                int outerDx = Width - ClientSize.Width;
                if (outerDx <= 0) outerDx = 16;
                int outerDy = Height - ClientSize.Height;
                if (outerDy <= 0) outerDy = 39;
                Rectangle work = Screen.FromRectangle(Bounds).WorkingArea;
                int minW = Math.Min(Math.Max(DefaultMinimumWidth, requiredClient + outerDx), work.Width);
                int minH = Math.Min(DefaultMinimumHeight, work.Height);
                Size desiredMinimum = new Size(Math.Max(320, minW), Math.Max(240, minH));
                if (MinimumSize != desiredMinimum)
                {
                    MinimumSize = desiredMinimum;
                    int grownW = Math.Max(Width, desiredMinimum.Width);
                    int grownH = Math.Max(Height, desiredMinimum.Height);
                    if (grownW != Width || grownH != Height)
                    {
                        Size = new Size(grownW, grownH);
                    }
                    clientW = headerBand.ClientSize.Width;
                    if (clientW <= 0) return;
                }

                // 4. vertical metrics: tagline under the wordmark, project name under the
                //    caption, band tall enough for both (and for the buttons)
                labelTagline.Top = labelBrand.Bottom + 1;
                int nameLine = TextRenderer.MeasureText("Ag", UiFont.Bold, new Size(int.MaxValue, 200),
                    TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Height;
                labelProjectName.Height = Math.Max(20, nameLine + 2);
                labelProjectName.Top = Math.Max(31, labelProjectCaption.Bottom + 1);
                int bandHeight = Math.Max(HeaderHeight, labelTagline.Bottom + 8);
                bandHeight = Math.Max(bandHeight, labelProjectName.Bottom + 8);
                if (headerBand.Height != bandHeight) headerBand.Height = bandHeight;

                int dividerH = Math.Max(24, Math.Min(48, bandHeight - 20));
                headerDivider.Top = Math.Max(8, (bandHeight - dividerH) / 2);
                headerDivider.Height = dividerH;
                int buttonTop = Math.Max(10, (bandHeight - actionBuild.Height) / 2);

                // 5. horizontal positions
                headerDivider.Left = dividerX;
                labelProjectCaption.Left = projectX;
                labelProjectName.Left = projectX;

                int right = clientW - HeaderPadRight;
                actionBuild.Left = right - actionBuild.Width;
                actionSaveProject.Left = actionBuild.Left - HeaderActionGapPrimary - actionSaveProject.Width;
                actionOpenProject.Left = actionSaveProject.Left - HeaderActionGap - actionOpenProject.Width;
                actionNewProject.Left = actionOpenProject.Left - HeaderActionGap - actionNewProject.Width;
                actionBuild.Top = buttonTop;
                actionSaveProject.Top = buttonTop;
                actionOpenProject.Top = buttonTop;
                actionNewProject.Top = buttonTop;
                int actionLeft = actionNewProject.Left;

                int menuH = MeasureHeaderMenuHeight();
                appMenu.Size = new Size(menuW, menuH);
                appMenu.Location = new Point(actionLeft - HeaderGapMenuActions - menuW,
                                            Math.Max(4, (bandHeight - menuH) / 2));

                // 6. project name fills what is left and ellipsizes
                labelProjectName.Width = Math.Max(0, appMenu.Left - HeaderGapProjectMenu - projectX);
            }
            finally
            {
                _layingHeader = false;
            }
        }

        // ---- measured page geometry (font-driven) --------------------------------

        private void LayoutSplashPage()
        {
            int holdWidth = Math.Max(splashHoldCheck.Width, splashHoldCheck.PreferredSize.Width);
            int holdRight = splashHoldCheck.Left + holdWidth;
            splashSecondsEdit.Left = holdRight + 8;
            splashCaptionSeconds.Left = splashSecondsEdit.Right + 8;
        }

        private void LayoutOptionsPage()
        {
            CheckBox[] boxes =
            {
                optShareEnvWithChildren, optDebugLog, optHideEntriesInFileDialog,
                optWriteThroughVirtual, optCompressPayload, optCacheUncompressed
            };
            int rowHeight = 0;
            foreach (CheckBox box in boxes)
            {
                int preferred = box.GetPreferredSize(Size.Empty).Height;
                if (preferred > rowHeight) rowHeight = preferred;
            }
            int pitch = Math.Max(28, rowHeight + 4);
            const int firstRow = 86;
            for (int i = 0; i < boxes.Length; i++)
            {
                boxes[i].Top = firstRow + i * pitch;
                int preferred = boxes[i].GetPreferredSize(Size.Empty).Height;
                if (boxes[i].Height < preferred) boxes[i].Height = preferred;
            }
            int cacheRowTop = firstRow + (boxes.Length - 1) * pitch;
            int cacheTop = cacheRowTop + pitch;
            textBoxCacheDirectory.Top = cacheTop;
            buttonBrowseCacheDirectory.Top = cacheTop - 3;
            checkBoxAllowPackedInput.Top = cacheTop + Math.Max(34, textBoxCacheDirectory.Height + 10);
        }

        private void LayoutVersionPage()
        {
            Label[] captions =
            {
                verCaptionFileVersion, verCaptionDescription, verCaptionCopyright, verCaptionTrademarks,
                verCaptionOriginalName, verCaptionProduct, verCaptionProductVersion, label11, label12
            };
            TextBox[] boxes =
            {
                verDescriptionEdit, verCopyrightEdit, verTrademarksEdit, verOriginalNameEdit,
                verProductEdit, verProductVersionEdit, textBoxCompanyName, textBoxInternalName
            };
            TextBox[] parts = { verPart4, verPart3, verPart2, verPart1 };

            int maxCaption = 0;
            foreach (Label caption in captions)
            {
                int width = MeasureNoPadding(caption.Text, UiFont.Base);
                if (width > maxCaption) maxCaption = width;
            }
            int lineHeight = TextRenderer.MeasureText("Ag", UiFont.Base, new Size(int.MaxValue, 200),
                TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Height;
            int fieldX = Math.Max(170, 24 + maxCaption + 12);
            int boxHeight = Math.Max(24, lineHeight + 4);
            int rowPitch = Math.Max(28, boxHeight + 4);
            int partWidth = Math.Max(46, MeasureNoPadding("65535", UiFont.Base) + 12);
            const int top = 116;

            int rowTop = top;
            verCaptionFileVersion.Top = rowTop + Math.Max(2, (boxHeight - verCaptionFileVersion.Height) / 2);
            for (int i = 0; i < parts.Length; i++)
            {
                parts[i].Location = new Point(fieldX + i * (partWidth + 10), rowTop);
                parts[i].Size = new Size(partWidth, boxHeight);
            }
            for (int i = 0; i < boxes.Length; i++)
            {
                rowTop = top + (i + 1) * rowPitch;
                captions[i + 1].Top = rowTop + Math.Max(2, (boxHeight - captions[i + 1].Height) / 2);
                boxes[i].Location = new Point(fieldX, rowTop);
                boxes[i].Size = new Size(320, boxHeight);
            }
        }

        /// <summary>
        /// Applies a splitter distance only when the container is wide enough to hold it.
        /// A page that has not been laid out yet still has its design-time size, and
        /// assigning an out-of-range distance would throw.
        /// </summary>
        private static void SetSplitter(SplitContainer container, int distance)
        {
            int width = container.Width;
            int max = width - container.Panel2MinSize - container.SplitterWidth;
            if (max < container.Panel1MinSize) return;
            int wanted = Math.Max(container.Panel1MinSize, Math.Min(distance, max));
            if (container.SplitterDistance != wanted) container.SplitterDistance = wanted;
        }

        private void HandleFormLoad(object sender, EventArgs e)
        {
            RestoreWindowGeometry();

            SetSplitter(fsSplitTree, 248);
            SetSplitter(fsSplitList, 331);
            SetSplitter(regSplitKeys, 248);
            SetSplitter(regSplitValues, 331);

            bool loaded = false;
            string pending = _pendingProjectPath;
            _pendingProjectPath = null;
            if (!string.IsNullOrEmpty(pending))
            {
                loaded = LoadProjectModel(pending);
            }
            else
            {
                _project.RaiseNewProject();
            }

            // The model is final now: assign it to the trees once (their setters rebuild)
            // and mirror it into the lightweight controls without rebuilding the trees again.
            AttachProjectToTrees();
            ApplyProjectStateToUi();
            ShowPage(0);
            LayoutHeader();

            if (loaded) Log(LogLevel.Info, "Loaded project " + pending);
        }

        /// <summary>
        /// Restores the geometry written on the last close, clamped so the window always
        /// opens on a screen this machine actually has and never below the shell's minimum.
        /// </summary>
        private void RestoreWindowGeometry()
        {
            var state = UiStateStore.LoadWindow();
            if (state != null) ClampMinimumToWorkArea(state.Bounds);
            else ClampMinimumToWorkArea(Bounds);

            if (state == null) return;

            StartPosition = FormStartPosition.Manual;
            Bounds = UiStateStore.ClampToScreen(state.Bounds, MinimumSize);
            if (state.Maximized) WindowState = FormWindowState.Maximized;
        }

        /// <summary>Small screens: the form's minimum may not be larger than the monitor's work area.</summary>
        private void ClampMinimumToWorkArea(Rectangle reference)
        {
            Rectangle work = Screen.PrimaryScreen.WorkingArea;
            int bestArea = 0;
            foreach (Screen screen in Screen.AllScreens)
            {
                Rectangle overlap = Rectangle.Intersect(screen.WorkingArea, reference);
                int area = overlap.Width > 0 && overlap.Height > 0 ? overlap.Width * overlap.Height : 0;
                if (area > bestArea)
                {
                    bestArea = area;
                    work = screen.WorkingArea;
                }
            }
            Size minimum = MinimumSize;
            int width = Math.Min(minimum.Width, work.Width);
            int height = Math.Min(minimum.Height, work.Height);
            if (width != minimum.Width || height != minimum.Height)
            {
                MinimumSize = new Size(Math.Max(320, width), Math.Max(240, height));
            }
        }

        // ---- project plumbing ---------------------------------------------------

        /// <summary>Copies the model's flat fields and metadata into the form controls.</summary>
        private void SetProjectFields()
        {
            _updatingUi = true;
            try
            {
                pathEditInput.Text = _project.InputExePath;
                pathEditOutput.Text = _project.EffectiveOutputPath;
                optUseCommandLine.Checked = _project.OverrideCommandLine;
                pathEditCommandLine.Text = _project.CommandLine;
                pathEditCommandLine.Enabled = _project.OverrideCommandLine;
                optRunInVirtualEnv.Checked = _project.Options.RunAsVirtualExe;

                optShareEnvWithChildren.Checked = _project.Options.ShareVirtualEnvironmentWithChildProcesses;
                optDebugLog.Checked = _project.Options.EnableDebugLog;
                optHideEntriesInFileDialog.Checked = _project.Options.HideVirtualFilesFromFileDialog;
                optWriteThroughVirtual.Checked = _project.Options.AllChangesAreVirtual;
                optCompressPayload.Checked = _project.Options.CompressFiles;
                optCacheUncompressed.Checked = _project.Options.CacheUncompressedFiles;
                textBoxCacheDirectory.Text = _project.Options.CacheDirectory ?? string.Empty;
                checkBoxAllowPackedInput.Checked = _project.Options.AllowPackedInput;
                checkBoxRegistryEnable.Checked = _project.Options.RegistryEnabled;

                iconUseSource.Checked = _project.Icon.UseOriginalIcon;
                iconUseCustom.Checked = !_project.Icon.UseOriginalIcon;
                iconPathEdit.Text = _project.Icon.IconPath;

                splashEnable.Checked = _project.Splash.Enabled;
                splashImageEdit.Text = _project.Splash.ImagePath;
                splashHoldCheck.Checked = _project.Splash.DisplayTime;
                splashSecondsEdit.Text = _project.Splash.Seconds.ToString(CultureInfo.InvariantCulture);
                splashCloseOnFirstWindow.Checked = _project.Splash.HideWhenWindowShown;

                verOverride.Checked = _project.Version.Override;
                SetVersionFields(_project.Version.FileVersion);
                verDescriptionEdit.Text = _project.Version.FileDescription;
                verCopyrightEdit.Text = _project.Version.LegalCopyright;
                verTrademarksEdit.Text = _project.Version.LegalTrademarks;
                verOriginalNameEdit.Text = _project.Version.OriginalFilename;
                verProductEdit.Text = _project.Version.ProductName;
                verProductVersionEdit.Text = _project.Version.ProductVersion;
                textBoxCompanyName.Text = _project.Version.CompanyName;
                textBoxInternalName.Text = _project.Version.InternalName;

                if (regViewCombo.SelectedIndex != 0) regViewCombo.SelectedIndex = 0;
            }
            finally
            {
                _updatingUi = false;
            }
        }

        /// <summary>Field state only: no tree rebuilds, so it is safe and cheap in the ctor.</summary>
        private void ApplyProjectStateToUi()
        {
            SuspendLayout();
            try
            {
                SetProjectFields();
                UpdateEnabledStates();
                UpdateListToolState();
                UpdateRegListToolState();
                UpdateTitle();
            }
            finally
            {
                ResumeLayout(true);
            }
        }

        private void ApplyProjectToUi(bool rebuildTrees = true)
        {
            SuspendLayout();
            pageHost.SuspendLayout();
            try
            {
                SetProjectFields();
                UpdateEnabledStates();
                if (rebuildTrees)
                {
                    fsTree.Rebuild();
                    RebuildRegistryTree();
                }
                UpdateListToolState();
                UpdateRegListToolState();
                UpdateTitle();
            }
            finally
            {
                pageHost.ResumeLayout(false);
                ResumeLayout(true);
            }
            LayoutPages();
        }

        /// <summary>Assigns the project to both trees once; their setters run the one initial rebuild.</summary>
        private void AttachProjectToTrees()
        {
            if (!ReferenceEquals(fsTree.Project, _project)) fsTree.Project = _project;
            if (!ReferenceEquals(regKeyTree.Project, _project))
            {
                regKeyTree.Project = _project;
                _registryTreeDirty = false;
            }
        }

        /// <summary>
        /// Rebuilds the registry key tree unless its page has never been shown, in which
        /// case the rebuild is deferred until ShowPage(1) (or the idle handle warmer).
        /// </summary>
        private void RebuildRegistryTree()
        {
            if (_pageVisited != null && _pageVisited.Length > 1 && _pageVisited[1])
            {
                RebuildRegistryTreeNow();
            }
            else
            {
                _registryTreeDirty = true;
            }
        }

        private void RebuildRegistryTreeNow()
        {
            _registryTreeDirty = false;
            regKeyTree.Rebuild();
        }

        private void SetVersionFields(string version)
        {
            string[] parts = (version ?? string.Empty).Split('.');

            verPart4.Text = VersionPart(parts, 0);
            verPart3.Text = VersionPart(parts, 1);
            verPart2.Text = VersionPart(parts, 2);
            verPart1.Text = VersionPart(parts, 3);
        }

        private static string VersionPart(string[] parts, int index)
        {
            int value;

            if (index >= parts.Length ||
                !int.TryParse(parts[index].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture,
                              out value) ||
                value < 0)
            {
                return "0";
            }

            if (value > 65535) value = 65535;

            return value.ToString(CultureInfo.InvariantCulture);
        }

        private string ReadVersionFields()
        {
            return string.Join(".", new[]
            {
                SafePart(verPart4.Text), SafePart(verPart3.Text),
                SafePart(verPart2.Text), SafePart(verPart1.Text)
            });
        }

        private static string SafePart(string text)
        {
            int v;

            if (!int.TryParse(text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ||
                v < 0)
            {
                return "0";
            }

            if (v > 65535) v = 65535;

            return v.ToString(CultureInfo.InvariantCulture);
        }

        private void UpdateEnabledStates()
        {
            bool hasDir = fsTree.SelectedNode != null;
            bool registryEnabled = _project.Options.RegistryEnabled;
            bool versionOverride = _project.Version.Override;

            actionBuild.Enabled = !_building;
            fsDeleteEntry.Enabled = fsList.SelectedItems.Count > 0;
            regDeleteKey.Enabled = registryEnabled && regKeyTree.SelectedNode != null;
            splashHoldCheck.Enabled = _project.Splash.Enabled;
            splashSecondsEdit.Enabled = _project.Splash.Enabled && _project.Splash.DisplayTime;
            splashCloseOnFirstWindow.Enabled = _project.Splash.Enabled;
            // The image row is part of the same dependent group: with the splash off the
            // the path edit and its button follow the same switch as the timing controls.
            splashImageEdit.Enabled = _project.Splash.Enabled;
            splashBrowse.Enabled = _project.Splash.Enabled;
            pathEditCommandLine.Enabled = optUseCommandLine.Checked;
            iconPathEdit.Enabled = !_project.Icon.UseOriginalIcon;
            iconBrowse.Enabled = !_project.Icon.UseOriginalIcon;
            fsAddFiles.Enabled = hasDir;
            fsAddFolder.Enabled = hasDir;
            fsImportFolder.Enabled = hasDir;

            // Registry: everything that edits the tree or its values follows the Enable box.
            regKeyTree.Enabled = registryEnabled;
            regValueList.Enabled = registryEnabled;
            regGrid.Enabled = registryEnabled;
            regViewCombo.Enabled = registryEnabled;

            // Options: Cache uncompressed files is a sub-option of Compress files.
            optCacheUncompressed.Enabled = _project.Options.CompressFiles;

            // The cache directory row follows the cache checkbox: with the cache off
            // nothing is written anywhere, so there is no destination to choose.
            bool cacheOn = _project.Options.CompressFiles && optCacheUncompressed.Checked;
            textBoxCacheDirectory.Enabled = cacheOn;
            buttonBrowseCacheDirectory.Enabled = cacheOn;

            // Version: the whole form stays read-only until the override is ticked.
            verPart1.Enabled = versionOverride;
            verPart2.Enabled = versionOverride;
            verPart3.Enabled = versionOverride;
            verPart4.Enabled = versionOverride;
            verDescriptionEdit.Enabled = versionOverride;
            verCopyrightEdit.Enabled = versionOverride;
            verTrademarksEdit.Enabled = versionOverride;
            verOriginalNameEdit.Enabled = versionOverride;
            verProductEdit.Enabled = versionOverride;
            verProductVersionEdit.Enabled = versionOverride;
            textBoxCompanyName.Enabled = versionOverride;
            textBoxInternalName.Enabled = versionOverride;
        }

        // ---- file menu -------------------------------------------------------------

        private bool ConfirmDiscardChanges()
        {
            if (!_project.IsModified) return true;
            var answer = MessageBox.Show(Strings.AskSaveBeforeSwitch, Strings.ProductName,
                MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            if (answer == DialogResult.Cancel) return false;
            if (answer == DialogResult.Yes) return SaveProject(false);
            return true;
        }

        private void StartNewProject(object sender, EventArgs e)
        {
            if (!ConfirmDiscardChanges()) return;

            _project.BeginBatch();
            _project.FilePath = null;
            _project.InputExePath = string.Empty;
            _project.OutputExePath = string.Empty;
            _project.ResetToDefaults();
            _project.BuildFileScaffold();
            _project.BuildRegistryScaffold();
            _project.EndBatch(false);
            _project.MarkSaved();

            ApplyProjectToUi();
            ShowPage(0);
            logView.Clear();
            Log(LogLevel.Info, "New project created.");
        }

        private void OpenProjectFile(object sender, EventArgs e)
        {
            if (!ConfirmDiscardChanges()) return;
            using (var dialog = new OpenFileDialog())
            {
                dialog.Filter = ProjectFile.Filter;
                dialog.DefaultExt = ProjectFile.Extension;
                dialog.RestoreDirectory = true;
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                LoadProject(dialog.FileName);
            }
        }

        private bool LoadProjectModel(string path)
        {
            try
            {
                ProjectFile.Load(_project, path, delegate(string message) { Log(LogLevel.Warning, message); });
                return true;
            }
            catch (ProjectFormatException ex)
            {
                MessageBox.Show(ex.Message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return false;
            }
            catch (Exception ex)
            {
                MessageBox.Show("Cannot open project '" + path + "': " + ex.Message,
                                Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return false;
            }
        }

        private void LoadProject(string path)
        {
            if (!LoadProjectModel(path)) return;
            ApplyProjectToUi();
            ShowPage(0);
            Log(LogLevel.Info, "Loaded project " + path);
        }

        private void SaveProjectFile(object sender, EventArgs e)
        {
            SaveProject(false);
        }

        private void SaveProjectFileAs(object sender, EventArgs e)
        {
            SaveProject(true);
        }

        private bool SaveProject(bool forcePrompt)
        {
            string path = _project.FilePath;
            if (forcePrompt || string.IsNullOrEmpty(path))
            {
                using (var dialog = new SaveFileDialog())
                {
                    dialog.Filter = ProjectFile.Filter;
                    dialog.DefaultExt = ProjectFile.Extension;
                    dialog.RestoreDirectory = true;
                    dialog.FileName = string.IsNullOrEmpty(_project.FilePath) ? "project" + ProjectFile.Extension : Path.GetFileName(_project.FilePath);
                    if (dialog.ShowDialog(this) != DialogResult.OK) return false;
                    path = dialog.FileName;
                }
            }

            try
            {
                _project.FilePath = path;
                ProjectFile.Save(_project, path);
                _project.MarkSaved();
                UpdateTitle();
                Log(LogLevel.Info, "Saved project " + path);
                return true;
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return false;
            }
        }

        private void menuFileExit_Click(object sender, EventArgs e)
        {
            Close();
        }

        private void HandleFormClosing(object sender, FormClosingEventArgs e)
        {
            if (_building)
            {
                e.Cancel = true;
                Log(LogLevel.Warning, "A build is in progress; wait for it to finish before closing.");
                return;
            }

            // Geometry is written before the save prompt: the window placement is not part
            // of the project and must survive even a cancelled close.
            UiStateStore.SaveWindow(this);

            if (!_project.IsModified) return;
            var answer = MessageBox.Show(Strings.AskSaveBeforeClose, Strings.ProductName,
                MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            if (answer == DialogResult.Cancel)
            {
                e.Cancel = true;
                return;
            }
            if (answer == DialogResult.Yes && !SaveProject(false))
            {
                e.Cancel = true;
            }
        }

        // ---- build ------------------------------------------------------------------

        private void RunBuild(object sender, EventArgs e)
        {
            if (_building) return;

            // Every prompt and validation stays on the UI thread; only the pack itself
            // moves to a pool thread below.
            if (!EnsureInputPath()) return;
            if (!EnsureOutputPath()) return;

            string outputPath = _project.EffectiveOutputPath;
            string directory = Path.GetDirectoryName(outputPath);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                var answer = MessageBox.Show(string.Format(Strings.AskCreateOutputFolder, directory),
                    Strings.ProductName, MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (answer != DialogResult.Yes) return;
                try
                {
                    Directory.CreateDirectory(directory);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(ex.Message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
            }

            // Lock the mutating UI for the duration: the worker reads the project while
            // the window keeps pumping messages and painting the log.
            _building = true;
            DisableBuildUi();

            ShowPage(6);
            Log(LogLevel.Info, "=== Build started " + DateTime.Now.ToString("HH:mm:ss") + " ===");

            var builder = new PackBuilder(_project, (level, text) =>
            {
                Log(level == PackBuilder.LogLevel2.Error ? LogLevel.Error
                    : level == PackBuilder.LogLevel2.Warning ? LogLevel.Warning : LogLevel.Info, text);
            });

            try
            {
                System.Threading.Tasks.Task.Run(() =>
                {
                    PackResult result = null;
                    Exception failure = null;
                    try
                    {
                        result = builder.Build(outputPath);
                    }
                    catch (Exception ex)
                    {
                        failure = ex;
                    }
                    PostBuildFinished(outputPath, result, failure);
                });
            }
            catch (Exception ex)
            {
                // The worker could not even be scheduled; unlock the form again.
                Log(LogLevel.Error, ex.Message);
                _building = false;
                EnableBuildUi();
            }
        }

        private void DisableBuildUi()
        {
            _buildNewProjectEnabled = actionNewProject.Enabled;
            _buildOpenProjectEnabled = actionOpenProject.Enabled;
            _buildSaveProjectEnabled = actionSaveProject.Enabled;
            appMenu.Enabled = false;
            contentArea.Enabled = false;
            actionNewProject.Enabled = false;
            actionOpenProject.Enabled = false;
            actionSaveProject.Enabled = false;
            actionBuild.Enabled = false;
        }

        private void EnableBuildUi()
        {
            appMenu.Enabled = true;
            contentArea.Enabled = true;
            actionNewProject.Enabled = _buildNewProjectEnabled;
            actionOpenProject.Enabled = _buildOpenProjectEnabled;
            actionSaveProject.Enabled = _buildSaveProjectEnabled;
            UpdateEnabledStates();
            actionBuild.Enabled = true;
        }

        /// <summary>Marshals the end of a worker build back to the UI thread.</summary>
        private void PostBuildFinished(string outputPath, PackResult result, Exception failure)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke((Action)(delegate { FinishBuild(outputPath, result, failure); }));
            }
            catch (InvalidOperationException)
            {
                // The window closed while the worker was finishing; nothing left to update.
            }
        }

        private void FinishBuild(string outputPath, PackResult result, Exception failure)
        {
            if (IsDisposed) return;
            try
            {
                if (failure != null)
                {
                    Log(LogLevel.Error, failure.Message);
                    MessageBox.Show(failure.Message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }

                // Drain every worker line before the summary is appended.
                logView.FlushPending();
                Log(LogLevel.Info, string.Format(Strings.LogSummaryRule, logView.WarningCount, logView.ErrorCount));
                logView.FlushPending();

                if (result != null && result.Succeeded)
                {
                    var answer = MessageBox.Show(string.Format(Strings.AskLaunchOutput, outputPath),
                        Strings.ProductName, MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                    if (answer == DialogResult.Yes)
                    {
                        try
                        {
                            Process.Start(new ProcessStartInfo(outputPath) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(outputPath) });
                        }
                        catch (Exception ex)
                        {
                            MessageBox.Show(ex.Message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                        }
                    }
                }
            }
            finally
            {
                _building = false;
                EnableBuildUi();
            }
        }

        private bool EnsureInputPath()
        {
            if (!string.IsNullOrEmpty(_project.InputExePath)) return true;
            var answer = MessageBox.Show(Strings.AskPickInputExe, Strings.ProductName, MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (answer != DialogResult.Yes) return false;
            return BrowseInputExe();
        }

        private bool EnsureOutputPath()
        {
            if (!string.IsNullOrEmpty(_project.EffectiveOutputPath)) return true;
            var answer = MessageBox.Show(string.Format(Strings.AskPickOutputExe, "(default)"), Strings.ProductName,
                MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            if (answer == DialogResult.Cancel) return false;
            if (answer == DialogResult.Yes && !string.IsNullOrEmpty(_project.InputExePath))
            {
                _project.OutputExePath = _project.EffectiveOutputPath;
                pathEditOutput.Text = _project.OutputExePath;
                return true;
            }
            return BrowseOutputExe();
        }

        private bool BrowseInputExe()
        {
            using (var dialog = new OpenFileDialog())
            {
                dialog.Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*";
                dialog.DefaultExt = "exe";
                if (!string.IsNullOrEmpty(_project.InputExePath)) dialog.FileName = _project.InputExePath;
                if (dialog.ShowDialog(this) != DialogResult.OK) return false;
                SetInputPath(dialog.FileName);
                return true;
            }
        }

        private bool BrowseOutputExe()
        {
            using (var dialog = new SaveFileDialog())
            {
                dialog.Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*";
                dialog.DefaultExt = "exe";
                dialog.FileName = string.IsNullOrEmpty(_project.OutputExePath) ? _project.EffectiveOutputPath : _project.OutputExePath;
                if (dialog.ShowDialog(this) != DialogResult.OK) return false;
                _project.OutputExePath = dialog.FileName;
                _updatingUi = true;
                pathEditOutput.Text = _project.OutputExePath;
                _updatingUi = false;
                _project.MarkModified();
                return true;
            }
        }

        private void SetInputPath(string path)
        {
            _project.InputExePath = path ?? string.Empty;
            AutoFillOriginalFilename(path);
            if (string.IsNullOrEmpty(_project.OutputExePath))
            {
                _updatingUi = true;
                pathEditOutput.Text = _project.EffectiveOutputPath;
                _updatingUi = false;
            }
            _updatingUi = true;
            pathEditInput.Text = _project.InputExePath;
            _updatingUi = false;
            _project.MarkModified();
            UpdateEnabledStates();
            Log(LogLevel.Info, "Source executable: " + path);
        }

        /// <summary>
        /// Fills the version page's "Original file name" from the chosen input exe the first
        /// time it is empty. A name the user has already typed (or a project that carried
        /// one) is never overwritten by a later browse.
        /// </summary>
        private void AutoFillOriginalFilename(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            if (!string.IsNullOrEmpty(_project.Version.OriginalFilename)) return;

            string name = Path.GetFileName(path);
            if (string.IsNullOrEmpty(name)) return;

            _project.Version.OriginalFilename = name;
            _updatingUi = true;
            verOriginalNameEdit.Text = name;
            _updatingUi = false;
        }

        private void pathBrowseInput_Click(object sender, EventArgs e)
        {
            BrowseInputExe();
        }

        private void pathEditInput_TextChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.InputExePath = pathEditInput.Text.Trim();
            _project.MarkModified();
            UpdateEnabledStates();
        }

        private void pathBrowseOutput_Click(object sender, EventArgs e)
        {
            BrowseOutputExe();
        }

        private void pathEditOutput_TextChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.OutputExePath = pathEditOutput.Text.Trim();
            _project.MarkModified();
        }

        private void optUseCommandLine_CheckedChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.OverrideCommandLine = optUseCommandLine.Checked;
            pathEditCommandLine.Enabled = _project.OverrideCommandLine;
            _project.MarkModified();
        }

        private void pathEditCommandLine_TextChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.CommandLine = pathEditCommandLine.Text;
            _project.MarkModified();
        }

        private void optRunInVirtualEnv_CheckedChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.Options.RunAsVirtualExe = optRunInVirtualEnv.Checked;
            _project.MarkModified();
        }

        private void pathLinkCommandLineHelp_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            MessageBox.Show(
                "A custom command line can use these variables:\n\n" +
                "<OriginalCmdLine>   the command line the packed executable was launched with\n" +
                "<ExeDir>            folder the packed executable runs from\n" +
                "<ExePath>           full path of the packed executable\n" +
                "<ExeName>           file name of the packed executable\n" +
                "<TempDir>           this process's temporary folder\n" +
                "<SystemDir>         the virtual System32 folder\n\n" +
                "Variables are filled in when the packed application starts, not during the build, " +
                "so <OriginalCmdLine>, <ExePath> and <TempDir> describe the machine the app runs on.\n\n" +
                "Any other name is passed through exactly as written; it is never blanked out. " +
                "If the result would exceed the 32767-character command-line limit, the payload " +
                "keeps its original command line.",
                Strings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        // ---- file page -----------------------------------------------------------------

        private void fsTree_FolderSelected(object sender, DirectorySelectedEventArgs e)
        {
            if (_suppressTreeSelection) return;
            VirtualFileNode node = e.Node;
            // Rebuilding the tree selects a fresh TreeNode for the same model node. The
            // Directory setter's reference check would then skip the rebuild and leave the
            // list stale, so drive the list directly when the reference is unchanged.
            if (ReferenceEquals(fsList.Directory, node)) fsList.Rebuild();
            else fsList.Directory = node;
            if (node != null)
            {
                fsGrid.ShowObject(new FileNodeProperties(node, _project, OnNodeEdited));
            }
            else
            {
                fsGrid.ShowObject(null);
            }
            UpdateEnabledStates();
        }

        private void fsList_SelectionChanged(object sender, FilesSelectedEventArgs e)
        {
            var file = fsList.FirstSelectedFile;
            if (file != null)
            {
                fsGrid.ShowObject(new FileNodeProperties(file, _project, OnNodeEdited));
            }
            else if (fsTree.SelectedNode != null)
            {
                var node = fsTree.SelectedNode.Tag as VirtualFileNode;
                if (node != null) fsGrid.ShowObject(new FileNodeProperties(node, _project, OnNodeEdited));
            }
            UpdateEnabledStates();
        }

        private void OnNodeEdited()
        {
            _project.MarkModified();
            // The tree rebuild re-selects the same model node, which drives the list rebuild
            // through fsTree_FolderSelected; a second explicit rebuild is redundant.
            fsTree.Rebuild();
        }

        private VirtualFileNode CurrentDirectory
        {
            get
            {
                var node = fsTree.SelectedNode;
                return node == null ? _project.ApplicationDirectory : node.Tag as VirtualFileNode;
            }
        }

        private void PickAndAddFiles(object sender, EventArgs e)
        {
            var directory = CurrentDirectory;
            if (directory == null) return;
            using (var dialog = new OpenFileDialog())
            {
                dialog.Filter = "All Files (*.*)|*.*";
                dialog.Multiselect = true;
                dialog.RestoreDirectory = true;
                if (dialog.ShowDialog(this) != DialogResult.OK) return;

                foreach (var file in dialog.FileNames)
                {
                    AddEmbeddedFile(directory, file);
                }
            }
            fsList.Rebuild();
            RefreshTreeSelection();
            _project.MarkModified();
        }

        private void AddEmbeddedFile(VirtualFileNode directory, string file)
        {
            string name = Path.GetFileName(file);
            if (name == null) return;
            var existing = directory.FindChild(name);
            if (existing != null)
            {
                Log(LogLevel.Warning, "Already in the package; replaced: " + name);
                directory.Remove(existing);
            }
            var node = new VirtualFileNode
            {
                Name = name,
                IsDirectory = false,
                Type = EntryType.Embedded,
                SourcePath = file
            };
            directory.Add(node);
            Log(LogLevel.Info, "Added " + name + " as " + node.VirtualPath);
        }

        private void RefreshTreeSelection()
        {
            // The caller has already rebuilt the list. Sync only the selected directory's
            // TreeNode in place so the rest of the tree keeps its expansion and selection;
            // fall back to a full rebuild if the model node has no TreeNode.
            var directory = CurrentDirectory;
            bool previous = _suppressTreeSelection;
            _suppressTreeSelection = true;
            try
            {
                if (directory == null || !fsTree.SyncNode(directory)) fsTree.Rebuild();
            }
            finally
            {
                _suppressTreeSelection = previous;
            }
        }

        private void PickAndAddFolder(object sender, EventArgs e)
        {
            var parent = CurrentDirectory;
            if (parent == null) return;

            using (var dialog = new DirectoryNameDialog())
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                if (parent.FindChild(dialog.DirectoryName) != null)
                {
                    MessageBox.Show(Strings.FolderNameInUse, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                parent.Add(new VirtualFileNode { Name = dialog.DirectoryName, IsDirectory = true, Type = EntryType.Embedded });
                Log(LogLevel.Info, "Added folder " + dialog.DirectoryName);
            }

            fsList.Rebuild();
            RefreshTreeSelection();
            _project.MarkModified();
        }

        private void PickAndImportFolder(object sender, EventArgs e)
        {
            var parent = CurrentDirectory;
            if (parent == null) return;

            using (var dialog = new FolderBrowserDialog())
            {
                dialog.Description = "Choose the folder to import into the package";
                dialog.ShowNewFolderButton = false;
                if (dialog.ShowDialog(this) != DialogResult.OK) return;

                var target = AddDirectoryTree(parent, Path.GetFileName(dialog.SelectedPath) ?? "Imported");
                ImportContents(target, dialog.SelectedPath);
                Log(LogLevel.Info, "Imported folder " + dialog.SelectedPath + " as " + target.Name);
            }

            fsList.Rebuild();
            RefreshTreeSelection();
            _project.MarkModified();
        }

        private VirtualFileNode AddDirectoryTree(VirtualFileNode parent, string name)
        {
            var existing = parent.FindChild(name);
            if (existing != null) return existing;
            return parent.Add(new VirtualFileNode { Name = name, IsDirectory = true, Type = EntryType.Embedded });
        }

        private void ImportContents(VirtualFileNode directory, string path)
        {
            try
            {
                foreach (var file in Directory.GetFiles(path))
                {
                    AddEmbeddedFile(directory, file);
                }
                foreach (var sub in Directory.GetDirectories(path))
                {
                    var child = AddDirectoryTree(directory, Path.GetFileName(sub));
                    ImportContents(child, sub);
                }
            }
            catch (Exception ex)
            {
                Log(LogLevel.Error, "Could not import " + path + ": " + ex.Message);
            }
        }

        private void DeleteSelectedEntries(object sender, EventArgs e)
        {
            var selected = fsList.SelectedFiles;
            if (selected.Count == 0) return;
            foreach (var node in selected)
            {
                if (node.Parent != null) node.Parent.Remove(node);
                Log(LogLevel.Info, "Removed entry " + node.VirtualPath);
            }
            fsList.Rebuild();
            _project.MarkModified();
        }

        // ---- file list view buttons ------------------------------------------------------

        private void OnCategorizedList(object sender, EventArgs e)
        {
            SetListViewSort(ListViewSort.Categorized);
        }

        private void OnAlphabeticalList(object sender, EventArgs e)
        {
            SetListViewSort(ListViewSort.Alphabetical);
        }

        private void SetListViewSort(ListViewSort sort)
        {
            fsList.SortMode = sort;
            UpdateListToolState();
        }

        /// <summary>
        /// The property grid pane is never collapsed in this shell, so this only has to
        /// reveal it if something hid it. With the pane always visible it is a no-op.
        /// </summary>
        private void OnListPropertyPages(object sender, EventArgs e)
        {
            if (fsSplitList.Panel2Collapsed) fsSplitList.Panel2Collapsed = false;
        }

        // ---- registry value list view buttons ---------------------------------------------

        private void OnRegCategorizedList(object sender, EventArgs e)
        {
            SetRegValueListSort(ListViewSort.Categorized);
        }

        private void OnRegAlphabeticalList(object sender, EventArgs e)
        {
            SetRegValueListSort(ListViewSort.Alphabetical);
        }

        private void SetRegValueListSort(ListViewSort sort)
        {
            regValueList.SortMode = sort;
            UpdateRegListToolState();
        }

        private void OnRegListPropertyPages(object sender, EventArgs e)
        {
            if (regSplitValues.Panel2Collapsed) regSplitValues.Panel2Collapsed = false;
        }

        private void UpdateListToolState()
        {
            UpdateListToolState(buttonListCategorized, buttonListAlphabetical, buttonListPropertyPages, fsList.SortMode);
        }

        private void UpdateRegListToolState()
        {
            UpdateListToolState(buttonRegListCategorized, buttonRegListAlphabetical, buttonRegListPropertyPages, regValueList.SortMode);
        }

        /// <summary>Paints the active sort on one list's button strip; shared by both pages.</summary>
        private static void UpdateListToolState(Button categorized, Button alphabetical, Button propertyPages, ListViewSort sort)
        {
            SetListToolState(categorized, sort == ListViewSort.Categorized);
            SetListToolState(alphabetical, sort == ListViewSort.Alphabetical);
            SetListToolState(propertyPages, false);
        }

        private void fsHelp_Click(object sender, EventArgs e)
        {
            MessageBox.Show(
                "This page controls what files the packed application sees.\n\n" +
                "Application Directory is the folder the packed executable runs from. Files added there " +
                "are stored inside the package and exist only in the virtual environment.\n\n" +
                "The built-in folders (System Drive, Windows, System32, User Profile, All Users, " +
                "Program Files) map to the real machine. A file added under one of them takes the place of " +
                "the real file when the packed app opens it; mark an entry Hidden from App to mask the real one.",
                Strings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        // ---- registry page ---------------------------------------------------------------

        private void regKeyTree_KeySelected(object sender, KeySelectedEventArgs e)
        {
            if (ReferenceEquals(regValueList.Key, e.Key)) regValueList.Rebuild();
            else regValueList.Key = e.Key;
            if (e.Key != null)
            {
                regGrid.ShowObject(new KeyNodeProperties(e.Key, _project, OnRegKeyEdited));
            }
            else
            {
                regGrid.ShowObject(null);
            }
            UpdateEnabledStates();
        }

        private void regValueList_SelectionChanged(object sender, ValuesSelectedEventArgs e)
        {
            var value = regValueList.FirstSelectedValue;
            if (value != null)
            {
                regGrid.ShowObject(new ValueNodeProperties(value, _project, OnRegValueEdited));
            }
            else
            {
                var node = regKeyTree.SelectedNode;
                var key = node == null ? null : node.Tag as VirtualKeyNode;
                if (key != null) regGrid.ShowObject(new KeyNodeProperties(key, _project, OnRegKeyEdited));
            }
        }

        /// <summary>The registry twin of OnNodeEdited: a key name or type changed.</summary>
        private void OnRegKeyEdited()
        {
            _project.MarkModified();
            // The tree rebuild re-selects the same key, which drives the value-list rebuild
            // through regKeyTree_KeySelected; a second explicit rebuild is redundant.
            RebuildRegistryTree();
        }

        private void regViewCombo_SelectedIndexChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            var item = regViewCombo.SelectedItem as RegistryViewItem;
            if (item == null) return;
            regKeyTree.View64 = item.View64;
            _project.MarkModified();
        }

        private void checkBoxRegistryEnable_CheckedChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.Options.RegistryEnabled = checkBoxRegistryEnable.Checked;
            UpdateEnabledStates();
            _project.MarkModified();
        }

        private VirtualKeyNode CurrentKey
        {
            get
            {
                var node = regKeyTree.SelectedNode;
                return node == null ? null : node.Tag as VirtualKeyNode;
            }
        }

        private void regImportKey_Click(object sender, EventArgs e)
        {
            ImportRealKeyFromDialog();
        }

        private void ImportRealKeyFromDialog()
        {
            var target = CurrentKey;
            if (target == null)
            {
                MessageBox.Show(Strings.RegValueRequiresKey, Strings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            using (var dialog = new MachineRegistryDialog())
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                ImportRealKey(target, dialog.SelectedKeyPath);
            }
        }

        private void ImportRealKey(VirtualKeyNode target, string path)
        {
            if (target == null || string.IsNullOrEmpty(path)) return;

            // The registry walk runs on a pool thread behind the progress box; the modal
            // dialog disables the form, so the model is not touched anywhere else meanwhile.
            int count = 0;
            bool opened = false;
            Exception error;
            bool ok = SnapshotProgressDialog.Run(this, Strings.RegKeyImportCaption, path,
                delegate(CancellationToken token, Action<string> status, Action<SnapshotProgress> progress)
                {
                    token.ThrowIfCancellationRequested();
                    using (var key = OpenRealKey(path))
                    {
                        if (key == null) return;
                        opened = true;
                        count = ImportKeyInto(target, key, 0);
                    }
                }, out error);

            if (!ok)
            {
                if (error != null)
                {
                    Log(LogLevel.Error, "Import failed: " + error.Message);
                }
                return;
            }
            if (!opened) return;

            Log(LogLevel.Info, "Imported " + count + " value(s) from " + path);
            RebuildRegistryTree();
            _project.MarkModified();
        }

        private static Microsoft.Win32.RegistryKey OpenRealKey(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            int slash = path.IndexOf('\\');
            string rootName = slash < 0 ? path : path.Substring(0, slash);
            string rest = slash < 0 ? string.Empty : path.Substring(slash + 1);

            Microsoft.Win32.RegistryKey root;
            switch (rootName)
            {
                case "HKEY_CLASSES_ROOT": root = Microsoft.Win32.Registry.ClassesRoot; break;
                case "HKEY_CURRENT_USER": root = Microsoft.Win32.Registry.CurrentUser; break;
                case "HKEY_LOCAL_MACHINE": root = Microsoft.Win32.Registry.LocalMachine; break;
                case "HKEY_USERS": root = Microsoft.Win32.Registry.Users; break;
                default: return null;
            }
            return rest.Length == 0 ? root : root.OpenSubKey(rest);
        }

        private int ImportKeyInto(VirtualKeyNode key, Microsoft.Win32.RegistryKey real, int depth)
        {
            int imported = 0;
            foreach (var name in real.GetValueNames())
            {
                var value = new VirtualValueNode { Parent = key, Name = name ?? string.Empty };
                var data = real.GetValue(name, null, Microsoft.Win32.RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (!FillValue(value, real, name, data))
                {
                    Log(LogLevel.Warning, "Skipped a value with an unsupported type: " + name);
                    continue;
                }
                var existing = key.FindValue(value.Name);
                if (existing != null) key.Values.Remove(existing);
                key.Values.Add(value);
                imported++;
            }
            return imported;
        }

        private static bool FillValue(VirtualValueNode value, Microsoft.Win32.RegistryKey key, string name, object data)
        {
            var kind = key.GetValueKind(name);
            RegValueKind binaryKind;
            if (RegValueTypes.TryMapBinaryKind(kind, out binaryKind))
            {
                value.Kind = binaryKind;
                value.BinaryData = data as byte[] ?? new byte[0];
                return true;
            }

            switch (kind)
            {
                case Microsoft.Win32.RegistryValueKind.String:
                    value.Kind = RegValueKind.String;
                    value.StringData = data as string ?? string.Empty;
                    return true;
                case Microsoft.Win32.RegistryValueKind.ExpandString:
                    value.Kind = RegValueKind.ExpandString;
                    value.StringData = data as string ?? string.Empty;
                    return true;
                case Microsoft.Win32.RegistryValueKind.DWord:
                    value.Kind = RegValueKind.DWord;
                    value.DwordData = data == null ? 0u : unchecked((uint)(int)data);
                    return true;
                case (Microsoft.Win32.RegistryValueKind)5: // REG_DWORD_BIG_ENDIAN
                {
                    var bytes = data as byte[];
                    if (bytes != null)
                    {
                        if (bytes.Length != 4) return false;
                        value.DwordData = RegValueTypes.DecodeBigEndianDWord(bytes);
                    }
                    else
                    {
                        value.DwordData = data == null ? 0u : (data is uint ? (uint)data : unchecked((uint)(int)data));
                    }
                    value.Kind = RegValueKind.DWordBigEndian;
                    return true;
                }
                case Microsoft.Win32.RegistryValueKind.QWord:
                    value.Kind = RegValueKind.QWord;
                    value.QwordData = data == null ? 0ul : unchecked((ulong)(long)data);
                    return true;
                case Microsoft.Win32.RegistryValueKind.MultiString:
                    value.Kind = RegValueKind.MultiString;
                    value.StringData = string.Join("\n", data as string[] ?? new string[0]);
                    return true;
                default:
                    // REG_LINK (6) and unknown kernel types are skipped: the container carries
                    // no REG_OPTION_CREATE_LINK flag and the stub does not follow symlinks.
                    return false;
            }
        }

        private void regImportRegFile_Click(object sender, EventArgs e)
        {
            string path;
            using (var dialog = new OpenFileDialog())
            {
                dialog.Filter = "Registration Files (*.reg)|*.reg|All Files (*.*)|*.*";
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                path = dialog.FileName;
            }

            string fileName = Path.GetFileName(path);

            // The file read and model edit run on a pool thread behind the progress box;
            // the modal dialog disables the form, so the project is not touched meanwhile.
            RegFileImporter.Result imported = null;
            Exception error;
            bool ok = SnapshotProgressDialog.Run(this, Strings.RegFileImportCaption, fileName,
                delegate(CancellationToken token, Action<string> status, Action<SnapshotProgress> progress)
                {
                    token.ThrowIfCancellationRequested();
                    imported = RegFileImporter.Import(_project, path);
                }, out error);

            if (!ok)
            {
                if (error != null)
                {
                    MessageBox.Show(error.Message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                return;
            }
            if (imported == null) return;

            Log(LogLevel.Info, string.Format(Strings.RegImportSummary,
                imported.Values, imported.DeletedKeys, imported.DeletedValues, fileName));
            if (imported.DeletedKeys != 0 || imported.DeletedValues != 0)
            {
                Log(LogLevel.Info, "Hidden entries: " + imported.DeletedKeys + " key(s) and " +
                    imported.DeletedValues + " value(s) will be masked from the packed application.");
            }

            RebuildRegistryTree();
            _project.MarkModified();

            var answer = MessageBox.Show(string.Format(Strings.RegistrySettingsImportedWithCounts,
                imported.Values, imported.DeletedKeys, imported.DeletedValues), Strings.ProductName,
                MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (answer == DialogResult.Yes) ShowPage(1);
        }

        private void OnDeleteKey(object sender, EventArgs e)
        {
            var key = CurrentKey;
            if (key == null || key.Parent == null || key.IsPredefined) return;

            string path = key.FullPath;
            regKeyTree.DeleteSelectedKey();
            Log(LogLevel.Info, string.Format(Strings.RegKeyRemovedLog, path));
        }

        // ---- registry value commands ------------------------------------------------

        /// <summary>
        /// New Value: generate the next free name, then open the value dialog first, so
        /// nothing is added until the name, type and data have all passed validation.
        /// </summary>
        private void OnNewRegValue(RegValueKind kind)
        {
            var key = CurrentKey;
            if (key == null)
            {
                MessageBox.Show(Strings.RegValueRequiresKey, Strings.ProductName,
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var draft = new VirtualValueNode
            {
                Name = UniqueValueName(key),
                Kind = kind,
                Parent = key,
                Type = EntryType.Embedded
            };
            RegValueTypes.SetDefaultData(draft);

            using (var dialog = new RegValueDialog(draft, true, key.FullPath))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;

                if (key.FindValue(dialog.ValueName) != null)
                {
                    MessageBox.Show(Strings.ValueNameInUse, Strings.CaptionError,
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }

                dialog.ApplyTo(draft);
                key.Values.Add(draft);
            }

            _project.MarkModified();
            regValueList.Rebuild();
            regValueList.SelectValue(draft);
            Log(LogLevel.Info, string.Format(Strings.RegValueAddedLog, key.FullPath, draft.DisplayName, draft.TypeText));
        }

        /// <summary>Modify: edits one existing value in place, with the same validation.</summary>
        private void OnModifyRegValue(VirtualValueNode value)
        {
            if (value == null || value.Parent == null) return;

            var key = value.Parent;
            using (var dialog = new RegValueDialog(value, false, key.FullPath))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;

                var clash = key.FindValue(dialog.ValueName);
                if (clash != null && !ReferenceEquals(clash, value))
                {
                    MessageBox.Show(Strings.ValueNameInUse, Strings.CaptionError,
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }

                dialog.ApplyTo(value);
            }

            _project.MarkModified();
            regValueList.Rebuild();
            regValueList.SelectValue(value);
            Log(LogLevel.Info, string.Format(Strings.RegValueModifiedLog, key.FullPath, value.DisplayName, value.TypeText));
        }

        private void OnDeleteRegValues()
        {
            var key = CurrentKey;
            if (key == null) return;

            var selected = new List<VirtualValueNode>(regValueList.SelectedValues);
            if (selected.Count == 0) return;

            foreach (var value in selected)
            {
                key.Values.Remove(value);
                Log(LogLevel.Info, string.Format(Strings.RegValueRemovedLog, key.FullPath, value.DisplayName));
            }

            _project.MarkModified();
            regValueList.Rebuild();
        }

        /// <summary>Refreshes the panes after an in-place edit (rename, Embedded/External).</summary>
        private void OnRegValueEdited()
        {
            _project.MarkModified();
            _updatingUi = true;
            try
            {
                var value = regValueList.FirstSelectedValue;
                if (value != null)
                {
                    regGrid.ShowObject(new ValueNodeProperties(value, _project, OnRegValueEdited));
                }
                else if (CurrentKey != null)
                {
                    regGrid.ShowObject(new KeyNodeProperties(CurrentKey, _project, OnRegKeyEdited));
                }
            }
            finally
            {
                _updatingUi = false;
            }
        }

        /// <summary>Next free generated value name: "New Value #n".</summary>
        private static string UniqueValueName(VirtualKeyNode key)
        {
            string name = "New Value #1";
            int number = 1;
            while (key.FindValue(name) != null)
            {
                number++;
                name = "New Value #" + number.ToString(CultureInfo.InvariantCulture);
            }
            return name;
        }

        private void regHelp_Click(object sender, EventArgs e)
        {
            MessageBox.Show(
                "This page controls what the packed application reads from the registry.\n\n" +
                "Import key copies a key from this machine into the project. Import .reg file reads a " +
                "registration file. Entries added here take priority over the machine's own registry inside " +
                "the virtual environment and are written into the packed executable by the packer.",
                Strings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        // ---- options page -------------------------------------------------------------------

        internal void OptionCheckBoxChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            var o = _project.Options;
            o.ShareVirtualEnvironmentWithChildProcesses = optShareEnvWithChildren.Checked;
            o.EnableDebugLog = optDebugLog.Checked;
            o.HideVirtualFilesFromFileDialog = optHideEntriesInFileDialog.Checked;
            o.AllChangesAreVirtual = optWriteThroughVirtual.Checked;
            o.CompressFiles = optCompressPayload.Checked;
            if (!o.CompressFiles)
            {
                // Sub-option: it cannot stay on once compression is switched off.
                optCacheUncompressed.Checked = false;
            }
            o.CacheUncompressedFiles = optCacheUncompressed.Checked;
            // The path stays in the project while the checkbox is off (the user may
            // tick it again), but it is only written into the container when the
            // cache is on -- the packer enforces that, not this form.
            o.CacheDirectory = (textBoxCacheDirectory.Text ?? string.Empty).Trim();
            o.AllowPackedInput = checkBoxAllowPackedInput.Checked;
            UpdateEnabledStates();
            _project.MarkModified();
        }

        /// <summary>
        /// The cache directory is typed as well as browsed: text changes are a
        /// project edit like any other.
        /// </summary>
        private void OnCacheDirectoryTextChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.Options.CacheDirectory = (textBoxCacheDirectory.Text ?? string.Empty).Trim();
            _project.MarkModified();
        }

        /// <summary>
        /// Picks the cache destination with the same folder dialog the import
        /// action uses. The path is stored verbatim; validation happens on build,
        /// where the message can name the problem and the pack can be stopped.
        /// </summary>
        private void buttonBrowseCacheDirectory_Click(object sender, EventArgs e)
        {
            using (var dialog = new FolderBrowserDialog())
            {
                dialog.Description = "Choose the folder where the packed application caches decompressed files";
                dialog.ShowNewFolderButton = true;

                if (Directory.Exists(textBoxCacheDirectory.Text))
                    dialog.SelectedPath = textBoxCacheDirectory.Text;

                if (dialog.ShowDialog(this) != DialogResult.OK) return;

                textBoxCacheDirectory.Text = dialog.SelectedPath;
            }
        }

        // ---- icon page ------------------------------------------------------------------------

        private void IconSourceChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.Icon.UseOriginalIcon = iconUseSource.Checked;
            UpdateEnabledStates();
            _project.MarkModified();
        }

        private void iconBrowse_Click(object sender, EventArgs e)
        {
            using (var dialog = new OpenFileDialog())
            {
                dialog.Filter = "All Icon Images (*.ico)|*.ico|All Files (*.*)|*.*";
                dialog.DefaultExt = "ico";
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                SetIconPath(dialog.FileName);
            }
        }

        private void SetIconPath(string path)
        {
            _project.Icon.IconPath = path;
            _project.Icon.UseOriginalIcon = false;
            iconUseCustom.Checked = true;
            iconPathEdit.Text = path;

            Image previous = iconPreview.Image;
            iconPreview.Image = TryLoadIcon(path);

            if (previous != null) previous.Dispose();

            UpdateEnabledStates();
            _project.MarkModified();
        }

        private static Image TryLoadIcon(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                using (var icon = new Icon(path, 32, 32))
                {
                    return icon.ToBitmap();
                }
            }
            catch
            {
                return null;
            }
        }

        private void iconPreview_DoubleClick(object sender, EventArgs e)
        {
            iconBrowse_Click(sender, e);
        }

        // ---- splash page ----------------------------------------------------------------------

        private void splashEnable_CheckedChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.Splash.Enabled = splashEnable.Checked;
            UpdateEnabledStates();
            _project.MarkModified();
        }

        private void splashBrowse_Click(object sender, EventArgs e)
        {
            using (var dialog = new OpenFileDialog())
            {
                dialog.Filter = "PNG Image (*.png)|*.png|All Files (*.*)|*.*";
                if (dialog.ShowDialog(this) != DialogResult.OK) return;

                string path = dialog.FileName;
                string problem;
                byte[] png;

                try
                {
                    png = File.ReadAllBytes(path);
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Cannot read the splash image '" + path + "': " + ex.Message,
                                    Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }

                if (!PngImage.TryValidate(png, out problem))
                {
                    MessageBox.Show("The selected splash image " + problem + ".",
                                    Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }

                Image preview;

                try
                {
                    using (var image = Image.FromFile(path))
                    {
                        preview = new Bitmap(image);
                    }
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Cannot display the splash image '" + path + "': " + ex.Message,
                                    Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }

                Image previous = splashPreview.Image;
                splashPreview.Image = preview;

                if (previous != null) previous.Dispose();

                _project.Splash.ImagePath = path;
                _project.Splash.Enabled = true;
                splashEnable.Checked = true;
                splashImageEdit.Text = path;
                _project.MarkModified();
            }
        }

        private void splashPreview_DoubleClick(object sender, EventArgs e)
        {
            splashBrowse_Click(sender, e);
        }

        private void splashHoldCheck_CheckedChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.Splash.DisplayTime = splashHoldCheck.Checked;
            UpdateEnabledStates();
            _project.MarkModified();
        }

        private void splashSecondsEdit_TextChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;

            SanitizeNumericBox(splashSecondsEdit, 4);

            int seconds;

            if (!int.TryParse(splashSecondsEdit.Text.Trim(), NumberStyles.Integer,
                              CultureInfo.InvariantCulture, out seconds))
            {
                return;
            }

            if (seconds < 0) seconds = 0;

            if (seconds > 3600)
            {
                seconds = 3600;
                Log(LogLevel.Warning, "The splash delay is capped at 3600 seconds.");
            }

            _project.Splash.Seconds = seconds;
            _project.MarkModified();
        }

        private void splashCloseOnFirstWindow_CheckedChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.Splash.HideWhenWindowShown = splashCloseOnFirstWindow.Checked;
            _project.MarkModified();
        }

        // ---- version page ----------------------------------------------------------------------

        private void VersionFieldsEdited(object sender, EventArgs e)
        {
            if (_updatingUi) return;

            var v = _project.Version;
            var box = sender as TextBox;

            if (box == null)
            {
                v.FileVersion = ReadVersionFields();
                v.FileDescription = verDescriptionEdit.Text;
                v.LegalCopyright = verCopyrightEdit.Text;
                v.LegalTrademarks = verTrademarksEdit.Text;
                v.OriginalFilename = verOriginalNameEdit.Text;
                v.ProductName = verProductEdit.Text;
                v.ProductVersion = verProductVersionEdit.Text;
                v.CompanyName = textBoxCompanyName.Text;
                v.InternalName = textBoxInternalName.Text;
                _project.MarkModified();
                return;
            }

            if (ReferenceEquals(box, verPart4) || ReferenceEquals(box, verPart3) ||
                ReferenceEquals(box, verPart2) || ReferenceEquals(box, verPart1))
            {
                // Only the four file-version segments are numeric; the composite string is
                // rebuilt with the same SafePart rules ReadVersionFields has always used.
                SanitizeNumericBox(box, 5);
                v.FileVersion = ReadVersionFields();
            }
            else
            {
                string tag = box.Tag as string;
                switch (tag)
                {
                    case "FileDescription": v.FileDescription = box.Text; break;
                    case "LegalCopyright": v.LegalCopyright = box.Text; break;
                    case "LegalTrademarks": v.LegalTrademarks = box.Text; break;
                    case "OriginalFilename": v.OriginalFilename = box.Text; break;
                    case "ProductName": v.ProductName = box.Text; break;
                    case "ProductVersion": v.ProductVersion = box.Text; break;
                    case "CompanyName": v.CompanyName = box.Text; break;
                    case "InternalName": v.InternalName = box.Text; break;
                    default:
                        v.FileVersion = ReadVersionFields();
                        v.FileDescription = verDescriptionEdit.Text;
                        v.LegalCopyright = verCopyrightEdit.Text;
                        v.LegalTrademarks = verTrademarksEdit.Text;
                        v.OriginalFilename = verOriginalNameEdit.Text;
                        v.ProductName = verProductEdit.Text;
                        v.ProductVersion = verProductVersionEdit.Text;
                        v.CompanyName = textBoxCompanyName.Text;
                        v.InternalName = textBoxInternalName.Text;
                        break;
                }
            }
            _project.MarkModified();
        }

        private void verOverride_CheckedChanged(object sender, EventArgs e)
        {
            if (_updatingUi) return;
            _project.Version.Override = verOverride.Checked;
            UpdateEnabledStates();
            _project.MarkModified();
        }

        // ---- tools / snapshots / license / help ---------------------------------------------------

        private void CaptureSnapshot(object sender, EventArgs e)
        {
            string path;
            using (var dialog = new SaveFileDialog())
            {
                dialog.Title = Strings.SnapshotSaveCaption;
                dialog.Filter = Strings.SnapshotFileFilter;
                dialog.DefaultExt = SnapshotFormat.Extension;
                dialog.FileName = "snapshot-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) +
                                  SnapshotFormat.Extension;
                dialog.RestoreDirectory = true;
                dialog.OverwritePrompt = true;
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                path = dialog.FileName;
            }

            // Capture on a worker thread behind a cancellable dialog. The counts come back in
            // the box rather than through the dialog, so the log line is built from the same
            // document that was written.
            var scope = SnapshotScope.Default();
            var box = new SnapshotBox();
            Exception error;

            bool ok = SnapshotProgressDialog.Run(this, Strings.SnapshotTakeCaption,
                Strings.SnapshotProgressStarting,
                delegate(CancellationToken token, Action<string> status, Action<SnapshotProgress> progress)
                {
                    var capture = new SnapshotCapture(scope, new SnapshotProgressAdapter(progress), token);
                    box.Document = capture.Run();
                    status(Strings.SnapshotProgressWriting);
                    SnapshotFormat.Save(box.Document, path);
                }, out error);

            if (!ok)
            {
                if (error != null)
                {
                    ShowPage(6);
                    Log(LogLevel.Error, string.Format(Strings.SnapshotFailedLog, error.Message));
                    MessageBox.Show(error.Message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                else
                {
                    ShowPage(6);
                    Log(LogLevel.Warning, Strings.SnapshotCancelledLog);
                }
                return;
            }

            var snapshot = box.Document;
            ShowPage(6);
            Log(LogLevel.Info, string.Format(Strings.SnapshotSavedLog, path,
                                             snapshot.Files.Count, snapshot.Directories.Count,
                                             snapshot.Keys.Count, snapshot.Values.Count,
                                             snapshot.TotalSkips));

            if (snapshot.TotalSkips > 0)
            {
                Log(LogLevel.Warning, string.Format(Strings.SnapshotSkippedLog, snapshot.TotalSkips));
            }
        }

        private void menuSnapshotCompare_Click(object sender, EventArgs e)
        {
            string beforePath = PickSnapshot(Strings.SnapshotOpenBeforeCaption);
            if (beforePath == null) return;

            string afterPath = PickSnapshot(Strings.SnapshotOpenAfterCaption);
            if (afterPath == null) return;

            var box = new DiffBox();
            Exception error;

            bool ok = SnapshotProgressDialog.Run(this, Strings.SnapshotDiffPrepareCaption,
                Strings.SnapshotCompareCaption,
                delegate(CancellationToken token, Action<string> status, Action<SnapshotProgress> progress)
                {
                    status(Strings.SnapshotOpenBeforeCaption);
                    box.Before = SnapshotFormat.Load(beforePath);
                    token.ThrowIfCancellationRequested();

                    status(Strings.SnapshotOpenAfterCaption);
                    box.After = SnapshotFormat.Load(afterPath);
                    token.ThrowIfCancellationRequested();

                    status(Strings.SnapshotCompareCaption);
                    box.Diff = SnapshotDiff.Compare(box.Before, box.After);
                }, out error);

            if (!ok)
            {
                ShowPage(6);
                if (error != null)
                {
                    string message = string.Format(Strings.SnapshotDiffLoadFailed, error.Message);
                    Log(LogLevel.Error, message);
                    MessageBox.Show(message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                else
                {
                    Log(LogLevel.Warning, Strings.SnapshotDiffCancelledLog);
                }
                return;
            }

            var diff = box.Diff;

            if (diff.ScopeDiffers)
            {
                Log(LogLevel.Warning, string.Format(Strings.SnapshotDiffScopeWarningLog,
                                                    diff.BeforeScope, diff.AfterScope));
            }

            if (diff.AddedFiles.Count == 0 && diff.AddedKeys.Count == 0 && diff.AddedValues.Count == 0 &&
                diff.ChangedValues.Count == 0)
            {
                ShowPage(6);
                Log(LogLevel.Warning, Strings.SnapshotDiffEmpty);
                MessageBox.Show(Strings.SnapshotDiffEmpty, Strings.ProductName,
                                MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            // Nothing is touched until the user has seen the counts and the biggest additions.
            using (var summary = new SnapshotDiffSummaryDialog(beforePath, box.Before, afterPath, box.After, diff))
            {
                if (summary.ShowDialog(this) != DialogResult.OK)
                {
                    ShowPage(6);
                    Log(LogLevel.Info, Strings.SnapshotDiffCancelledLog);
                    return;
                }
            }

            if (!ConfirmDiscardChanges()) return;

            // The shell keeps one PackProject instance, so the diff is built into it after a
            // reset rather than swapped for a second object the controls do not know about.
            _project.BeginBatch();
            try
            {
                _project.FilePath = null;
                _project.InputExePath = string.Empty;
                _project.OutputExePath = string.Empty;
                _project.ResetToDefaults();
                _project.BuildFileScaffold();
                _project.BuildRegistryScaffold();

                var built = SnapshotProjectBuilder.Build(diff, _project, null);
                ApplyProjectToUi();
                ShowPage(0);

                Log(LogLevel.Info, string.Format(Strings.SnapshotDiffCreatedLog, built.Describe()));
                foreach (var note in built.Notes)
                {
                    Log(LogLevel.Info, note);
                }
                foreach (var problem in built.Problems)
                {
                    Log(LogLevel.Warning, problem);
                }
            }
            finally
            {
                _project.EndBatch(true);
            }
        }

        private string PickSnapshot(string title)
        {
            using (var dialog = new OpenFileDialog())
            {
                dialog.Title = title;
                dialog.Filter = Strings.SnapshotFileFilter;
                dialog.DefaultExt = SnapshotFormat.Extension;
                dialog.CheckFileExists = true;
                dialog.RestoreDirectory = true;
                if (dialog.ShowDialog(this) != DialogResult.OK) return null;

                string problem;
                if (!SnapshotFormat.IsSnapshot(dialog.FileName, out problem))
                {
                    MessageBox.Show(problem, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return null;
                }
                if (!string.IsNullOrEmpty(problem))
                {
                    Log(LogLevel.Warning, problem);
                }
                return dialog.FileName;
            }
        }

        private sealed class SnapshotBox
        {
            public SnapshotDocument Document;
        }

        private sealed class DiffBox
        {
            public SnapshotDocument Before;
            public SnapshotDocument After;
            public SnapshotDiffResult Diff;
        }

        /// <summary>
        /// Adapts the capture's structured progress to the dialog's post call. The dialog's
        /// own callback marshals to the UI thread, so this stays a plain translation.
        /// </summary>
        private sealed class SnapshotProgressAdapter : IProgress<SnapshotProgress>
        {
            private readonly Action<SnapshotProgress> _report;

            public SnapshotProgressAdapter(Action<SnapshotProgress> report)
            {
                _report = report;
            }

            public void Report(SnapshotProgress value)
            {
                if (_report != null) _report(value);
            }
        }


        private void menuHelpUserGuide_Click(object sender, EventArgs e)
        {
            MessageBox.Show(Strings.HelpNotAvailable, Strings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void menuHelpAbout_Click(object sender, EventArgs e)
        {
            using (var dialog = new AboutBox())
            {
                dialog.ShowDialog(this);
            }
        }

        // ---- log ------------------------------------------------------------------------------------

        internal void Log(LogLevel level, string text)
        {
            logView.Append(level, text);
        }

        private sealed class RegistryViewItem
        {
            public RegistryViewItem(bool view64)
            {
                View64 = view64;
            }

            public bool View64 { get; private set; }

            public override string ToString()
            {
                return View64 ? Strings.RegistryView64 : Strings.RegistryView32;
            }
        }
    }
}
