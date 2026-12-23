using System;
using System.Drawing;
using System.Windows.Forms;
using OpenAppPacker.Controls;

namespace OpenAppPacker
{
    partial class MainForm
    {
        private System.ComponentModel.IContainer components = null;

        private MenuStrip appMenu;
        private ToolStripMenuItem menuFile;
        private ToolStripMenuItem menuFileNew;
        private ToolStripMenuItem menuFileOpen;
        private ToolStripMenuItem menuFileSave;
        private ToolStripMenuItem menuFileSaveAs;
        private ToolStripSeparator menuFileSep1;
        private ToolStripMenuItem menuFileExit;
        private ToolStripMenuItem menuSnapshots;
        private ToolStripMenuItem menuSnapshotCapture;
        private ToolStripMenuItem menuSnapshotCompare;
        private ToolStripMenuItem menuHelp;
        private ToolStripMenuItem menuHelpUserGuide;
        private ToolStripSeparator menuHelpSep1;
        private ToolStripMenuItem menuHelpAbout;

        private Panel headerBand;
        private Panel logoPlate;
        private PictureBox pictureBoxBrand;
        private Label labelBrand;
        private Label labelTagline;
        private Panel headerDivider;
        private Label labelProjectCaption;
        private Label labelProjectName;
        private Button actionNewProject;
        private Button actionOpenProject;
        private Button actionSaveProject;
        private Button actionBuild;

        private Panel tabRail;
        private FlowLayoutPanel tabsFlow;
        private NavTabButton navFileSystem;
        private NavTabButton navRegistry;
        private NavTabButton navOptions;
        private NavTabButton navIcon;
        private NavTabButton navVersionInfo;
        private NavTabButton navSplash;
        private NavTabButton navLog;

        private Panel contentArea;
        private TableLayoutPanel layoutPaths;
        private CardPanel cardPaths;
        private LinkLabel pathLinkCommandLineHelp;
        private CheckBox optRunInVirtualEnv;
        private TextBox pathEditCommandLine;
        private CheckBox optUseCommandLine;
        private Label pathCaptionOutput;
        private Label pathCaptionInput;
        private Button pathBrowseOutput;
        private TextBox pathEditOutput;
        private Button pathBrowseInput;
        private TextBox pathEditInput;

        private Panel pageHost;
        private CardPanel pageFileSystem;
        private CardPanel pageRegistry;
        private CardPanel pageOptions;
        private CardPanel pageIcon;
        private CardPanel pageSplashScreen;
        private CardPanel pageVersionInformation;
        private CardPanel pageLog;

        private TableLayoutPanel fsLayout;
        private SplitContainer fsSplitTree;
        private VirtualFileTreeView fsTree;
        private SplitContainer fsSplitList;
        private VirtualFileListView fsList;
        private LivePropertyGrid fsGrid;
        private ToolStrip fsToolbar;
        private ToolStripButton fsAddFiles;
        private ToolStripButton fsAddFolder;
        private ToolStripButton fsImportFolder;
        private ToolStripSeparator fsSep1;
        private ToolStripButton fsDeleteEntry;
        private ToolStripSeparator fsSep2;
        private ToolStripButton fsHelp;
        private Panel panelFileListTools;
        private Button buttonListCategorized;
        private Button buttonListAlphabetical;
        private Button buttonListPropertyPages;
        private ToolTip toolTipListTools;

        private TableLayoutPanel regLayout;
        private SplitContainer regSplitKeys;
        private TableLayoutPanel splitHostLayout;
        private VirtualRegistryKeyTree regKeyTree;
        private ComboBox regViewCombo;
        private SplitContainer regSplitValues;
        private Panel panelRegValueListTools;
        private Button buttonRegListCategorized;
        private Button buttonRegListAlphabetical;
        private Button buttonRegListPropertyPages;
        private VirtualRegistryValueList regValueList;
        private LivePropertyGrid regGrid;
        private ToolStrip regToolbar;
        private ToolStripSeparator regSep1;
        private ToolStripButton regImportKey;
        private ToolStripSeparator regSep2;
        private ToolStripButton regImportRegFile;
        private ToolStripSeparator regSep3;
        private ToolStripButton regDeleteKey;
        private ToolStripSeparator regSep4;
        private ToolStripButton regHelp;
        private CheckBox checkBoxRegistryEnable;
        private ToolStripControlHost registryEnableHost;

        private Label labelOptionsTitle;
        private Label labelOptionsHint;
        private CheckBox optCacheUncompressed;
        private TextBox textBoxCacheDirectory;
        private Button buttonBrowseCacheDirectory;
        private CheckBox optCompressPayload;
        private CheckBox optWriteThroughVirtual;
        private CheckBox optHideEntriesInFileDialog;
        private CheckBox optDebugLog;
        private CheckBox optShareEnvWithChildren;
        private CheckBox checkBoxAllowPackedInput;

        private Label labelIconTitle;
        private Label labelIconHint;
        private Label labelIconPreview;
        private Panel panelIconPreview;
        private RadioButton iconUseCustom;
        private RadioButton iconUseSource;
        private PictureBox iconPreview;
        private Button iconBrowse;
        private TextBox iconPathEdit;

        private Label labelSplashTitle;
        private Label labelSplashHint;
        private Label labelSplashPreview;
        private Panel panelSplashPreview;
        private CheckBox splashCloseOnFirstWindow;
        private Label splashCaptionSeconds;
        private TextBox splashSecondsEdit;
        private CheckBox splashHoldCheck;
        private CheckBox splashEnable;
        private PictureBox splashPreview;
        private Button splashBrowse;
        private TextBox splashImageEdit;

        private Label labelVersionTitle;
        private Label labelVersionHint;
        private TextBox verProductVersionEdit;
        private TextBox verProductEdit;
        private TextBox verOriginalNameEdit;
        private TextBox verTrademarksEdit;
        private TextBox verCopyrightEdit;
        private TextBox verDescriptionEdit;
        private TextBox textBoxCompanyName;
        private TextBox textBoxInternalName;
        private TextBox verPart1;
        private TextBox verPart2;
        private TextBox verPart3;
        private TextBox verPart4;
        private Label verCaptionProductVersion;
        private Label verCaptionProduct;
        private Label verCaptionOriginalName;
        private Label verCaptionTrademarks;
        private Label verCaptionCopyright;
        private Label verCaptionDescription;
        private Label verCaptionFileVersion;
        private Label label11;
        private Label label12;
        private CheckBox verOverride;

        private TableLayoutPanel logLayout;
        private MessageConsole logView;

        /// <summary>Bottom rule pen for the tab rail; created once, never disposed per paint.</summary>
        private static readonly Pen TabRulePen = new Pen(Theme.Border);

        private const int DesignWidth = 1280;
        private const int DesignHeight = 800;
        private const int DefaultMinimumWidth = 1260;
        private const int DefaultMinimumHeight = 780;
        /// <summary>Design-time width of a page card; right-anchored children capture their margins
        /// against this width at build time, so it is kept independent of the window's default size.</summary>
        private const int PageDesignWidth = 1088;
        private const int HeaderHeight = 68;
        private const int TabRailHeight = 50;
        private const int TargetCardHeight = 190;
        private const int TargetCardRowHeight = 202;

        private void InitializeComponent()
        {
            this.components = new System.ComponentModel.Container();
            this.SuspendLayout();

            // Give the form its final client size before any child is parented, so
            // anchored controls are laid out once and never clamped through a
            // transiently small parent.
            this.AutoScaleMode = AutoScaleMode.None;
            this.ClientSize = new Size(DesignWidth, DesignHeight);
            this.MinimumSize = new Size(DefaultMinimumWidth, DefaultMinimumHeight);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.BackColor = Theme.Window;
            this.ForeColor = Theme.Ink;
            this.Font = UiFont.Base;
            this.Name = "MainForm";
            this.Text = Strings.ProductName;

            BuildHeader();
            BuildTabs();
            BuildContent();
            BuildFilePage();
            BuildRegistryPage();
            BuildOptionsPage();
            BuildIconPage();
            BuildSplashPage();
            BuildVersionPage();
            BuildLogPage();

            this.pageHost.Controls.Add(this.pageFileSystem);
            this.pageHost.Controls.Add(this.pageRegistry);
            this.pageHost.Controls.Add(this.pageOptions);
            this.pageHost.Controls.Add(this.pageIcon);
            this.pageHost.Controls.Add(this.pageSplashScreen);
            this.pageHost.Controls.Add(this.pageVersionInformation);
            this.pageHost.Controls.Add(this.pageLog);

            // ---- form ----------------------------------------------------------------
            this.MainMenuStrip = this.appMenu;
            this.FormClosing += this.HandleFormClosing;
            this.Load += this.HandleFormLoad;

            // Fill first, then the docked bands from the inside out.
            this.Controls.Add(this.contentArea);
            this.Controls.Add(this.tabRail);
            this.Controls.Add(this.headerBand);
            this.ResumeLayout(false);
            this.PerformLayout();
        }

        // ---- header band ---------------------------------------------------------------

        private void BuildHeader()
        {
            this.headerBand = new BufferedPanel();
            this.logoPlate = new Panel();
            this.pictureBoxBrand = new PictureBox();
            this.labelBrand = new Label();
            this.labelTagline = new Label();
            this.headerDivider = new Panel();
            this.labelProjectCaption = new Label();
            this.labelProjectName = new Label();
            this.actionNewProject = new Button();
            this.actionOpenProject = new Button();
            this.actionSaveProject = new Button();
            this.actionBuild = new Button();
            this.appMenu = new MenuStrip();
            this.menuFile = new ToolStripMenuItem();
            this.menuFileNew = new ToolStripMenuItem();
            this.menuFileOpen = new ToolStripMenuItem();
            this.menuFileSave = new ToolStripMenuItem();
            this.menuFileSaveAs = new ToolStripMenuItem();
            this.menuFileSep1 = new ToolStripSeparator();
            this.menuFileExit = new ToolStripMenuItem();
            this.menuSnapshots = new ToolStripMenuItem();
            this.menuSnapshotCapture = new ToolStripMenuItem();
            this.menuSnapshotCompare = new ToolStripMenuItem();
            this.menuHelp = new ToolStripMenuItem();
            this.menuHelpUserGuide = new ToolStripMenuItem();
            this.menuHelpSep1 = new ToolStripSeparator();
            this.menuHelpAbout = new ToolStripMenuItem();

            this.headerBand.Dock = DockStyle.Top;
            this.headerBand.Size = new Size(DesignWidth, HeaderHeight);
            this.headerBand.BackColor = Theme.Header;
            this.headerBand.Name = "headerBand";

            // Product mark on a small white tile so the dark badge reads on the band.
            this.logoPlate.Location = new Point(20, 16);
            this.logoPlate.Size = new Size(36, 36);
            this.logoPlate.BackColor = Color.White;
            this.logoPlate.Name = "logoPlate";
            UiShape.ClipRounded(this.logoPlate, 9);

            this.pictureBoxBrand.Location = new Point(2, 2);
            this.pictureBoxBrand.Size = new Size(32, 32);
            this.pictureBoxBrand.SizeMode = PictureBoxSizeMode.CenterImage;
            this.pictureBoxBrand.BackColor = Color.White;
            this.pictureBoxBrand.Image = Icons.Brand.Get(32);
            this.pictureBoxBrand.Name = "pictureBoxBrand";
            this.logoPlate.Controls.Add(this.pictureBoxBrand);

            this.labelBrand.AutoSize = true;
            this.labelBrand.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            this.labelBrand.Location = new Point(68, 9);
            this.labelBrand.Font = UiFont.Title;
            this.labelBrand.ForeColor = Theme.HeaderInk;
            this.labelBrand.BackColor = Theme.Header;
            this.labelBrand.Text = Strings.ProductName;
            this.labelBrand.Name = "labelBrand";

            this.labelTagline.AutoSize = true;
            this.labelTagline.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            this.labelTagline.Location = new Point(69, 36);
            this.labelTagline.Font = UiFont.Small;
            this.labelTagline.ForeColor = Theme.HeaderMuted;
            this.labelTagline.BackColor = Theme.Header;
            this.labelTagline.Text = "Windows Application Packer";
            this.labelTagline.Name = "labelTagline";

            this.headerDivider.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            this.headerDivider.Location = new Point(212, 18);
            this.headerDivider.Size = new Size(1, 32);
            this.headerDivider.BackColor = Theme.HeaderDivider;
            this.headerDivider.Name = "headerDivider";

            this.labelProjectCaption.AutoSize = true;
            this.labelProjectCaption.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            this.labelProjectCaption.Location = new Point(232, 12);
            this.labelProjectCaption.Font = UiFont.Small;
            this.labelProjectCaption.ForeColor = Theme.HeaderMuted;
            this.labelProjectCaption.BackColor = Theme.Header;
            this.labelProjectCaption.Text = "PROJECT";
            this.labelProjectCaption.Name = "labelProjectCaption";

            this.labelProjectName.AutoSize = false;
            this.labelProjectName.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            this.labelProjectName.Location = new Point(232, 31);
            this.labelProjectName.Size = new Size(180, 20);
            this.labelProjectName.Font = UiFont.Bold;
            this.labelProjectName.ForeColor = Theme.HeaderInk;
            this.labelProjectName.BackColor = Theme.Header;
            this.labelProjectName.AutoEllipsis = true;
            this.labelProjectName.Text = "<New Project>";
            this.labelProjectName.Name = "labelProjectName";

            // Compact header menu: project commands, snapshots, help.
            this.appMenu.AutoSize = false;
            this.appMenu.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            this.appMenu.Dock = DockStyle.None;
            this.appMenu.GripStyle = ToolStripGripStyle.Hidden;
            this.appMenu.Location = new Point(470, 18);
            this.appMenu.Size = new Size(240, 32);
            this.appMenu.BackColor = Theme.Header;
            this.appMenu.ForeColor = Theme.HeaderInk;
            this.appMenu.Font = UiFont.Tool;
            this.appMenu.Renderer = new HeaderMenuRenderer();
            this.appMenu.Padding = new Padding(0, 2, 0, 2);
            this.appMenu.Name = "appMenu";

            HeaderMenuItem(this.menuFile, "menuFile", "Project");
            this.menuFile.DropDownItems.AddRange(new ToolStripItem[]
            {
                this.menuFileNew, this.menuFileOpen, this.menuFileSave,
                this.menuFileSaveAs, this.menuFileSep1, this.menuFileExit
            });
            this.menuFileNew.Text = "New Project";
            this.menuFileNew.ShortcutKeys = Keys.Control | Keys.N;
            this.menuFileNew.Click += this.StartNewProject;
            this.menuFileOpen.Text = "Open Project...";
            this.menuFileOpen.ShortcutKeys = Keys.Control | Keys.O;
            this.menuFileOpen.Click += this.OpenProjectFile;
            this.menuFileSave.Text = "Save Project";
            this.menuFileSave.ShortcutKeys = Keys.Control | Keys.S;
            this.menuFileSave.Click += this.SaveProjectFile;
            this.menuFileSaveAs.Text = "Save Project As...";
            this.menuFileSaveAs.Click += this.SaveProjectFileAs;
            this.menuFileExit.Text = "Exit";
            this.menuFileExit.Click += this.menuFileExit_Click;

            HeaderMenuItem(this.menuSnapshots, "menuSnapshots", "Snapshots");
            this.menuSnapshots.DropDownItems.AddRange(new ToolStripItem[]
            {
                this.menuSnapshotCapture, this.menuSnapshotCompare
            });
            this.menuSnapshotCapture.Text = "Capture System Snapshot...";
            this.menuSnapshotCapture.Click += this.CaptureSnapshot;
            this.menuSnapshotCompare.Text = "Build Project From Snapshot Comparison...";
            this.menuSnapshotCompare.Click += this.menuSnapshotCompare_Click;

            HeaderMenuItem(this.menuHelp, "menuHelp", "Help");
            this.menuHelp.DropDownItems.AddRange(new ToolStripItem[]
            {
                this.menuHelpUserGuide, this.menuHelpSep1, this.menuHelpAbout
            });
            this.menuHelpUserGuide.Text = "User Guide";
            this.menuHelpUserGuide.ShortcutKeys = Keys.F1;
            this.menuHelpUserGuide.Click += this.menuHelpUserGuide_Click;
            this.menuHelpAbout.Text = "About " + Strings.ProductName + "...";
            this.menuHelpAbout.Click += this.menuHelpAbout_Click;

            this.appMenu.Items.AddRange(new ToolStripItem[]
            {
                this.menuFile, this.menuSnapshots, this.menuHelp
            });
            UiStyle.DarkDropDown(this.menuFile);
            UiStyle.DarkDropDown(this.menuSnapshots);
            UiStyle.DarkDropDown(this.menuHelp);

            // Measure both brand lines and centre the divider in the gap before PROJECT.
            int brandTitleWidth = TextRenderer.MeasureText(this.labelBrand.Text, UiFont.Title,
                new Size(int.MaxValue, 40), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
            int brandTagWidth = TextRenderer.MeasureText(this.labelTagline.Text, UiFont.Small,
                new Size(int.MaxValue, 30), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
            int brandRight = Math.Max(68 + brandTitleWidth, 69 + brandTagWidth) + 2;
            int dividerX = brandRight + 16;
            this.headerDivider.Location = new Point(dividerX, 10);
            this.headerDivider.Size = new Size(1, 48);
            int projectX = dividerX + 1 + 16;
            this.labelProjectCaption.Location = new Point(projectX, 12);
            this.labelProjectName.Location = new Point(projectX, 31);

            // Primary actions, right-aligned in the band.
            int x = DesignWidth - 20;
            HeaderButton(this.actionBuild, "actionBuild", "Build", Icons.IconId.Build, true, 96, ref x);
            x -= 8;
            HeaderButton(this.actionSaveProject, "actionSaveProject", "Save", Icons.IconId.SaveProject, false, 0, ref x);
            HeaderButton(this.actionOpenProject, "actionOpenProject", "Open", Icons.IconId.OpenProject, false, 0, ref x);
            HeaderButton(this.actionNewProject, "actionNewProject", "New", Icons.IconId.NewProject, false, 0, ref x);
            this.actionNewProject.Click += this.StartNewProject;
            this.actionOpenProject.Click += this.OpenProjectFile;
            this.actionSaveProject.Click += this.SaveProjectFile;
            this.actionBuild.Click += this.RunBuild;

            this.headerBand.Controls.Add(this.logoPlate);
            this.headerBand.Controls.Add(this.labelBrand);
            this.headerBand.Controls.Add(this.labelTagline);
            this.headerBand.Controls.Add(this.headerDivider);
            this.headerBand.Controls.Add(this.labelProjectCaption);
            this.headerBand.Controls.Add(this.labelProjectName);
            this.headerBand.Controls.Add(this.actionNewProject);
            this.headerBand.Controls.Add(this.actionOpenProject);
            this.headerBand.Controls.Add(this.actionSaveProject);
            this.headerBand.Controls.Add(this.actionBuild);
            // Added last so the strip sits behind the action buttons in z-order: an
            // opaque menu background can never paint over a button if they ever meet.
            this.headerBand.Controls.Add(this.appMenu);
        }

        private static void HeaderMenuItem(ToolStripMenuItem item, string name, string text)
        {
            item.Name = name;
            item.Text = text;
            item.ForeColor = Color.White;
            item.Font = UiFont.Tool;
            item.Padding = new Padding(10, 4, 10, 4);
            item.Margin = new Padding(0, 1, 2, 1);
        }

        private static void HeaderButton(Button button, string name, string text, Icons.IconId icon,
                                         bool primary, int minWidth, ref int rightEdge)
        {
            int textWidth = TextRenderer.MeasureText(text, primary ? UiFont.Bold : UiFont.Tool,
                new Size(int.MaxValue, 20), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
            int width = Math.Max(minWidth, 12 + 16 + 6 + textWidth + 14);

            button.Name = name;
            button.Text = text;
            button.Size = new Size(width, 34);
            button.Location = new Point(rightEdge - width, 17);
            // LayoutHeader owns the x coordinate of every header control. Top|Left keeps a
            // resize from moving it (Anchor=None would re-centre it by half the delta).
            button.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            button.TabStop = false;
            button.Cursor = Cursors.Hand;
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 0;
            button.UseVisualStyleBackColor = false;
            button.ForeColor = primary ? Theme.OnAccent : Theme.HeaderInk;
            button.Font = primary ? UiFont.Bold : UiFont.Tool;
            button.Image = Icons.IconPack.Tinted(icon, 16, primary ? Theme.OnAccent : Theme.HeaderInk);
            button.ImageAlign = ContentAlignment.MiddleLeft;
            button.TextAlign = ContentAlignment.MiddleCenter;
            button.TextImageRelation = TextImageRelation.ImageBeforeText;
            button.Padding = new Padding(4, 0, 4, 0);

            if (primary)
            {
                button.BackColor = Theme.Accent;
                button.FlatAppearance.MouseOverBackColor = Theme.AccentHover;
                button.FlatAppearance.MouseDownBackColor = Theme.AccentPressed;
            }
            else
            {
                button.BackColor = Theme.Header;
                button.FlatAppearance.MouseOverBackColor = Theme.HeaderHover;
                button.FlatAppearance.MouseDownBackColor = Theme.HeaderDark;
            }


            rightEdge -= width + 6;
        }

        // ---- tab rail ------------------------------------------------------------------

        private void BuildTabs()
        {
            this.tabRail = new BufferedPanel();
            this.tabsFlow = new BufferedFlow();
            this.navFileSystem = new NavTabButton();
            this.navRegistry = new NavTabButton();
            this.navOptions = new NavTabButton();
            this.navIcon = new NavTabButton();
            this.navVersionInfo = new NavTabButton();
            this.navSplash = new NavTabButton();
            this.navLog = new NavTabButton();

            this.tabRail.Dock = DockStyle.Top;
            this.tabRail.Height = TabRailHeight;
            this.tabRail.BackColor = Theme.Card;
            this.tabRail.Name = "tabRail";
            this.tabRail.Paint += (s, e) =>
            {
                e.Graphics.DrawLine(TabRulePen, 0, this.tabRail.Height - 1, this.tabRail.Width, this.tabRail.Height - 1);
            };

            this.tabsFlow.Dock = DockStyle.Fill;
            this.tabsFlow.BackColor = Theme.Card;
            this.tabsFlow.FlowDirection = FlowDirection.LeftToRight;
            this.tabsFlow.WrapContents = false;
            this.tabsFlow.Padding = new Padding(14, 3, 14, 0);
            this.tabsFlow.Name = "tabsFlow";

            NavTab(this.navFileSystem, "navFileSystem", "File system", Icons.IconId.Files);
            NavTab(this.navRegistry, "navRegistry", "Registry", Icons.IconId.Registry);
            NavTab(this.navOptions, "navOptions", "Build options", Icons.IconId.Options);
            NavTab(this.navIcon, "navIcon", "Program icon", Icons.IconId.Picture);
            NavTab(this.navVersionInfo, "navVersionInfo", "Version info", Icons.IconId.Version);
            NavTab(this.navSplash, "navSplash", "Splash screen", Icons.IconId.Splash);
            NavTab(this.navLog, "navLog", "Build log", Icons.IconId.Log);
            this.navFileSystem.Checked = true;

            this.tabsFlow.Controls.AddRange(new Control[]
            {
                this.navFileSystem, this.navRegistry, this.navOptions, this.navIcon,
                this.navVersionInfo, this.navSplash, this.navLog
            });

            this.tabRail.Controls.Add(this.tabsFlow);
        }

        private static void NavTab(NavTabButton button, string name, string text, Icons.IconId icon)
        {
            button.Name = name;
            button.Text = text;
            button.Icon = icon;
            button.Font = UiFont.Nav;
            button.Margin = new Padding(0, 2, 4, 0);
            button.AccessibleName = text;
            button.AccessibleRole = AccessibleRole.PageTab;
            button.SizeToText();
        }

        // ---- content area: target card + page host ---------------------------------------

        private void BuildContent()
        {
            this.contentArea = new BufferedPanel();
            this.layoutPaths = new BufferedTable();
            this.cardPaths = new CardPanel();
            this.pathLinkCommandLineHelp = new LinkLabel();
            this.optRunInVirtualEnv = new DarkCheckBox();
            this.pathEditCommandLine = new TextBox();
            this.optUseCommandLine = new DarkCheckBox();
            this.pathCaptionOutput = new Label();
            this.pathCaptionInput = new Label();
            this.pathBrowseOutput = new Button();
            this.pathEditOutput = new TextBox();
            this.pathBrowseInput = new Button();
            this.pathEditInput = new TextBox();
            this.pageHost = new BufferedPanel();

            this.cardPaths.Dock = DockStyle.Fill;
            this.cardPaths.Margin = new Padding(0, 0, 0, 12);
            this.cardPaths.Padding = new Padding(1);
            this.cardPaths.Name = "cardPaths";
            this.cardPaths.Size = new Size(1088, TargetCardHeight);
            this.cardPaths.TabIndex = 1;
            this.cardPaths.Controls.Add(this.pathCaptionInput);
            this.cardPaths.Controls.Add(this.pathEditInput);
            this.cardPaths.Controls.Add(this.pathBrowseInput);
            this.cardPaths.Controls.Add(this.pathCaptionOutput);
            this.cardPaths.Controls.Add(this.pathEditOutput);
            this.cardPaths.Controls.Add(this.pathBrowseOutput);
            this.cardPaths.Controls.Add(this.optUseCommandLine);
            this.cardPaths.Controls.Add(this.pathEditCommandLine);
            this.cardPaths.Controls.Add(this.pathLinkCommandLineHelp);
            this.cardPaths.Controls.Add(this.optRunInVirtualEnv);

            this.pathCaptionInput.AutoSize = true;
            this.pathCaptionInput.Location = new Point(18, 15);
            this.pathCaptionInput.Text = "Source executable";
            this.pathCaptionInput.ForeColor = Theme.Ink;
            this.pathCaptionInput.Name = "pathCaptionInput";

            this.pathEditInput.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            this.pathEditInput.Location = new Point(140, 11);
            this.pathEditInput.Size = new Size(832, 24);
            this.pathEditInput.TabIndex = 0;
            this.pathEditInput.Name = "pathEditInput";
            UiStyle.Field(this.pathEditInput);
            this.pathEditInput.TextChanged += this.pathEditInput_TextChanged;

            this.pathBrowseInput.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            this.pathBrowseInput.Location = new Point(982, 8);
            this.pathBrowseInput.Size = new Size(88, 28);
            this.pathBrowseInput.TabIndex = 1;
            this.pathBrowseInput.Name = "pathBrowseInput";
            this.pathBrowseInput.Text = "Choose...";
            UiStyle.SecondaryButton(this.pathBrowseInput);
            SizeBrowseButton(this.pathBrowseInput, this.pathEditInput, 10, 1070);
            this.pathBrowseInput.Click += this.pathBrowseInput_Click;

            this.pathCaptionOutput.AutoSize = true;
            this.pathCaptionOutput.Location = new Point(18, 49);
            this.pathCaptionOutput.Text = "Output file";
            this.pathCaptionOutput.ForeColor = Theme.Ink;
            this.pathCaptionOutput.Name = "pathCaptionOutput";

            this.pathEditOutput.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            this.pathEditOutput.Location = new Point(140, 45);
            this.pathEditOutput.Size = new Size(832, 24);
            this.pathEditOutput.TabIndex = 2;
            this.pathEditOutput.Name = "pathEditOutput";
            UiStyle.Field(this.pathEditOutput);
            this.pathEditOutput.TextChanged += this.pathEditOutput_TextChanged;

            this.pathBrowseOutput.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            this.pathBrowseOutput.Location = new Point(982, 42);
            this.pathBrowseOutput.Size = new Size(88, 28);
            this.pathBrowseOutput.TabIndex = 3;
            this.pathBrowseOutput.Name = "pathBrowseOutput";
            this.pathBrowseOutput.Text = "Save as...";
            UiStyle.SecondaryButton(this.pathBrowseOutput);
            SizeBrowseButton(this.pathBrowseOutput, this.pathEditOutput, 10, 1070);
            this.pathBrowseOutput.Click += this.pathBrowseOutput_Click;

            this.optUseCommandLine.AutoSize = true;
            this.optUseCommandLine.Location = new Point(18, 82);
            this.optUseCommandLine.Text = "Use a custom command line";
            this.optUseCommandLine.ForeColor = Theme.Ink;
            this.optUseCommandLine.UseVisualStyleBackColor = true;
            this.optUseCommandLine.Name = "optUseCommandLine";
            this.optUseCommandLine.TabIndex = 6;
            this.optUseCommandLine.CheckedChanged += this.optUseCommandLine_CheckedChanged;

            this.pathEditCommandLine.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            this.pathEditCommandLine.Location = new Point(140, 108);
            this.pathEditCommandLine.Size = new Size(930, 24);
            this.pathEditCommandLine.TabIndex = 7;
            this.pathEditCommandLine.Name = "pathEditCommandLine";
            UiStyle.Field(this.pathEditCommandLine);
            this.pathEditCommandLine.TextChanged += this.pathEditCommandLine_TextChanged;

            this.pathLinkCommandLineHelp.AutoSize = true;
            this.pathLinkCommandLineHelp.Location = new Point(140, 138);
            this.pathLinkCommandLineHelp.Text = "How command-line variables work";
            this.pathLinkCommandLineHelp.LinkColor = Theme.Accent;
            this.pathLinkCommandLineHelp.ActiveLinkColor = Theme.AccentPressed;
            this.pathLinkCommandLineHelp.LinkBehavior = LinkBehavior.HoverUnderline;
            this.pathLinkCommandLineHelp.TabStop = true;
            this.pathLinkCommandLineHelp.Name = "pathLinkCommandLineHelp";
            this.pathLinkCommandLineHelp.TabIndex = 9;
            this.pathLinkCommandLineHelp.LinkClicked += this.pathLinkCommandLineHelp_LinkClicked;

            this.optRunInVirtualEnv.AutoSize = true;
            this.optRunInVirtualEnv.Location = new Point(18, 162);
            this.optRunInVirtualEnv.Text = "Run in a virtual environment (use if the packed app fails to start)";
            this.optRunInVirtualEnv.ForeColor = Theme.Ink;
            this.optRunInVirtualEnv.UseVisualStyleBackColor = true;
            this.optRunInVirtualEnv.Name = "optRunInVirtualEnv";
            this.optRunInVirtualEnv.TabIndex = 8;
            this.optRunInVirtualEnv.CheckedChanged += this.optRunInVirtualEnv_CheckedChanged;

            this.pageHost.Dock = DockStyle.Fill;
            this.pageHost.Margin = new Padding(0);
            this.pageHost.BackColor = Theme.Window;
            this.pageHost.AutoScroll = true;
            this.pageHost.Name = "pageHost";
            this.pageHost.Size = new Size(PageDesignWidth, 374);
            this.pageHost.TabIndex = 0;

            this.layoutPaths.ColumnCount = 1;
            this.layoutPaths.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            this.layoutPaths.RowCount = 2;
            this.layoutPaths.RowStyles.Add(new RowStyle(SizeType.Absolute, TargetCardRowHeight));
            this.layoutPaths.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            this.layoutPaths.Controls.Add(this.cardPaths, 0, 0);
            this.layoutPaths.Controls.Add(this.pageHost, 0, 1);
            this.layoutPaths.Dock = DockStyle.Fill;
            this.layoutPaths.BackColor = Theme.Window;
            this.layoutPaths.Margin = new Padding(0);
            this.layoutPaths.Name = "layoutPaths";
            this.layoutPaths.Size = new Size(DesignWidth - 32, DesignHeight - HeaderHeight - TabRailHeight - 20);
            this.layoutPaths.TabIndex = 0;

            this.contentArea.Dock = DockStyle.Fill;
            this.contentArea.Size = new Size(DesignWidth, DesignHeight - HeaderHeight - TabRailHeight);
            this.contentArea.BackColor = Theme.Window;
            this.contentArea.Padding = new Padding(16, 12, 16, 14);
            this.contentArea.Name = "contentArea";
            this.contentArea.Controls.Add(this.layoutPaths);
        }

        // ---- shared page helpers ---------------------------------------------------------

        private static void PageCard(CardPanel page, string name, int tabIndex)
        {
            // Pages are positioned explicitly by LayoutPages so the host can scroll when
            // the window is shorter than a page's content. The design-time size is the
            // anchor baseline for the page's right-anchored children.
            page.Size = new Size(PageDesignWidth, 374);
            page.Name = name;
            page.BackColor = Theme.Card;
            page.Dock = DockStyle.None;
            page.Padding = new Padding(0);
            page.Radius = 12;
            page.TabIndex = tabIndex;
            page.Visible = false;
        }

        private static void PageHeading(Label title, Label hint, string titleText, string hintText)
        {
            title.AutoSize = true;
            title.Location = new Point(24, 18);
            title.Font = UiFont.Section;
            title.ForeColor = Theme.Ink;
            title.Text = titleText;
            hint.AutoSize = true;
            hint.Location = new Point(24, 44);
            hint.Font = UiFont.Base;
            hint.ForeColor = Theme.Muted;
            hint.Text = hintText;
        }

        private static void PageLabel(Label label, string name, string text, Point location, int tabIndex)
        {
            label.AutoSize = true;
            label.Location = location;
            label.Font = UiFont.Base;
            label.ForeColor = Theme.Ink;
            label.Text = text;
            label.Name = name;
            label.TabIndex = tabIndex;
        }

        // ---- file system page ------------------------------------------------------------

        private void BuildFilePage()
        {
            this.pageFileSystem = new CardPanel();
            this.fsLayout = new BufferedTable();
            this.fsSplitTree = new SplitContainer();
            this.fsTree = new VirtualFileTreeView();
            this.fsSplitList = new SplitContainer();
            this.fsList = new VirtualFileListView();
            this.fsGrid = new LivePropertyGrid();
            this.fsToolbar = new ToolStrip();
            this.fsAddFiles = new ToolStripButton();
            this.fsAddFolder = new ToolStripButton();
            this.fsImportFolder = new ToolStripButton();
            this.fsSep1 = new ToolStripSeparator();
            this.fsDeleteEntry = new ToolStripButton();
            this.fsSep2 = new ToolStripSeparator();
            this.fsHelp = new ToolStripButton();
            this.panelFileListTools = new BufferedPanel();
            this.buttonListCategorized = new Button();
            this.buttonListAlphabetical = new Button();
            this.buttonListPropertyPages = new Button();
            this.toolTipListTools = new ToolTip(this.components);

            PageCard(this.pageFileSystem, "pageFileSystem", 0);
            this.pageFileSystem.Padding = new Padding(8, 4, 8, 8);
            this.pageFileSystem.Visible = true;

            this.fsToolbar.GripStyle = ToolStripGripStyle.Hidden;
            this.fsToolbar.AutoSize = false;
            this.fsToolbar.Height = 40;
            this.fsToolbar.Dock = DockStyle.Fill;
            this.fsToolbar.BackColor = Theme.Card;
            this.fsToolbar.ForeColor = Theme.Ink;
            this.fsToolbar.Font = UiFont.Tool;
            this.fsToolbar.Padding = new Padding(2, 3, 0, 3);
            this.fsToolbar.Renderer = new ShellToolStripRenderer();
            this.fsToolbar.Name = "fsToolbar";
            this.fsToolbar.TabIndex = 0;
            this.fsToolbar.Items.AddRange(new ToolStripItem[]
            {
                this.fsAddFiles, this.fsAddFolder, this.fsImportFolder, this.fsSep1,
                this.fsDeleteEntry, this.fsSep2, this.fsHelp
            });

            PageButton(this.fsAddFiles, "fsAddFiles", "Add files...", Icons.IconId.AddFiles);
            this.fsAddFiles.Click += this.PickAndAddFiles;
            PageButton(this.fsAddFolder, "fsAddFolder", "Add folder", Icons.IconId.AddDirectory);
            this.fsAddFolder.Click += this.PickAndAddFolder;
            PageButton(this.fsImportFolder, "fsImportFolder", "Import folder...", Icons.IconId.ImportDirectory);
            this.fsImportFolder.Click += this.PickAndImportFolder;
            ToolStripSeparator(this.fsSep1, "fsSep1");
            PageButton(this.fsDeleteEntry, "fsDeleteEntry", "Remove", Icons.IconId.Delete);
            this.fsDeleteEntry.Click += this.DeleteSelectedEntries;
            ToolStripSeparator(this.fsSep2, "fsSep2");
            PageButton(this.fsHelp, "fsHelp", "Help", Icons.IconId.Help);
            this.fsHelp.Click += this.fsHelp_Click;

            this.fsSplitTree.Dock = DockStyle.Fill;
            this.fsSplitTree.BackColor = Theme.Border;
            this.fsSplitTree.SplitterWidth = 2;
            this.fsSplitTree.Name = "fsSplitTree";
            this.fsSplitTree.Panel1.BackColor = Theme.Surface;
            this.fsSplitTree.Panel1.Padding = new Padding(8, 2, 6, 6);
            this.fsSplitTree.Panel2.BackColor = Theme.Surface;
            this.fsSplitTree.Panel2.Padding = new Padding(6, 2, 10, 6);
            this.fsSplitTree.Panel1.Controls.Add(this.fsTree);
            this.fsSplitTree.Panel2.Controls.Add(this.fsSplitList);
            this.fsSplitTree.Size = new Size(1072, 404);
            this.fsSplitTree.SplitterDistance = 248;
            this.fsSplitTree.TabIndex = 1;

            this.fsTree.Dock = DockStyle.Fill;
            this.fsTree.Name = "fsTree";
            this.fsTree.TabIndex = 0;
            this.fsTree.DirectorySelected += this.fsTree_FolderSelected;

            this.fsSplitList.Dock = DockStyle.Fill;
            this.fsSplitList.BackColor = Theme.Border;
            this.fsSplitList.SplitterWidth = 2;
            this.fsSplitList.Name = "fsSplitList";
            this.fsSplitList.Panel1.BackColor = Theme.Surface;
            this.fsSplitList.Panel1.Padding = new Padding(0, 0, 0, 4);
            this.fsSplitList.Panel2.BackColor = Theme.Surface;
            this.fsSplitList.Panel2.Padding = new Padding(10, 0, 0, 0);
            this.fsSplitList.Panel1.Controls.Add(this.fsList);
            this.fsSplitList.Panel1.Controls.Add(this.panelFileListTools);
            this.fsSplitList.Panel2.Controls.Add(this.fsGrid);
            this.fsSplitList.Size = new Size(850, 404);
            this.fsSplitList.SplitterDistance = 331;
            this.fsSplitList.TabIndex = 0;

            this.fsList.Dock = DockStyle.Fill;
            this.fsList.Name = "fsList";
            this.fsList.TabIndex = 0;
            this.fsList.SelectedFilesChanged += this.fsList_SelectionChanged;

            this.panelFileListTools.BackColor = Theme.Surface;
            this.panelFileListTools.Dock = DockStyle.Top;
            this.panelFileListTools.Name = "panelFileListTools";
            this.panelFileListTools.Size = new Size(331, ListToolStripHeight);
            this.panelFileListTools.TabIndex = 1;

            ListToolButton(this.buttonListCategorized, "buttonListCategorized", Strings.ListViewCategorized, Icons.IconId.Files, 2, 2);
            this.buttonListCategorized.Click += this.OnCategorizedList;
            ListToolButton(this.buttonListAlphabetical, "buttonListAlphabetical", Strings.ListViewAlphabetical, Icons.IconId.Log, 1, 3);
            this.buttonListAlphabetical.Click += this.OnAlphabeticalList;
            ListToolButton(this.buttonListPropertyPages, "buttonListPropertyPages", Strings.ListViewPropertyPages, Icons.IconId.Version, 0, 4);
            this.buttonListPropertyPages.Click += this.OnListPropertyPages;

            var fileListCaption = new Label();
            fileListCaption.AutoSize = true;
            fileListCaption.Location = new Point(2, 9);
            fileListCaption.Font = UiFont.Small;
            fileListCaption.ForeColor = Theme.Muted;
            fileListCaption.BackColor = Theme.Surface;
            fileListCaption.Text = "LIST VIEW";
            this.panelFileListTools.Controls.Add(fileListCaption);
            this.panelFileListTools.Controls.Add(this.buttonListPropertyPages);
            this.panelFileListTools.Controls.Add(this.buttonListAlphabetical);
            this.panelFileListTools.Controls.Add(this.buttonListCategorized);

            this.fsGrid.Dock = DockStyle.Fill;
            this.fsGrid.Font = UiFont.Base;
            this.fsGrid.Name = "fsGrid";
            this.fsGrid.TabIndex = 0;

            this.fsLayout.ColumnCount = 1;
            this.fsLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            this.fsLayout.Controls.Add(this.fsToolbar, 0, 0);
            this.fsLayout.Controls.Add(this.fsSplitTree, 0, 1);
            this.fsLayout.Dock = DockStyle.Fill;
            this.fsLayout.RowCount = 2;
            this.fsLayout.RowStyles.Add(new RowStyle());
            this.fsLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            this.fsLayout.Name = "fsLayout";
            this.fsLayout.TabIndex = 0;

            this.pageFileSystem.Controls.Add(this.fsLayout);
        }

        // ---- registry page ---------------------------------------------------------------

        private void BuildRegistryPage()
        {
            this.pageRegistry = new CardPanel();
            this.regLayout = new BufferedTable();
            this.regSplitKeys = new SplitContainer();
            this.splitHostLayout = new BufferedTable();
            this.regKeyTree = new VirtualRegistryKeyTree();
            this.regViewCombo = new DarkComboBox();
            this.regSplitValues = new SplitContainer();
            this.panelRegValueListTools = new BufferedPanel();
            this.buttonRegListCategorized = new Button();
            this.buttonRegListAlphabetical = new Button();
            this.buttonRegListPropertyPages = new Button();
            this.regValueList = new VirtualRegistryValueList();
            this.regGrid = new LivePropertyGrid();
            this.regToolbar = new ToolStrip();
            this.regSep1 = new ToolStripSeparator();
            this.regImportKey = new ToolStripButton();
            this.regSep2 = new ToolStripSeparator();
            this.regImportRegFile = new ToolStripButton();
            this.regSep3 = new ToolStripSeparator();
            this.regDeleteKey = new ToolStripButton();
            this.regSep4 = new ToolStripSeparator();
            this.regHelp = new ToolStripButton();
            this.checkBoxRegistryEnable = new DarkCheckBox();
            this.registryEnableHost = new ToolStripControlHost(this.checkBoxRegistryEnable);

            PageCard(this.pageRegistry, "pageRegistry", 1);
            this.pageRegistry.Padding = new Padding(8, 4, 8, 8);

            this.regToolbar.GripStyle = ToolStripGripStyle.Hidden;
            this.regToolbar.AutoSize = false;
            this.regToolbar.Height = 40;
            this.regToolbar.Dock = DockStyle.Fill;
            this.regToolbar.BackColor = Theme.Card;
            this.regToolbar.ForeColor = Theme.Ink;
            this.regToolbar.Font = UiFont.Tool;
            this.regToolbar.Padding = new Padding(2, 3, 0, 3);
            this.regToolbar.Renderer = new ShellToolStripRenderer();
            this.regToolbar.Name = "regToolbar";
            this.regToolbar.TabIndex = 0;
            this.regToolbar.Items.AddRange(new ToolStripItem[]
            {
                this.registryEnableHost, this.regSep1, this.regImportKey, this.regSep2,
                this.regImportRegFile, this.regSep3, this.regDeleteKey, this.regSep4,
                this.regHelp
            });

            this.checkBoxRegistryEnable.AutoSize = false;
            this.checkBoxRegistryEnable.BackColor = Theme.Card;
            this.checkBoxRegistryEnable.Checked = true;
            this.checkBoxRegistryEnable.CheckState = CheckState.Checked;
            this.checkBoxRegistryEnable.ForeColor = Theme.Ink;
            this.checkBoxRegistryEnable.Font = UiFont.Tool;
            this.checkBoxRegistryEnable.Name = "checkBoxRegistryEnable";
            this.checkBoxRegistryEnable.Size = new Size(84, 22);
            this.checkBoxRegistryEnable.TabIndex = 0;
            this.checkBoxRegistryEnable.Text = Strings.RegistryEnable;
            this.checkBoxRegistryEnable.UseVisualStyleBackColor = true;
            this.checkBoxRegistryEnable.CheckedChanged += this.checkBoxRegistryEnable_CheckedChanged;

            this.registryEnableHost.AutoSize = false;
            this.registryEnableHost.Margin = new Padding(5, 0, 4, 0);
            this.registryEnableHost.Name = "registryEnableHost";
            this.registryEnableHost.Size = new Size(92, RegistryEnableHeight);

            ToolStripSeparator(this.regSep1, "regSep1");
            PageButton(this.regImportKey, "regImportKey", "Import key...", Icons.IconId.Key);
            this.regImportKey.Click += this.regImportKey_Click;
            ToolStripSeparator(this.regSep2, "regSep2");
            PageButton(this.regImportRegFile, "regImportRegFile", "Import .reg file...", Icons.IconId.RegValue);
            this.regImportRegFile.Click += this.regImportRegFile_Click;
            ToolStripSeparator(this.regSep3, "regSep3");
            PageButton(this.regDeleteKey, "regDeleteKey", "Remove", Icons.IconId.Delete);
            this.regDeleteKey.Click += this.OnDeleteKey;
            ToolStripSeparator(this.regSep4, "regSep4");
            PageButton(this.regHelp, "regHelp", "Help", Icons.IconId.Help);
            this.regHelp.Click += this.regHelp_Click;

            this.splitHostLayout.ColumnCount = 1;
            this.splitHostLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            this.splitHostLayout.Controls.Add(this.regViewCombo, 0, 0);
            this.splitHostLayout.Controls.Add(this.regKeyTree, 0, 1);
            this.splitHostLayout.Dock = DockStyle.Fill;
            this.splitHostLayout.Margin = new Padding(0);
            this.splitHostLayout.RowCount = 2;
            this.splitHostLayout.RowStyles.Add(new RowStyle());
            this.splitHostLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            this.splitHostLayout.Name = "splitHostLayout";
            this.splitHostLayout.TabIndex = 2;

            this.regViewCombo.Dock = DockStyle.Fill;
            this.regViewCombo.DropDownStyle = ComboBoxStyle.DropDownList;
            this.regViewCombo.FlatStyle = FlatStyle.Flat;
            this.regViewCombo.Font = UiFont.Base;
            this.regViewCombo.Margin = new Padding(0, 0, 0, 4);
            this.regViewCombo.Name = "regViewCombo";
            this.regViewCombo.TabIndex = 0;
            this.regViewCombo.SelectedIndexChanged += this.regViewCombo_SelectedIndexChanged;

            this.regKeyTree.Dock = DockStyle.Fill;
            this.regKeyTree.Margin = new Padding(0);
            this.regKeyTree.Name = "regKeyTree";
            this.regKeyTree.TabIndex = 1;
            this.regKeyTree.KeySelected += this.regKeyTree_KeySelected;

            this.regSplitKeys.Dock = DockStyle.Fill;
            this.regSplitKeys.BackColor = Theme.Border;
            this.regSplitKeys.SplitterWidth = 2;
            this.regSplitKeys.Name = "regSplitKeys";
            this.regSplitKeys.Panel1.BackColor = Theme.Surface;
            this.regSplitKeys.Panel1.Padding = new Padding(8, 2, 6, 6);
            this.regSplitKeys.Panel2.BackColor = Theme.Surface;
            this.regSplitKeys.Panel2.Padding = new Padding(6, 2, 10, 6);
            this.regSplitKeys.Panel1.Controls.Add(this.splitHostLayout);
            this.regSplitKeys.Panel2.Controls.Add(this.regSplitValues);
            this.regSplitKeys.Size = new Size(1072, 404);
            this.regSplitKeys.SplitterDistance = 248;
            this.regSplitKeys.TabIndex = 1;

            this.panelRegValueListTools.BackColor = Theme.Surface;
            this.panelRegValueListTools.Dock = DockStyle.Top;
            this.panelRegValueListTools.Name = "panelRegValueListTools";
            this.panelRegValueListTools.Size = new Size(331, ListToolStripHeight);
            this.panelRegValueListTools.TabIndex = 1;

            ListToolButton(this.buttonRegListCategorized, "buttonRegListCategorized", Strings.ListViewCategorized, Icons.IconId.Files, 2, 2);
            this.buttonRegListCategorized.Click += this.OnRegCategorizedList;
            ListToolButton(this.buttonRegListAlphabetical, "buttonRegListAlphabetical", Strings.ListViewAlphabetical, Icons.IconId.Log, 1, 3);
            this.buttonRegListAlphabetical.Click += this.OnRegAlphabeticalList;
            ListToolButton(this.buttonRegListPropertyPages, "buttonRegListPropertyPages", Strings.ListViewPropertyPages, Icons.IconId.Version, 0, 4);
            this.buttonRegListPropertyPages.Click += this.OnRegListPropertyPages;

            var regListCaption = new Label();
            regListCaption.AutoSize = true;
            regListCaption.Location = new Point(2, 9);
            regListCaption.Font = UiFont.Small;
            regListCaption.ForeColor = Theme.Muted;
            regListCaption.BackColor = Theme.Surface;
            regListCaption.Text = "LIST VIEW";
            this.panelRegValueListTools.Controls.Add(regListCaption);
            this.panelRegValueListTools.Controls.Add(this.buttonRegListPropertyPages);
            this.panelRegValueListTools.Controls.Add(this.buttonRegListAlphabetical);
            this.panelRegValueListTools.Controls.Add(this.buttonRegListCategorized);

            this.regValueList.Dock = DockStyle.Fill;
            this.regValueList.Name = "regValueList";
            this.regValueList.TabIndex = 0;
            this.regValueList.SelectedValuesChanged += this.regValueList_SelectionChanged;

            this.regGrid.Dock = DockStyle.Fill;
            this.regGrid.Font = UiFont.Base;
            this.regGrid.Name = "regGrid";
            this.regGrid.TabIndex = 0;

            this.regSplitValues.Dock = DockStyle.Fill;
            this.regSplitValues.BackColor = Theme.Border;
            this.regSplitValues.SplitterWidth = 2;
            this.regSplitValues.Name = "regSplitValues";
            this.regSplitValues.Panel1.BackColor = Theme.Surface;
            this.regSplitValues.Panel1.Padding = new Padding(0, 0, 0, 4);
            this.regSplitValues.Panel2.BackColor = Theme.Surface;
            this.regSplitValues.Panel2.Padding = new Padding(10, 0, 0, 0);
            this.regSplitValues.Panel1.Controls.Add(this.regValueList);
            this.regSplitValues.Panel1.Controls.Add(this.panelRegValueListTools);
            this.regSplitValues.Panel2.Controls.Add(this.regGrid);
            this.regSplitValues.Size = new Size(850, 404);
            this.regSplitValues.SplitterDistance = 331;
            this.regSplitValues.TabIndex = 0;

            this.regLayout.ColumnCount = 1;
            this.regLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            this.regLayout.Controls.Add(this.regToolbar, 0, 0);
            this.regLayout.Controls.Add(this.regSplitKeys, 0, 1);
            this.regLayout.Dock = DockStyle.Fill;
            this.regLayout.RowCount = 2;
            this.regLayout.RowStyles.Add(new RowStyle());
            this.regLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            this.regLayout.Name = "regLayout";
            this.regLayout.TabIndex = 0;

            this.pageRegistry.Controls.Add(this.regLayout);
        }

        // ---- build options page ----------------------------------------------------------

        private void BuildOptionsPage()
        {
            this.pageOptions = new CardPanel();
            this.labelOptionsTitle = new Label();
            this.labelOptionsHint = new Label();
            this.optCacheUncompressed = new DarkCheckBox();
            this.textBoxCacheDirectory = new TextBox();
            this.buttonBrowseCacheDirectory = new Button();
            this.optCompressPayload = new DarkCheckBox();
            this.optWriteThroughVirtual = new DarkCheckBox();
            this.optHideEntriesInFileDialog = new DarkCheckBox();
            this.optDebugLog = new DarkCheckBox();
            this.optShareEnvWithChildren = new DarkCheckBox();
            this.checkBoxAllowPackedInput = new DarkCheckBox();

            PageCard(this.pageOptions, "pageOptions", 2);
            PageHeading(this.labelOptionsTitle, this.labelOptionsHint, "Runtime and container",
                "Control what the packed application sees and how the container is written.");

            OptionBox(this.optShareEnvWithChildren, "optShareEnvWithChildren",
                "Share the virtual environment with child processes", new Point(24, 86), 0);
            OptionBox(this.optDebugLog, "optDebugLog",
                "Write a debug log while the packed app runs", new Point(24, 114), 1);
            OptionBox(this.optHideEntriesInFileDialog, "optHideEntriesInFileDialog",
                "Hide virtual files and registry keys from file and registry dialogs", new Point(24, 142), 2);
            OptionBox(this.optWriteThroughVirtual, "optWriteThroughVirtual",
                "Treat all file system and registry writes as virtual", new Point(24, 170), 3);
            OptionBox(this.optCompressPayload, "optCompressPayload",
                "Compress files stored in the package", new Point(24, 198), 4);
            OptionBox(this.optCacheUncompressed, "optCacheUncompressed",
                "Cache decompressed files on disk", new Point(48, 226), 5);
            OptionBox(this.checkBoxAllowPackedInput, "checkBoxAllowPackedInput",
                "Allow a packed or protected executable as input (may fail at run time)", new Point(24, 288), 8);

            this.textBoxCacheDirectory.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            this.textBoxCacheDirectory.Location = new Point(48, 254);
            this.textBoxCacheDirectory.Size = new Size(924, 24);
            this.textBoxCacheDirectory.Name = "textBoxCacheDirectory";
            this.textBoxCacheDirectory.TabIndex = 6;
            UiStyle.Field(this.textBoxCacheDirectory);
            this.textBoxCacheDirectory.TextChanged += this.OnCacheDirectoryTextChanged;

            this.buttonBrowseCacheDirectory.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            this.buttonBrowseCacheDirectory.Location = new Point(982, 251);
            this.buttonBrowseCacheDirectory.Size = new Size(88, 28);
            this.buttonBrowseCacheDirectory.Name = "buttonBrowseCacheDirectory";
            this.buttonBrowseCacheDirectory.TabIndex = 7;
            this.buttonBrowseCacheDirectory.Text = "Browse...";
            UiStyle.SecondaryButton(this.buttonBrowseCacheDirectory);
            SizeBrowseButton(this.buttonBrowseCacheDirectory, this.textBoxCacheDirectory, 10, 1070);
            this.buttonBrowseCacheDirectory.Click += this.buttonBrowseCacheDirectory_Click;

            this.pageOptions.Controls.Add(this.labelOptionsTitle);
            this.pageOptions.Controls.Add(this.labelOptionsHint);
            this.pageOptions.Controls.Add(this.optShareEnvWithChildren);
            this.pageOptions.Controls.Add(this.optDebugLog);
            this.pageOptions.Controls.Add(this.optHideEntriesInFileDialog);
            this.pageOptions.Controls.Add(this.optWriteThroughVirtual);
            this.pageOptions.Controls.Add(this.optCompressPayload);
            this.pageOptions.Controls.Add(this.optCacheUncompressed);
            this.pageOptions.Controls.Add(this.textBoxCacheDirectory);
            this.pageOptions.Controls.Add(this.buttonBrowseCacheDirectory);
            this.pageOptions.Controls.Add(this.checkBoxAllowPackedInput);
        }

        // ---- program icon page -----------------------------------------------------------

        private void BuildIconPage()
        {
            this.pageIcon = new CardPanel();
            this.labelIconTitle = new Label();
            this.labelIconHint = new Label();
            this.labelIconPreview = new Label();
            this.panelIconPreview = new Panel();
            this.iconUseCustom = new DarkRadioButton();
            this.iconUseSource = new DarkRadioButton();
            this.iconPreview = new PictureBox();
            this.iconBrowse = new Button();
            this.iconPathEdit = new TextBox();

            PageCard(this.pageIcon, "pageIcon", 3);
            PageHeading(this.labelIconTitle, this.labelIconHint, "Program icon",
                "Choose the icon Explorer, the taskbar and Alt-Tab show for the packed executable.");

            this.iconUseSource.AutoSize = true;
            this.iconUseSource.Location = new Point(24, 86);
            this.iconUseSource.Text = "Keep the source program's icon";
            this.iconUseSource.ForeColor = Theme.Ink;
            this.iconUseSource.UseVisualStyleBackColor = true;
            this.iconUseSource.Name = "iconUseSource";
            this.iconUseSource.TabIndex = 0;
            this.iconUseSource.CheckedChanged += this.IconSourceChanged;

            this.iconUseCustom.AutoSize = true;
            this.iconUseCustom.Location = new Point(24, 114);
            this.iconUseCustom.Text = "Use a custom icon file";
            this.iconUseCustom.ForeColor = Theme.Ink;
            this.iconUseCustom.UseVisualStyleBackColor = true;
            this.iconUseCustom.Name = "iconUseCustom";
            this.iconUseCustom.TabIndex = 1;
            this.iconUseCustom.CheckedChanged += this.IconSourceChanged;

            this.iconPathEdit.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            this.iconPathEdit.Location = new Point(24, 148);
            this.iconPathEdit.Size = new Size(946, 24);
            this.iconPathEdit.ReadOnly = true;
            this.iconPathEdit.Name = "iconPathEdit";
            this.iconPathEdit.TabIndex = 2;
            UiStyle.Field(this.iconPathEdit);
            this.iconPathEdit.BackColor = Theme.SurfaceAlt;

            this.iconBrowse.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            this.iconBrowse.Location = new Point(982, 145);
            this.iconBrowse.Size = new Size(88, 28);
            this.iconBrowse.Name = "iconBrowse";
            this.iconBrowse.TabIndex = 3;
            this.iconBrowse.Text = "Choose...";
            UiStyle.SecondaryButton(this.iconBrowse);
            SizeBrowseButton(this.iconBrowse, this.iconPathEdit, 12, 1070);
            this.iconBrowse.Click += this.iconBrowse_Click;

            this.labelIconPreview.AutoSize = true;
            this.labelIconPreview.Location = new Point(24, 190);
            this.labelIconPreview.Font = UiFont.Small;
            this.labelIconPreview.ForeColor = Theme.Muted;
            this.labelIconPreview.Text = "PREVIEW  -  double-click to choose an icon file";
            this.labelIconPreview.Name = "labelIconPreview";

            this.panelIconPreview.Location = new Point(24, 212);
            this.panelIconPreview.Size = new Size(140, 96);
            this.panelIconPreview.BackColor = Theme.SurfaceAlt;
            this.panelIconPreview.Name = "panelIconPreview";
            UiShape.ClipRounded(this.panelIconPreview, 10);

            this.iconPreview.Location = new Point(22, 22);
            this.iconPreview.Size = new Size(100, 50);
            this.iconPreview.SizeMode = PictureBoxSizeMode.AutoSize;
            this.iconPreview.BackColor = Theme.SurfaceAlt;
            this.iconPreview.Name = "iconPreview";
            this.iconPreview.TabIndex = 4;
            this.iconPreview.TabStop = false;
            this.iconPreview.DoubleClick += this.iconPreview_DoubleClick;
            this.panelIconPreview.Controls.Add(this.iconPreview);

            this.pageIcon.Controls.Add(this.labelIconTitle);
            this.pageIcon.Controls.Add(this.labelIconHint);
            this.pageIcon.Controls.Add(this.iconUseSource);
            this.pageIcon.Controls.Add(this.iconUseCustom);
            this.pageIcon.Controls.Add(this.iconPathEdit);
            this.pageIcon.Controls.Add(this.iconBrowse);
            this.pageIcon.Controls.Add(this.labelIconPreview);
            this.pageIcon.Controls.Add(this.panelIconPreview);
        }

        // ---- splash page -----------------------------------------------------------------

        private void BuildSplashPage()
        {
            this.pageSplashScreen = new CardPanel();
            this.labelSplashTitle = new Label();
            this.labelSplashHint = new Label();
            this.labelSplashPreview = new Label();
            this.panelSplashPreview = new Panel();
            this.splashCloseOnFirstWindow = new DarkCheckBox();
            this.splashCaptionSeconds = new Label();
            this.splashSecondsEdit = new TextBox();
            this.splashHoldCheck = new DarkCheckBox();
            this.splashEnable = new DarkCheckBox();
            this.splashPreview = new PictureBox();
            this.splashBrowse = new Button();
            this.splashImageEdit = new TextBox();

            PageCard(this.pageSplashScreen, "pageSplashScreen", 5);
            PageHeading(this.labelSplashTitle, this.labelSplashHint, "Splash screen",
                "Show a PNG image while the packed application starts.");

            this.splashEnable.AutoSize = true;
            this.splashEnable.Location = new Point(24, 86);
            this.splashEnable.Text = "Show a splash screen at startup";
            this.splashEnable.ForeColor = Theme.Ink;
            this.splashEnable.UseVisualStyleBackColor = true;
            this.splashEnable.Name = "splashEnable";
            this.splashEnable.TabIndex = 0;
            this.splashEnable.CheckedChanged += this.splashEnable_CheckedChanged;

            this.splashImageEdit.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            this.splashImageEdit.Location = new Point(24, 118);
            this.splashImageEdit.Size = new Size(946, 24);
            this.splashImageEdit.ReadOnly = true;
            this.splashImageEdit.Name = "splashImageEdit";
            this.splashImageEdit.TabIndex = 1;
            UiStyle.Field(this.splashImageEdit);
            this.splashImageEdit.BackColor = Theme.SurfaceAlt;

            this.splashBrowse.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            this.splashBrowse.Location = new Point(982, 115);
            this.splashBrowse.Size = new Size(88, 28);
            this.splashBrowse.Name = "splashBrowse";
            this.splashBrowse.TabIndex = 2;
            this.splashBrowse.Text = "Choose...";
            UiStyle.SecondaryButton(this.splashBrowse);
            SizeBrowseButton(this.splashBrowse, this.splashImageEdit, 12, 1070);
            this.splashBrowse.Click += this.splashBrowse_Click;

            this.splashHoldCheck.AutoSize = true;
            this.splashHoldCheck.Location = new Point(24, 154);
            this.splashHoldCheck.Text = "Hold it for";
            this.splashHoldCheck.ForeColor = Theme.Ink;
            this.splashHoldCheck.UseVisualStyleBackColor = true;
            this.splashHoldCheck.Name = "splashHoldCheck";
            this.splashHoldCheck.TabIndex = 3;
            this.splashHoldCheck.CheckedChanged += this.splashHoldCheck_CheckedChanged;

            this.splashSecondsEdit.Location = new Point(118, 150);
            this.splashSecondsEdit.Size = new Size(52, 24);
            this.splashSecondsEdit.Name = "splashSecondsEdit";
            this.splashSecondsEdit.TabIndex = 4;
            this.splashSecondsEdit.TextAlign = HorizontalAlignment.Center;
            UiStyle.Field(this.splashSecondsEdit);
            this.splashSecondsEdit.TextChanged += this.splashSecondsEdit_TextChanged;

            this.splashCaptionSeconds.AutoSize = true;
            this.splashCaptionSeconds.Location = new Point(178, 154);
            this.splashCaptionSeconds.Font = UiFont.Base;
            this.splashCaptionSeconds.ForeColor = Theme.Muted;
            this.splashCaptionSeconds.Text = "seconds";
            this.splashCaptionSeconds.Name = "splashCaptionSeconds";

            this.splashCloseOnFirstWindow.AutoSize = true;
            this.splashCloseOnFirstWindow.Location = new Point(24, 184);
            this.splashCloseOnFirstWindow.Text = "Close it once the packed app shows its first window";
            this.splashCloseOnFirstWindow.ForeColor = Theme.Ink;
            this.splashCloseOnFirstWindow.UseVisualStyleBackColor = true;
            this.splashCloseOnFirstWindow.Name = "splashCloseOnFirstWindow";
            this.splashCloseOnFirstWindow.TabIndex = 5;
            this.splashCloseOnFirstWindow.CheckedChanged += this.splashCloseOnFirstWindow_CheckedChanged;

            this.labelSplashPreview.AutoSize = true;
            this.labelSplashPreview.Location = new Point(24, 218);
            this.labelSplashPreview.Font = UiFont.Small;
            this.labelSplashPreview.ForeColor = Theme.Muted;
            this.labelSplashPreview.Text = "PREVIEW  -  double-click to choose a PNG image";
            this.labelSplashPreview.Name = "labelSplashPreview";

            this.panelSplashPreview.Location = new Point(24, 240);
            this.panelSplashPreview.Size = new Size(240, 116);
            this.panelSplashPreview.BackColor = Theme.SurfaceAlt;
            this.panelSplashPreview.AutoScroll = true;
            this.panelSplashPreview.Name = "panelSplashPreview";
            UiShape.ClipRounded(this.panelSplashPreview, 10);

            this.splashPreview.Location = new Point(12, 12);
            this.splashPreview.Size = new Size(100, 50);
            this.splashPreview.SizeMode = PictureBoxSizeMode.AutoSize;
            this.splashPreview.BackColor = Theme.SurfaceAlt;
            this.splashPreview.Name = "splashPreview";
            this.splashPreview.TabIndex = 6;
            this.splashPreview.TabStop = false;
            this.splashPreview.DoubleClick += this.splashPreview_DoubleClick;
            this.panelSplashPreview.Controls.Add(this.splashPreview);

            NativeDark.Attach(this.panelSplashPreview);
            this.pageSplashScreen.Controls.Add(this.labelSplashTitle);
            this.pageSplashScreen.Controls.Add(this.labelSplashHint);
            this.pageSplashScreen.Controls.Add(this.splashEnable);
            this.pageSplashScreen.Controls.Add(this.splashImageEdit);
            this.pageSplashScreen.Controls.Add(this.splashBrowse);
            this.pageSplashScreen.Controls.Add(this.splashHoldCheck);
            this.pageSplashScreen.Controls.Add(this.splashSecondsEdit);
            this.pageSplashScreen.Controls.Add(this.splashCaptionSeconds);
            this.pageSplashScreen.Controls.Add(this.splashCloseOnFirstWindow);
            this.pageSplashScreen.Controls.Add(this.labelSplashPreview);
            this.pageSplashScreen.Controls.Add(this.panelSplashPreview);
        }

        // ---- version info page -----------------------------------------------------------

        private void BuildVersionPage()
        {
            this.pageVersionInformation = new CardPanel();
            this.labelVersionTitle = new Label();
            this.labelVersionHint = new Label();
            this.verProductVersionEdit = new TextBox();
            this.verProductEdit = new TextBox();
            this.verOriginalNameEdit = new TextBox();
            this.verTrademarksEdit = new TextBox();
            this.verCopyrightEdit = new TextBox();
            this.verDescriptionEdit = new TextBox();
            this.textBoxCompanyName = new TextBox();
            this.textBoxInternalName = new TextBox();
            this.verPart1 = new TextBox();
            this.verPart2 = new TextBox();
            this.verPart3 = new TextBox();
            this.verPart4 = new TextBox();
            this.verCaptionProductVersion = new Label();
            this.verCaptionProduct = new Label();
            this.verCaptionOriginalName = new Label();
            this.verCaptionTrademarks = new Label();
            this.verCaptionCopyright = new Label();
            this.verCaptionDescription = new Label();
            this.verCaptionFileVersion = new Label();
            this.label11 = new Label();
            this.label12 = new Label();
            this.verOverride = new DarkCheckBox();

            PageCard(this.pageVersionInformation, "pageVersionInformation", 4);
            PageHeading(this.labelVersionTitle, this.labelVersionHint, "Version information",
                "Replace the version resource the packed executable reports to Windows.");

            this.verOverride.AutoSize = true;
            this.verOverride.Location = new Point(24, 82);
            this.verOverride.Text = "Use these values instead of the source program's version resource";
            this.verOverride.ForeColor = Theme.Ink;
            this.verOverride.UseVisualStyleBackColor = true;
            this.verOverride.Name = "verOverride";
            this.verOverride.TabIndex = 0;
            this.verOverride.CheckedChanged += this.verOverride_CheckedChanged;

            VersionLabel(this.verCaptionFileVersion, "verCaptionFileVersion", "File version", new Point(24, 120), 1);
            VersionLabel(this.verCaptionDescription, "verCaptionDescription", "File description", new Point(24, 148), 2);
            VersionLabel(this.verCaptionCopyright, "verCaptionCopyright", "Legal copyright", new Point(24, 176), 3);
            VersionLabel(this.verCaptionTrademarks, "verCaptionTrademarks", "Legal trademarks", new Point(24, 204), 4);
            VersionLabel(this.verCaptionOriginalName, "verCaptionOriginalName", "Original file name", new Point(24, 232), 5);
            VersionLabel(this.verCaptionProduct, "verCaptionProduct", "Product name", new Point(24, 260), 6);
            VersionLabel(this.verCaptionProductVersion, "verCaptionProductVersion", "Product version", new Point(24, 288), 7);
            VersionLabel(this.label11, "label11", "Company name", new Point(24, 316), 20);
            VersionLabel(this.label12, "label12", "Internal name", new Point(24, 344), 21);

            this.verPart4.Location = new Point(170, 116);
            this.verPart4.Size = new Size(46, 24);
            this.verPart4.TabIndex = 8;
            this.verPart4.Name = "verPart4";
            UiStyle.Field(this.verPart4);
            this.verPart4.TextChanged += this.VersionFieldsEdited;

            this.verPart3.Location = new Point(226, 116);
            this.verPart3.Size = new Size(46, 24);
            this.verPart3.TabIndex = 9;
            this.verPart3.Name = "verPart3";
            UiStyle.Field(this.verPart3);
            this.verPart3.TextChanged += this.VersionFieldsEdited;

            this.verPart2.Location = new Point(282, 116);
            this.verPart2.Size = new Size(46, 24);
            this.verPart2.TabIndex = 10;
            this.verPart2.Name = "verPart2";
            UiStyle.Field(this.verPart2);
            this.verPart2.TextChanged += this.VersionFieldsEdited;

            this.verPart1.Location = new Point(338, 116);
            this.verPart1.Size = new Size(46, 24);
            this.verPart1.TabIndex = 11;
            this.verPart1.Name = "verPart1";
            UiStyle.Field(this.verPart1);
            this.verPart1.TextChanged += this.VersionFieldsEdited;

            VersionBox(this.verDescriptionEdit, "verDescriptionEdit", "FileDescription", new Point(170, 144), 12);
            VersionBox(this.verCopyrightEdit, "verCopyrightEdit", "LegalCopyright", new Point(170, 172), 13);
            VersionBox(this.verTrademarksEdit, "verTrademarksEdit", "LegalTrademarks", new Point(170, 200), 14);
            VersionBox(this.verOriginalNameEdit, "verOriginalNameEdit", "OriginalFilename", new Point(170, 228), 15);
            VersionBox(this.verProductEdit, "verProductEdit", "ProductName", new Point(170, 256), 16);
            VersionBox(this.verProductVersionEdit, "verProductVersionEdit", "ProductVersion", new Point(170, 284), 17);
            VersionBox(this.textBoxCompanyName, "textBoxCompanyName", "CompanyName", new Point(170, 312), 18);
            VersionBox(this.textBoxInternalName, "textBoxInternalName", "InternalName", new Point(170, 340), 19);

            this.pageVersionInformation.Controls.Add(this.labelVersionTitle);
            this.pageVersionInformation.Controls.Add(this.labelVersionHint);
            this.pageVersionInformation.Controls.Add(this.verOverride);
            this.pageVersionInformation.Controls.Add(this.verCaptionFileVersion);
            this.pageVersionInformation.Controls.Add(this.verCaptionDescription);
            this.pageVersionInformation.Controls.Add(this.verCaptionCopyright);
            this.pageVersionInformation.Controls.Add(this.verCaptionTrademarks);
            this.pageVersionInformation.Controls.Add(this.verCaptionOriginalName);
            this.pageVersionInformation.Controls.Add(this.verCaptionProduct);
            this.pageVersionInformation.Controls.Add(this.verCaptionProductVersion);
            this.pageVersionInformation.Controls.Add(this.label11);
            this.pageVersionInformation.Controls.Add(this.label12);
            this.pageVersionInformation.Controls.Add(this.verPart4);
            this.pageVersionInformation.Controls.Add(this.verPart3);
            this.pageVersionInformation.Controls.Add(this.verPart2);
            this.pageVersionInformation.Controls.Add(this.verPart1);
            this.pageVersionInformation.Controls.Add(this.verDescriptionEdit);
            this.pageVersionInformation.Controls.Add(this.verCopyrightEdit);
            this.pageVersionInformation.Controls.Add(this.verTrademarksEdit);
            this.pageVersionInformation.Controls.Add(this.verOriginalNameEdit);
            this.pageVersionInformation.Controls.Add(this.verProductEdit);
            this.pageVersionInformation.Controls.Add(this.verProductVersionEdit);
            this.pageVersionInformation.Controls.Add(this.textBoxCompanyName);
            this.pageVersionInformation.Controls.Add(this.textBoxInternalName);
        }

        // ---- build log page --------------------------------------------------------------

        private void BuildLogPage()
        {
            this.pageLog = new CardPanel();
            this.logLayout = new BufferedTable();
            this.logView = new MessageConsole();

            PageCard(this.pageLog, "pageLog", 6);
            this.pageLog.Padding = new Padding(8, 6, 8, 8);

            this.logView.Dock = DockStyle.Fill;
            this.logView.Name = "logView";
            this.logView.TabIndex = 0;

            this.logLayout.ColumnCount = 1;
            this.logLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            this.logLayout.Controls.Add(this.logView, 0, 0);
            this.logLayout.Dock = DockStyle.Fill;
            this.logLayout.RowCount = 1;
            this.logLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            this.logLayout.Name = "logLayout";
            this.logLayout.TabIndex = 0;

            this.pageLog.Controls.Add(this.logLayout);
        }

        // ---- sizing constants and item builders --------------------------------------------

        /// <summary>
        /// Sizes a browse-style button from its caption at the live font size and keeps its
        /// right edge fixed, so a longer caption at 125 %/150 % is never clipped and takes its
        /// space from the field on its left rather than from the page margin.
        /// </summary>
        private static void SizeBrowseButton(Button button, TextBox field, int gap, int rightEdge)
        {
            int textWidth = MeasureNoPadding(button.Text, UiFont.Base);
            int width = Math.Max(88, 12 + textWidth + 12);
            button.Size = new Size(width, 28);
            button.Location = new Point(rightEdge - width, button.Top);
            if (field != null)
            {
                field.Width = Math.Max(100, button.Left - gap - field.Left);
            }
        }

        private static int MeasureNoPadding(string text, Font font)
        {
            return TextRenderer.MeasureText(text ?? string.Empty, font,
                new Size(int.MaxValue, 200), TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
        }

        /// <summary>Height of the thin strip that holds a list view's three view buttons.</summary>
        private const int ListToolStripHeight = 32;
        private const int ListToolButtonWidth = 26;
        private const int ListToolButtonHeight = 24;
        /// <summary>Design-time width of fsSplitList/regSplitValues.Panel1, each strip's container.</summary>
        private const int ListToolPaneWidth = 331;
        /// <summary>Height of the registry Enable checkbox host inside the page toolbar.</summary>
        private const int RegistryEnableHeight = 26;

        private static void ListToolButton(Button button, string name, string tip, Icons.IconId icon, int indexFromRight, int tabIndex)
        {
            button.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            button.BackColor = Theme.Surface;
            button.FlatAppearance.BorderColor = Theme.AccentSoftBorder;
            button.FlatAppearance.BorderSize = 0;
            button.FlatAppearance.MouseOverBackColor = Theme.SurfaceAlt;
            button.FlatStyle = FlatStyle.Flat;
            button.Image = Icons.IconPack.Tinted(icon, 16, Theme.Muted);
            button.Location = new Point(ListToolPaneWidth - 4 - ListToolButtonWidth * (indexFromRight + 1), 4);
            button.Name = name;
            button.Size = new Size(ListToolButtonWidth, ListToolButtonHeight);
            button.TabIndex = tabIndex;
            button.TabStop = false;
            button.UseVisualStyleBackColor = false;
            // Icon only, so the label lives in the tooltip and in the accessibility name.
            button.AccessibleName = tip;
            button.Cursor = Cursors.Hand;
        }

        /// <summary>Paints the pressed look on whichever list view mode is active.</summary>
        private static void SetListToolState(Button button, bool active)
        {
            button.BackColor = active ? Theme.AccentSoft : Theme.Surface;
            button.FlatAppearance.BorderSize = active ? 1 : 0;
        }

        private static void PageButton(ToolStripButton button, string name, string text, Icons.IconId icon)
        {
            button.Font = UiFont.Tool;
            button.ForeColor = Theme.Ink;
            button.Image = Icons.IconPack.Tinted(icon, 20, Theme.Ink);
            button.ImageAlign = ContentAlignment.MiddleLeft;
            button.ImageScaling = ToolStripItemImageScaling.None;
            button.ImageTransparentColor = Color.Magenta;
            button.Name = name;
            button.Text = text;
            button.TextImageRelation = TextImageRelation.ImageBeforeText;
            button.AutoSize = false;
            button.Padding = new Padding(4, 0, 4, 0);
            button.Margin = new Padding(3, 4, 3, 4);
            int textWidth = TextRenderer.MeasureText(text, button.Font, new Size(int.MaxValue, 20),
                TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
            int width = 12 + 20 + 8 + textWidth + 10;
            button.Size = new Size(width, 32);
        }

        private static void ToolStripSeparator(ToolStripSeparator separator, string name)
        {
            separator.Name = name;
            separator.Margin = new Padding(8, 5, 8, 5);
            separator.Height = 22;
        }

        private static void OptionBox(CheckBox box, string name, string text, Point location, int tabIndex)
        {
            box.AutoSize = true;
            box.Location = location;
            box.Name = name;
            box.TabIndex = tabIndex;
            box.Text = text;
            box.ForeColor = Theme.Ink;
            box.UseVisualStyleBackColor = true;
            box.Click += (s, e) =>
            {
                var form = box.FindForm() as MainForm;
                if (form != null) form.OptionCheckBoxChanged(s, e);
            };
        }

        private void VersionBox(TextBox box, string name, string tag, Point location, int tabIndex)
        {
            int lineHeight = TextRenderer.MeasureText("Ag", UiFont.Base, new Size(int.MaxValue, 200),
                TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Height;
            box.Location = location;
            box.Name = name;
            box.Size = new Size(320, Math.Max(24, lineHeight + 4));
            box.TabIndex = tabIndex;
            box.Tag = tag;
            UiStyle.Field(box);
            box.TextChanged += this.VersionFieldsEdited;
        }

        private static void VersionLabel(Label label, string name, string text, Point location, int tabIndex)
        {
            label.AutoSize = true;
            label.Location = location;
            label.Name = name;
            label.TabIndex = tabIndex;
            label.Text = text;
            label.Font = UiFont.Base;
            label.ForeColor = Theme.Ink;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && components != null) components.Dispose();
            base.Dispose(disposing);
        }
    }
}
