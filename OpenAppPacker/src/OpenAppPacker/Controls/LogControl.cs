using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using OpenAppPacker.Icons;

namespace OpenAppPacker.Controls
{
    internal enum LogLevel
    {
        Info,
        Warning,
        Error
    }

    internal sealed class ConsoleOutputBox : RichTextBox
    {
        public ConsoleOutputBox()
        {
            ReadOnly = true;
            WordWrap = false;
            HideSelection = false;
            BorderStyle = BorderStyle.None;
            Font = UiFont.Mono;
            ForeColor = Theme.Ink;
            BackColor = Theme.Surface;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeDark.DarkScrollbars(Handle);
        }
    }

    /// <summary>The build log page: one strip of verbs and three filtered views over one stream.</summary>
    internal sealed class MessageConsole : UserControl
    {
        private struct LogEntry
        {
            public LogLevel Level;
            public string Text;

            public LogEntry(LogLevel level, string text)
            {
                Level = level;
                Text = text;
            }
        }

        private enum LogView
        {
            All,
            Warnings,
            Errors
        }

        private const int FlushIntervalMs = 60;
        private const int FlushThreshold = 500;
        private const int MaxPending = 4000;
        private const int MaxDocumentChars = 2000000;
        private const int TrimTargetChars = 1500000;
        private const int WmSetRedraw = 0x000B;

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);

        private readonly ToolStrip _menu = new ToolStrip();
        private readonly Panel _panel = new Panel();
        private readonly ConsoleOutputBox _all = new ConsoleOutputBox();
        private ConsoleOutputBox _warnings;
        private ConsoleOutputBox _errors;
        private SaveFileDialog _save;
        private readonly ToolStripButton _allMessages;
        private readonly ToolStripButton _warningsView;
        private readonly ToolStripButton _errorsView;
        private readonly System.Windows.Forms.Timer _flushTimer = new System.Windows.Forms.Timer();
        private readonly object _sync = new object();
        private readonly List<LogEntry> _pending = new List<LogEntry>();
        private readonly int _ownerThread;
        private bool _timerRequested;
        private int _omittedInQueue;
        private int _warningCount;
        private int _errorCount;

        public MessageConsole()
        {
            _ownerThread = Thread.CurrentThread.ManagedThreadId;

            _menu.GripStyle = ToolStripGripStyle.Hidden;
            // The shell renderer keeps the strip flat and gives the active view a tint.
            _menu.Renderer = new ShellToolStripRenderer();
            _menu.BackColor = Theme.Surface;
            _menu.ForeColor = Theme.Ink;
            _menu.Font = UiFont.Tool;
            _menu.AutoSize = false;
            _menu.Height = 38;
            _menu.Padding = new Padding(4, 2, 0, 2);

            _allMessages = Button(Strings.LogAllMessages, IconId.Log);
            _warningsView = Button("Warnings only", IconId.Warning);
            _errorsView = Button("Errors only", IconId.Error);
            var copyAll = Button("Copy", IconId.Copy);
            var save = Button("Export...", IconId.Save);
            var clear = Button("Clear", IconId.Clear);

            _allMessages.CheckOnClick = false;
            _warningsView.CheckOnClick = false;
            _errorsView.CheckOnClick = false;

            var sep1 = new ToolStripSeparator { Margin = new Padding(8, 6, 8, 6) };
            var sep2 = new ToolStripSeparator { Margin = new Padding(8, 6, 8, 6) };
            _menu.Items.AddRange(new ToolStripItem[]
            {
                _allMessages, _warningsView, _errorsView, sep1,
                copyAll, save, sep2, clear
            });

            _allMessages.Click += (s, e) => ShowPane(LogView.All);
            _warningsView.Click += (s, e) => ShowPane(LogView.Warnings);
            _errorsView.Click += (s, e) => ShowPane(LogView.Errors);
            copyAll.Click += (s, e) => CopyAll();
            save.Click += (s, e) => SaveLog();
            clear.Click += (s, e) => Clear();

            _all.Dock = DockStyle.Fill;
            _all.Visible = true;

            _panel.Dock = DockStyle.Fill;
            _panel.BackColor = Theme.Surface;
            _panel.Padding = new Padding(10, 6, 6, 6);
            _panel.Controls.Add(_all);

            var layout = new TableLayoutPanel
            {
                ColumnCount = 1,
                RowCount = 2,
                Dock = DockStyle.Fill
            };
            layout.RowStyles.Add(new RowStyle());
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            layout.Controls.Add(_menu, 0, 0);
            layout.Controls.Add(_panel, 0, 1);
            Controls.Add(layout);

            _flushTimer.Interval = FlushIntervalMs;
            _flushTimer.Tick += (s, e) => OnFlushTick();

            // All Messages is the view that is shown, so it carries the selected state.
            ShowPane(LogView.All);
        }

        private bool OnUiThread
        {
            get { return Thread.CurrentThread.ManagedThreadId == _ownerThread; }
        }

        private int PendingCount
        {
            get { lock (_sync) { return _pending.Count; } }
        }

        public int WarningCount
        {
            get { lock (_sync) { return _warningCount; } }
        }

        public int ErrorCount
        {
            get { lock (_sync) { return _errorCount; } }
        }

        private static ToolStripButton Button(string text, IconId icon)
        {
            int textWidth = TextRenderer.MeasureText(text, UiFont.Tool, new Size(int.MaxValue, 20),
                TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
            var button = new ToolStripButton(text, IconPack.Tinted(icon, 16, Theme.Ink))
            {
                DisplayStyle = ToolStripItemDisplayStyle.ImageAndText,
                ImageTransparentColor = Color.Magenta,
                Font = UiFont.Tool,
                ForeColor = Theme.Ink,
                AutoSize = false,
                Height = 30,
                Padding = new Padding(4, 0, 6, 0),
                Margin = new Padding(3, 4, 3, 4),
                TextImageRelation = TextImageRelation.ImageBeforeText,
                Size = new Size(16 + 22 + textWidth + 12, 30)
            };
            return button;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            if (PendingCount > 0) StartTimerOnUiThread();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _flushTimer.Stop();
                _flushTimer.Dispose();
                if (_save != null) _save.Dispose();
            }
            base.Dispose(disposing);
        }

        // ---- panes -----------------------------------------------------------------

        private void ShowPane(LogView view)
        {
            if (view == LogView.Warnings) EnsureBox(ref _warnings);
            else if (view == LogView.Errors) EnsureBox(ref _errors);

            _all.Visible = view == LogView.All;
            if (_warnings != null) _warnings.Visible = view == LogView.Warnings;
            if (_errors != null) _errors.Visible = view == LogView.Errors;

            _allMessages.Checked = view == LogView.All;
            _warningsView.Checked = view == LogView.Warnings;
            _errorsView.Checked = view == LogView.Errors;
        }

        private ConsoleOutputBox EnsureBox(ref ConsoleOutputBox box)
        {
            if (box == null)
            {
                box = new ConsoleOutputBox();
                box.Dock = DockStyle.Fill;
                box.Visible = false;
                _panel.Controls.Add(box);
                if (IsHandleCreated && !box.IsHandleCreated) _ = box.Handle;
            }
            return box;
        }

        // ---- logging ---------------------------------------------------------------

        /// <summary>
        /// Queues one line. Safe to call from any thread: the rich-text boxes are only
        /// touched by the batch flush on the UI thread.
        /// </summary>
        public void Append(LogLevel level, string text)
        {
            if (text == null) text = string.Empty;
            bool flushNow;
            lock (_sync)
            {
                _pending.Add(new LogEntry(level, text));
                if (level == LogLevel.Warning) _warningCount++;
                else if (level == LogLevel.Error) _errorCount++;
                if (_pending.Count > MaxPending) TrimPending();
                flushNow = _pending.Count >= FlushThreshold;
            }
            if (flushNow) RequestFlush();
            else StartTimer();
        }

        private void TrimPending()
        {
            int excess = _pending.Count - MaxPending;
            if (excess <= 0) return;
            int removed = 0;
            for (int i = 0; i < _pending.Count && removed < excess; )
            {
                if (_pending[i].Level == LogLevel.Info)
                {
                    _pending.RemoveAt(i);
                    removed++;
                }
                else
                {
                    i++;
                }
            }
            while (removed < excess && _pending.Count > 0)
            {
                _pending.RemoveAt(0);
                removed++;
            }
            _omittedInQueue += removed;
        }

        /// <summary>Flushes queued lines now; marshals to the UI thread when called from elsewhere.</summary>
        public void FlushPending()
        {
            if (!OnUiThread)
            {
                if (!TryBeginInvoke(FlushPending)) StartTimer();
                return;
            }
            if (!IsHandleCreated)
            {
                _flushTimer.Stop();
                return;
            }
            FlushCore();
            bool more;
            lock (_sync)
            {
                more = _pending.Count > 0;
                if (!more) _timerRequested = false;
            }
            if (more)
            {
                if (!_flushTimer.Enabled) _flushTimer.Start();
            }
            else
            {
                _flushTimer.Stop();
            }
        }

        /// <summary>Alias of <see cref="FlushPending"/> for callers that want a synchronous drain.</summary>
        public void FlushNow()
        {
            FlushPending();
        }

        public void Clear()
        {
            if (!OnUiThread)
            {
                if (!TryBeginInvoke(Clear)) return;
                return;
            }
            lock (_sync)
            {
                _pending.Clear();
                _timerRequested = false;
                _omittedInQueue = 0;
                _warningCount = 0;
                _errorCount = 0;
            }
            _flushTimer.Stop();
            ClearBox(_all);
            if (_warnings != null) ClearBox(_warnings);
            if (_errors != null) ClearBox(_errors);
        }

        private static void ClearBox(ConsoleOutputBox box)
        {
            if (box.IsHandleCreated)
            {
                box.Clear();
                box.SelectionColor = box.ForeColor;
            }
            else
            {
                box.Text = string.Empty;
            }
        }

        private void StartTimer()
        {
            if (OnUiThread)
            {
                if (!_flushTimer.Enabled && PendingCount > 0) _flushTimer.Start();
                return;
            }
            lock (_sync)
            {
                if (_timerRequested) return;
                _timerRequested = true;
            }
            if (!TryBeginInvoke(StartTimerOnUiThread))
            {
                lock (_sync) { _timerRequested = false; }
            }
        }

        private void StartTimerOnUiThread()
        {
            if (PendingCount > 0 && !_flushTimer.Enabled) _flushTimer.Start();
        }

        private void RequestFlush()
        {
            if (OnUiThread)
            {
                FlushPending();
                return;
            }
            if (TryBeginInvoke(FlushPending)) return;
            StartTimer();
        }

        private bool TryBeginInvoke(Action action)
        {
            if (!IsHandleCreated) return false;
            try
            {
                BeginInvoke(action);
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }

        private void OnFlushTick()
        {
            if (!OnUiThread) return;
            if (!IsHandleCreated)
            {
                _flushTimer.Stop();
                return;
            }
            FlushCore();
            bool more;
            lock (_sync)
            {
                more = _pending.Count > 0;
                if (!more) _timerRequested = false;
            }
            if (more)
            {
                if (!_flushTimer.Enabled) _flushTimer.Start();
            }
            else
            {
                _flushTimer.Stop();
            }
        }

        private void FlushCore()
        {
            List<LogEntry> batch;
            int omitted;
            lock (_sync)
            {
                if (_pending.Count == 0) return;
                batch = new List<LogEntry>(_pending.Count);
                batch.AddRange(_pending);
                _pending.Clear();
                omitted = _omittedInQueue;
                _omittedInQueue = 0;
            }

            if (omitted > 0) batch.Insert(0, new LogEntry(LogLevel.Info, "(" + omitted + " lines omitted)"));
            bool big = batch.Count > 50;
            var groups = new List<KeyValuePair<LogLevel, StringBuilder>>();
            StringBuilder warnings = null;
            StringBuilder errors = null;
            StringBuilder current = null;
            LogLevel currentLevel = LogLevel.Info;

            for (int i = 0; i < batch.Count; i++)
            {
                LogEntry entry = batch[i];
                string line = entry.Text + Environment.NewLine;
                if (entry.Level == LogLevel.Warning)
                {
                    if (warnings == null) warnings = new StringBuilder();
                    warnings.Append(line);
                }
                else if (entry.Level == LogLevel.Error)
                {
                    if (errors == null) errors = new StringBuilder();
                    errors.Append(line);
                }

                if (current != null && entry.Level == currentLevel)
                {
                    current.Append(line);
                }
                else
                {
                    current = new StringBuilder();
                    current.Append(line);
                    currentLevel = entry.Level;
                    groups.Add(new KeyValuePair<LogLevel, StringBuilder>(currentLevel, current));
                }
            }

            if (big) SetRedraw(_all, false);
            for (int i = 0; i < groups.Count; i++)
            {
                AppendChunk(_all, ColorFor(groups[i].Key), groups[i].Value.ToString());
            }
            if (big) SetRedraw(_all, true);
            TrimBox(_all);
            FinishBox(_all);

            if (warnings != null)
            {
                ConsoleOutputBox box = EnsureBox(ref _warnings);
                AppendWhole(box, Theme.Warning, warnings.ToString(), big);
            }
            if (errors != null)
            {
                ConsoleOutputBox box = EnsureBox(ref _errors);
                AppendWhole(box, Theme.Danger, errors.ToString(), big);
            }
        }

        private void AppendWhole(ConsoleOutputBox box, Color color, string text, bool big)
        {
            if (big) SetRedraw(box, false);
            AppendChunk(box, color, text);
            if (big) SetRedraw(box, true);
            TrimBox(box);
            FinishBox(box);
        }

        private static Color ColorFor(LogLevel level)
        {
            switch (level)
            {
                case LogLevel.Error: return Theme.Danger;
                case LogLevel.Warning: return Theme.Warning;
                default: return Theme.Ink;
            }
        }

        private static void SetRedraw(ConsoleOutputBox box, bool on)
        {
            if (!box.IsHandleCreated) return;
            SendMessage(box.Handle, WmSetRedraw, on ? (IntPtr)1 : IntPtr.Zero, IntPtr.Zero);
        }

        private static void AppendChunk(ConsoleOutputBox box, Color color, string text)
        {
            if (!box.IsHandleCreated) _ = box.Handle;
            box.SelectionStart = box.TextLength;
            box.SelectionLength = 0;
            box.SelectionColor = color;
            box.AppendText(text);
        }

        private static void TrimBox(ConsoleOutputBox box)
        {
            if (!box.IsHandleCreated) return;
            int length = box.TextLength;
            if (length <= MaxDocumentChars) return;
            int cut = length - TrimTargetChars;
            if (cut <= 0) return;
            bool readOnly = box.ReadOnly;
            box.ReadOnly = false;
            try
            {
                box.Select(0, cut);
                box.SelectedText = string.Empty;
            }
            finally
            {
                box.ReadOnly = readOnly;
            }
        }

        private void FinishBox(ConsoleOutputBox box)
        {
            if (!box.IsHandleCreated) return;
            box.SelectionColor = box.ForeColor;
            box.SelectionStart = box.TextLength;
            box.SelectionLength = 0;
            if (box.Visible && Visible) box.ScrollToCaret();
            box.Invalidate();
        }

        // ---- verbs -----------------------------------------------------------------

        private void CopyAll()
        {
            FlushPending();
            if (!string.IsNullOrEmpty(_all.Text)) Clipboard.SetText(_all.Text);
        }

        private void SaveLog()
        {
            FlushPending();
            if (_save == null)
            {
                _save = new SaveFileDialog
                {
                    DefaultExt = "txt",
                    Filter = "Log Files (*.txt)|*.txt|All Files (*.*)|*.*"
                };
            }
            if (_save.ShowDialog(FindForm()) != DialogResult.OK) return;
            try
            {
                File.WriteAllText(_save.FileName, _all.Text);
                Append(LogLevel.Info, "Log exported to " + _save.FileName);
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, Strings.CaptionError, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}
