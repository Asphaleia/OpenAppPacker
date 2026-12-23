using System;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;
using OpenAppPacker.Controls;

namespace OpenAppPacker.Snapshots
{
    /// <summary>
    /// The cancellable progress window both snapshot commands run behind. The work happens
    /// on a pool thread; this form only pumps the message loop, so the shell stays alive and
    /// the Cancel button is real. Progress and status are posted back with BeginInvoke, so a
    /// fast capture cannot touch a disposed control.
    /// </summary>
    internal sealed class SnapshotProgressDialog : Form
    {
        public delegate void Work(CancellationToken token, Action<string> status, Action<SnapshotProgress> progress);

        private readonly CancellationTokenSource _cancellation = new CancellationTokenSource();
        private readonly Label _status;
        private readonly Label _detail;
        private readonly Label _counts;
        private readonly AccentProgressBar _bar;
        private readonly Button _cancel;
        private readonly Work _work;

        private Exception _error;
        private bool _cancelled;
        private bool _finished;

        private SnapshotProgressDialog(string title, string caption, Work work)
        {
            _work = work;

            Text = title;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(540, 196);
            Font = UiFont.Base;
            BackColor = Theme.Window;
            ForeColor = Theme.Ink;
            NativeDark.Apply(this);

            // 26px rows: the measured single line of UiFont.Base is ~17-24px depending on
            // DPI and the embedded Inter metrics; 20px clipped descenders at 125 %/150 %.
            _status = new Label
            {
                Text = caption,
                AutoSize = false,
                Location = new Point(16, 14),
                Size = new Size(508, 26),
                AutoEllipsis = true,
                Font = UiFont.Base
            };

            _detail = new Label
            {
                Text = string.Empty,
                AutoSize = false,
                Location = new Point(16, 44),
                Size = new Size(508, 26),
                AutoEllipsis = true,
                ForeColor = Theme.Muted,
                Font = UiFont.Base
            };

            _counts = new Label
            {
                Text = string.Empty,
                AutoSize = false,
                Location = new Point(16, 74),
                Size = new Size(508, 26),
                AutoEllipsis = true,
                Font = UiFont.Base
            };

            _bar = new AccentProgressBar
            {
                Location = new Point(16, 108),
                Size = new Size(508, 16)
            };

            _cancel = new Button
            {
                Text = Strings.SnapshotCancel,
                Location = new Point(444, 146),
                Size = new Size(80, 28),
                Font = UiFont.Base
            };
            UiStyle.SecondaryButton(_cancel);
            _cancel.Click += delegate { RequestCancel(); };

            CancelButton = _cancel;
            Controls.Add(_status);
            Controls.Add(_detail);
            Controls.Add(_counts);
            Controls.Add(_bar);
            Controls.Add(_cancel);

            FormClosing += OnFormClosing;
        }

        /// <summary>
        /// Runs <paramref name="work"/> modally. True means the work finished without an
        /// exception and without being cancelled; otherwise <paramref name="error"/> carries
        /// the failure (null when the user cancelled).
        /// </summary>
        public static bool Run(IWin32Window owner, string title, string caption, Work work, out Exception error)
        {
            using (var dialog = new SnapshotProgressDialog(title, caption, work))
            {
                dialog.ShowDialog(owner);
                error = dialog._error;
                return dialog._finished && !dialog._cancelled && dialog._error == null;
            }
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);

            var token = _cancellation.Token;
            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception failure = null;
                bool cancelled = false;

                try
                {
                    _work(token, PostStatus, PostProgress);
                }
                catch (OperationCanceledException)
                {
                    cancelled = true;
                }
                catch (Exception ex)
                {
                    failure = ex;
                }

                Post(delegate
                {
                    _error = failure;
                    _cancelled = cancelled;
                    _finished = true;
                    DialogResult = cancelled || failure != null ? DialogResult.Cancel : DialogResult.OK;
                });
            });
        }

        private void PostStatus(string text)
        {
            Post(delegate { _status.Text = text ?? string.Empty; });
        }

        private void PostProgress(SnapshotProgress value)
        {
            if (value == null) return;

            Post(delegate
            {
                _detail.Text = value.CurrentPath ?? string.Empty;
                _counts.Text = string.Format(Strings.SnapshotProgressCounts,
                                             value.Files.ToString("n0"), value.Directories.ToString("n0"),
                                             value.Keys.ToString("n0"), value.Values.ToString("n0"),
                                             value.Skipped.ToString("n0"));

                switch (value.Phase)
                {
                    case SnapshotPhase.Files:
                        _status.Text = Strings.SnapshotProgressFiles;
                        break;
                    case SnapshotPhase.Registry:
                        _status.Text = Strings.SnapshotProgressRegistry;
                        break;
                    case SnapshotPhase.Starting:
                        _status.Text = Strings.SnapshotProgressStarting;
                        break;
                }
            });
        }

        private void Post(Action action)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(action);
            }
            catch (InvalidOperationException)
            {
                // The dialog closed between the check and the post; nothing to report to.
            }
        }

        private void RequestCancel()
        {
            if (_finished) return;
            _cancel.Enabled = false;
            _status.Text = Strings.SnapshotCancelling;
            try
            {
                _cancellation.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            // Closing the window is a cancel request, not an escape hatch: the worker still
            // owns the file handle for a moment, so the dialog stays until it stops.
            if (!_finished)
            {
                e.Cancel = true;
                RequestCancel();
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _cancellation.Dispose();
            base.Dispose(disposing);
        }
    }
}
