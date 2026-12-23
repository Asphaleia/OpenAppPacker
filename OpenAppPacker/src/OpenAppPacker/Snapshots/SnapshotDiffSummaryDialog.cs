using System;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;
using OpenAppPacker.Controls;

namespace OpenAppPacker.Snapshots
{
    /// <summary>
    /// The confirmation step between "two files were picked" and "the current project is
    /// replaced". It shows what the comparison found, the largest additions by size, and every
    /// reason the resulting project would be incomplete. Nothing is mutated until OK.
    /// </summary>
    internal sealed class SnapshotDiffSummaryDialog : Form
    {
        public SnapshotDiffSummaryDialog(string beforePath, SnapshotDocument before,
                                         string afterPath, SnapshotDocument after,
                                         SnapshotDiffResult diff)
        {
            Diff = diff;

            Text = Strings.SnapshotDiffTitle;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(640, 432);
            Font = UiFont.Base;
            BackColor = Theme.Window;
            ForeColor = Theme.Ink;
            NativeDark.Apply(this);

            var intro = new Label
            {
                Text = string.Format(Strings.SnapshotDiffIntro,
                                     beforePath, FormatTime(before.Header.CapturedUtc.ToLocalTime()),
                                     afterPath, FormatTime(after.Header.CapturedUtc.ToLocalTime())),
                AutoSize = false,
                Location = new Point(16, 12),
                Size = new Size(608, 52),
                Font = UiFont.Base,
                ForeColor = Theme.Muted
            };

            var counts = new Label
            {
                Text = string.Format(Strings.SnapshotDiffCounts,
                                     diff.AddedFiles.Count, diff.AddedDirectories.Count, diff.AddedKeys.Count,
                                     diff.AddedValues.Count, diff.ChangedFiles.Count, diff.ChangedValues.Count,
                                     diff.RemovedFiles.Count, diff.RemovedValues.Count) +
                       "\r\n" + string.Format(Strings.SnapshotDiffBytes, diff.AddedFileBytes.ToString("n0")),
                AutoSize = false,
                Location = new Point(16, 68),
                Size = new Size(608, 58),
                Font = UiFont.Base,
                ForeColor = Theme.Ink
            };

            var header = new Label
            {
                Text = Strings.SnapshotDiffBiggest,
                AutoSize = true,
                Location = new Point(16, 132),
                Font = UiFont.Base
            };

            var list = new DarkListView
            {
                Location = new Point(16, 154),
                Size = new Size(608, 148),
                View = View.Details,
                FullRowSelect = true,
                HeaderStyle = ColumnHeaderStyle.Nonclickable,
                MultiSelect = false,
                Font = UiFont.Base,
                BorderStyle = BorderStyle.None,
            };
            list.Columns.Add(Strings.SnapshotDiffSizeHeader, 64, HorizontalAlignment.Right);
            list.Columns.Add(Strings.SnapshotDiffPathHeader, 1100, HorizontalAlignment.Left);

            var biggest = SnapshotCommand.BiggestFiles(diff, 10);
            if (biggest.Count == 0)
            {
                var item = new ListViewItem(string.Empty);
                item.SubItems.Add(Strings.SnapshotDiffNone);
                item.ForeColor = Theme.Muted;
                list.Items.Add(item);
            }
            else
            {
                foreach (var file in biggest)
                {
                    var item = new ListViewItem(file.Size.ToString("n0", CultureInfo.CurrentCulture));
                    item.SubItems.Add(file.Path);
                    list.Items.Add(item);
                }
            }

            var warning = new Label
            {
                Text = BuildWarnings(diff),
                AutoSize = false,
                Location = new Point(16, 312),
                Size = new Size(608, 48),
                Font = UiFont.Base,
                ForeColor = diff.ScopeDiffers ? Theme.Danger : Theme.Muted
            };

            var create = new Button
            {
                Text = Strings.SnapshotDiffSummaryCreate,
                Location = new Point(360, 380),
                Size = new Size(150, 30),
                Font = UiFont.Base,
                DialogResult = DialogResult.OK
            };
            UiStyle.PrimaryButton(create);

            var cancel = new Button
            {
                Text = Strings.SnapshotDiffSummaryCancel,
                Location = new Point(522, 380),
                Size = new Size(102, 30),
                Font = UiFont.Base,
                DialogResult = DialogResult.Cancel
            };
            UiStyle.SecondaryButton(cancel);

            // Lay the dialog out from the measured wrapped heights so a longer path, a
            // different DPI or three warning lines never runs into the next block. The
            // list keeps its 148px viewport; everything below it moves down as needed and
            // the dialog grows to keep the button row inside the client area.
            const int contentWidth = 608;
            intro.Size = new Size(contentWidth, Math.Max(52, MeasureWrapped(intro.Text, intro.Font, contentWidth) + 8));
            counts.Location = new Point(16, intro.Bottom + 4);
            counts.Size = new Size(contentWidth, Math.Max(58, MeasureWrapped(counts.Text, counts.Font, contentWidth) + 8));
            header.Location = new Point(16, counts.Bottom + 6);
            list.Location = new Point(16, header.Bottom + 4);
            list.Size = new Size(contentWidth, 148);
            warning.Location = new Point(16, list.Bottom + 10);
            warning.Size = new Size(contentWidth, Math.Max(48, MeasureWrapped(warning.Text, warning.Font, contentWidth) + 8));
            int buttonsTop = warning.Bottom + 20;
            create.Location = new Point(ClientSize.Width - 16 - cancel.Width - 12 - create.Width, buttonsTop);
            cancel.Location = new Point(ClientSize.Width - 16 - cancel.Width, buttonsTop);
            ClientSize = new Size(ClientSize.Width, Math.Max(432, buttonsTop + create.Height + 22));

            AcceptButton = create;
            CancelButton = cancel;

            Controls.Add(intro);
            Controls.Add(counts);
            Controls.Add(header);
            Controls.Add(list);
            Controls.Add(warning);
            Controls.Add(create);
            Controls.Add(cancel);
        }

        private static string BuildWarnings(SnapshotDiffResult diff)
        {
            var text = new System.Text.StringBuilder();

            if (diff.ScopeDiffers)
            {
                text.Append(Strings.SnapshotDiffScopeWarning);
            }

            if (diff.Truncated)
            {
                if (text.Length > 0) text.Append("\r\n");
                text.Append(Strings.SnapshotDiffTruncatedWarning);
            }

            var values = new System.Collections.Generic.List<SnapshotValueEntry>(diff.AddedValues);
            values.AddRange(diff.ChangedValues);
            int unreproducible = SnapshotProjectBuilder.CountUnreproducible(values);
            if (unreproducible > 0)
            {
                if (text.Length > 0) text.Append("\r\n");
                text.Append(string.Format(Strings.SnapshotDiffUnreproducible,
                                          unreproducible, SnapshotFormat.MaxEmbeddedValueBytes));
            }

            return text.ToString();
        }

        private static int MeasureWrapped(string text, Font font, int width)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            return TextRenderer.MeasureText(text, font, new Size(width, int.MaxValue),
                TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl).Height;
        }

        private static string FormatTime(DateTime local)
        {
            return local.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.CurrentCulture);
        }

        /// <summary>The comparison the dialog displayed, so the caller builds exactly what was confirmed.</summary>
        public SnapshotDiffResult Diff { get; private set; }
    }
}
