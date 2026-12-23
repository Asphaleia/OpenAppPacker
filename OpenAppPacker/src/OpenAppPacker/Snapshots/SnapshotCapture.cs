using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using OpenAppPacker.Model;

namespace OpenAppPacker.Snapshots
{
    /// <summary>
    /// Walks the scope and fills a <see cref="SnapshotDocument"/>. Synchronous by design:
    /// the GUI runs it on a worker thread behind a cancellable progress dialog, and the CLI
    /// runs it on the calling thread. Every cap hit becomes a skip record, so the file never
    /// claims more completeness than it has.
    /// </summary>
    internal sealed class SnapshotCapture
    {
        private readonly SnapshotScope _scope;
        private readonly SnapshotDocument _document = new SnapshotDocument();
        private readonly IProgress<SnapshotProgress> _progress;
        private readonly CancellationToken _cancellation;

        private long _files;
        private long _directories;
        private long _keys;
        private long _values;
        private long _skips;
        private long _embeddedBytes;
        private long _lastReportTicks;

        // Caps are per root: one huge root must not starve the ones after it.
        private long _rootEntries;
        private long _rootKeys;
        private long _rootValues;

        public SnapshotCapture(SnapshotScope scope, IProgress<SnapshotProgress> progress, CancellationToken cancellation)
        {
            _scope = scope ?? SnapshotScope.Default();
            _progress = progress;
            _cancellation = cancellation;
        }

        public SnapshotDocument Document
        {
            get { return _document; }
        }

        public SnapshotDocument Run()
        {
            var header = _document.Header;
            header.Version = SnapshotFormat.Version;
            header.CapturedUtc = DateTime.UtcNow;
            header.Machine = Environment.MachineName;
            header.OperatingSystem = Environment.OSVersion.VersionString;
            header.ProcessBitness = IntPtr.Size == 8 ? "64-bit" : "32-bit";
            header.RegistryView = Environment.Is64BitOperatingSystem
                                      ? "32-bit view (Registry32; the view an x86 installer writes)"
                                      : "native (32-bit OS)";
            header.ScopeTokens = _scope.DescribeTokens();
            header.FileDepth = _scope.FileDepth;
            header.KeyDepth = _scope.KeyDepth;
            header.MaxEntries = _scope.MaxEntries;
            header.MaxKeys = _scope.MaxKeys;
            header.MaxValues = _scope.MaxValues;
            header.Note = "Caps are per root. Files are recorded by path, size and last-write time; contents are not copied. " +
                          "Registry values up to " + SnapshotFormat.MaxEmbeddedValueBytes +
                          " bytes embed their data, larger values keep a SHA-256 digest only. " +
                          "A root cut off by a cap is listed as a skip; the cut is deterministic but an insertion " +
                          "before the cut point can shift which entries fall past it.";

            Report(SnapshotPhase.Starting, string.Empty);

            CaptureFiles();
            CaptureRegistry();

            _document.Index();
            Report(SnapshotPhase.Done, string.Empty);
            return _document;
        }

        // ---- files -----------------------------------------------------------

        private void CaptureFiles()
        {
            foreach (var root in _scope.FileRoots)
            {
                _cancellation.ThrowIfCancellationRequested();
                _rootEntries = 0;

                if (!Directory.Exists(root.Path))
                {
                    // The root itself is absent: record that fact rather than silently
                    // pretending the folder (and everything under it) does not exist.
                    AddDirectory(root.Path, false);
                    AddSkip(root.Path, SnapshotSkipEntry.ReasonError,
                            "the folder does not exist on this machine");
                    continue;
                }

                AddDirectory(root.Path, true);

                var pending = new Stack<KeyValuePair<string, int>>();
                pending.Push(new KeyValuePair<string, int>(root.Path, 0));
                bool rootCutOff = false;

                while (pending.Count > 0 && !rootCutOff)
                {
                    _cancellation.ThrowIfCancellationRequested();

                    var item = pending.Pop();
                    string directory = item.Key;
                    int depth = item.Value;

                    if (depth >= _scope.FileDepth)
                    {
                        AddSkip(directory, SnapshotSkipEntry.ReasonDepth,
                                "depth cap " + _scope.FileDepth + " reached; the contents of this folder were not walked");
                        continue;
                    }

                    string[] entries;
                    try
                    {
                        entries = Directory.GetFileSystemEntries(directory);
                    }
                    catch (UnauthorizedAccessException ex)
                    {
                        AddSkip(directory, SnapshotSkipEntry.ReasonAccess, ex.Message);
                        continue;
                    }
                    catch (Exception ex)
                    {
                        AddSkip(directory, SnapshotSkipEntry.ReasonError, ex.Message);
                        continue;
                    }

                    Array.Sort(entries, StringComparer.OrdinalIgnoreCase);

                    foreach (string entry in entries)
                    {
                        _cancellation.ThrowIfCancellationRequested();

                        if (_rootEntries >= _scope.MaxEntries)
                        {
                            AddSkip(directory, SnapshotSkipEntry.ReasonEntries,
                                    "per-root entry cap " + _scope.MaxEntries + " reached; the rest of this root was cut off");
                            rootCutOff = true;
                            break;
                        }

                        FileAttributes attributes;
                        try
                        {
                            attributes = File.GetAttributes(entry);
                        }
                        catch (Exception ex)
                        {
                            AddSkip(entry, SnapshotSkipEntry.ReasonError, ex.Message);
                            continue;
                        }

                        if ((attributes & FileAttributes.Directory) != 0)
                        {
                            AddDirectory(entry, true);

                            if ((attributes & FileAttributes.ReparsePoint) != 0)
                            {
                                AddSkip(entry, SnapshotSkipEntry.ReasonReparse,
                                        "reparse point (junction or symbolic link); recorded but not walked");
                                continue;
                            }

                            pending.Push(new KeyValuePair<string, int>(entry, depth + 1));
                            continue;
                        }

                        AddFile(entry);
                    }
                }
            }
        }

        private void AddFile(string path)
        {
            long size = 0;
            long ticks = 0;
            bool existed = true;

            try
            {
                var info = new FileInfo(path);
                size = info.Length;
                ticks = info.LastWriteTimeUtc.Ticks;
            }
            catch
            {
                // Vanished between enumeration and stat, or unreadable metadata. The
                // existed flag is what keeps that honest in the record.
                existed = false;
            }

            _document.Files.Add(new SnapshotFileEntry
            {
                Path = path.TrimEnd('\\'),
                Existed = existed,
                Size = size,
                LastWriteUtcTicks = ticks
            });
            _files++;
            _rootEntries++;
            ReportFiles(path);
        }

        private void AddDirectory(string path, bool existed)
        {
            _document.Directories.Add(new SnapshotDirectoryEntry
            {
                Path = path.TrimEnd('\\'),
                Existed = existed
            });
            _directories++;
            _rootEntries++;
            ReportFiles(path);
        }

        // ---- registry --------------------------------------------------------

        private void CaptureRegistry()
        {
            RegistryView view = Environment.Is64BitOperatingSystem ? RegistryView.Registry32 : RegistryView.Default;

            foreach (var root in _scope.KeyRoots)
            {
                _cancellation.ThrowIfCancellationRequested();
                _rootKeys = 0;
                _rootValues = 0;

                RegistryKey baseKey;
                RegistryKey key;
                try
                {
                    baseKey = RegistryKey.OpenBaseKey(root.Hive, view);
                    key = baseKey.OpenSubKey(root.SubPath ?? string.Empty, false);
                }
                catch (Exception ex)
                {
                    AddSkip(root.DisplayPath, SnapshotSkipEntry.ReasonError, ex.Message);
                    continue;
                }

                if (key == null)
                {
                    if (baseKey != null) baseKey.Dispose();
                    AddSkip(root.DisplayPath, SnapshotSkipEntry.ReasonError,
                            "the key does not exist on this machine");
                    continue;
                }

                baseKey.Dispose();

                // Depth-first, one open handle per level: each popped key is disposed after
                // its subkeys have been opened, so the walk never holds the whole hive open.
                var pending = new Stack<KeyValuePair<RegistryKey, int>>();
                pending.Push(new KeyValuePair<RegistryKey, int>(key, 0));
                bool keyRootCutOff = false;

                try
                {
                    while (pending.Count > 0 && !keyRootCutOff)
                    {
                        _cancellation.ThrowIfCancellationRequested();

                        var item = pending.Pop();
                        RegistryKey current = item.Key;
                        int depth = item.Value;

                        try
                        {
                            CaptureKeyValues(current);

                            if (depth >= _scope.KeyDepth)
                            {
                                AddSkip(current.Name, SnapshotSkipEntry.ReasonDepth,
                                        "key depth cap " + _scope.KeyDepth + " reached; subkeys were not walked");
                                continue;
                            }

                            string[] subKeys;
                            try
                            {
                                subKeys = current.GetSubKeyNames();
                            }
                            catch (Exception ex)
                            {
                                AddSkip(current.Name, SnapshotSkipEntry.ReasonAccess, ex.Message);
                                continue;
                            }

                            Array.Sort(subKeys, StringComparer.OrdinalIgnoreCase);

                            foreach (string name in subKeys)
                            {
                                _cancellation.ThrowIfCancellationRequested();

                                if (_rootKeys >= _scope.MaxKeys)
                                {
                                    AddSkip(current.Name, SnapshotSkipEntry.ReasonEntries,
                                            "per-root key cap " + _scope.MaxKeys + " reached; the rest of this root was cut off");
                                    keyRootCutOff = true;
                                    break;
                                }

                                RegistryKey child = null;
                                try
                                {
                                    child = current.OpenSubKey(name, false);
                                }
                                catch (Exception ex)
                                {
                                    AddSkip(current.Name + "\\" + name, SnapshotSkipEntry.ReasonAccess, ex.Message);
                                    continue;
                                }

                                if (child == null) continue;

                                // The key is recorded when it is popped (CaptureKeyValues), so
                                // opening it here must not add a second record.
                                pending.Push(new KeyValuePair<RegistryKey, int>(child, depth + 1));
                            }
                        }
                        finally
                        {
                            current.Dispose();
                        }
                    }
                }
                finally
                {
                    // Cancellation leaves the stack's keys undisposed; close them on the way out.
                    while (pending.Count > 0) pending.Pop().Key.Dispose();
                }
            }
        }

        private void CaptureKeyValues(RegistryKey key)
        {
            _document.Keys.Add(new SnapshotKeyEntry { Path = key.Name });
            _keys++;
            _rootKeys++;
            ReportKeys(key.Name);

            // Values for this root are cut off: keep recording keys, stop recording values.
            if (_rootValues >= _scope.MaxValues) return;

            string[] names;
            try
            {
                names = key.GetValueNames();
            }
            catch (Exception ex)
            {
                AddSkip(key.Name, SnapshotSkipEntry.ReasonAccess, ex.Message);
                return;
            }

            foreach (string name in names)
            {
                _cancellation.ThrowIfCancellationRequested();

                if (_rootValues >= _scope.MaxValues)
                {
                    AddSkip(key.Name, SnapshotSkipEntry.ReasonEntries,
                            "per-root value cap " + _scope.MaxValues + " reached; the rest of this root's values were cut off");
                    return;
                }

                RegistryValueKind kind;
                object data;
                try
                {
                    kind = key.GetValueKind(name);
                    data = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                }
                catch (Exception ex)
                {
                    AddSkip(key.Name + " [" + (name ?? string.Empty) + "]", SnapshotSkipEntry.ReasonError, ex.Message);
                    continue;
                }

                byte[] raw;
                byte[] digest;
                try
                {
                    raw = EncodeValue(kind, data);
                    digest = SnapshotFormat.Digest(raw);
                }
                catch (Exception ex)
                {
                    // One unreadable value must not end the capture.
                    AddSkip(key.Name + " [" + (name ?? string.Empty) + "]", SnapshotSkipEntry.ReasonError, ex.Message);
                    continue;
                }

                byte[] embedded = null;
                if (raw.Length <= SnapshotFormat.MaxEmbeddedValueBytes &&
                    _embeddedBytes + raw.Length <= SnapshotFormat.EmbeddedValueBudget)
                {
                    embedded = raw;
                    _embeddedBytes += raw.Length;
                }

                _document.Values.Add(new SnapshotValueEntry
                {
                    KeyPath = key.Name,
                    Name = name ?? string.Empty,
                    Kind = (int)kind,
                    Data = embedded,
                    Digest = digest
                });
                _values++;
                _rootValues++;
                ReportKeys(key.Name);
            }
        }

        /// <summary>
        /// The canonical bytes a value's identity is computed over, and the bytes the diff
        /// decodes back into the project. Strings are UTF-16 without the terminator (the
        /// pack builder adds it), multi-strings are newline-joined UTF-16.
        /// </summary>
        public static byte[] EncodeValue(RegistryValueKind kind, object data)
        {
            if (data == null) return new byte[0];

            switch (kind)
            {
                case RegistryValueKind.String:
                case RegistryValueKind.ExpandString:
                    return Encoding.Unicode.GetBytes(data as string ?? string.Empty);

                case RegistryValueKind.MultiString:
                {
                    var lines = data as string[];
                    return Encoding.Unicode.GetBytes(lines == null ? string.Empty : string.Join("\n", lines));
                }

                case RegistryValueKind.DWord:
                    return BitConverter.GetBytes(ToUInt32(data));

                case (RegistryValueKind)5: // REG_DWORD_BIG_ENDIAN
                {
                    var bytes = data as byte[];
                    return bytes ?? RegValueTypes.EncodeBigEndianDWord(ToUInt32(data));
                }

                case RegistryValueKind.QWord:
                    return BitConverter.GetBytes(ToUInt64(data));

                case RegistryValueKind.Binary:
                    return data as byte[] ?? new byte[0];

                default:
                {
                    var bytes = data as byte[];
                    if (bytes != null) return bytes;
                    var text = data as string;
                    if (text != null) return Encoding.Unicode.GetBytes(text);
                    return new byte[0];
                }
            }
        }

        /// <summary>
        /// Widens whatever GetValue handed back to a uint. Some values report REG_DWORD but
        /// carry an int with the high bit set, and Convert would throw on the way through.
        /// </summary>
        private static uint ToUInt32(object data)
        {
            if (data is int) return unchecked((uint)(int)data);
            if (data is uint) return (uint)data;
            if (data is long) return unchecked((uint)(long)data);
            if (data is ulong) return unchecked((uint)(ulong)data);
            if (data is short) return unchecked((uint)(short)data);
            if (data is byte[])
            {
                var bytes = (byte[])data;
                return bytes.Length >= 4 ? BitConverter.ToUInt32(bytes, 0) : 0;
            }
            return 0;
        }

        private static ulong ToUInt64(object data)
        {
            if (data is long) return unchecked((ulong)(long)data);
            if (data is ulong) return (ulong)data;
            if (data is int) return unchecked((uint)(int)data);
            if (data is uint) return (uint)data;
            if (data is byte[])
            {
                var bytes = (byte[])data;
                return bytes.Length >= 8 ? BitConverter.ToUInt64(bytes, 0) : 0;
            }
            return 0;
        }

        // ---- skip + progress -------------------------------------------------

        private void AddSkip(string path, string reason, string detail)
        {
            _skips++;
            if (_document.Skips.Count < SnapshotFormat.MaxSkipRecords)
            {
                _document.Skips.Add(new SnapshotSkipEntry
                {
                    Path = path ?? string.Empty,
                    Reason = reason,
                    Detail = detail ?? string.Empty
                });
            }
        }

        private void ReportFiles(string path)
        {
            if (ShouldReport()) Report(SnapshotPhase.Files, path);
        }

        private void ReportKeys(string path)
        {
            if (ShouldReport()) Report(SnapshotPhase.Registry, path);
        }

        private bool ShouldReport()
        {
            long now = DateTime.UtcNow.Ticks;
            if (now - _lastReportTicks < TimeSpan.TicksPerMillisecond * 120) return false;
            _lastReportTicks = now;
            return true;
        }

        private void Report(SnapshotPhase phase, string path)
        {
            if (_progress == null) return;
            _progress.Report(new SnapshotProgress
            {
                Phase = phase,
                CurrentPath = path ?? string.Empty,
                Files = _files,
                Directories = _directories,
                Keys = _keys,
                Values = _values,
                Skipped = _skips,
                MaxEntries = _scope.MaxEntries,
                MaxValues = _scope.MaxValues
            });
        }
    }
}
