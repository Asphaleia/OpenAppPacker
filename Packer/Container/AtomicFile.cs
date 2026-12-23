/*
 * AtomicFile.cs -- no pack is ever visible half-written.
 *
 * A packed executable is written to a uniquely named temporary file in the
 * destination directory, flushed to disk, then renamed over the destination.
 * A crash or a failed write therefore leaves either the previous output or no
 * output -- never a truncated .exe, and never a partially overwritten stub.
 * The temporary name is unique per write, so two packs in one process cannot
 * collide, and a temporary a killed pack left behind is swept by the next pack
 * to that output.
 */

using System;
using System.IO;

namespace OpenAppPacker.Packing.Container
{
    /// <summary>Writes a file atomically.</summary>
    public static class AtomicFile
    {
        private const int BufferSize = 64 * 1024;

        /// <summary>
        /// Writes <paramref name="bytes"/> to <paramref name="path"/>. Either the
        /// destination ends up holding exactly these bytes, or it is left as it
        /// was and the exception describes why.
        /// </summary>
        public static void WriteAllBytes(string path, byte[] bytes)
        {
            if (path == null)
                throw new ArgumentNullException("path");
            if (bytes == null)
                throw new ArgumentNullException("bytes");

            string full;

            try
            {
                full = Path.GetFullPath(path);
            }
            catch (Exception ex)
            {
                throw new IOException("cannot resolve the output path '" + path + "': " + ex.Message, ex);
            }

            string directory = Path.GetDirectoryName(full);

            if (string.IsNullOrEmpty(directory))
                directory = Directory.GetCurrentDirectory();

            if (!Directory.Exists(directory))
                throw new DirectoryNotFoundException("output directory does not exist: " + directory);

            if (Directory.Exists(full))
                throw new IOException("output path is a directory, not a file: " + full);

            DeleteStaleTemporaries(directory, Path.GetFileName(full));

            string temporary = Path.Combine(directory,
                                            "." + Path.GetFileName(full) + "." +
                                            Guid.NewGuid().ToString("N") + ".tmp");

            try
            {
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                                                   FileShare.None, BufferSize, FileOptions.WriteThrough))
                {
                    stream.Write(bytes, 0, bytes.Length);
                    stream.Flush(true);
                }

                if (File.Exists(full))
                {
                    try
                    {
                        File.Replace(temporary, full, null);
                    }
                    catch (FileNotFoundException)
                    {
                        // The destination disappeared between the check and the
                        // replace; a plain move is still atomic.
                        File.Move(temporary, full);
                    }
                }
                else
                {
                    File.Move(temporary, full);
                }
            }
            catch
            {
                TryDelete(temporary);
                throw;
            }
            finally
            {
                // A successful move leaves nothing; a failed move is cleaned above.
                TryDelete(temporary);
            }
        }

        /// <summary>
        /// Sweeps temporaries a killed pack left beside this output. Only names
        /// this writer produces are touched; a live writer holds its temporary
        /// with FileShare.None, so the delete fails harmlessly and a concurrent
        /// pack is never disturbed.
        /// </summary>
        private static void DeleteStaleTemporaries(string directory, string fileName)
        {
            try
            {
                string[] candidates = Directory.GetFiles(directory, "." + fileName + ".*.tmp");

                foreach (string candidate in candidates)
                {
                    try
                    {
                        File.Delete(candidate);
                    }
                    catch (IOException)
                    {
                        // A live writer owns it; leave it.
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // Not ours to remove; leave it.
                    }
                }
            }
            catch (Exception)
            {
                // The sweep is housekeeping; a failure here must not fail the pack.
            }
        }

        private static void TryDelete(string path)
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch (Exception)
            {
                // The original failure is the one worth reporting.
            }
        }
    }
}
