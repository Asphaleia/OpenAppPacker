# Generate OpenAppPacker brand assets from a single square source PNG.
#
# The source has the logo as a #1E2D41 circle on a transparent field (the pixels
# outside the circle are fully transparent), so the edge is cut by clipping to the
# circle rather than by a luminance threshold: the navy is nearly as dark as
# black, and a threshold would either eat the circle edge or leave a dark fringe.
# Rendering at 4x and downscaling gives a clean anti-aliased alpha edge, because
# GDI+ clipping itself is not anti-aliased.
#
# Outputs, under -OutDir:
#   oap-logo-1024.png         master, tightly cropped, transparent
#   oap-logo-<size>.png       one per size, for embedding
#   and the multi-resolution .ico at -IcoPath.
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$IcoPath,
    [int]$Padding = 2
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$code = @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

public static class BrandGen
{
    public static string Run(string srcPath, string outDir, string icoPath, int padding)
    {
        var log = new System.Text.StringBuilder();
        Directory.CreateDirectory(outDir);

        using (var src = new Bitmap(srcPath))
        {
            // Bounding box of everything that is not near-black. The circle is
            // #1E2D41 and the letters are white; outside the circle the source is
            // transparent (RGB 0,0,0, alpha 0).
            int minX = src.Width, minY = src.Height, maxX = -1, maxY = -1;
            var rect = new Rectangle(0, 0, src.Width, src.Height);
            BitmapData bd = src.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            try
            {
                int stride = bd.Stride;
                int absStride = Math.Abs(stride);
                var buf = new byte[absStride * src.Height];
                System.Runtime.InteropServices.Marshal.Copy(bd.Scan0, buf, 0, buf.Length);
                for (int y = 0; y < src.Height; y++)
                {
                    int row = (stride > 0) ? y * stride : (src.Height - 1 - y) * absStride;
                    for (int x = 0; x < src.Width; x++)
                    {
                        int i = row + x * 4;
                        int b = buf[i], g = buf[i + 1], r = buf[i + 2];
                        if (r > 16 || g > 16 || b > 16)
                        {
                            if (x < minX) minX = x;
                            if (x > maxX) maxX = x;
                            if (y < minY) minY = y;
                            if (y > maxY) maxY = y;
                        }
                    }
                }
            }
            finally { src.UnlockBits(bd); }

            if (maxX < 0) throw new InvalidOperationException("source image is entirely black");

            int w = maxX - minX + 1;
            int h = maxY - minY + 1;
            int side = Math.Max(w, h);
            int cx = minX + w / 2;
            int cy = minY + h / 2;
            var square = new Rectangle(cx - side / 2, cy - side / 2, side, side);
            log.AppendLine("source=" + src.Width + "x" + src.Height + " content=" + w + "x" + h +
                           " circle_side=" + side + " crop=" + square.X + "," + square.Y);

            int[] sizes = new int[] { 16, 20, 24, 32, 40, 48, 64, 128, 256 };

            // Master first, at 1024 with padding.
            SavePng(src, square, 1024, padding, Path.Combine(outDir, "oap-logo-1024.png"));
            foreach (int s in sizes)
                SavePng(src, square, s, padding, Path.Combine(outDir, "oap-logo-" + s + ".png"));

            WriteIco(Path.Combine(outDir, "oap-logo-256.png"),
                     Path.Combine(outDir, "oap-logo-128.png"),
                     outDir, icoPath, sizes, log);
        }
        return log.ToString();
    }

    // Render at 4x with a hard ellipse clip, then downscale: clipping is not
    // anti-aliased, so this is what produces a smooth alpha edge.
    static void SavePng(Bitmap src, Rectangle square, int size, int padding, string path)
    {
        int big = Math.Max(size * 4, 64);
        using (var hi = new Bitmap(big, big, PixelFormat.Format32bppArgb))
        {
            using (var g = Graphics.FromImage(hi))
            {
                g.Clear(Color.Transparent);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                using (var clip = new GraphicsPath())
                {
                    clip.AddEllipse(0, 0, big - 1, big - 1);
                    g.SetClip(clip);
                    g.DrawImage(src, new Rectangle(0, 0, big, big), square, GraphicsUnit.Pixel);
                }
            }

            using (var outBmp = new Bitmap(size, size, PixelFormat.Format32bppArgb))
            {
                using (var g = Graphics.FromImage(outBmp))
                {
                    g.Clear(Color.Transparent);
                    g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                    g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                    g.SmoothingMode = SmoothingMode.HighQuality;
                    g.CompositingQuality = CompositingQuality.HighQuality;
                    g.DrawImage(hi, new Rectangle(0, 0, size, size));
                }
                outBmp.Save(path, ImageFormat.Png);
            }
        }
    }

    // ICO with DIB entries for <= 64 and PNG entries for 128 and 256. A DIB entry
    // is a BITMAPINFOHEADER whose height is doubled to cover the AND mask, then
    // bottom-up BGRA rows, then the mask. The mask is all zero because alpha is
    // carried in the 32bpp data.
    static void WriteIco(string png256, string png128, string outDir, string icoPath, int[] sizes, System.Text.StringBuilder log)
    {
        var blobs = new List<byte[]>();
        var dims = new List<int>();
        foreach (int s in sizes)
        {
            // DIB up to 64, PNG above it. System.Drawing's Icon class cannot decode
            // PNG-compressed entries and silently falls back to a smaller one, but
            // only a large explicit request is affected; Explorer and the shell read
            // PNG entries natively. Keeping 128 and 256 as DIB would add ~330 KB to
            // every packed output for no visible gain.
            byte[] data = (s >= 128)
                ? File.ReadAllBytes(Path.Combine(outDir, "oap-logo-" + s + ".png"))
                : DibBytes(Path.Combine(outDir, "oap-logo-" + s + ".png"), s);
            dims.Add(s);
            blobs.Add(data);
        }

        using (var fs = new FileStream(icoPath, FileMode.Create, FileAccess.Write))
        using (var w = new BinaryWriter(fs))
        {
            w.Write((ushort)0);          // reserved
            w.Write((ushort)1);          // type: icon
            w.Write((ushort)sizes.Length);
            int offset = 6 + 16 * sizes.Length;
            for (int i = 0; i < sizes.Length; i++)
            {
                w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i]));
                w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i]));
                w.Write((byte)0);        // palette
                w.Write((byte)0);        // reserved
                w.Write((ushort)1);      // planes
                w.Write((ushort)32);     // bits
                w.Write((uint)blobs[i].Length);
                w.Write((uint)offset);
                offset += blobs[i].Length;
            }
            foreach (var b in blobs) w.Write(b);
        }
        log.AppendLine("ico=" + Path.GetFileName(icoPath) + " entries=" + sizes.Length +
                       " bytes=" + new FileInfo(icoPath).Length);
    }

    static byte[] DibBytes(string pngPath, int size)
    {
        using (var bmp = new Bitmap(pngPath))
        using (var ms = new MemoryStream())
        using (var w = new BinaryWriter(ms))
        {
            w.Write((uint)40);
            w.Write((int)size);
            w.Write((int)(size * 2));
            w.Write((ushort)1);
            w.Write((ushort)32);
            w.Write((uint)0);
            w.Write((uint)(size * size * 4));
            w.Write((int)0); w.Write((int)0);
            w.Write((uint)0); w.Write((uint)0);

            for (int y = size - 1; y >= 0; y--)
                for (int x = 0; x < size; x++)
                {
                    Color c = bmp.GetPixel(x, y);
                    w.Write(c.B); w.Write(c.G); w.Write(c.R); w.Write(c.A);
                }

            int maskRow = ((size + 31) / 32) * 4;
            for (int y = 0; y < size; y++)
                for (int i = 0; i < maskRow; i++) w.Write((byte)0);

            w.Flush();
            return ms.ToArray();
        }
    }
}
'@

Add-Type -TypeDefinition $code -ReferencedAssemblies System.Drawing, System.Drawing.Primitives

$log = [BrandGen]::Run($Source, $OutDir, $IcoPath, $Padding)
Write-Host $log
