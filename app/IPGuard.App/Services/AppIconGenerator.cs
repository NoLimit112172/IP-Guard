using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using IPGuard.Core.Models;
using Color = System.Drawing.Color;
using LinearGradientBrush = System.Drawing.Drawing2D.LinearGradientBrush;
using Pen = System.Drawing.Pen;

namespace IPGuard.App.Services;

/// <summary>
/// Programmatically renders the IP-Guard 3.0 faceted shield icon at crisp high-DPI resolutions
/// for the application window, dynamic status-colored system tray icon, and multi-size .ico export.
/// </summary>
public static class AppIconGenerator
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public static Color GetStatusAccentColor(GuardHealthLevel level)
    {
        if (level == GuardHealthLevel.Blocked) return Color.FromArgb(248, 113, 113); // Coral Red
        if (level == GuardHealthLevel.Error) return Color.FromArgb(239, 68, 68);     // Crimson
        if (level == GuardHealthLevel.Warning) return Color.FromArgb(245, 158, 11);  // Amber
        if (level == GuardHealthLevel.NoData) return Color.FromArgb(148, 163, 184);  // Slate
        return Color.FromArgb(46, 230, 166); // Mint Green for Real healthy
    }

    public static Bitmap RenderShieldBitmap(int size, Color accentColor, bool isBlockedOrError = false, bool isWarning = false)
    {
        var bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.Clear(Color.Transparent);

        float s = size / 32f;

        using var shieldPath = CreateShieldPath(s, 0f);
        using var bgGrad = new LinearGradientBrush(
            new PointF(0, 0),
            new PointF(size, size),
            Color.FromArgb(255, 15, 29, 42),
            Color.FromArgb(255, 10, 18, 28));
        g.FillPath(bgGrad, shieldPath);

        // Subtle accent wash inside shield
        using var tintGrad = new LinearGradientBrush(
            new PointF(0, 0),
            new PointF(size, size),
            Color.FromArgb(62, accentColor.R, accentColor.G, accentColor.B),
            Color.FromArgb(12, accentColor.R, accentColor.G, accentColor.B));
        g.FillPath(tintGrad, shieldPath);

        // Crisp outer border
        using var outerPen = new Pen(accentColor, Math.Max(1.6f, 2.2f * s))
        {
            LineJoin = LineJoin.Round
        };
        g.DrawPath(outerPen, shieldPath);

        // Inner facet line
        using var innerPath = CreateShieldPath(s, 2.6f);
        using var innerPen = new Pen(Color.FromArgb(70, 255, 255, 255), Math.Max(0.8f, 0.9f * s))
        {
            LineJoin = LineJoin.Round
        };
        g.DrawPath(innerPen, innerPath);

        // Center glyph
        using var glyphPen = new Pen(accentColor, Math.Max(1.8f, 2.6f * s))
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round,
            LineJoin = LineJoin.Round
        };

        if (isBlockedOrError)
        {
            // Shield X glyph
            g.DrawLine(glyphPen, 11.5f * s, 11.5f * s, 20.5f * s, 20.5f * s);
            g.DrawLine(glyphPen, 20.5f * s, 11.5f * s, 11.5f * s, 20.5f * s);
        }
        else if (isWarning)
        {
            // Exclamation mark
            g.DrawLine(glyphPen, 16f * s, 10f * s, 16f * s, 17.5f * s);
            using var dotBrush = new SolidBrush(accentColor);
            float dr = Math.Max(1.3f, 1.6f * s);
            g.FillEllipse(dotBrush, 16f * s - dr, 21.3f * s - dr, dr * 2, dr * 2);
        }
        else
        {
            // Crisp checkmark
            g.DrawLines(glyphPen, new[]
            {
                new PointF(10.8f * s, 16.2f * s),
                new PointF(14.4f * s, 19.8f * s),
                new PointF(21.4f * s, 12.2f * s)
            });
        }

        return bmp;
    }

    public static Icon CreateTrayIcon(GuardHealthLevel level)
    {
        var accent = GetStatusAccentColor(level);
        bool blocked = level is GuardHealthLevel.Blocked or GuardHealthLevel.Error;
        bool warn = level is GuardHealthLevel.Warning or GuardHealthLevel.NoData;

        using var bmp = RenderShieldBitmap(32, accent, blocked, warn);
        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var raw = Icon.FromHandle(hIcon);
            return (Icon)raw.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    public static ImageSource CreateWindowIcon(GuardHealthLevel level = GuardHealthLevel.Healthy)
    {
        var accent = level == GuardHealthLevel.Healthy
            ? Color.FromArgb(46, 230, 166)
            : GetStatusAccentColor(level);

        using var bmp = RenderShieldBitmap(64, accent,
            level is GuardHealthLevel.Blocked or GuardHealthLevel.Error,
            level is GuardHealthLevel.Warning);

        var hBitmap = bmp.GetHbitmap();
        try
        {
            var src = Imaging.CreateBitmapSourceFromHBitmap(
                hBitmap,
                IntPtr.Zero,
                Int32Rect.Empty,
                BitmapSizeOptions.FromEmptyOptions());
            src.Freeze();
            return src;
        }
        finally
        {
            DeleteObject(hBitmap);
        }
    }

    /// <summary>
    /// Writes a standard multi-resolution PNG-in-ICO file for native Windows Explorer & taskbar rendering.
    /// </summary>
    public static void SaveMultiSizeIco(string outputPath)
    {
        var sizes = new[] { 16, 24, 32, 48, 64, 128, 256 };
        var pngBlobs = new List<(int Size, byte[] Data)>();
        var mint = Color.FromArgb(46, 230, 166);

        foreach (var sz in sizes)
        {
            using var bmp = RenderShieldBitmap(sz, mint);
            using var ms = new MemoryStream();
            bmp.Save(ms, ImageFormat.Png);
            pngBlobs.Add((sz, ms.ToArray()));
        }

        Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);
        using var fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None);
        using var bw = new BinaryWriter(fs);

        // ICONDIR header
        bw.Write((ushort)0);
        bw.Write((ushort)1);
        bw.Write((ushort)pngBlobs.Count);

        int offset = 6 + pngBlobs.Count * 16;
        foreach (var (sz, data) in pngBlobs)
        {
            bw.Write((byte)(sz >= 256 ? 0 : sz));
            bw.Write((byte)(sz >= 256 ? 0 : sz));
            bw.Write((byte)0);
            bw.Write((byte)0);
            bw.Write((ushort)1);
            bw.Write((ushort)32);
            bw.Write(data.Length);
            bw.Write(offset);
            offset += data.Length;
        }

        foreach (var (_, data) in pngBlobs)
            bw.Write(data);
    }

    private static GraphicsPath CreateShieldPath(float s, float inset)
    {
        float top = (2.2f + inset) * s;
        float left = (4.2f + inset) * s;
        float right = (27.8f - inset) * s;
        float shoulderY = (6.8f + inset * 0.7f) * s;
        float midY = (15.6f - inset * 0.1f) * s;
        float bottom = (30.0f - inset * 1.1f) * s;
        float cx = 16f * s;

        var path = new GraphicsPath();
        path.AddLine(cx, top, right, shoulderY);
        path.AddLine(right, shoulderY, right, midY);
        path.AddBezier(right, midY, right, 22.8f * s - inset * 0.6f * s, 22.2f * s - inset * 0.4f * s, 27.6f * s - inset * 0.9f * s, cx, bottom);
        path.AddBezier(cx, bottom, 9.8f * s + inset * 0.4f * s, 27.6f * s - inset * 0.9f * s, left, 22.8f * s - inset * 0.6f * s, left, midY);
        path.AddLine(left, midY, left, shoulderY);
        path.CloseFigure();
        return path;
    }

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(IntPtr hObject);
}
