using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using IPGuard.App;
using IPGuard.App.Services;
using IPGuard.Core.Models;
using IPGuard.Core.Services;

namespace IPGuard.RenderTests;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        // This path uses only in-memory fixtures, never the live service or a local state folder.
        if (args is ["--docs", var destination])
        {
            var docsApp = new IPGuard.App.App();
            docsApp.InitializeComponent();
            var now = new DateTimeOffset(new DateTime(2026, 10, 15, 16, 42, 18, DateTimeKind.Local));
            var snapshot = SyntheticDemoGenerator.CreateDemoSnapshot(now, forDocumentation: true);
            if (!snapshot.ServiceOnline || snapshot.Heartbeat.StartedAt.HasValue ||
                !string.IsNullOrEmpty(snapshot.SourceDirectory))
                throw new InvalidOperationException("Invalid offline documentation fixture.");

            Directory.CreateDirectory(destination);
            RenderPage(snapshot, "overview", true, true, 1280, 866, 120, Path.Combine(destination, "panel.png"));
            RenderPage(snapshot, "diagnostics", true, true, 1280, 958, 120, Path.Combine(destination, "diagnostics.png"));
            RenderPage(snapshot, "breaker", true, true, 1552, 620, 120, Path.Combine(destination, "breaker.png"));
            return 0;
        }

        // Determine project root (parent of app/)
        var projectRoot = args.Length > 0
            ? Path.GetFullPath(args[0])
            : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));

        var artifactsDir = Path.Combine(projectRoot, "artifacts");
        var iconPath = Path.Combine(projectRoot, "app", "IPGuard.App", "Assets", "ipguard.ico");
        Directory.CreateDirectory(artifactsDir);

        // 1. Always generate crisp multi-resolution shield .ico for IP-Guard.exe & Setup.exe
        AppIconGenerator.SaveMultiSizeIco(iconPath);
        Console.WriteLine($"[ICON] Generated {iconPath}");

        // 2. Initialize WPF Application resources without showing any window on desktop
        var app = new IPGuard.App.App();
        app.InitializeComponent();

        var fixedNow = new DateTimeOffset(2026, 12, 22, 16, 42, 18, TimeSpan.FromHours(8));
        var demoSnap = SyntheticDemoGenerator.CreateDemoSnapshot(fixedNow);

        // Build a synthetic "Real Read-Only with Missing/Stale data" snapshot to visually verify zero demo fallback
        var missingTempDir = Path.Combine(Path.GetTempPath(), "ipguard3-render-missing-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(missingTempDir);
        GuardSnapshot missingRealSnap;
        try
        {
            missingRealSnap = GuardStateLoader.LoadReal(missingTempDir, DataSourceMode.ProductionService, "本机守护", nowOverride: fixedNow);
        }
        finally
        {
            try { Directory.Delete(missingTempDir, true); } catch { }
        }

        // Render every required page completely offscreen (zero desktop window flashes!)
        // Test all 4 required widths: 920 / 960 (150% DPI) / 1100 / 1280 DIP!
        RenderPage(demoSnap, "overview", isDark: true, maskIp: true, 1280, 860, 96, Path.Combine(artifactsDir, "dashboard.png"));
        RenderPage(demoSnap, "overview", isDark: false, maskIp: true, 1280, 860, 96, Path.Combine(artifactsDir, "dashboard-light.png"));
        RenderPage(demoSnap, "diagnostics", isDark: true, maskIp: false, 1280, 880, 96, Path.Combine(artifactsDir, "diagnostics.png"));
        RenderPage(demoSnap, "breaker", isDark: true, maskIp: true, 1280, 860, 96, Path.Combine(artifactsDir, "breaker.png"));
        RenderPage(demoSnap, "statistics", isDark: true, maskIp: true, 1280, 860, 96, Path.Combine(artifactsDir, "statistics.png"));
        RenderPage(demoSnap, "settings", isDark: true, maskIp: true, 1280, 860, 96, Path.Combine(artifactsDir, "settings.png"));
        RenderPage(missingRealSnap, "overview", isDark: true, maskIp: true, 1280, 820, 96, Path.Combine(artifactsDir, "dashboard-missing-real.png"));
        RenderPage(demoSnap, "overview", isDark: true, maskIp: true, 920, 680, 96, Path.Combine(artifactsDir, "dashboard-920dip.png"));
        RenderPage(demoSnap, "overview", isDark: true, maskIp: true, 960, 680, 144, Path.Combine(artifactsDir, "dashboard-compact-150dpi.png"));
        RenderPage(demoSnap, "overview", isDark: true, maskIp: true, 1100, 760, 120, Path.Combine(artifactsDir, "dashboard-1100dip-125dpi.png"));

        Console.WriteLine("[RENDER] All 10 offscreen WPF pages rendered cleanly.");
        return 0;
    }

    // Check rendered labels as well as the report before writing a documentation image.
    private static void ValidateLabels(DependencyObject root)
    {
        string? text = root switch
        {
            TextBlock label => label.Text,
            TextBox input => input.Text,
            _ => null
        };
        if (text is not null && (RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern(text)
            || text.Contains('@') || text.Contains("演示") || text.Contains("后台待确认")))
            throw new InvalidDataException("Unexpected private data or fixture status in a screenshot label.");

        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
            ValidateLabels(VisualTreeHelper.GetChild(root, i));
    }

    private static void RenderPage(
        GuardSnapshot snapshot,
        string pageId,
        bool isDark,
        bool maskIp,
        int widthDip,
        int heightDip,
        double dpi,
        string outputPath)
    {
        var win = new MainWindow(enableTrayAndPolling: false);
        win.LoadSnapshotForOffscreenRender(snapshot, pageId, isDark, maskIp, isCompact: widthDip < 1180, isUltraCompact: widthDip < 980);

        // Detach root content from Window so we can render offscreen cleanly without ever calling win.Show()!
        var rootElement = (FrameworkElement)win.Content;
        win.Content = null;

        var host = new Border
        {
            Width = widthDip,
            Height = heightDip,
            Background = (Application.Current.TryFindResource("CanvasBrush") as Brush) ?? Brushes.Black,
            Child = rootElement
        };

        host.Measure(new Size(widthDip, heightDip));
        host.Arrange(new Rect(0, 0, widthDip, heightDip));
        host.UpdateLayout();
        if (snapshot.ServiceOnline) ValidateLabels(host);

        int pxW = (int)Math.Round(widthDip * dpi / 96.0);
        int pxH = (int)Math.Round(heightDip * dpi / 96.0);
        var rtb = new RenderTargetBitmap(pxW, pxH, dpi, dpi, PixelFormats.Pbgra32);
        rtb.Render(host);

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(rtb));
        using (var fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            encoder.Save(fs);
        }

        Console.WriteLine($"[RENDER] Saved {Path.GetFileName(outputPath)} ({pxW}x{pxH} @ {dpi} DPI)");
    }
}
