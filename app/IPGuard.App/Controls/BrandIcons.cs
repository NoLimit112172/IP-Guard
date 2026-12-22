using System.Windows.Media.Imaging;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace IPGuard.App.Controls;

/// <summary>
/// Probe marks from the original desktop panel and scalable navigation icons.
/// Zero emoji, crisp at 100% / 125% / 150% DPI.
/// </summary>
public static class BrandIcons
{
    public static FrameworkElement CreateShieldLogo(double size = 28, Brush? accentBrush = null)
    {
        var accent = accentBrush ?? new SolidColorBrush(Color.FromRgb(0x2E, 0xE6, 0xA6));
        var canvas = new Canvas { Width = 32, Height = 32 };

        // Outer faceted shield
        var outer = new Path
        {
            Data = Geometry.Parse("M 16,2 L 28,6.8 L 28,15.6 C 28,22.8 22.8,27.8 16,30.2 C 9.2,27.8 4,22.8 4,15.6 L 4,6.8 Z"),
            Fill = new LinearGradientBrush(
                Color.FromArgb(48, 0x2E, 0xE6, 0xA6),
                Color.FromArgb(18, 0x38, 0xBD, 0xF8),
                45),
            Stroke = accent,
            StrokeThickness = 2.0,
            StrokeLineJoin = PenLineJoin.Round
        };
        canvas.Children.Add(outer);

        // Inner facet highlight
        var inner = new Path
        {
            Data = Geometry.Parse("M 16,5.4 L 24.8,9 L 24.8,15.4 C 24.8,20.8 21,24.8 16,26.8 C 11,24.8 7.2,20.8 7.2,15.4 L 7.2,9 Z"),
            Stroke = new SolidColorBrush(Color.FromArgb(75, 0x38, 0xBD, 0xF8)),
            StrokeThickness = 1.0,
            StrokeLineJoin = PenLineJoin.Round
        };
        canvas.Children.Add(inner);

        // Crisp geometric checkmark / pulse
        var check = new Path
        {
            Data = Geometry.Parse("M 11.2,16.2 L 14.5,19.5 L 21.2,12.5"),
            Stroke = accent,
            StrokeThickness = 2.4,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            StrokeLineJoin = PenLineJoin.Round
        };
        canvas.Children.Add(check);

        return WrapViewbox(canvas, size);
    }

    public static FrameworkElement CreateProbeIcon(string probeId, double size = 26) => probeId switch
    {
        "claude" => CreateClaudeSunburst(size),
        "openai" => CreateOpenAiRosette(size),
        "cloudflare" => CreateCloudflareCloud(size),
        "cn" => CreateCnFiveStarCircle(size),
        _ => CreateNavIcon("globe", size, new SolidColorBrush(Color.FromRgb(0x38, 0xBD, 0xF8)))
    };

    private static readonly Lazy<BitmapImage> ClaudeMark = new(() => LoadMark("claude"));
    private static readonly Lazy<BitmapImage> CodexMark = new(() => LoadMark("codex"));

    private static BitmapImage LoadMark(string id)
    {
        var source = new BitmapImage(new Uri($"pack://application:,,,/IP-Guard;component/Assets/{id}.png"));
        source.Freeze();
        return source;
    }

    private static FrameworkElement CreateDesktopMark(BitmapImage bitmap, double size, bool padCodex)
    {
        var mark = new Grid { Width = size, Height = size };
        var image = new Image
        {
            Source = bitmap,
            Stretch = Stretch.Uniform,
            Margin = new Thickness(padCodex ? -2 * size / 19 : 0)
        };
        RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.HighQuality);
        mark.Children.Add(image);
        return mark;
    }

    public static FrameworkElement CreateClaudeSunburst(double size = 26) =>
        CreateDesktopMark(ClaudeMark.Value, size, false);

    public static FrameworkElement CreateOpenAiRosette(double size = 26) =>
        CreateDesktopMark(CodexMark.Value, size, true);

    public static FrameworkElement CreateCloudflareCloud(double size = 26) => new Path
    {
        Data = Geometry.Parse("M5 18 H19 A4 4 0 0 0 19 10 A7 7 0 0 0 6 9 A4.5 4.5 0 0 0 5 18 M9 14 H18"),
        Stretch = Stretch.Uniform,
        Width = size,
        Height = size,
        Stroke = new SolidColorBrush(Color.FromRgb(0xFF, 0xB1, 0x63)),
        StrokeThickness = size * 1.65 / 19,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        StrokeLineJoin = PenLineJoin.Round
    };

    public static FrameworkElement CreateCnFiveStarCircle(double size = 26)
    {
        var mark = new Grid { Width = 19, Height = 19 };
        mark.Children.Add(new Ellipse { Fill = new SolidColorBrush(Color.FromRgb(0xF3, 0x34, 0x3B)) });
        mark.Children.Add(new Path
        {
            Data = Geometry.Parse("M6.8 3.95 L8.12 7.58 L11.98 7.72 L8.94 10.1 L10 13.81 L6.8 11.65 L3.6 13.81 L4.66 10.1 L1.62 7.72 L5.48 7.58 Z M10.24 5.05 L10.59 4.01 L9.76 3.3 L10.85 3.31 L11.26 2.3 L11.59 3.34 L12.68 3.42 L11.8 4.06 L12.05 5.12 L11.17 4.48 Z M12.85 7.25 L13.69 6.56 L13.36 5.52 L14.28 6.1 L15.17 5.47 L14.9 6.53 L15.78 7.18 L14.69 7.24 L14.34 8.28 L13.94 7.26 Z M12.79 10.61 L13.87 10.45 L14.12 9.39 L14.61 10.37 L15.7 10.28 L14.92 11.05 L15.34 12.05 L14.37 11.55 L13.54 12.26 L13.72 11.18 Z M10.3 13.06 L11.27 13.54 L12.09 12.81 L11.93 13.89 L12.88 14.45 L11.8 14.63 L11.57 15.7 L11.06 14.73 L9.97 14.84 L10.73 14.06 Z"),
            Fill = new SolidColorBrush(Color.FromRgb(0xFF, 0xDF, 0x49))
        });
        return new Viewbox { Width = size, Height = size, Child = mark };
    }

    public static FrameworkElement CreateNavIcon(string kind, double size = 16, Brush? stroke = null)
    {
        var brush = stroke ?? (Application.Current?.TryFindResource("TextSecondaryBrush") as Brush) ?? Brushes.LightSlateGray;
        string pathData = kind switch
        {
            "overview" => "M 3,3 L 10,3 L 10,10 L 3,10 Z M 14,3 L 21,3 L 21,10 L 14,10 Z M 3,14 L 10,14 L 10,21 L 3,21 Z M 14,14 L 21,14 L 21,21 L 14,21 Z",
            "diagnostics" => "M 2,12 L 6,12 L 9,5 L 13,19 L 16,12 L 22,12",
            "breaker" => "M 13,2 L 4,14 L 11,14 L 10,22 L 20,10 L 13,10 Z",
            "statistics" => "M 4,20 L 4,13 M 10,20 L 10,8 M 16,20 L 16,11 M 21,20 L 21,4 M 2,20 L 22,20",
            "settings" => "M 4,7 L 20,7 M 4,17 L 20,17 M 9,4 L 9,10 M 15,14 L 15,20",
            "refresh" => "M 20,12 A 8,8 0 1 1 17.5,6.2 M 20,4 L 20,9 L 15,9",
            "copy" => "M 9,9 L 20,9 L 20,20 L 9,20 Z M 15,9 L 15,5 L 4,5 L 4,16 L 9,16",
            "save" => "M 5,3 L 17,3 L 21,7 L 21,21 L 3,21 L 3,3 Z M 7,3 L 7,9 L 15,9 L 15,3 M 7,21 L 7,14 L 17,14 L 17,21",
            "eye" => "M 2,12 C 5,6.5 9,5 12,5 C 15,5 19,6.5 22,12 C 19,17.5 15,19 12,19 C 9,19 5,17.5 2,12 Z M 12,9 A 3,3 0 1 1 11.99,9 Z",
            "eye-off" => "M 3,3 L 21,21 M 10.6,5.2 C 11.1,5.1 11.5,5 12,5 C 15,5 19,6.5 22,12 C 21.1,13.6 20,15 18.8,16 M 6.2,8.2 C 4.5,9.3 3.1,10.6 2,12 C 5,17.5 9,19 12,19 C 13.7,19 15.4,18.5 17,17.5",
            "sun" => "M 12,7 A 5,5 0 1 1 11.99,7 Z M 12,2 L 12,4 M 12,20 L 12,22 M 2,12 L 4,12 M 20,12 L 22,12 M 4.9,4.9 L 6.3,6.3 M 17.7,17.7 L 19.1,19.1 M 4.9,19.1 L 6.3,17.7 M 17.7,6.3 L 19.1,4.9",
            "moon" => "M 19.5,14.5 A 7.5,7.5 0 1 1 9.5,4.5 A 6,6 0 0 0 19.5,14.5 Z",
            "check-circle" => "M 12,2.5 A 9.5,9.5 0 1 1 11.99,2.5 Z M 8,12.5 L 11,15.5 L 16.5,9.5",
            "warn-triangle" => "M 12,3 L 22,20 L 2,20 Z M 12,9 L 12,14 M 12,17 L 12,17.6",
            "shield-small" => "M 12,2.5 L 20,5.5 L 20,11.8 C 20,16.8 16.5,20.2 12,21.8 C 7.5,20.2 4,16.8 4,11.8 L 4,5.5 Z",
            "dns" => "M 3,5 L 21,5 L 21,10 L 3,10 Z M 3,14 L 21,14 L 21,19 L 3,19 Z M 7,7.5 L 7.2,7.5 M 7,16.5 L 7.2,16.5",
            "stun" => "M 12,12 m -2,0 a 2,2 0 1,0 4,0 a 2,2 0 1,0 -4,0 M 7.8,7.8 A 6,6 0 0 0 7.8,16.2 M 16.2,7.8 A 6,6 0 0 1 16.2,16.2 M 4.8,4.8 A 10,10 0 0 0 4.8,19.2 M 19.2,4.8 A 10,10 0 0 1 19.2,19.2",
            _ => "M 12,2 A 10,10 0 1 1 11.99,2 Z M 2,12 L 22,12 M 12,2 C 15,6 15,18 12,22 C 9,18 9,6 12,2"
        };

        var canvas = new Canvas { Width = 24, Height = 24 };
        var path = new Path
        {
            Data = Geometry.Parse(pathData),
            Stroke = brush,
            StrokeThickness = 1.85,
            StrokeLineJoin = PenLineJoin.Round,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            Fill = Brushes.Transparent
        };
        canvas.Children.Add(path);
        return WrapViewbox(canvas, size);
    }

    private static Viewbox WrapViewbox(Canvas canvas, double size) => new()
    {
        Width = size,
        Height = size,
        Stretch = Stretch.Uniform,
        Child = canvas
    };
}
