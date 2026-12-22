using System.Globalization;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using IPGuard.Core.Models;

namespace IPGuard.App.Controls;

/// <summary>
/// Real timestamp & millisecond axis latency trend chart for IP-Guard 3.0.
/// Renders crisp vector polylines, Y-axis ms ticks, X-axis timestamps, failure markers, and interactive hover readout.
/// </summary>
public sealed class LatencyTrendChart : FrameworkElement
{
    private IReadOnlyList<LatencyPoint> _points = Array.Empty<LatencyPoint>();
    private string _emptyMessage = "暂无逐轮耗时记录（需要 rounds.jsonl）";
    private bool _showClaude = true;
    private bool _showOpenAi = true;
    private bool _showCloudflare = true;
    private bool _showCn = true;
    private bool _isDark = true;
    private int _hoverIndex = -1;

    private static readonly Color ClaudeColor = Color.FromRgb(0xF0, 0x7A, 0x4A);
    private static readonly Color OpenAiColor = Color.FromRgb(0x2E, 0xE6, 0xA6);
    private static readonly Color CloudflareColor = Color.FromRgb(0xF5, 0xA6, 0x23);
    private static readonly Color CnColor = Color.FromRgb(0x38, 0xBD, 0xF8);
    private static readonly Color FailColor = Color.FromRgb(0xF8, 0x71, 0x71);

    public LatencyTrendChart()
    {
        SnapsToDevicePixels = true;
        ClipToBounds = true;
        MouseMove += OnMouseMove;
        MouseLeave += (_, _) =>
        {
            if (_hoverIndex != -1)
            {
                _hoverIndex = -1;
                InvalidateVisual();
            }
        };
    }

    public void SetData(IReadOnlyList<LatencyPoint> points, bool isDark, string? emptyMessage = null)
    {
        _points = points ?? Array.Empty<LatencyPoint>();
        _isDark = isDark;
        if (!string.IsNullOrWhiteSpace(emptyMessage))
            _emptyMessage = emptyMessage;
        _hoverIndex = -1;
        InvalidateVisual();
    }

    public void SetSeriesVisibility(bool claude, bool openAi, bool cloudflare, bool cn)
    {
        _showClaude = claude;
        _showOpenAi = openAi;
        _showCloudflare = cloudflare;
        _showCn = cn;
        InvalidateVisual();
    }

    private Rect GetPlotRect()
    {
        const double left = 54;
        const double right = 18;
        const double top = 14;
        const double bottom = 28;
        double w = Math.Max(10, ActualWidth - left - right);
        double h = Math.Max(10, ActualHeight - top - bottom);
        return new Rect(left, top, w, h);
    }

    private void OnMouseMove(object sender, MouseEventArgs e)
    {
        if (_points.Count == 0) return;
        var pos = e.GetPosition(this);
        var plot = GetPlotRect();
        if (!plot.Contains(pos))
        {
            if (_hoverIndex != -1) { _hoverIndex = -1; InvalidateVisual(); }
            return;
        }

        int idx = _points.Count == 1
            ? 0
            : (int)Math.Round((pos.X - plot.Left) / plot.Width * (_points.Count - 1));
        idx = Math.Clamp(idx, 0, _points.Count - 1);
        if (idx != _hoverIndex)
        {
            _hoverIndex = idx;
            InvalidateVisual();
        }
    }

    protected override void OnRender(DrawingContext dc)
    {
        base.OnRender(dc);
        double w = ActualWidth;
        double h = ActualHeight;
        if (w <= 20 || h <= 20) return;

        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var plot = GetPlotRect();

        var gridColor = _isDark ? Color.FromArgb(95, 0x2A, 0x41, 0x59) : Color.FromArgb(140, 0xCB, 0xD8, 0xE6);
        var axisTextBrush = new SolidColorBrush(_isDark ? Color.FromRgb(0x7E, 0x93, 0xAA) : Color.FromRgb(0x47, 0x55, 0x69));
        var emptyTextBrush = new SolidColorBrush(_isDark ? Color.FromRgb(0x88, 0x9C, 0xB3) : Color.FromRgb(0x64, 0x74, 0x8B));
        var typeface = new Typeface(new FontFamily("Microsoft YaHei UI, Segoe UI"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal);
        var monoTypeface = new Typeface(new FontFamily("Cascadia Mono, Consolas"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal);

        // Background subtle plot frame
        var plotBg = new SolidColorBrush(_isDark ? Color.FromArgb(40, 0x0A, 0x13, 0x1D) : Color.FromArgb(80, 0xF1, 0xF5, 0xF9));
        dc.DrawRoundedRectangle(plotBg, null, plot, 6, 6);

        if (_points.Count == 0)
        {
            var ft = new FormattedText(_emptyMessage, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, typeface, 12.5, emptyTextBrush, dpi);
            dc.DrawText(ft, new Point(plot.Left + (plot.Width - ft.Width) / 2.0, plot.Top + (plot.Height - ft.Height) / 2.0));
            return;
        }

        // Compute clean Y-axis ceiling (cap outliers smoothly so normal latency curve stays legible, while still showing true values in hover)
        var values = new List<int>();
        foreach (var p in _points)
        {
            if (_showClaude && p.ClaudeOk && p.ClaudeMs is > 0 and < 15000) values.Add(p.ClaudeMs.Value);
            if (_showOpenAi && p.OpenAiOk && p.OpenAiMs is > 0 and < 15000) values.Add(p.OpenAiMs.Value);
            if (_showCloudflare && p.CloudflareOk && p.CloudflareMs is > 0 and < 15000) values.Add(p.CloudflareMs.Value);
            if (_showCn && p.CnOk && p.CnMs is > 0 and < 15000) values.Add(p.CnMs.Value);
        }

        int maxVal = values.Count > 0 ? values.Max() : 1000;
        int yMax = ComputeNiceCeiling(maxVal);

        // Y-axis gridlines & labels (4 intervals)
        var gridPen = new Pen(new SolidColorBrush(gridColor), 1.0) { DashStyle = new DashStyle(new[] { 3.0, 4.0 }, 0) };
        gridPen.Freeze();

        const int yTicks = 4;
        for (int i = 0; i <= yTicks; i++)
        {
            double frac = (double)i / yTicks;
            double y = plot.Bottom - frac * plot.Height;
            int msLabel = (int)Math.Round(frac * yMax);

            dc.DrawLine(gridPen, new Point(plot.Left, y), new Point(plot.Right, y));
            var labelText = msLabel >= 1000 && msLabel % 1000 == 0
                ? $"{msLabel / 1000}s"
                : $"{msLabel}ms";
            var ft = new FormattedText(labelText, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, monoTypeface, 10.5, axisTextBrush, dpi);
            dc.DrawText(ft, new Point(plot.Left - ft.Width - 7, y - ft.Height / 2.0));
        }

        // X-axis timestamp ticks (up to 6 evenly spaced labels)
        bool spansMultipleDays = (_points[^1].Timestamp - _points[0].Timestamp).TotalHours > 26;
        string timeFmt = spansMultipleDays ? "MM-dd HH:mm" : "HH:mm";
        int xLabelCount = Math.Min(6, Math.Max(2, (int)(plot.Width / 110)));
        if (_points.Count == 1) xLabelCount = 1;

        for (int i = 0; i < xLabelCount; i++)
        {
            int idx = xLabelCount == 1
                ? 0
                : (int)Math.Round((double)i / (xLabelCount - 1) * (_points.Count - 1));
            double x = GetX(idx, plot);
            var tsText = _points[idx].Timestamp.ToLocalTime().ToString(timeFmt, CultureInfo.InvariantCulture);
            var ft = new FormattedText(tsText, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, monoTypeface, 10.5, axisTextBrush, dpi);
            double tx = Math.Clamp(x - ft.Width / 2.0, plot.Left, plot.Right - ft.Width);
            dc.DrawText(ft, new Point(tx, plot.Bottom + 7));
        }

        // Draw series polylines (order: CN -> Cloudflare -> OpenAI -> Claude on top)
        if (_showCn) DrawSeries(dc, plot, yMax, p => (p.CnOk, p.CnMs), CnColor, 1.5, fillArea: false);
        if (_showCloudflare) DrawSeries(dc, plot, yMax, p => (p.CloudflareOk, p.CloudflareMs), CloudflareColor, 1.5, fillArea: false);
        if (_showOpenAi) DrawSeries(dc, plot, yMax, p => (p.OpenAiOk, p.OpenAiMs), OpenAiColor, 1.75, fillArea: false);
        if (_showClaude) DrawSeries(dc, plot, yMax, p => (p.ClaudeOk, p.ClaudeMs), ClaudeColor, 2.2, fillArea: true);

        // Draw failure markers along top edge for non-pass rounds
        var failBrush = new SolidColorBrush(FailColor);
        var warnBrush = new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B));
        for (int i = 0; i < _points.Count; i++)
        {
            var pt = _points[i];
            if (pt.Verdict == "pass") continue;
            double x = GetX(i, plot);
            var markerBrush = pt.Verdict == "fail" ? failBrush : warnBrush;
            dc.DrawEllipse(markerBrush, null, new Point(x, plot.Top + 5), 3.2, 3.2);
        }

        // Hover crosshair & crisp readout card
        if (_hoverIndex >= 0 && _hoverIndex < _points.Count)
        {
            var hp = _points[_hoverIndex];
            double hx = GetX(_hoverIndex, plot);
            var crossPen = new Pen(new SolidColorBrush(_isDark ? Color.FromArgb(140, 0x94, 0xA3, 0xB8) : Color.FromArgb(140, 0x47, 0x55, 0x69)), 1.0);
            dc.DrawLine(crossPen, new Point(hx, plot.Top), new Point(hx, plot.Bottom));

            DrawHoverTooltip(dc, plot, hx, hp, typeface, monoTypeface, dpi);
        }
    }

    private void DrawSeries(
        DrawingContext dc,
        Rect plot,
        int yMax,
        Func<LatencyPoint, (bool Ok, int? Ms)> selector,
        Color color,
        double thickness,
        bool fillArea)
    {
        var pen = new Pen(new SolidColorBrush(color), thickness)
        {
            LineJoin = PenLineJoin.Round,
            StartLineCap = PenLineCap.Round,
            EndLineCap = PenLineCap.Round
        };
        pen.Freeze();

        var segments = new List<List<Point>>();
        var current = new List<Point>();

        for (int i = 0; i < _points.Count; i++)
        {
            var (ok, ms) = selector(_points[i]);
            if (ok && ms.HasValue && ms.Value > 0)
            {
                double clamped = Math.Min(ms.Value, yMax);
                double x = GetX(i, plot);
                double y = plot.Bottom - (clamped / yMax) * plot.Height;
                current.Add(new Point(x, y));
            }
            else
            {
                if (current.Count > 0)
                {
                    segments.Add(current);
                    current = new List<Point>();
                }
            }
        }
        if (current.Count > 0)
            segments.Add(current);

        foreach (var seg in segments)
        {
            if (seg.Count == 1)
            {
                dc.DrawEllipse(new SolidColorBrush(color), null, seg[0], 2.5, 2.5);
                continue;
            }

            if (fillArea)
            {
                var areaGeo = new StreamGeometry();
                using (var ctx = areaGeo.Open())
                {
                    ctx.BeginFigure(new Point(seg[0].X, plot.Bottom), true, true);
                    ctx.LineTo(seg[0], false, false);
                    for (int k = 1; k < seg.Count; k++)
                        ctx.LineTo(seg[k], false, false);
                    ctx.LineTo(new Point(seg[^1].X, plot.Bottom), false, false);
                }
                areaGeo.Freeze();
                var areaBrush = new LinearGradientBrush(
                    Color.FromArgb(_isDark ? (byte)52 : (byte)36, color.R, color.G, color.B),
                    Color.FromArgb(0, color.R, color.G, color.B),
                    90);
                dc.DrawGeometry(areaBrush, null, areaGeo);
            }

            var lineGeo = new StreamGeometry();
            using (var ctx = lineGeo.Open())
            {
                ctx.BeginFigure(seg[0], false, false);
                for (int k = 1; k < seg.Count; k++)
                    ctx.LineTo(seg[k], true, true);
            }
            lineGeo.Freeze();
            dc.DrawGeometry(null, pen, lineGeo);
        }
    }

    private void DrawHoverTooltip(
        DrawingContext dc,
        Rect plot,
        double hx,
        LatencyPoint pt,
        Typeface uiFace,
        Typeface monoFace,
        double dpi)
    {
        var lines = new List<(string Label, string Value, Color Dot)>
        {
            ("Claude", pt.ClaudeOk && pt.ClaudeMs.HasValue ? $"{pt.ClaudeMs.Value} ms" : "失败/缺失", ClaudeColor),
            ("OpenAI", pt.OpenAiOk && pt.OpenAiMs.HasValue ? $"{pt.OpenAiMs.Value} ms" : "失败/缺失", OpenAiColor),
            ("Cloudflare", pt.CloudflareOk && pt.CloudflareMs.HasValue ? $"{pt.CloudflareMs.Value} ms" : "失败/缺失", CloudflareColor),
            ("国内参考", pt.CnOk && pt.CnMs.HasValue ? $"{pt.CnMs.Value} ms" : "失败/缺失", CnColor)
        };

        const double boxW = 166;
        const double boxH = 104;
        double bx = hx + 12 + boxW > plot.Right ? hx - 12 - boxW : hx + 12;
        bx = Math.Clamp(bx, plot.Left + 4, plot.Right - boxW - 4);
        double by = plot.Top + 8;

        var bg = new SolidColorBrush(_isDark ? Color.FromArgb(242, 0x0E, 0x17, 0x22) : Color.FromArgb(248, 0xFF, 0xFF, 0xFF));
        var border = new Pen(new SolidColorBrush(_isDark ? Color.FromRgb(0x28, 0x3F, 0x57) : Color.FromRgb(0xCB, 0xD5, 0xE1)), 1.0);
        dc.DrawRoundedRectangle(bg, border, new Rect(bx, by, boxW, boxH), 8, 8);

        var titleBrush = new SolidColorBrush(_isDark ? Color.FromRgb(0xF1, 0xF5, 0xF9) : Color.FromRgb(0x0F, 0x17, 0x2A));
        var subBrush = new SolidColorBrush(_isDark ? Color.FromRgb(0x94, 0xA3, 0xB8) : Color.FromRgb(0x47, 0x55, 0x69));

        var header = $"{pt.Timestamp.ToLocalTime():MM-dd HH:mm} · {GuardCanonicalLabels.GetVerdictLabel(pt.Verdict)}";
        var hft = new FormattedText(header, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, uiFace, 11.0, titleBrush, dpi);
        dc.DrawText(hft, new Point(bx + 10, by + 7));

        double rowY = by + 27;
        foreach (var (label, value, dot) in lines)
        {
            dc.DrawEllipse(new SolidColorBrush(dot), null, new Point(bx + 14, rowY + 6), 3.2, 3.2);
            var lft = new FormattedText(label, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, uiFace, 10.5, subBrush, dpi);
            dc.DrawText(lft, new Point(bx + 22, rowY));

            var vft = new FormattedText(value, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, monoFace, 10.5, titleBrush, dpi);
            dc.DrawText(vft, new Point(bx + boxW - 10 - vft.Width, rowY));
            rowY += 17;
        }
    }

    private double GetX(int index, Rect plot)
    {
        if (_points.Count <= 1) return plot.Left + plot.Width / 2.0;
        return plot.Left + (double)index / (_points.Count - 1) * plot.Width;
    }

    private static int ComputeNiceCeiling(int rawMax)
    {
        if (rawMax <= 400) return 500;
        if (rawMax <= 800) return 1000;
        if (rawMax <= 1200) return 1500;
        if (rawMax <= 1800) return 2000;
        if (rawMax <= 2800) return 3000;
        if (rawMax <= 4500) return 5000;
        return ((rawMax / 1000) + 1) * 1000;
    }
}
