using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using IPGuard.App.Controls;
using IPGuard.Core.Models;
using IPGuard.Core.Services;

namespace IPGuard.App.Views;

public sealed record PageActionCallbacks(
    Action<string> NavigateTo,
    Action CopyRedactedDiagnostics,
    Action OpenDiagnosticsDialog,
    Action SaveDiagnosticsToFile,
    Action<bool> ToggleChartWindow7d,
    Action<bool> ToggleStatsWindow7d,
    Action<bool> ToggleDiagnostics7d,
    Action<bool> SetThemeDark,
    Action<int> SetRefreshInterval,
    Action<bool> SetMinimizeToTray,
    Action<bool> SetNotifyOnStatusChange,
    Action<bool> SetMaskIpByDefault,
    Action RefreshNow);

public sealed class PageRenderContext
{
    public Action<bool>? RequestManual { get; init; }
    public required GuardSnapshot Snapshot { get; init; }
    public required PortableSettings Settings { get; init; }
    public required bool IsDark { get; init; }
    public required bool IsCompact { get; init; }
    public required bool IsUltraCompact { get; init; }
    public required bool MaskIp { get; init; }
    public required bool OverviewChart7d { get; init; }
    public required bool Stats7d { get; init; }
    public required bool DiagnosticsInclude7d { get; init; }
    public required string PortableSettingsPath { get; init; }
    public required string? FeedbackBannerText { get; init; }
    public required PageActionCallbacks Actions { get; init; }
}

public static partial class PageRenderer
{
    // =========================================================================
    // PAGE 1: OVERVIEW (总览)
    // =========================================================================
    public static UIElement BuildOverviewPage(PageRenderContext ctx)
    {
        var snap = ctx.Snapshot;
        var root = new StackPanel();

        if (!string.IsNullOrWhiteSpace(ctx.FeedbackBannerText))
            root.Children.Add(CreateInfoStrip(ctx.FeedbackBannerText, "AccentMint"));

        // 1. Hero Status Card
        root.Children.Add(BuildHeroCard(ctx));

        // 2. Real Latency Trend Chart Card
        root.Children.Add(BuildLatencyChartCard(ctx));

        // 3. Four Probe Cards
        root.Children.Add(BuildFourProbeCardsSection(ctx));

        // 4. Bottom Split: Event Timeline + Network & Firewall Summary (stack on narrow < 980 DIP)
        if (ctx.IsUltraCompact)
        {
            var tCard = (Border)BuildTimelineCard(ctx);
            tCard.Margin = new Thickness(0, 12, 0, 12);
            root.Children.Add(tCard);
            root.Children.Add(BuildCompactNetworkFirewallCard(ctx));
        }
        else
        {
            var bottomGrid = new Grid { Margin = new Thickness(0, 12, 0, 0) };
            bottomGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.25, GridUnitType.Star) });
            bottomGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            bottomGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });

            var timelineCard = BuildTimelineCard(ctx);
            Grid.SetColumn(timelineCard, 0);
            bottomGrid.Children.Add(timelineCard);

            var netFwCard = BuildCompactNetworkFirewallCard(ctx);
            Grid.SetColumn(netFwCard, 2);
            bottomGrid.Children.Add(netFwCard);

            root.Children.Add(bottomGrid);
        }
        return root;
    }

    private static UIElement BuildHeroCard(PageRenderContext ctx)
    {
        var snap = ctx.Snapshot;
        var (toneKey, pillText) = snap.HealthLevel switch
        {
            GuardHealthLevel.Healthy => ("AccentMint", "守护运行中"),
            GuardHealthLevel.Blocked => ("Danger", snap.State.Manual ? "手动熔断锁定" : "已触发自动熔断"),
            GuardHealthLevel.Error => ("Danger", "状态或执行异常"),
            GuardHealthLevel.Warning => ("Warn", snap.HeartbeatHealth == HeartbeatHealth.Stale ? "心跳过期 · 需核实" : "待确认 / 数据不足"),
            _ => ("Warn", "暂无有效状态数据")
        };

        var card = new Border
        {
            Background = GetBrush("HeroBackgroundBrush"),
            BorderBrush = GetBrush(toneKey + "BorderBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(14),
            Padding = new Thickness(20, 14, 20, 14),
            Margin = new Thickness(0, 0, 0, 12),
            ClipToBounds = true
        };

        var outerGrid = new Grid();
        outerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        outerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        // Decorative subtle vector radar arcs on the right side (clean geometric aesthetic)
        var decoCanvas = new Canvas
        {
            Width = 220,
            Height = 115,
            HorizontalAlignment = HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center,
            IsHitTestVisible = false,
            Opacity = ctx.IsDark ? 0.34 : 0.24
        };
        var accentBrush = GetBrush(toneKey + "Brush");
        foreach (var r in new[] { 38.0, 68.0, 98.0 })
        {
            var ring = new Ellipse
            {
                Width = r * 2,
                Height = r * 2,
                Stroke = accentBrush,
                StrokeThickness = 1.0,
                StrokeDashArray = new DoubleCollection { 3, 4 }
            };
            Canvas.SetLeft(ring, 145 - r);
            Canvas.SetTop(ring, 58 - r);
            decoCanvas.Children.Add(ring);
        }
        // Subtle constellation dots
        foreach (var (dx, dy, dr) in new[] { (145.0, 58.0, 4.0), (105.0, 32.0, 3.0), (186.0, 40.0, 2.8), (118.0, 88.0, 2.6) })
        {
            var dot = new Ellipse { Width = dr * 2, Height = dr * 2, Fill = accentBrush };
            Canvas.SetLeft(dot, dx - dr);
            Canvas.SetTop(dot, dy - dr);
            decoCanvas.Children.Add(dot);
        }
        Grid.SetColumnSpan(decoCanvas, 2);
        outerGrid.Children.Add(decoCanvas);

        // Left: Status badge + Headline + Subheadline + Meta pills
        var leftStack = new StackPanel();
        var topPills = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
        topPills.Children.Add(CreateBadge(pillText, toneKey, showDot: true));

        var routeText = snap.State.Route == "proxy" ? "本机代理" : GuardCanonicalLabels.GetRouteLabel(snap.State.Route);
        topPills.Children.Add(CreateNeutralChip(routeText, marginLeft: 8));

        var hbText = snap.HeartbeatHealth switch
        {
            HeartbeatHealth.Healthy => snap.HeartbeatAgeSeconds.HasValue ? $"心跳正常 · {Math.Max(0, (int)Math.Round(snap.HeartbeatAgeSeconds.Value))}s 前" : "心跳正常",
            HeartbeatHealth.Stale => "心跳过期（>15s）",
            HeartbeatHealth.Unreadable => "心跳无法读取",
            _ => "无心跳文件"
        };
        topPills.Children.Add(CreateNeutralChip(hbText, marginLeft: 8));
        leftStack.Children.Add(topPills);

        leftStack.Children.Add(new TextBlock
        {
            Text = snap.Headline,
            FontSize = 23,
            FontWeight = FontWeights.Bold,
            Foreground = GetBrush("TextPrimaryBrush"),
            TextWrapping = TextWrapping.Wrap
        });

        leftStack.Children.Add(new TextBlock
        {
            Text = snap.Subheadline,
            FontSize = 12.5,
            Foreground = GetBrush("TextSecondaryBrush"),
            Margin = new Thickness(0, 6, 0, 0),
            TextWrapping = TextWrapping.Wrap
        });

        // Notices strip if stale / missing / partial
        if (snap.DiagnosticNotices.Count > 0)
        {
            var noticeColor = "Warn";
            var noticeBox = new Border
            {
                Background = GetBrush(noticeColor + "SoftBrush"),
                BorderBrush = GetBrush(noticeColor + "BorderBrush"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 10, 0, 0)
            };
            noticeBox.Child = new TextBlock
            {
                Text = string.Join("  ·  ", snap.DiagnosticNotices.Take(2)),
                FontSize = 11.5,
                Foreground = GetBrush(noticeColor + "Brush"),
                TextWrapping = TextWrapping.Wrap
            };
            leftStack.Children.Add(noticeBox);
        }

        Grid.SetColumn(leftStack, 0);
        outerGrid.Children.Add(leftStack);

        // Right: Compact 24h KPI pill summary
        var rightStack = new StackPanel
        {
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(16, 0, 0, 0)
        };
        var s24 = snap.Stats24h;
        var kpiCard = new Border
        {
            Background = GetBrush("CardBrush"),
            BorderBrush = GetBrush("BorderBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(14, 10, 14, 10),
            MinWidth = 210
        };
        var kpiStack = new StackPanel();
        kpiStack.Children.Add(new TextBlock
        {
            Text = "近 24 小时守护摘要",
            FontSize = 11,
            Foreground = GetBrush("TextMutedBrush")
        });
        var kpiRow = new Grid { Margin = new Thickness(0, 8, 0, 0) };
        kpiRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        kpiRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        kpiRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        AddMiniStat(kpiRow, 0, s24.Blocks.ToString(), "熔断", s24.Blocks > 0 ? "DangerBrush" : "AccentMintBrush");
        AddMiniStat(kpiRow, 1, s24.AllDownChecks.ToString(), "全失败", s24.AllDownChecks > 0 ? "WarnBrush" : "TextPrimaryBrush");
        AddMiniStat(kpiRow, 2, s24.ClaudeOnlyChecks.ToString(), "单 Claude", s24.ClaudeOnlyChecks > 0 ? "WarnBrush" : "TextPrimaryBrush");
        kpiStack.Children.Add(kpiRow);

        var lastCheckStr = snap.State.LastComplete.HasValue
            ? $"最近检测 {snap.State.LastComplete.Value.ToLocalTime():HH:mm:ss}"
            : "最近检测 --";
        kpiStack.Children.Add(new TextBlock
        {
            Text = lastCheckStr,
            FontSize = 11,
            FontFamily = GetFont("MonoFont"),
            Foreground = GetBrush("TextSecondaryBrush"),
            Margin = new Thickness(0, 8, 0, 0)
        });

        kpiCard.Child = kpiStack;
        rightStack.Children.Add(kpiCard);
        Grid.SetColumn(rightStack, 1);
        outerGrid.Children.Add(rightStack);

        card.Child = outerGrid;
        return card;
    }

    private static UIElement BuildLatencyChartCard(PageRenderContext ctx)
    {
        var stats = ctx.OverviewChart7d ? ctx.Snapshot.Stats7d : ctx.Snapshot.Stats24h;
        var card = CreateCard(marginBottom: 12);
        card.Padding = new Thickness(18, 13, 18, 12);
        var stack = new StackPanel();

        var chart = new LatencyTrendChart { Height = 166 };
        bool showClaude = true, showOpenAi = true, showCf = true, showCn = true;
        void UpdateSeries() => chart.SetSeriesVisibility(showClaude, showOpenAi, showCf, showCn);

        var titleStack = new StackPanel();
        titleStack.Children.Add(new TextBlock
        {
            Text = "探针延迟（毫秒）",
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush")
        });

        string coverageText;
        if (stats.HasRoundRecords && stats.FirstRoundTimestamp.HasValue && stats.LastRoundTimestamp.HasValue)
        {
            var prefix = "逐轮记录";
            coverageText = $"{prefix} {stats.RoundCount} 轮 · 覆盖 {stats.FirstRoundTimestamp.Value.ToLocalTime():MM-dd HH:mm} 至 {stats.LastRoundTimestamp.Value.ToLocalTime():MM-dd HH:mm}";
            if (stats.PartialRoundData) coverageText += "（含坏行已跳过）";
        }
        else
        {
            coverageText = "此时间段内暂无逐轮检测记录";
        }

        titleStack.Children.Add(new TextBlock
        {
            Text = coverageText,
            FontSize = 11.5,
            Foreground = GetBrush("TextMutedBrush"),
            Margin = new Thickness(0, 2, 0, 0),
            TextWrapping = TextWrapping.Wrap
        });

        var rightWrap = new WrapPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        rightWrap.Children.Add(CreateLegendToggle("Claude", Color.FromRgb(0xF0, 0x7A, 0x4A), true, v => { showClaude = v; UpdateSeries(); }));
        rightWrap.Children.Add(CreateLegendToggle("OpenAI", Color.FromRgb(0x2E, 0xE6, 0xA6), true, v => { showOpenAi = v; UpdateSeries(); }));
        rightWrap.Children.Add(CreateLegendToggle("Cloudflare", Color.FromRgb(0xF5, 0xA6, 0x23), true, v => { showCf = v; UpdateSeries(); }));
        rightWrap.Children.Add(CreateLegendToggle("国内参考", Color.FromRgb(0x38, 0xBD, 0xF8), true, v => { showCn = v; UpdateSeries(); }));

        var segBorder = new Border
        {
            Background = GetBrush("ElevatedBrush"),
            BorderBrush = GetBrush("BorderBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(2),
            Margin = new Thickness(8, 0, 0, 0)
        };
        var segPanel = new StackPanel { Orientation = Orientation.Horizontal };
        var r24 = new RadioButton { Content = "24 小时", Style = GetStyle("SegmentRadio"), GroupName = "OverviewChartRange", IsChecked = !ctx.OverviewChart7d };
        var r7d = new RadioButton { Content = "7 天", Style = GetStyle("SegmentRadio"), GroupName = "OverviewChartRange", IsChecked = ctx.OverviewChart7d };
        r24.Click += (_, _) => ctx.Actions.ToggleChartWindow7d(false);
        r7d.Click += (_, _) => ctx.Actions.ToggleChartWindow7d(true);
        segPanel.Children.Add(r24);
        segPanel.Children.Add(r7d);
        segBorder.Child = segPanel;
        rightWrap.Children.Add(segBorder);

        if (ctx.IsCompact)
        {
            stack.Children.Add(titleStack);
            rightWrap.Margin = new Thickness(0, 8, 0, 8);
            stack.Children.Add(rightWrap);
        }
        else
        {
            var header = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            Grid.SetColumn(titleStack, 0);
            header.Children.Add(titleStack);
            Grid.SetColumn(rightWrap, 1);
            header.Children.Add(rightWrap);
            stack.Children.Add(header);
        }

        chart.SetData(stats.LatencySeries, ctx.IsDark, "等待后台写入逐轮检测记录。");
        stack.Children.Add(chart);

        card.Child = stack;
        return card;
    }

    private static UIElement BuildFourProbeCardsSection(PageRenderContext ctx)
    {
        var snap = ctx.Snapshot;
        var probesByName = snap.State.Probes
            .GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key.ToLowerInvariant(), g => g.First());

        var distinctIps = snap.State.Probes
            .Where(p => p.Ok && !string.IsNullOrEmpty(p.Ip))
            .Select(p => p.Ip)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var grid = new Grid();
        if (ctx.IsCompact)
        {
            // Responsive 2x2 grid for compact windows / 150% DPI so zero labels clip!
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(10) });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            int idx = 0;
            foreach (var (id, label) in GuardCanonicalLabels.OrderedProbes)
            {
                probesByName.TryGetValue(id, out var probe);
                var card = BuildSingleProbeCard(id, label, probe, ctx.MaskIp, distinctIps);
                Grid.SetRow(card, (idx / 2) * 2);
                Grid.SetColumn(card, (idx % 2) * 2);
                grid.Children.Add(card);
                idx++;
            }
        }
        else
        {
            for (int c = 0; c < 4; c++)
            {
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                if (c < 3) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            }

            int colIndex = 0;
            foreach (var (id, label) in GuardCanonicalLabels.OrderedProbes)
            {
                probesByName.TryGetValue(id, out var probe);
                var card = BuildSingleProbeCard(id, label, probe, ctx.MaskIp, distinctIps);
                Grid.SetColumn(card, colIndex * 2);
                grid.Children.Add(card);
                colIndex++;
            }
        }

        return grid;
    }

    private static Border BuildSingleProbeCard(
        string id,
        string label,
        ProbeSample? probe,
        bool maskIp,
        List<string> distinctIps)
    {
        string statusTone;
        string statusText;
        if (probe is null)
        {
            statusTone = "Warn";
            statusText = "无样本";
        }
        else if (probe.Ok && !probe.Fallback)
        {
            statusTone = "AccentMint";
            statusText = "主探针通过";
        }
        else if (probe.Ok && probe.Fallback)
        {
            statusTone = "AccentIce";
            statusText = "备用通过";
        }
        else
        {
            statusTone = "Danger";
            statusText = "探测失败";
        }

        var card = new Border
        {
            Background = GetBrush("CardBrush"),
            BorderBrush = GetBrush("BorderBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(14, 13, 14, 13)
        };

        var stack = new StackPanel();

        // Top row: Brand Icon + Name + Status Pill
        var top = new Grid();
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var icon = BrandIcons.CreateProbeIcon(id, 26);
        Grid.SetColumn(icon, 0);
        top.Children.Add(icon);

        var nameText = new TextBlock
        {
            Text = label,
            FontSize = 13.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(9, 0, 6, 0),
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        Grid.SetColumn(nameText, 1);
        top.Children.Add(nameText);

        var badge = CreateBadge(statusText, statusTone, showDot: false, fontSize: 10.5);
        Grid.SetColumn(badge, 2);
        top.Children.Add(badge);
        stack.Children.Add(top);

        // IP address line
        string ipDisplay = FormatIpDisplay(probe?.Ip, maskIp, distinctIps);
        stack.Children.Add(new TextBlock
        {
            Text = ipDisplay,
            FontFamily = GetFont("MonoFont"),
            FontSize = 13.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = probe?.Ok == true ? GetBrush("TextPrimaryBrush") : GetBrush("TextMutedBrush"),
            Margin = new Thickness(0, 11, 0, 0),
            TextTrimming = TextTrimming.CharacterEllipsis
        });

        // Latency + Region + Attempts meta row
        var meta = new Grid { Margin = new Thickness(0, 8, 0, 0) };
        meta.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        meta.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        string msText = probe is null
            ? "耗时 --"
            : (probe.ElapsedMs > 0 ? FormatLatency(probe.ElapsedMs) : "耗时 --");
        if (probe is not null && probe.Attempts > 1)
            msText += $" · 重试 {probe.Attempts - 1} 次";

        var leftMeta = new TextBlock
        {
            Text = msText,
            FontSize = 11.5,
            Foreground = GetBrush("TextSecondaryBrush"),
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        Grid.SetColumn(leftMeta, 0);
        meta.Children.Add(leftMeta);

        string rightText = probe is not null && !probe.Ok && probe.CurlExit.HasValue && probe.CurlExit.Value != 0
            ? GuardCanonicalLabels.GetCurlExitLabel(probe.CurlExit)
            : GuardCanonicalLabels.GetCountryDisplay(probe?.Loc);

        var rightMeta = new TextBlock
        {
            Text = rightText,
            FontSize = 11.5,
            FontWeight = FontWeights.Medium,
            Foreground = (probe is not null && !probe.Ok) ? GetBrush("DangerBrush") : GetBrush("TextMutedBrush"),
            Margin = new Thickness(6, 0, 0, 0)
        };
        Grid.SetColumn(rightMeta, 1);
        meta.Children.Add(rightMeta);
        stack.Children.Add(meta);

        card.Child = stack;
        return card;
    }

    private static UIElement BuildTimelineCard(PageRenderContext ctx)
    {
        var s24 = ctx.Snapshot.Stats24h;
        var s7d = ctx.Snapshot.Stats7d;
        var events = s24.TimelineEvents.Count > 0 ? s24.TimelineEvents : s7d.TimelineEvents;
        bool showing7dFallback = s24.TimelineEvents.Count == 0 && s7d.TimelineEvents.Count > 0;

        var card = CreateCard(marginBottom: 0);
        var stack = new StackPanel();

        var head = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var titleStack = new StackPanel();
        titleStack.Children.Add(new TextBlock
        {
            Text = showing7dFallback ? "事件时间线（近 7 天）" : "事件时间线（近 24 小时）",
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush")
        });
        titleStack.Children.Add(new TextBlock
        {
            Text = "仅展示控制器熔断与解除主事件，避免与单轮失败重复计数",
            FontSize = 11.5,
            Foreground = GetBrush("TextMutedBrush"),
            Margin = new Thickness(0, 2, 0, 0)
        });
        Grid.SetColumn(titleStack, 0);
        head.Children.Add(titleStack);

        var moreBtn = new Button
        {
            Content = "熔断中心 →",
            Style = GetStyle("GhostButton"),
            Padding = new Thickness(10, 4, 10, 4),
            FontSize = 11.5,
            VerticalAlignment = VerticalAlignment.Center
        };
        moreBtn.Click += (_, _) => ctx.Actions.NavigateTo("breaker");
        Grid.SetColumn(moreBtn, 1);
        head.Children.Add(moreBtn);
        stack.Children.Add(head);

        if (events.Count == 0)
        {
            stack.Children.Add(CreateEmptyBox("暂无熔断或解除事件记录。"));
        }
        else
        {
            var list = events.TakeLast(6).Reverse().ToList();
            for (int i = 0; i < list.Count; i++)
            {
                var ev = list[i];
                var row = new Grid { Margin = new Thickness(0, i == 0 ? 2 : 7, 0, 0) };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(18) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(122) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var dot = new Ellipse
                {
                    Width = 8,
                    Height = 8,
                    Fill = ev.IsBlock ? GetBrush("DangerBrush") : GetBrush("AccentMintBrush"),
                    VerticalAlignment = VerticalAlignment.Center,
                    HorizontalAlignment = HorizontalAlignment.Left
                };
                Grid.SetColumn(dot, 0);
                row.Children.Add(dot);

                var ts = new TextBlock
                {
                    Text = ev.Timestamp.ToLocalTime().ToString("MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                    FontFamily = GetFont("MonoFont"),
                    FontSize = 11.5,
                    Foreground = GetBrush("TextMutedBrush"),
                    VerticalAlignment = VerticalAlignment.Center
                };
                Grid.SetColumn(ts, 1);
                row.Children.Add(ts);

                var desc = new TextBlock
                {
                    Text = ev.IsBlock ? $"触发熔断 · {ev.ReasonLabel}" : ev.ReasonLabel,
                    FontSize = 12.5,
                    FontWeight = ev.IsBlock ? FontWeights.SemiBold : FontWeights.Normal,
                    Foreground = GetBrush("TextPrimaryBrush"),
                    VerticalAlignment = VerticalAlignment.Center,
                    TextTrimming = TextTrimming.CharacterEllipsis
                };
                Grid.SetColumn(desc, 2);
                row.Children.Add(desc);

                var kindLabel = ev.Kind switch
                {
                    "manual" => "手动",
                    "stale" => "过期保护",
                    "reconcile" => "对账",
                    _ => "自动"
                };
                var kindBadge = CreateBadge(kindLabel, ev.IsBlock ? "Danger" : "AccentMint", showDot: false, fontSize: 10.5);
                Grid.SetColumn(kindBadge, 3);
                row.Children.Add(kindBadge);

                stack.Children.Add(row);
            }
        }

        card.Child = stack;
        return card;
    }

    private static UIElement BuildCompactNetworkFirewallCard(PageRenderContext ctx)
    {
        var snap = ctx.Snapshot;
        var card = CreateCard(marginBottom: 0);
        var stack = new StackPanel();

        var head = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        head.Children.Add(new TextBlock
        {
            Text = "网络与防火墙核验",
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush"),
            VerticalAlignment = VerticalAlignment.Center
        });

        var diagBtn = new Button
        {
            Content = "详细诊断 →",
            Style = GetStyle("GhostButton"),
            Padding = new Thickness(10, 4, 10, 4),
            FontSize = 11.5
        };
        diagBtn.Click += (_, _) => ctx.Actions.NavigateTo("diagnostics");
        Grid.SetColumn(diagBtn, 1);
        head.Children.Add(diagBtn);
        stack.Children.Add(head);

        // DNS row
        var dns = snap.State.Dns;
        var (dnsLabel, dnsTone) = dns?.Status switch
        {
            "ok" => ("通过", "AccentMint"),
            "leak" => ("发现异常", "Danger"),
            _ => ("未知", "Warn")
        };
        var dnsSub = dns is null
            ? "暂无 DNS 采样记录"
            : $"最近采样 · {(dns.Timestamp.HasValue ? dns.Timestamp.Value.ToLocalTime().ToString("HH:mm:ss") : "时间未知")}";
        stack.Children.Add(CreateAuxRow("dns", "DNS 解析核验", dnsSub, dnsLabel, dnsTone));

        // STUN row
        var stun = snap.State.WebRtc;
        var (stunLabel, stunTone) = stun?.Status switch
        {
            "disabled" => ("未启用", "AccentIce"),
            "protected" => ("已保护", "AccentMint"),
            "blocked" => (stun.RejectVerified && stun.FirewallVerified) ? ("已阻断", "AccentIce") : ("待核实", "Warn"),
            "leak" => ("出口分歧", "Danger"),
            _ => ("未知", "Warn")
        };
        var stunSub = stun?.Status == "disabled" ? "未采样，无法判断 UDP 出口" : stun is null
            ? "暂无 STUN/UDP 采样记录"
            : (stun.Note == "clash-reject" ? "Clash 拒绝 UDP 19302（已复核防火墙）" :
               string.IsNullOrEmpty(stun.Note) ? "最近一次 UDP 核验" : stun.Note);
        stack.Children.Add(CreateAuxRow("stun", "STUN · UDP", stunSub, stunLabel, stunTone));

        // Firewall row
        var fw = snap.Firewall;
        var (fwLabel, fwTone) = fw.Status switch
        {
            "ok" => snap.IsFirewallStale ? ("已过期", "Warn") : ("已匹配", "AccentMint"),
            "missing" => ("存在缺失", "Warn"),
            _ => ("未知", "Warn")
        };
        var fwSub = fw.FileStatus == DataFileStatus.Ok
            ? $"IPv4:{(fw.Ipv4 ? "✓" : "×")}  IPv6:{(fw.Ipv6 ? "✓" : "×")}  UDP:{(fw.Udp ? "✓" : "×")}" +
              (string.IsNullOrEmpty(fw.Version) ? "" : $" · v{fw.Version}")
            : "暂无防火墙核验记录";
        stack.Children.Add(CreateAuxRow("shield-small", "防火墙 · 覆盖核验", fwSub, fwLabel, fwTone, isLast: true));

        // Action strip: Copy Redacted Diagnostics
        var actRow = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 12, 0, 0) };
        var copyBtn = CreateIconButton("copy", "复制脱敏诊断", isPrimary: false);
        copyBtn.Click += (_, _) => ctx.Actions.CopyRedactedDiagnostics();
        actRow.Children.Add(copyBtn);

        var saveBtn = CreateIconButton("save", "保存报告", isPrimary: false);
        saveBtn.Margin = new Thickness(8, 0, 0, 0);
        saveBtn.Click += (_, _) => ctx.Actions.SaveDiagnosticsToFile();
        actRow.Children.Add(saveBtn);
        stack.Children.Add(actRow);

        card.Child = stack;
        return card;
    }

    // =========================================================================
    // PAGE 2: NETWORK DIAGNOSTICS (网络诊断)
    // =========================================================================
    public static UIElement BuildDiagnosticsPage(PageRenderContext ctx)
    {
        var snap = ctx.Snapshot;
        var root = new StackPanel();
        root.Children.Add(CreatePageHeader("网络诊断", "4 路出口探针明细、重试/备用状态、DNS/STUN/防火墙覆盖核验（未知单列）与白名单脱敏导出"));

        if (!string.IsNullOrWhiteSpace(ctx.FeedbackBannerText))
            root.Children.Add(CreateInfoStrip(ctx.FeedbackBannerText, "AccentMint"));

        // 1. Detailed 4-probe table card
        var probeCard = CreateCard(marginBottom: 14);
        var probeStack = new StackPanel();
        probeStack.Children.Add(new TextBlock
        {
            Text = $"出口探针明细（当前路径：{(snap.State.Route == "proxy" ? "本机代理" : GuardCanonicalLabels.GetRouteLabel(snap.State.Route))}）",
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush"),
            Margin = new Thickness(0, 0, 0, 12)
        });

        var distinctIps = snap.State.Probes
            .Where(p => p.Ok && !string.IsNullOrEmpty(p.Ip))
            .Select(p => p.Ip).Distinct(StringComparer.Ordinal).ToList();
        var probeMap = snap.State.Probes.GroupBy(p => p.Name.ToLowerInvariant()).ToDictionary(g => g.Key, g => g.First());

        // Header row
        probeStack.Children.Add(CreateProbeDiagRowHeader());
        foreach (var (id, label) in GuardCanonicalLabels.OrderedProbes)
        {
            probeMap.TryGetValue(id, out var p);
            probeStack.Children.Add(CreateProbeDiagRow(id, label, p, ctx.MaskIp, distinctIps));
        }

        probeCard.Child = probeStack;
        root.Children.Add(probeCard);

        // 2. Auxiliary 3-column security coverage cards (DNS / STUN / Firewall)
        var auxGrid = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        auxGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        auxGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        auxGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        auxGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        auxGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var dnsCard = BuildDetailedDnsCard(snap.State.Dns);
        Grid.SetColumn(dnsCard, 0);
        auxGrid.Children.Add(dnsCard);

        var stunCard = BuildDetailedStunCard(snap.State.WebRtc, ctx.MaskIp, distinctIps);
        Grid.SetColumn(stunCard, 2);
        auxGrid.Children.Add(stunCard);

        var fwCard = BuildDetailedFirewallCard(snap.Firewall, snap.IsFirewallStale);
        Grid.SetColumn(fwCard, 4);
        auxGrid.Children.Add(fwCard);

        root.Children.Add(auxGrid);

        // 3. Whitelist Redacted Diagnostics Panel
        var redCard = CreateCard(marginBottom: 0);
        var redStack = new StackPanel();
        var redHead = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        redHead.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        redHead.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var redTitle = new StackPanel();
        redTitle.Children.Add(new TextBlock
        {
            Text = "白名单脱敏诊断报告",
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush")
        });
        redTitle.Children.Add(new TextBlock
        {
            Text = "仅输出受信任中文标签、时间与计数，绝不包含 IP、URL、本地路径、代理或原始报错；仅在点击按钮后写入剪贴板或保存",
            FontSize = 11.5,
            Foreground = GetBrush("TextMutedBrush"),
            Margin = new Thickness(0, 2, 0, 0),
            TextWrapping = TextWrapping.Wrap
        });
        Grid.SetColumn(redTitle, 0);
        redHead.Children.Add(redTitle);

        var btnBar = new WrapPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        var chk7d = new CheckBox
        {
            Content = "附带 7 天摘要",
            Style = GetStyle("ModernCheckBox"),
            IsChecked = ctx.DiagnosticsInclude7d,
            Margin = new Thickness(0, 0, 12, 0)
        };
        chk7d.Click += (_, _) => ctx.Actions.ToggleDiagnostics7d(chk7d.IsChecked == true);
        btnBar.Children.Add(chk7d);

        var copyBtn = CreateIconButton("copy", "复制脱敏诊断", isPrimary: true);
        copyBtn.Click += (_, _) => ctx.Actions.CopyRedactedDiagnostics();
        btnBar.Children.Add(copyBtn);

        var viewBtn = new Button { Content = "独立查看/手动复制", Style = GetStyle("GhostButton"), Margin = new Thickness(8, 0, 0, 0) };
        viewBtn.Click += (_, _) => ctx.Actions.OpenDiagnosticsDialog();
        btnBar.Children.Add(viewBtn);

        var saveBtn = CreateIconButton("save", "保存为 TXT", isPrimary: false);
        saveBtn.Margin = new Thickness(8, 0, 0, 0);
        saveBtn.Click += (_, _) => ctx.Actions.SaveDiagnosticsToFile();
        btnBar.Children.Add(saveBtn);

        Grid.SetColumn(btnBar, 1);
        redHead.Children.Add(btnBar);
        redStack.Children.Add(redHead);

        var reportText = RedactedDiagnosticsBuilder.BuildReport(snap, detailed: true, include7d: ctx.DiagnosticsInclude7d);
        var reportBox = new TextBox
        {
            Text = reportText,
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            Height = 200,
            FontFamily = GetFont("MonoFont"),
            FontSize = 11.5,
            Padding = new Thickness(12),
            Background = GetBrush("ElevatedBrush"),
            Foreground = GetBrush("TextPrimaryBrush"),
            BorderBrush = GetBrush("BorderBrush"),
            BorderThickness = new Thickness(1)
        };
        redStack.Children.Add(reportBox);
        redCard.Child = redStack;
        root.Children.Add(redCard);

        return root;
    }

    private static UIElement BuildDetailedDnsCard(DnsSample? dns)
    {
        var card = CreateCard(marginBottom: 0);
        var s = new StackPanel();
        var (statusLabel, tone) = dns?.Status switch
        {
            "ok" => ("通过", "AccentMint"),
            "leak" => ("命中禁止解析器", "Danger"),
            _ => ("未知（单列）", "Warn")
        };

        s.Children.Add(CreateCardTitleWithBadge("DNS 解析器核验", statusLabel, tone));
        if (dns is null)
        {
            s.Children.Add(CreateEmptyBox("当前 state.json 无 DNS 核验记录。"));
        }
        else
        {
            s.Children.Add(CreateKvRow("启用状态", dns.Enabled ? "已启用" : "已关闭"));
            if (dns.Servers.Contains("verified") || dns.BadEntries.Contains("forbidden-resolver"))
            {
                s.Children.Add(CreateKvRow("解析器记录", dns.ServerCount > 0 ? "已采样" : "待确认"));
                s.Children.Add(CreateKvRow("禁用地区解析器", dns.BadCount > 0 ? "发现异常" : "未发现"));
            }
            else
            {
                s.Children.Add(CreateKvRow("观测解析器数", $"{dns.ServerCount} 个"));
                s.Children.Add(CreateKvRow("异常/CN 命中", dns.BadCount > 0 ? $"{dns.BadCount} 项" : "0 项"));
                s.Children.Add(CreateKvRow("归属缺失数", dns.GeoMissing > 0 ? $"{dns.GeoMissing} 项（未知）" : "0 项"));
            }
            s.Children.Add(CreateKvRow("采样时间", dns.Timestamp.HasValue ? dns.Timestamp.Value.ToLocalTime().ToString("MM-dd HH:mm:ss") : "未知"));
        }
        card.Child = s;
        return card;
    }

    private static UIElement BuildDetailedStunCard(WebRtcSample? stun, bool maskIp, List<string> distinctIps)
    {
        var card = CreateCard(marginBottom: 0);
        var s = new StackPanel();
        var (statusLabel, tone) = stun?.Status switch
        {
            "disabled" => ("未启用", "AccentIce"),
            "protected" => ("与隧道一致", "AccentMint"),
            "blocked" => (stun.RejectVerified && stun.FirewallVerified) ? ("已阻断（双核验）", "AccentIce") : ("阻断未完整核验", "Warn"),
            "leak" => ("UDP 映射泄露", "Danger"),
            _ => ("未知（单列）", "Warn")
        };

        s.Children.Add(CreateCardTitleWithBadge("STUN · UDP 核验", statusLabel, tone));
        if (stun?.Status == "disabled")
        {
            s.Children.Add(CreateEmptyBox("未开启 STUN 探测，无法判断 UDP 出口。"));
        }
        else if (stun is null)
        {
            s.Children.Add(CreateEmptyBox("当前 state.json 无 STUN/UDP 核验记录。"));
        }
        else
        {
            s.Children.Add(CreateKvRow("观测说明", string.IsNullOrEmpty(stun.Note) ? "—" : stun.Note));
            s.Children.Add(CreateKvRow("拒绝核验", stun.RejectVerified ? "已核实拒绝" : "否"));
            s.Children.Add(CreateKvRow("防火墙联动", stun.FirewallVerified ? "已复核 IPv4/6/UDP" : "未复核"));
            s.Children.Add(CreateKvRow("映射出口", string.IsNullOrEmpty(stun.Ip) ? "无映射" : FormatIpDisplay(stun.Ip, maskIp, distinctIps)));
            s.Children.Add(CreateKvRow("采样时间", stun.Timestamp.HasValue ? stun.Timestamp.Value.ToLocalTime().ToString("MM-dd HH:mm:ss") : "未知"));
        }
        card.Child = s;
        return card;
    }

    private static UIElement BuildDetailedFirewallCard(FirewallAuditRecord fw, bool isStale)
    {
        var card = CreateCard(marginBottom: 0);
        var s = new StackPanel();
        var (statusLabel, tone) = fw.Status switch
        {
            "ok" => isStale ? ("已匹配（过期）", "Warn") : ("完整匹配", "AccentMint"),
            "missing" => ("存在缺失", "Warn"),
            _ => ("未知（单列）", "Warn")
        };

        s.Children.Add(CreateCardTitleWithBadge("防火墙覆盖核验", statusLabel, tone));
        if (fw.FileStatus == DataFileStatus.Missing && string.IsNullOrEmpty(fw.Note))
        {
            s.Children.Add(CreateEmptyBox("缺少 firewall.json 与内嵌防火墙核验记录。"));
        }
        else
        {
            var pills = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 6, 0, 8) };
            pills.Children.Add(CreateBadge(fw.Ipv4 ? "IPv4 已覆盖" : "IPv4 未知/缺失", fw.Ipv4 ? "AccentMint" : "Warn", showDot: false, fontSize: 11));
            var p6 = CreateBadge(fw.Ipv6 ? "IPv6 已覆盖" : "IPv6 未知/缺失", fw.Ipv6 ? "AccentMint" : "Warn", showDot: false, fontSize: 11);
            p6.Margin = new Thickness(6, 0, 0, 0);
            pills.Children.Add(p6);
            var pu = CreateBadge(fw.Udp ? "UDP 已覆盖" : "UDP 未知/缺失", fw.Udp ? "AccentMint" : "Warn", showDot: false, fontSize: 11);
            pu.Margin = new Thickness(6, 0, 0, 0);
            pills.Children.Add(pu);
            s.Children.Add(pills);

            s.Children.Add(CreateKvRow("Claude 版本", string.IsNullOrEmpty(fw.Version) ? "未知" : fw.Version));
            s.Children.Add(CreateKvRow("核验时间", fw.Timestamp.HasValue ? fw.Timestamp.Value.ToLocalTime().ToString("MM-dd HH:mm:ss") : "未知"));
            s.Children.Add(new TextBlock
            {
                Text = string.IsNullOrEmpty(fw.Note) ? "仅核验 WindowsApps 中的 Claude 主程序。" : fw.Note,
                FontSize = 11.5,
                Foreground = GetBrush("TextMutedBrush"),
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 6, 0, 0)
            });
        }
        card.Child = s;
        return card;
    }

    // =========================================================================
    // PAGE 3: CIRCUIT BREAKER CENTER (熔断中心)
    // =========================================================================
    public static UIElement BuildBreakerPage(PageRenderContext ctx)
    {
        var snap = ctx.Snapshot;
        var root = new StackPanel();
        root.Children.Add(CreatePageHeader("熔断中心", "查看实际熔断事件、检测失败记录与恢复进度"));
        if (!string.IsNullOrEmpty(ctx.FeedbackBannerText))
            root.Children.Add(CreateInfoStrip(ctx.FeedbackBannerText, "AccentIce"));

        // Current Breaker Status Banner Card
        var statusCard = CreateCard(marginBottom: 14);
        var stGrid = new Grid();
        stGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        stGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var stLeft = new StackPanel();
        var (bTone, bTitle) = !snap.ServiceOnline
            ? ("Warn", "当前服务状态待确认")
            : snap.State.FileStatus != DataFileStatus.Ok
            ? ("Warn", "状态未知（缺少或无法解析 state.json）")
            : string.Equals(snap.State.Enforcement, "error", StringComparison.OrdinalIgnoreCase)
                ? ("Danger", "执行异常 · 保持保护状态")
                : snap.State.Blocked == true
                    ? ("Danger", snap.State.Manual ? "当前状态：手动熔断锁定" : "当前状态：自动熔断保护中")
                    : ("AccentMint", "当前状态：未熔断");

        stLeft.Children.Add(new TextBlock
        {
            Text = bTitle,
            FontSize = 16,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush")
        });

        string detailLine;
        if (snap.State.Blocked == true)
        {
            var reasonCode = snap.State.Reasons.Select(GuardCanonicalLabels.ExtractCodePrefix).FirstOrDefault(c => c.Length > 0);
            var reasonLabel = string.IsNullOrEmpty(reasonCode) ? "触发保护" : GuardCanonicalLabels.GetReasonLabel(reasonCode);
            var sinceStr = snap.State.Since.HasValue ? snap.State.Since.Value.ToLocalTime().ToString("MM-dd HH:mm:ss") : "时间未知";
            detailLine = snap.State.Manual
                ? $"开始时间：{sinceStr} · 原因：手动操作（需人工解除）"
                : $"开始时间：{sinceStr} · 触发原因：{reasonLabel} · 恢复进度：连续通过 {snap.State.OkStreak}/{Math.Max(1, snap.State.RecoveryGoal)} 轮";
        }
        else
        {
            detailLine = $"连续失败 {snap.State.FailStreak} 轮 · {snap.Headline}";
        }
        stLeft.Children.Add(new TextBlock
        {
            Text = detailLine,
            FontSize = 12,
            Foreground = GetBrush("TextSecondaryBrush"),
            Margin = new Thickness(0, 5, 0, 0),
            TextWrapping = TextWrapping.Wrap
        });
        Grid.SetColumn(stLeft, 0);
        stGrid.Children.Add(stLeft);
        if (ctx.RequestManual != null)
        {
            var buttons = new WrapPanel { Margin = new Thickness(0, 12, 0, 0) };
            var lockButton = CreateIconButton("breaker", "手动熔断 Claude…", isPrimary: false);
            lockButton.IsEnabled = snap.ServiceOnline && (!snap.State.Manual || snap.State.Enforcement == "error");
            lockButton.Click += (_, _) => ctx.RequestManual?.Invoke(true);
            var clearButton = CreateIconButton("shield-small", "解除熔断…", isPrimary: false);
            clearButton.IsEnabled = snap.ServiceOnline && snap.State.Blocked == true;
            clearButton.Margin = new Thickness(8, 0, 0, 0);
            clearButton.Click += (_, _) => ctx.RequestManual?.Invoke(false);
            buttons.Children.Add(lockButton);
            buttons.Children.Add(clearButton);
            stLeft.Children.Add(buttons);
        }

        var stBadge = CreateBadge(!snap.ServiceOnline ? "未知" : snap.State.Blocked == true ? "已熔断" : (snap.State.FileStatus == DataFileStatus.Ok ? "未熔断" : "未知"), bTone, showDot: true);
        stBadge.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(stBadge, 1);
        stGrid.Children.Add(stBadge);
        statusCard.Child = stGrid;
        root.Children.Add(statusCard);

        // Two-column Split: Left = Actual Breaker Incidents (7d), Right = Failed/Unknown Check Rounds (24h)
        var split = new Grid();
        split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });
        split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });

        // Left: Actual Circuit Breaker Incidents
        var incCard = CreateCard(marginBottom: 0);
        var incStack = new StackPanel();
        var s7 = snap.Stats7d;
        incStack.Children.Add(CreateCardTitleWithBadge("实际熔断事件（近 7 天 · 跨轮转去重）", $"共 {s7.Blocks} 次", s7.Blocks > 0 ? "Danger" : "AccentMint"));
        incStack.Children.Add(new TextBlock
        {
            Text = $"自动 {s7.AutomaticBlocks} 次 · 手动 {s7.ManualBlocks} 次 · 已解除 {s7.Clears} 次（单次熔断期间的重复失败或进程清理不会重复计次）",
            FontSize = 11.5,
            Foreground = GetBrush("TextMutedBrush"),
            Margin = new Thickness(0, 2, 0, 10),
            TextWrapping = TextWrapping.Wrap
        });

        if (s7.Incidents.Count == 0)
        {
            incStack.Children.Add(CreateEmptyBox("近 7 天日志中无实际熔断事件。"));
        }
        else
        {
            foreach (var inc in s7.Incidents.Take(12))
            {
                var item = new Border
                {
                    Background = GetBrush("ElevatedBrush"),
                    BorderBrush = GetBrush("BorderSubtleBrush"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(9),
                    Padding = new Thickness(12, 10, 12, 10),
                    Margin = new Thickness(0, 0, 0, 8)
                };
                var ig = new Grid();
                ig.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                ig.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

                var topRow = new Grid();
                topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var kindCn = inc.Kind switch { "manual" => "手动熔断", "stale" => "过期保护", "reconcile" => "对账恢复", _ => "自动熔断" };
                topRow.Children.Add(new TextBlock
                {
                    Text = $"{kindCn} · {inc.ReasonLabel}",
                    FontSize = 13,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = GetBrush("TextPrimaryBrush")
                });
                var statePill = CreateBadge(inc.IsActive ? "仍处于熔断" : "已解除", inc.IsActive ? "Danger" : "AccentMint", showDot: false, fontSize: 10.5);
                Grid.SetColumn(statePill, 1);
                topRow.Children.Add(statePill);
                Grid.SetRow(topRow, 0);
                ig.Children.Add(topRow);

                var startStr = inc.BlockedAt.HasValue ? inc.BlockedAt.Value.ToLocalTime().ToString("MM-dd HH:mm:ss") : "窗口前已激活";
                var endStr = inc.UnblockedAt.HasValue ? inc.UnblockedAt.Value.ToLocalTime().ToString("MM-dd HH:mm:ss") : "尚未解除";
                var durStr = inc.Duration.HasValue ? FormatDuration(inc.Duration.Value) : "—";
                var bot = new TextBlock
                {
                    Text = $"触发：{startStr}   ·   解除：{endStr}   ·   持续：{durStr}",
                    FontFamily = GetFont("MonoFont"),
                    FontSize = 11,
                    Foreground = GetBrush("TextSecondaryBrush"),
                    Margin = new Thickness(0, 5, 0, 0),
                    TextWrapping = TextWrapping.Wrap
                };
                Grid.SetRow(bot, 1);
                ig.Children.Add(bot);

                item.Child = ig;
                incStack.Children.Add(item);
            }
        }
        incCard.Child = incStack;
        Grid.SetColumn(incCard, 0);
        split.Children.Add(incCard);

        // Right: Failed & Unknown Check Rounds (strictly separate from Incidents!)
        var chkCard = CreateCard(marginBottom: 0);
        var chkStack = new StackPanel();
        var s24 = snap.Stats24h;
        var checksToShow = s24.FailedOrUnknownChecks.Count > 0 ? s24.FailedOrUnknownChecks : s7.FailedOrUnknownChecks;
        chkStack.Children.Add(CreateCardTitleWithBadge(
            s24.FailedOrUnknownChecks.Count > 0 ? "失败与待确认检测轮次（近 24 小时）" : "失败与待确认检测轮次（近 7 天）",
            $"全失败 {s24.AllDownChecks} · 单 Claude {s24.ClaudeOnlyChecks}",
            "Warn"));
        chkStack.Children.Add(new TextBlock
        {
            Text = ServicePolicyDisplay.Read(snap) is { } currentPolicy ? currentPolicy.Retry + "。确认泄露时立即熔断。" : "等待核实后台熔断策略。",
            FontSize = 11.5,
            Foreground = GetBrush("TextMutedBrush"),
            Margin = new Thickness(0, 2, 0, 10),
            TextWrapping = TextWrapping.Wrap
        });

        if (checksToShow.Count == 0)
        {
            chkStack.Children.Add(CreateEmptyBox("所选时间窗内无失败或待确认检测轮次。"));
        }
        else
        {
            foreach (var c in checksToShow.Take(12))
            {
                var row = new Border
                {
                    Background = GetBrush("ElevatedBrush"),
                    BorderBrush = GetBrush("BorderSubtleBrush"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(10, 8, 10, 8),
                    Margin = new Thickness(0, 0, 0, 7)
                };
                var rg = new Grid();
                rg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(108) });
                rg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                rg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                rg.Children.Add(new TextBlock
                {
                    Text = c.Timestamp.ToLocalTime().ToString("MM-dd HH:mm:ss"),
                    FontFamily = GetFont("MonoFont"),
                    FontSize = 11,
                    Foreground = GetBrush("TextMutedBrush"),
                    VerticalAlignment = VerticalAlignment.Center
                });

                var tag = c.IsAllDown ? "全部探针失败"
                    : c.IsClaudeOnly ? "仅 Claude 失败"
                    : c.IsDnsUnknown ? "DNS 待确认"
                    : GuardCanonicalLabels.GetVerdictLabel(c.Verdict);
                var codeStr = c.Codes.Count > 0 ? string.Join(" / ", c.Codes.Take(2).Select(GuardCanonicalLabels.GetReasonLabel)) : tag;
                var mid = new TextBlock
                {
                    Text = $"{tag}（探针 {c.OkProbes}/{c.TotalProbes} · {codeStr}）",
                    FontSize = 11.5,
                    Foreground = GetBrush("TextPrimaryBrush"),
                    VerticalAlignment = VerticalAlignment.Center,
                    TextTrimming = TextTrimming.CharacterEllipsis
                };
                Grid.SetColumn(mid, 1);
                rg.Children.Add(mid);

                var badge = CreateBadge(c.Verdict == "fail" ? "未通过" : "待确认", c.Verdict == "fail" ? "Danger" : "Warn", showDot: false, fontSize: 10);
                Grid.SetColumn(badge, 2);
                rg.Children.Add(badge);

                row.Child = rg;
                chkStack.Children.Add(row);
            }
        }
        chkCard.Child = chkStack;
        Grid.SetColumn(chkCard, 2);
        split.Children.Add(chkCard);

        root.Children.Add(split);
        return root;
    }
}
