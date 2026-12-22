using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using IPGuard.App.Controls;
using IPGuard.Core.Models;

namespace IPGuard.App.Views;

public static partial class PageRenderer
{
    // =========================================================================
    // PAGE 4: STATISTICS (统计分析)
    // =========================================================================
    public static UIElement BuildStatisticsPage(PageRenderContext ctx)
    {
        var stats = ctx.Stats7d ? ctx.Snapshot.Stats7d : ctx.Snapshot.Stats24h;
        var root = new StackPanel();

        // Header + 24h/7d Switcher
        var headerGrid = new Grid { Margin = new Thickness(0, 0, 0, 12) };
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        headerGrid.Children.Add(CreatePageHeader("统计分析", "24 小时 / 7 天历史覆盖、主备成功率、P50/P95 延迟与单 Claude 故障对比", marginBottom: 0));

        var segBorder = new Border
        {
            Background = GetBrush("CardBrush"),
            BorderBrush = GetBrush("BorderBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(9),
            Padding = new Thickness(3),
            VerticalAlignment = VerticalAlignment.Center
        };
        var segPanel = new StackPanel { Orientation = Orientation.Horizontal };
        var b24 = new RadioButton { Content = "近 24 小时", Style = GetStyle("SegmentRadio"), GroupName = "StatsRange", IsChecked = !ctx.Stats7d };
        var b7 = new RadioButton { Content = "近 7 天", Style = GetStyle("SegmentRadio"), GroupName = "StatsRange", IsChecked = ctx.Stats7d };
        b24.Click += (_, _) => ctx.Actions.ToggleStatsWindow7d(false);
        b7.Click += (_, _) => ctx.Actions.ToggleStatsWindow7d(true);
        segPanel.Children.Add(b24);
        segPanel.Children.Add(b7);
        segBorder.Child = segPanel;
        Grid.SetColumn(segBorder, 1);
        headerGrid.Children.Add(segBorder);
        root.Children.Add(headerGrid);

        // Actual History Coverage Strip
        string covMsg = stats.HasRoundRecords && stats.FirstRoundTimestamp.HasValue && stats.LastRoundTimestamp.HasValue
            ? $"实际历史覆盖：{stats.FirstRoundTimestamp.Value.ToLocalTime():yyyy-MM-dd HH:mm} 至 {stats.LastRoundTimestamp.Value.ToLocalTime():yyyy-MM-dd HH:mm} · 共 {stats.RoundCount} 轮逐轮记录" +
              (stats.PartialRoundData ? "（存在坏行已跳过，覆盖可能不完整）" : "（睡眠、停机或轮转会影响窗口覆盖）")
            : $"{stats.WindowLabel}内暂无逐轮检测记录，暂时无法统计探针成功率。";
        root.Children.Add(CreateInfoStrip(covMsg, stats.HasRoundRecords && !stats.PartialRoundData ? "AccentIce" : "Warn"));

        // 4 KPI Cards
        var kpiGrid = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        for (int i = 0; i < 4; i++)
        {
            kpiGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            if (i < 3) kpiGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        }

        var k1 = CreateKpiCard("逐轮通过率", stats.RoundCount > 0 ? $"{stats.PassRate:F1}%" : "—",
            stats.RoundCount > 0 ? $"通过 {stats.PassRounds} / 共 {stats.RoundCount} 轮" : "暂无逐轮分母",
            stats.RoundCount == 0 ? "TextMuted" : (stats.PassRate >= 95 ? "AccentMint" : "Warn"));
        Grid.SetColumn(k1, 0);
        kpiGrid.Children.Add(k1);

        var k2 = CreateKpiCard("实际熔断次数", $"{stats.Blocks} 次",
            $"自动 {stats.AutomaticBlocks} · 手动 {stats.ManualBlocks} · 解除 {stats.Clears}",
            stats.Blocks > 0 ? "Danger" : "AccentMint");
        Grid.SetColumn(k2, 2);
        kpiGrid.Children.Add(k2);

        var k3 = CreateKpiCard("探针全部失败", $"{stats.AllDownChecks} 轮",
            "TUNNEL_DOWN · 优先排查代理/共用中转",
            stats.AllDownChecks > 0 ? "Warn" : "TextPrimary");
        Grid.SetColumn(k3, 4);
        kpiGrid.Children.Add(k3);

        var k4 = CreateKpiCard("仅 Claude 失败", $"{stats.ClaudeOnlyChecks} 轮",
            $"其他探针正常 · 待确认总计 {stats.UnknownChecks} 轮",
            stats.ClaudeOnlyChecks > 0 ? "AccentIce" : "TextPrimary");
        Grid.SetColumn(k4, 6);
        kpiGrid.Children.Add(k4);

        root.Children.Add(kpiGrid);

        // Single Claude Failure vs All-Failure Comparison Card
        var cmpCard = CreateCard(marginBottom: 14);
        var cmpStack = new StackPanel();
        cmpStack.Children.Add(new TextBlock
        {
            Text = "故障归因对比：单 Claude 失败 vs 探针全部失败",
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush")
        });

        int totalFailKind = stats.AllDownChecks + stats.ClaudeOnlyChecks;
        double allRatio = totalFailKind > 0 ? (double)stats.AllDownChecks / totalFailKind : 0.5;
        double claudeRatio = totalFailKind > 0 ? (double)stats.ClaudeOnlyChecks / totalFailKind : 0.5;

        var barGrid = new Grid { Height = 14, Margin = new Thickness(0, 12, 0, 8) };
        barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.05, allRatio), GridUnitType.Star) });
        barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(4) });
        barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.05, claudeRatio), GridUnitType.Star) });

        var leftBar = new Border
        {
            Background = totalFailKind > 0 ? GetBrush("DangerBrush") : GetBrush("BorderBrush"),
            CornerRadius = new CornerRadius(5)
        };
        Grid.SetColumn(leftBar, 0);
        barGrid.Children.Add(leftBar);

        var rightBar = new Border
        {
            Background = totalFailKind > 0 ? GetBrush("WarnBrush") : GetBrush("BorderBrush"),
            CornerRadius = new CornerRadius(5)
        };
        Grid.SetColumn(rightBar, 2);
        barGrid.Children.Add(rightBar);
        cmpStack.Children.Add(barGrid);

        cmpStack.Children.Add(new TextBlock
        {
            Text = totalFailKind == 0
                ? $"在{stats.WindowLabel}内未观察到全部失败或仅 Claude 单项失败轮次。网络变化/系统唤醒 {stats.NetworkChanges} 次，DNS 未确认 {stats.DnsUnknownChecks} 轮。"
                : $"探针全部失败 {stats.AllDownChecks} 轮（占 {allRatio * 100:F0}%，多为代理节点或共用中转异常）  ·  仅 Claude 失败 {stats.ClaudeOnlyChecks} 轮（占 {claudeRatio * 100:F0}%，多为 Claude 目标域偶发波动）。网络切换/唤醒 {stats.NetworkChanges} 次。",
            FontSize = 12,
            Foreground = GetBrush("TextSecondaryBrush"),
            TextWrapping = TextWrapping.Wrap
        });
        cmpCard.Child = cmpStack;
        root.Children.Add(cmpCard);

        // Per-probe reliability & latency P50/P95 breakdown
        var tableCard = CreateCard(marginBottom: 0);
        var tStack = new StackPanel();
        tStack.Children.Add(new TextBlock
        {
            Text = $"各探针成功率、P50 / P95 延迟与末次错误细分（{stats.WindowLabel}）",
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush"),
            Margin = new Thickness(0, 0, 0, 4)
        });
        tStack.Children.Add(new TextBlock
        {
            Text = "分母为该探针有结果的轮数；耗时仅统计主探针成功轮次（含轮内重试等待），主探针与备用结果分开展示。",
            FontSize = 11.5,
            Foreground = GetBrush("TextMutedBrush"),
            Margin = new Thickness(0, 0, 0, 12)
        });

        if (!stats.HasRoundRecords)
        {
            tStack.Children.Add(CreateEmptyBox("暂无逐轮记录（rounds.jsonl / rounds.1.jsonl），无法统计探针成功率与 P95。"));
        }
        else
        {
            tStack.Children.Add(CreateStatsTableHeader());
            foreach (var p in stats.ProbeStats)
            {
                tStack.Children.Add(CreateStatsTableRow(p));
            }
        }
        tableCard.Child = tStack;
        root.Children.Add(tableCard);

        return root;
    }

    // =========================================================================
    // PAGE 5: SETTINGS (设置)
    // =========================================================================
    public static UIElement BuildSettingsPage(PageRenderContext ctx)
    {
        var root = new StackPanel();
        root.Children.Add(CreatePageHeader("设置", "自定义外观、界面刷新与托盘偏好。仅保存在当前 Windows 账户。"));

        if (!string.IsNullOrWhiteSpace(ctx.FeedbackBannerText))
            root.Children.Add(CreateInfoStrip(ctx.FeedbackBannerText, "AccentMint"));

        // 1. Appearance & Source Split
        var topGrid = new Grid { Margin = new Thickness(0, 0, 0, 14) };
        topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });

        // Appearance + Polling + Tray Card
        var uiCard = CreateCard(marginBottom: 0);
        var uiStack = new StackPanel();
        uiStack.Children.Add(new TextBlock
        {
            Text = "界面主题与托盘行为",
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush"),
            Margin = new Thickness(0, 0, 0, 12)
        });

        uiStack.Children.Add(new TextBlock { Text = "主题配色", FontSize = 12, Foreground = GetBrush("TextSecondaryBrush"), Margin = new Thickness(0, 0, 0, 6) });
        var themeRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 14) };
        var darkBtn = new Button { Content = "深色石墨蓝", Style = ctx.IsDark ? GetStyle("PrimaryButton") : GetStyle("GhostButton"), Margin = new Thickness(0, 0, 8, 0) };
        var lightBtn = new Button { Content = "浅色冰雾", Style = !ctx.IsDark ? GetStyle("PrimaryButton") : GetStyle("GhostButton") };
        darkBtn.Click += (_, _) => ctx.Actions.SetThemeDark(true);
        lightBtn.Click += (_, _) => ctx.Actions.SetThemeDark(false);
        themeRow.Children.Add(darkBtn);
        themeRow.Children.Add(lightBtn);
        uiStack.Children.Add(themeRow);

        uiStack.Children.Add(new TextBlock { Text = "界面刷新间隔", FontSize = 12, Foreground = GetBrush("TextSecondaryBrush"), Margin = new Thickness(0, 0, 0, 6) });
        var rateWrap = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 14) };
        foreach (var sec in new[] { 3, 5, 10, 30 })
        {
            var rb = new RadioButton
            {
                Content = $"{sec} 秒",
                Style = GetStyle("SegmentRadio"),
                GroupName = "RefreshInterval",
                IsChecked = ctx.Settings.RefreshIntervalSeconds == sec,
                Margin = new Thickness(0, 0, 6, 4)
            };
            int captured = sec;
            rb.Click += (_, _) => ctx.Actions.SetRefreshInterval(captured);
            rateWrap.Children.Add(rb);
        }
        uiStack.Children.Add(rateWrap);

        var chkTray = new CheckBox
        {
            Content = "关闭窗口时收起到系统托盘（右键可退出面板）",
            Style = GetStyle("ModernCheckBox"),
            IsChecked = ctx.Settings.MinimizeToTray,
            Margin = new Thickness(0, 0, 0, 10)
        };
        chkTray.Click += (_, _) => ctx.Actions.SetMinimizeToTray(chkTray.IsChecked == true);
        uiStack.Children.Add(chkTray);

        var chkNotify = new CheckBox
        {
            Content = "主状态发生变化时显示托盘气泡提示",
            Style = GetStyle("ModernCheckBox"),
            IsChecked = ctx.Settings.NotifyOnStatusChange,
            Margin = new Thickness(0, 0, 0, 10)
        };
        chkNotify.Click += (_, _) => ctx.Actions.SetNotifyOnStatusChange(chkNotify.IsChecked == true);
        uiStack.Children.Add(chkNotify);

        var chkMask = new CheckBox
        {
            Content = "启动时默认隐藏完整出口 IP（防录屏泄露）",
            Style = GetStyle("ModernCheckBox"),
            IsChecked = ctx.Settings.MaskIpByDefault
        };
        chkMask.Click += (_, _) => ctx.Actions.SetMaskIpByDefault(chkMask.IsChecked == true);
        uiStack.Children.Add(chkMask);

        uiCard.Child = uiStack;
        Grid.SetColumn(uiCard, 0);
        topGrid.Children.Add(uiCard);

        // Data Source Card
        var srcCard = CreateCard(marginBottom: 0);
        var srcStack = new StackPanel();
        srcStack.Children.Add(new TextBlock
        {
            Text = "本机守护服务",
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush"),
            Margin = new Thickness(0, 0, 0, 12)
        });

        srcStack.Children.Add(CreateKvRow("当前来源模式", ctx.Snapshot.SourceDisplayLabel));
        srcStack.Children.Add(CreateKvRow("当前读取目录", ctx.Snapshot.SourceDirectory));
        srcStack.Children.Add(CreateKvRow("服务状态", ctx.Snapshot.ServiceOnline ? "心跳正常" : "待确认"));
        srcStack.Children.Add(CreateKvRow("界面设置文件", ctx.PortableSettingsPath));
        srcCard.Child = srcStack;
        Grid.SetColumn(srcCard, 2);
        topGrid.Children.Add(srcCard);

        root.Children.Add(topGrid);

        // 2. Read-only Policy Reference + Offline Package Version Info
        var botGrid = new Grid();
        botGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.2, GridUnitType.Star) });
        botGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        botGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var policyCard = CreateCard(marginBottom: 0);
        var polStack = new StackPanel();
        var livePolicy = ServicePolicyDisplay.Read(ctx.Snapshot);
        polStack.Children.Add(CreateCardTitleWithBadge("检测与熔断策略", "只读", "AccentIce"));
        if (livePolicy is null)
            polStack.Children.Add(CreateEmptyBox("暂时无法核实当前服务使用的配置。"));
        else
            foreach (var (label, value) in livePolicy.Rows)
                polStack.Children.Add(CreateKvRow(label, value));
        policyCard.Child = polStack;
        Grid.SetColumn(policyCard, 0);
        botGrid.Children.Add(policyCard);

        var verCard = CreateCard(marginBottom: 0);
        var verStack = new StackPanel();
        verStack.Children.Add(CreateCardTitleWithBadge("版本信息", "服务模式", "AccentIce"));
        verStack.Children.Add(new TextBlock
        {
            Text = "后台服务独立运行。退出面板不影响检测、熔断或自动补规则。",
            FontSize = 11.5,
            Foreground = GetBrush("TextMutedBrush"),
            Margin = new Thickness(0, 2, 0, 10),
            TextWrapping = TextWrapping.Wrap
        });
        verStack.Children.Add(CreateKvRow("应用版本", "IP-Guard 3.0.0"));
        verStack.Children.Add(CreateKvRow("运行平台", "Windows x64 · .NET 10 WPF"));
        verStack.Children.Add(CreateKvRow("服务版本", ctx.Snapshot.Heartbeat.Version is { Length: > 0 } version ? version : "待确认"));
        verStack.Children.Add(CreateKvRow("权限级别", "手动熔断和解封需要管理员确认"));
        verStack.Children.Add(CreateKvRow("更新方式", "仅手动核对本地离线包版本，无在线检查"));
        verCard.Child = verStack;
        Grid.SetColumn(verCard, 2);
        botGrid.Children.Add(verCard);

        root.Children.Add(botGrid);
        return root;
    }

    // =========================================================================
    // SHARED VISUAL HELPERS
    // =========================================================================
    private static Brush GetBrush(string key) =>
        (Application.Current?.TryFindResource(key) as Brush) ?? Brushes.Gray;

    private static Style? GetStyle(string key) =>
        Application.Current?.TryFindResource(key) as Style;

    private static FontFamily GetFont(string key) =>
        (Application.Current?.TryFindResource(key) as FontFamily) ?? new FontFamily("Segoe UI");

    private static Border CreateCard(double marginBottom) => new()
    {
        Style = GetStyle("CardBorder"),
        Margin = new Thickness(0, 0, 0, marginBottom)
    };

    private static StackPanel CreatePageHeader(string title, string subtitle, double marginBottom = 14)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 0, 0, marginBottom) };
        sp.Children.Add(new TextBlock
        {
            Text = title,
            FontSize = 19,
            FontWeight = FontWeights.Bold,
            Foreground = GetBrush("TextPrimaryBrush")
        });
        sp.Children.Add(new TextBlock
        {
            Text = subtitle,
            FontSize = 12,
            Foreground = GetBrush("TextSecondaryBrush"),
            Margin = new Thickness(0, 3, 0, 0),
            TextWrapping = TextWrapping.Wrap
        });
        return sp;
    }

    private static Border CreateInfoStrip(string text, string toneKey) => new()
    {
        Background = GetBrush(toneKey + "SoftBrush"),
        BorderBrush = GetBrush(toneKey + "BorderBrush"),
        BorderThickness = new Thickness(1),
        CornerRadius = new CornerRadius(9),
        Padding = new Thickness(12, 8, 12, 8),
        Margin = new Thickness(0, 0, 0, 14),
        Child = new TextBlock
        {
            Text = text,
            FontSize = 12,
            Foreground = GetBrush(toneKey + "Brush"),
            TextWrapping = TextWrapping.Wrap
        }
    };

    private static Border CreateBadge(string text, string toneKey, bool showDot, double fontSize = 11.5)
    {
        var panel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        if (showDot)
        {
            panel.Children.Add(new Ellipse
            {
                Width = 7,
                Height = 7,
                Fill = GetBrush(toneKey + "Brush"),
                Margin = new Thickness(0, 0, 6, 0),
                VerticalAlignment = VerticalAlignment.Center
            });
        }
        panel.Children.Add(new TextBlock
        {
            Text = text,
            FontSize = fontSize,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush(toneKey + "Brush"),
            VerticalAlignment = VerticalAlignment.Center
        });

        return new Border
        {
            Background = GetBrush(toneKey + "SoftBrush"),
            BorderBrush = GetBrush(toneKey + "BorderBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8, 3, 8, 3),
            Child = panel
        };
    }

    private static Border CreateNeutralChip(string text, double marginLeft = 0) => new()
    {
        Background = GetBrush("ElevatedBrush"),
        BorderBrush = GetBrush("BorderBrush"),
        BorderThickness = new Thickness(1),
        CornerRadius = new CornerRadius(6),
        Padding = new Thickness(8, 3, 8, 3),
        Margin = new Thickness(marginLeft, 0, 0, 0),
        Child = new TextBlock
        {
            Text = text,
            FontSize = 11.5,
            Foreground = GetBrush("TextSecondaryBrush"),
            VerticalAlignment = VerticalAlignment.Center
        }
    };

    private static Grid CreateCardTitleWithBadge(string title, string badgeText, string toneKey)
    {
        var g = new Grid { Margin = new Thickness(0, 0, 0, 6) };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        g.Children.Add(new TextBlock
        {
            Text = title,
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush"),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis
        });
        var b = CreateBadge(badgeText, toneKey, showDot: false, fontSize: 10.5);
        b.Margin = new Thickness(8, 0, 0, 0);
        Grid.SetColumn(b, 1);
        g.Children.Add(b);
        return g;
    }

    private static void AddMiniStat(Grid grid, int col, string val, string label, string valBrushKey)
    {
        var sp = new StackPanel { HorizontalAlignment = HorizontalAlignment.Left };
        sp.Children.Add(new TextBlock
        {
            Text = val,
            FontSize = 18,
            FontWeight = FontWeights.Bold,
            FontFamily = GetFont("MonoFont"),
            Foreground = GetBrush(valBrushKey)
        });
        sp.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 10.5,
            Foreground = GetBrush("TextMutedBrush")
        });
        Grid.SetColumn(sp, col);
        grid.Children.Add(sp);
    }

    private static Border CreateKpiCard(string label, string value, string sub, string valueTonePrefix)
    {
        var card = CreateCard(marginBottom: 0);
        var sp = new StackPanel();
        sp.Children.Add(new TextBlock { Text = label, FontSize = 12, Foreground = GetBrush("TextSecondaryBrush") });
        sp.Children.Add(new TextBlock
        {
            Text = value,
            FontSize = 22,
            FontWeight = FontWeights.Bold,
            FontFamily = GetFont("MonoFont"),
            Foreground = GetBrush(valueTonePrefix + "Brush"),
            Margin = new Thickness(0, 6, 0, 4)
        });
        sp.Children.Add(new TextBlock
        {
            Text = sub,
            FontSize = 11,
            Foreground = GetBrush("TextMutedBrush"),
            TextWrapping = TextWrapping.Wrap
        });
        card.Child = sp;
        return card;
    }

    private static UIElement CreateAuxRow(string iconKind, string title, string sub, string badgeText, string toneKey, bool isLast = false)
    {
        var b = new Border
        {
            BorderBrush = GetBrush("BorderSubtleBrush"),
            BorderThickness = isLast ? new Thickness(0) : new Thickness(0, 0, 0, 1),
            Padding = new Thickness(0, 8, 0, isLast ? 2 : 9)
        };
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(28) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var ic = BrandIcons.CreateNavIcon(iconKind, 18, GetBrush(toneKey + "Brush"));
        ic.VerticalAlignment = VerticalAlignment.Center;
        ic.HorizontalAlignment = HorizontalAlignment.Left;
        g.Children.Add(ic);

        var mid = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        mid.Children.Add(new TextBlock { Text = title, FontSize = 12.5, FontWeight = FontWeights.SemiBold, Foreground = GetBrush("TextPrimaryBrush") });
        mid.Children.Add(new TextBlock { Text = sub, FontSize = 11, Foreground = GetBrush("TextMutedBrush"), TextTrimming = TextTrimming.CharacterEllipsis });
        Grid.SetColumn(mid, 1);
        g.Children.Add(mid);

        var pill = CreateBadge(badgeText, toneKey, showDot: false, fontSize: 11);
        pill.VerticalAlignment = VerticalAlignment.Center;
        pill.Margin = new Thickness(8, 0, 0, 0);
        Grid.SetColumn(pill, 2);
        g.Children.Add(pill);

        b.Child = g;
        return b;
    }

    private static Grid CreateKvRow(string key, string value)
    {
        var g = new Grid { Margin = new Thickness(0, 0, 0, 6) };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(154) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        g.Children.Add(new TextBlock { Text = key, FontSize = 12, Foreground = GetBrush("TextMutedBrush"), Margin = new Thickness(0, 0, 10, 0) });
        var v = new TextBlock
        {
            Text = value,
            FontSize = 12,
            Foreground = GetBrush("TextPrimaryBrush"),
            TextWrapping = TextWrapping.Wrap
        };
        Grid.SetColumn(v, 1);
        g.Children.Add(v);
        return g;
    }

    private static Border CreateEmptyBox(string text) => new()
    {
        Background = GetBrush("ElevatedBrush"),
        BorderBrush = GetBrush("BorderSubtleBrush"),
        BorderThickness = new Thickness(1),
        CornerRadius = new CornerRadius(8),
        Padding = new Thickness(14, 16, 14, 16),
        Child = new TextBlock
        {
            Text = text,
            FontSize = 12,
            Foreground = GetBrush("TextMutedBrush"),
            HorizontalAlignment = HorizontalAlignment.Center,
            TextWrapping = TextWrapping.Wrap
        }
    };

    private static CheckBox CreateLegendToggle(string label, Color color, bool initial, Action<bool> onChanged)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        sp.Children.Add(new Border
        {
            Width = 10,
            Height = 3,
            CornerRadius = new CornerRadius(1.5),
            Background = new SolidColorBrush(color),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 5, 0)
        });
        sp.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 11.5,
            Foreground = GetBrush("TextSecondaryBrush"),
            VerticalAlignment = VerticalAlignment.Center
        });

        var cb = new CheckBox
        {
            IsChecked = initial,
            Content = sp,
            Cursor = System.Windows.Input.Cursors.Hand,
            Margin = new Thickness(0, 0, 10, 0),
            VerticalAlignment = VerticalAlignment.Center
        };
        // Minimal clean template showing opacity fade when unchecked
        cb.Template = CreateLegendCheckTemplate();
        cb.Click += (_, _) => onChanged(cb.IsChecked == true);
        return cb;
    }

    private static ControlTemplate CreateLegendCheckTemplate()
    {
        var tmpl = new ControlTemplate(typeof(CheckBox));
        var bd = new FrameworkElementFactory(typeof(Border));
        bd.Name = "Bd";
        bd.SetValue(Border.BackgroundProperty, Brushes.Transparent);
        bd.SetValue(Border.PaddingProperty, new Thickness(4, 2, 4, 2));
        var cp = new FrameworkElementFactory(typeof(ContentPresenter));
        bd.AppendChild(cp);
        tmpl.VisualTree = bd;

        var uncheckedTrigger = new Trigger { Property = CheckBox.IsCheckedProperty, Value = false };
        uncheckedTrigger.Setters.Add(new Setter(UIElement.OpacityProperty, 0.35, "Bd"));
        tmpl.Triggers.Add(uncheckedTrigger);
        return tmpl;
    }

    public static Button CreateIconButton(string iconKind, string text, bool isPrimary)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        var stroke = isPrimary ? GetBrush("PrimaryBtnForegroundBrush") : GetBrush("TextPrimaryBrush");
        sp.Children.Add(BrandIcons.CreateNavIcon(iconKind, 14, stroke));
        sp.Children.Add(new TextBlock { Text = text, Margin = new Thickness(6, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center });
        return new Button
        {
            Content = sp,
            Style = isPrimary ? GetStyle("PrimaryButton") : GetStyle("GhostButton")
        };
    }

    private static Grid CreateProbeDiagRowHeader()
    {
        var g = BuildSixColGrid();
        g.Margin = new Thickness(8, 0, 8, 6);
        AddColText(g, 0, "探针", true);
        AddColText(g, 1, "状态 / 主备", true);
        AddColText(g, 2, "出口地址", true);
        AddColText(g, 3, "归属地区", true);
        AddColText(g, 4, "耗时 / 尝试", true);
        AddColText(g, 5, "错误分类 / 路径", true);
        return g;
    }

    private static Border CreateProbeDiagRow(string id, string label, ProbeSample? p, bool maskIp, List<string> distinctIps)
    {
        var b = new Border
        {
            Background = GetBrush("ElevatedBrush"),
            BorderBrush = GetBrush("BorderSubtleBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(8, 9, 8, 9),
            Margin = new Thickness(0, 0, 0, 6)
        };
        var g = BuildSixColGrid();

        var namePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        namePanel.Children.Add(BrandIcons.CreateProbeIcon(id, 22));
        namePanel.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 12.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 0, 0, 0)
        });
        Grid.SetColumn(namePanel, 0);
        g.Children.Add(namePanel);

        var (stText, stTone) = p is null ? ("未知", "Warn")
            : p.Ok && !p.Fallback ? ("主探针正常", "AccentMint")
            : p.Ok && p.Fallback ? ("备用探针正常", "AccentIce")
            : ("失败", "Danger");
        var badge = CreateBadge(stText, stTone, showDot: false, fontSize: 10.5);
        badge.HorizontalAlignment = HorizontalAlignment.Left;
        badge.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(badge, 1);
        g.Children.Add(badge);

        AddColText(g, 2, FormatIpDisplay(p?.Ip, maskIp, distinctIps), false, mono: true);
        AddColText(g, 3, GuardCanonicalLabels.GetCountryDisplay(p?.Loc), false);

        var lat = p is null ? "—" : $"{FormatLatency(p.ElapsedMs)} / {Math.Max(1, p.Attempts)} 次";
        AddColText(g, 4, lat, false, mono: true);

        var errOrPath = p is null ? "无样本"
            : !p.Ok && p.CurlExit.HasValue && p.CurlExit != 0 ? GuardCanonicalLabels.GetCurlExitLabel(p.CurlExit)
            : GuardCanonicalLabels.GetRouteShortLabel(p.Path);
        AddColText(g, 5, errOrPath, false);

        b.Child = g;
        return b;
    }

    private static Grid CreateStatsTableHeader()
    {
        var g = BuildSixColGrid();
        g.Margin = new Thickness(8, 0, 8, 6);
        AddColText(g, 0, "探针", true);
        AddColText(g, 1, "主探针成功", true);
        AddColText(g, 2, "备用 / 重试", true);
        AddColText(g, 3, "中位 (P50)", true);
        AddColText(g, 4, "P95 延迟", true);
        AddColText(g, 5, "错误细分（连/超/TLS）", true);
        return g;
    }

    private static Border CreateStatsTableRow(ProbeWindowStats p)
    {
        var b = new Border
        {
            Background = GetBrush("ElevatedBrush"),
            BorderBrush = GetBrush("BorderSubtleBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(8, 9, 8, 9),
            Margin = new Thickness(0, 0, 0, 6)
        };
        var g = BuildSixColGrid();

        var namePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        namePanel.Children.Add(BrandIcons.CreateProbeIcon(p.Id, 20));
        namePanel.Children.Add(new TextBlock
        {
            Text = p.Label,
            FontSize = 12.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = GetBrush("TextPrimaryBrush"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 0, 0, 0)
        });
        g.Children.Add(namePanel);

        var rateText = p.TotalRounds > 0 ? $"{p.PrimaryOk}/{p.TotalRounds} ({p.PrimarySuccessRate:F1}%)" : "无结果";
        AddColText(g, 1, rateText, false, mono: true);
        AddColText(g, 2, $"备用 {p.BackupOk} · 重试 {p.MultiAttemptRounds}", false);
        AddColText(g, 3, p.MedianMs.HasValue ? $"{p.MedianMs.Value} ms" : "—", false, mono: true);
        AddColText(g, 4, p.P95Ms.HasValue ? $"{p.P95Ms.Value} ms" : "—", false, mono: true);

        var errText = (p.ConnectErrors + p.TimeoutErrors + p.TlsErrors) > 0
            ? $"连接 {p.ConnectErrors} / 超时 {p.TimeoutErrors} / TLS {p.TlsErrors}"
            : "0 错误";
        AddColText(g, 5, errText, false);

        b.Child = g;
        return b;
    }

    private static Grid BuildSixColGrid()
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.05, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.85, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.95, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.3, GridUnitType.Star) });
        return g;
    }

    private static void AddColText(Grid g, int col, string text, bool isHeader, bool mono = false)
    {
        var tb = new TextBlock
        {
            Text = text,
            FontSize = isHeader ? 11 : 11.5,
            FontWeight = isHeader ? FontWeights.SemiBold : FontWeights.Normal,
            FontFamily = mono ? GetFont("MonoFont") : GetFont("UiFont"),
            Foreground = isHeader ? GetBrush("TextMutedBrush") : GetBrush("TextPrimaryBrush"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0),
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        Grid.SetColumn(tb, col);
        g.Children.Add(tb);
    }

    public static string FormatIpDisplay(string? ip, bool maskIp, List<string> distinctIps)
    {
        if (string.IsNullOrWhiteSpace(ip))
            return "未获取到出口";
        if (!maskIp)
            return ip;

        int idx = distinctIps.IndexOf(ip);
        if (idx >= 0 && idx < 26)
        {
            char alias = (char)('A' + idx);
            return $"出口 {alias}（已隐藏）";
        }
        return "出口已隐藏";
    }

    public static string MaskIpString(string ip) =>
        string.IsNullOrWhiteSpace(ip) ? "未获取到出口" : "出口已隐藏";

    public static string FormatLatency(long ms)
    {
        if (ms <= 0) return "—";
        if (ms >= 1000) return $"{ms / 1000.0:F2} 秒";
        return $"{ms} ms";
    }

    public static string FormatDuration(TimeSpan ts)
    {
        if (ts.TotalHours >= 1) return $"{(int)ts.TotalHours}h {ts.Minutes}m";
        if (ts.TotalMinutes >= 1) return $"{(int)ts.TotalMinutes}m {ts.Seconds}s";
        return $"{Math.Max(0, (int)ts.TotalSeconds)}s";
    }
}
