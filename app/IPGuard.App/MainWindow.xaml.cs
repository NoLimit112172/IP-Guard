using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using IPGuard.App.Controls;
using IPGuard.App.Services;
using IPGuard.App.Views;
using IPGuard.Core.IO;
using IPGuard.Core.Models;
using IPGuard.Core.Services;
using Microsoft.Win32;

namespace IPGuard.App;

public partial class MainWindow : Window
{
    private readonly PortableSettingsStore _settingsStore;
    private readonly bool _enableTrayAndPolling;
    private bool _manualInProgress;
    private readonly DispatcherTimer? _pollTimer;
    private readonly TrayIconService? _trayService;

    private PortableSettings _settings;
    private GuardSnapshot _snapshot;
    private string _currentPage = "overview";
    private bool _maskIp;
    private bool _overviewChart7d;
    private bool _stats7d;
    private bool _diagnosticsInclude7d;
    private string? _feedbackBanner;
    private bool _isCompactLayout;
    private bool _isUltraCompactLayout;
    private long _loadGeneration;
    private CancellationTokenSource? _activeLoadCts;
    private string _lastSnapshotFingerprint = string.Empty;
    private bool _allowRealClose;

    public MainWindow() : this(enableTrayAndPolling: true) { }

    private const string StateDirectory = @"C:\ProgramData\IP-Guard-3.0\state";

    public MainWindow(bool enableTrayAndPolling)
    {
        InitializeComponent();
        _enableTrayAndPolling = enableTrayAndPolling;
        var settingsDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IP-Guard-3.0", "UI");
        _settingsStore = new PortableSettingsStore(settingsDirectory);
        _settings = enableTrayAndPolling ? _settingsStore.Load() : new PortableSettings();
        _maskIp = _settings.MaskIpByDefault;

        _snapshot = GuardStateLoader.CreatePendingRealSnapshot(StateDirectory, DataSourceMode.ProductionService, "本机守护");

        Icon = AppIconGenerator.CreateWindowIcon();
        ApplyCurrentTheme();
        BuildStaticChromeIcons();

        if (_enableTrayAndPolling)
        {
            _trayService = new TrayIconService();
            _trayService.ManualRequested += block => Dispatcher.Invoke(() => RequestManual(block));
            _trayService.RestoreRequested += () => Dispatcher.Invoke(RestoreFromTray);
            _trayService.RefreshRequested += () => Dispatcher.Invoke(() => _ = RefreshSnapshotAsync(forceRedraw: true));
            _trayService.CopyDiagnosticsRequested += () => Dispatcher.Invoke(CopyRedactedDiagnostics);
            _trayService.ExitRequested += () => Dispatcher.Invoke(ExitApplication);

            _pollTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(_settings.RefreshIntervalSeconds)
            };
            _pollTimer.Tick += (_, _) => _ = RefreshSnapshotAsync(forceRedraw: false);
            _pollTimer.Start();

            UpdateChromeIndicators();
            RenderCurrentPage(preserveScroll: false);

            // A tray-only launch has no Loaded event until the first restore.
            Dispatcher.BeginInvoke(() => _ = RefreshSnapshotAsync(forceRedraw: true));
            SizeChanged += (_, _) =>
            {
                bool nextCompact = ActualWidth > 0 && ActualWidth < 1180;
                bool nextUltra = ActualWidth > 0 && ActualWidth < 980;
                if (nextCompact != _isCompactLayout || nextUltra != _isUltraCompactLayout)
                {
                    _isCompactLayout = nextCompact;
                    _isUltraCompactLayout = nextUltra;
                    RenderCurrentPage(preserveScroll: true);
                }
            };
        }
        else
        {
            RenderCurrentPage(preserveScroll: false);
        }
    }

    /// <summary>
    /// Deterministic entry point for automated offscreen WPF visual regression tests.
    /// </summary>
    public void LoadSnapshotForOffscreenRender(GuardSnapshot snapshot, string pageId, bool isDark, bool maskIp = false, bool isCompact = false, bool isUltraCompact = false)
    {
        _snapshot = snapshot;
        _currentPage = pageId;
        _settings.Theme = isDark ? "Dark" : "Light";
        _maskIp = maskIp;
        _isCompactLayout = isCompact;
        _isUltraCompactLayout = isUltraCompact;
        _feedbackBanner = null;
        ApplyCurrentTheme();
        SyncNavSelection(pageId);
        UpdateChromeIndicators();
        RenderCurrentPage(preserveScroll: false);
    }

    private void ApplyCurrentTheme()
    {
        bool isDark = !string.Equals(_settings.Theme, "Light", StringComparison.OrdinalIgnoreCase);
        if (Application.Current is not null)
            App.ApplyTheme(Application.Current.Resources, isDark);
        else
            App.ApplyTheme(Resources, isDark);

        BuildStaticChromeIcons();
    }

    private void BuildStaticChromeIcons()
    {
        bool isDark = !string.Equals(_settings.Theme, "Light", StringComparison.OrdinalIgnoreCase);
        var navStroke = (TryFindResource("TextSecondaryBrush") as Brush) ?? Brushes.LightSlateGray;
        var primaryStroke = (TryFindResource("TextPrimaryBrush") as Brush) ?? Brushes.White;

        BrandLogoHost.Content = BrandIcons.CreateShieldLogo(30, TryFindResource("AccentMintBrush") as Brush);

        NavOverview.Content = MakeNavContent("overview", "总览", navStroke);
        NavDiagnostics.Content = MakeNavContent("diagnostics", "网络诊断", navStroke);
        NavBreaker.Content = MakeNavContent("breaker", "熔断中心", navStroke);
        NavStatistics.Content = MakeNavContent("statistics", "统计分析", navStroke);
        NavSettings.Content = MakeNavContent("settings", "设置", navStroke);

        QuickThemeBtn.Content = BrandIcons.CreateNavIcon(isDark ? "sun" : "moon", 14, primaryStroke);

        MaskIpBtn.Content = MakeCompactBtnContent(_maskIp ? "eye" : "eye-off", _maskIp ? "显示 IP" : "隐藏 IP", primaryStroke);
        var primaryBtnFg = (TryFindResource("PrimaryBtnForegroundBrush") as Brush) ?? new SolidColorBrush(Color.FromRgb(0x07, 0x18, 0x12));
        RefreshBtn.Content = MakeCompactBtnContent("refresh", "刷新", primaryBtnFg);
    }

    private static StackPanel MakeNavContent(string icon, string label, Brush stroke)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        sp.Children.Add(BrandIcons.CreateNavIcon(icon, 16, stroke));
        sp.Children.Add(new TextBlock { Text = label, Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center });
        return sp;
    }

    private static StackPanel MakeCompactBtnContent(string icon, string label, Brush stroke)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        sp.Children.Add(BrandIcons.CreateNavIcon(icon, 13, stroke));
        sp.Children.Add(new TextBlock { Text = label, Margin = new Thickness(5, 0, 0, 0), FontSize = 12, VerticalAlignment = VerticalAlignment.Center });
        return sp;
    }

    private void SyncNavSelection(string pageId)
    {
        NavOverview.IsChecked = pageId == "overview";
        NavDiagnostics.IsChecked = pageId == "diagnostics";
        NavBreaker.IsChecked = pageId == "breaker";
        NavStatistics.IsChecked = pageId == "statistics";
        NavSettings.IsChecked = pageId == "settings";
    }

    private async Task RefreshSnapshotAsync(bool forceRedraw = false)
    {
        // Cancel any superseded in-flight read and stamp a new generation so only the latest result is displayed.
        long myGen = Interlocked.Increment(ref _loadGeneration);
        _activeLoadCts?.Cancel();
        _activeLoadCts?.Dispose();
        var cts = new CancellationTokenSource();
        _activeLoadCts = cts;
        var ct = cts.Token;

        try
        {
            var loaded = await GuardStateLoader.LoadRealAsync(StateDirectory, DataSourceMode.ProductionService, "本机守护", ct: ct);

            if (ct.IsCancellationRequested || myGen != Volatile.Read(ref _loadGeneration))
                return;

            var newFp = ComputeSnapshotFingerprint(loaded);
            bool contentChanged = forceRedraw || !string.Equals(newFp, _lastSnapshotFingerprint, StringComparison.Ordinal);

            _snapshot = loaded;
            _lastSnapshotFingerprint = newFp;
            UpdateChromeIndicators();

            if (contentChanged)
            {
                RenderCurrentPage(preserveScroll: true);
            }

            _trayService?.UpdateState(_snapshot, _settings.NotifyOnStatusChange);
        }
        catch (OperationCanceledException)
        {
            // Superseded by a newer refresh or source switch; safely ignore.
        }
    }

    private static string ComputeSnapshotFingerprint(GuardSnapshot s) =>
        string.Join("|",
            s.SourceMode,
            s.SourceDirectory,
            s.HealthLevel,
            s.Headline,
            s.State.FileStatus,
            s.State.LastComplete?.ToUnixTimeSeconds() ?? -1,
            s.State.Blocked?.ToString() ?? "null",
            s.State.Verdict,
            s.State.OkStreak,
            s.State.FailStreak,
            s.State.Probes.Count,
            s.HeartbeatHealth,
            s.Heartbeat.Pid,
            s.State.Manual,
            s.State.Enforcement,
            s.IsFirewallStale,
            s.Firewall.Status,
            s.Firewall.Timestamp?.ToUnixTimeSeconds() ?? -1,
            s.Rounds.Count,
            s.Stats24h.Blocks,
            s.Stats24h.Clears,
            s.Stats24h.AllDownChecks,
            s.Stats24h.ClaudeOnlyChecks);

    private void UpdateChromeIndicators()
    {
        SourcePillText.Text = _snapshot.ServiceOnline ? "心跳正常" : "后台待确认";
        LastSyncText.Text = $"上次读取：{_snapshot.LoadedAt.ToLocalTime():HH:mm:ss}";

        var tone = _snapshot.HealthLevel switch
        {
            GuardHealthLevel.Healthy => "AccentMint",
            GuardHealthLevel.Blocked or GuardHealthLevel.Error => "Danger",
            _ => "Warn"
        };

        RailStatusDot.Fill = (TryFindResource(tone + "Brush") as Brush) ?? Brushes.MediumSpringGreen;
        RailStatusText.Text = _snapshot.HealthLevel switch
        {
            GuardHealthLevel.Healthy => "守护运行中",
            GuardHealthLevel.Blocked => "已触发熔断保护",
            GuardHealthLevel.Error => "状态/执行异常",
            GuardHealthLevel.Warning => "等待核实",
            _ => "暂无状态数据"
        };
        RailSubStatusText.Text = _snapshot.ServiceOnline ? "本机 · Windows 服务" : "服务状态待确认";

        var primaryStroke = (TryFindResource("TextPrimaryBrush") as Brush) ?? Brushes.White;
        MaskIpBtn.Content = MakeCompactBtnContent(_maskIp ? "eye" : "eye-off", _maskIp ? "显示 IP" : "隐藏 IP", primaryStroke);
    }

    private void RenderCurrentPage(bool preserveScroll = true)
    {
        double savedScroll = preserveScroll ? PageScrollViewer.VerticalOffset : 0;
        bool isDark = !string.Equals(_settings.Theme, "Light", StringComparison.OrdinalIgnoreCase);
        var ctx = new PageRenderContext
        {
            Snapshot = _snapshot,
            RequestManual = RequestManual,
            Settings = _settings,
            IsDark = isDark,
            IsCompact = _isCompactLayout,
            IsUltraCompact = _isUltraCompactLayout,
            MaskIp = _maskIp,
            OverviewChart7d = _overviewChart7d,
            Stats7d = _stats7d,
            DiagnosticsInclude7d = _diagnosticsInclude7d,
            PortableSettingsPath = @"%LOCALAPPDATA%\IP-Guard-3.0\UI\settings.json",
            FeedbackBannerText = _feedbackBanner,
            Actions = new PageActionCallbacks(
                NavigateTo: NavigateToPage,
                CopyRedactedDiagnostics: CopyRedactedDiagnostics,
                OpenDiagnosticsDialog: OpenDiagnosticsDialog,
                SaveDiagnosticsToFile: SaveDiagnosticsToFile,
                ToggleChartWindow7d: v => { _overviewChart7d = v; RenderCurrentPage(); },
                ToggleStatsWindow7d: v => { _stats7d = v; RenderCurrentPage(); },
                ToggleDiagnostics7d: v => { _diagnosticsInclude7d = v; RenderCurrentPage(); },
                SetThemeDark: dark =>
                {
                    _settings.Theme = dark ? "Dark" : "Light";
                    SaveSettingsSilent();
                    ApplyCurrentTheme();
                    UpdateChromeIndicators();
                    RenderCurrentPage();
                },
                SetRefreshInterval: sec =>
                {
                    _settings.RefreshIntervalSeconds = sec;
                    if (_pollTimer is not null) _pollTimer.Interval = TimeSpan.FromSeconds(sec);
                    SaveSettingsSilent();
                    _feedbackBanner = $"界面每 {sec} 秒刷新一次，后台检测频率保持不变。";
                    RenderCurrentPage();
                },
                SetMinimizeToTray: val => { _settings.MinimizeToTray = val; SaveSettingsSilent(); },
                SetNotifyOnStatusChange: val => { _settings.NotifyOnStatusChange = val; SaveSettingsSilent(); },
                SetMaskIpByDefault: val =>
                {
                    _settings.MaskIpByDefault = val;
                    _maskIp = val;
                    SaveSettingsSilent();
                    UpdateChromeIndicators();
                    RenderCurrentPage();
                },
                RefreshNow: () => _ = RefreshSnapshotAsync(forceRedraw: true))
        };

        PageContentHost.Content = _currentPage switch
        {
            "diagnostics" => PageRenderer.BuildDiagnosticsPage(ctx),
            "breaker" => PageRenderer.BuildBreakerPage(ctx),
            "statistics" => PageRenderer.BuildStatisticsPage(ctx),
            "settings" => PageRenderer.BuildSettingsPage(ctx),
            _ => PageRenderer.BuildOverviewPage(ctx)
        };

        if (preserveScroll && savedScroll > 0)
        {
            Dispatcher.BeginInvoke(() => PageScrollViewer.ScrollToVerticalOffset(savedScroll), DispatcherPriority.Loaded);
        }
    }

    private void NavigateToPage(string pageId)
    {
        _currentPage = pageId;
        _feedbackBanner = null;
        SyncNavSelection(pageId);
        PageScrollViewer.ScrollToTop();
        RenderCurrentPage(preserveScroll: false);
    }

    private void OnNavClick(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton rb && rb.Tag is string pageId)
            NavigateToPage(pageId);
    }

    private void OnQuickThemeToggleClick(object sender, RoutedEventArgs e)
    {
        bool isDark = !string.Equals(_settings.Theme, "Light", StringComparison.OrdinalIgnoreCase);
        _settings.Theme = isDark ? "Light" : "Dark";
        SaveSettingsSilent();
        ApplyCurrentTheme();
        UpdateChromeIndicators();
        RenderCurrentPage();
    }

    private void OnToggleMaskIpClick(object sender, RoutedEventArgs e)
    {
        _maskIp = !_maskIp;
        UpdateChromeIndicators();
        RenderCurrentPage();
    }

    private void OnManualRefreshClick(object sender, RoutedEventArgs e)
    {
        _feedbackBanner = null;
        _ = RefreshSnapshotAsync(forceRedraw: true);
    }

    private void CopyRedactedDiagnostics()
    {
        var report = RedactedDiagnosticsBuilder.BuildReport(_snapshot, detailed: true, include7d: _diagnosticsInclude7d);
        var (ok, err) = SafeClipboardHelper.TrySetTextWithRetry(report);
        if (ok)
        {
            _feedbackBanner = "已将白名单脱敏诊断报告复制到剪贴板（不含 IP、URL、路径或原始报错）。";
            if (!IsVisible) _trayService?.ShowBalloon(Title, "已复制脱敏诊断报告。");
            RenderCurrentPage();
        }
        else
        {
            if (!IsVisible) RestoreFromTray();
            var dlg = new DiagnosticsDialogWindow(report, $"剪贴板暂不可用：{err}。可重试复制、直接按 Ctrl+C 或保存为 TXT。")
            {
                Owner = this
            };
            dlg.ShowDialog();
        }
    }

    private void OpenDiagnosticsDialog()
    {
        var report = RedactedDiagnosticsBuilder.BuildReport(_snapshot, detailed: true, include7d: _diagnosticsInclude7d);
        var dlg = new DiagnosticsDialogWindow(report, "以下为只读白名单脱敏诊断报告，请核对后复制或保存。")
        {
            Owner = this
        };
        dlg.ShowDialog();
    }

    private void SaveDiagnosticsToFile()
    {
        var report = RedactedDiagnosticsBuilder.BuildReport(_snapshot, detailed: true, include7d: _diagnosticsInclude7d);
        var dlg = new SaveFileDialog
        {
            Title = "保存脱敏诊断报告",
            Filter = "文本文件 (*.txt)|*.txt",
            FileName = $"IP-Guard-3.0-诊断-{DateTime.Now:yyyyMMdd-HHmmss}.txt",
            AddExtension = true
        };
        if (dlg.ShowDialog(this) == true)
        {
            try
            {
                File.WriteAllText(dlg.FileName, report, new UTF8Encoding(false));
                _feedbackBanner = $"已保存白名单脱敏诊断报告：{Path.GetFileName(dlg.FileName)}";
                RenderCurrentPage();
            }
            catch (Exception ex)
            {
                _feedbackBanner = $"保存诊断报告失败（{ex.GetType().Name}），请换一个可写目录重试。";
                RenderCurrentPage();
            }
        }
    }

    private async void RequestManual(bool block)
    {
        if (!_enableTrayAndPolling || _manualInProgress) return;
        _manualInProgress = true;
        try
        {
            RestoreFromTray();
            NavigateToPage("breaker");
            await RefreshSnapshotAsync(forceRedraw: true);
            bool Ready() => _snapshot.ServiceOnline && (block
                ? !_snapshot.State.Manual || _snapshot.State.Enforcement == "error"
                : _snapshot.State.Blocked == true);
            if (!Ready())
            {
                _feedbackBanner = "当前服务状态不支持此操作。请核对心跳和熔断状态。";
                return;
            }
            var before = _snapshot;
            var text = block
                ? "将阻断 Claude 的受保护域名，并关闭正在运行的受保护 Claude 进程。手动熔断需要手动解除。确定继续吗？"
                : "将解除当前 Claude 访问限制。出口风险可能仍然存在，后台巡检将继续。确定继续吗？";
            if (MessageBox.Show(this, text, block ? "确认手动熔断" : "确认解除熔断",
                    MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
                return;
            await RefreshSnapshotAsync(forceRedraw: true);
            if (!Ready() || before.Heartbeat.StartedAt != _snapshot.Heartbeat.StartedAt ||
                before.State.Since != _snapshot.State.Since || before.State.Manual != _snapshot.State.Manual)
            {
                _feedbackBanner = "确认期间守护状态发生了变化，请重新核对。";
                return;
            }
            const string installDir = @"C:\Program Files\IP-Guard-3.0";
            const string host = installDir + @"\IPGuard.ServiceHost.exe";
            if (!File.Exists(host) || SafeFileReader.HasReparsePointInPath(host))
                throw new FileNotFoundException();
            using var control = Process.Start(new ProcessStartInfo
            {
                FileName = host,
                Arguments = block ? "--manual block" : "--manual unblock",
                WorkingDirectory = installDir,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            }) ?? throw new InvalidOperationException();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            await control.WaitForExitAsync(timeout.Token);
            await RefreshSnapshotAsync(forceRedraw: true);
            _feedbackBanner = (control.ExitCode == 0 && _snapshot.ServiceOnline && _snapshot.State.Blocked == block &&
                _snapshot.State.Manual == block && _snapshot.State.Enforcement != "error")
                ? (block ? "已确认手动熔断。" : "已确认解除熔断，守护继续运行。")
                : "未能确认执行结果，请核对当前状态与守护日志。";
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            _feedbackBanner = "已取消管理员确认，未发送控制命令。";
        }
        catch (Exception)
        {
            _feedbackBanner = "未能确认控制结果，请核对后台服务与熔断状态。";
        }
        finally
        {
            _manualInProgress = false;
            if (IsLoaded) RenderCurrentPage();
        }
    }

    private void SaveSettingsSilent()
    {
        if (!_enableTrayAndPolling) return;
        _settingsStore.TrySave(_settings, out _);
    }

    internal void RestoreFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    private void ExitApplication()
    {
        _allowRealClose = true;
        _pollTimer?.Stop();
        _trayService?.Dispose();
        Close();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (_enableTrayAndPolling && !_allowRealClose && _settings.MinimizeToTray)
        {
            e.Cancel = true;
            Hide();
            _trayService?.ShowBalloon(Title, "已收起到系统托盘，右键可退出面板。");
            return;
        }

        _pollTimer?.Stop();
        _trayService?.Dispose();
        base.OnClosing(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        _activeLoadCts?.Cancel();
        base.OnClosed(e);
        if (_enableTrayAndPolling) Application.Current?.Shutdown();
    }
}
