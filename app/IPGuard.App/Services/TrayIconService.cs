using System.Drawing;
using System.Windows.Forms;
using IPGuard.Core.Models;

namespace IPGuard.App.Services;

public sealed class TrayIconService : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly ToolStripItem _block, _unblock;
    private Icon? _currentIcon;
    private GuardHealthLevel? _lastHealth;
    private bool _disposed;

    public event Action? RestoreRequested;
    public event Action? RefreshRequested;
    public event Action<bool>? ManualRequested;
    public event Action? CopyDiagnosticsRequested;
    public event Action? ExitRequested;

    public TrayIconService()
    {
        _currentIcon = AppIconGenerator.CreateTrayIcon(GuardHealthLevel.NoData);
        _notifyIcon = new NotifyIcon
        {
            Icon = _currentIcon,
            Text = "IP-Guard 3.0 · 正在读取服务状态",
            Visible = true
        };

        var menu = new ContextMenuStrip();
        menu.Items.Add("打开主面板", null, (_, _) => RestoreRequested?.Invoke());
        menu.Items.Add("立即刷新视图", null, (_, _) => RefreshRequested?.Invoke());
        menu.Items.Add(new ToolStripSeparator());
        _block = menu.Items.Add("手动熔断 Claude…", null, (_, _) => ManualRequested?.Invoke(true));
        _unblock = menu.Items.Add("解除熔断…", null, (_, _) => ManualRequested?.Invoke(false));
        _block.Enabled = _unblock.Enabled = false;
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("复制脱敏诊断", null, (_, _) => CopyDiagnosticsRequested?.Invoke());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("退出面板（保留后台服务）", null, (_, _) => ExitRequested?.Invoke());

        _notifyIcon.ContextMenuStrip = menu;
        _notifyIcon.DoubleClick += (_, _) => RestoreRequested?.Invoke();
    }

    public void UpdateState(GuardSnapshot snapshot, bool notifyOnChange)
    {
        if (_disposed) return;

        var nextIcon = AppIconGenerator.CreateTrayIcon(snapshot.HealthLevel);
        var oldIcon = _currentIcon;
        _currentIcon = nextIcon;
        _notifyIcon.Icon = nextIcon;
        oldIcon?.Dispose();

        _block.Enabled = snapshot.ServiceOnline && (!snapshot.State.Manual || snapshot.State.Enforcement == "error");
        _unblock.Enabled = snapshot.ServiceOnline && snapshot.State.Blocked == true;
        var tooltip = $"IP-Guard 3.0 · {snapshot.Headline}";
        // NotifyIcon.Text limit is 63 chars on Windows
        _notifyIcon.Text = tooltip.Length > 63 ? tooltip[..62] + "…" : tooltip;

        if (notifyOnChange && _lastHealth.HasValue && _lastHealth.Value != snapshot.HealthLevel)
        {
            var icon = snapshot.HealthLevel switch
            {
                GuardHealthLevel.Blocked or GuardHealthLevel.Error => ToolTipIcon.Error,
                GuardHealthLevel.Warning or GuardHealthLevel.NoData => ToolTipIcon.Warning,
                _ => ToolTipIcon.Info
            };
            _notifyIcon.ShowBalloonTip(3500, "IP-Guard 3.0", snapshot.Headline, icon);
        }

        _lastHealth = snapshot.HealthLevel;
    }

    public void ShowBalloon(string title, string message, ToolTipIcon icon = ToolTipIcon.Info)
    {
        if (_disposed) return;
        _notifyIcon.ShowBalloonTip(3000, title, message, icon);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.ContextMenuStrip?.Dispose();
        _notifyIcon.Dispose();
        _currentIcon?.Dispose();
    }
}
