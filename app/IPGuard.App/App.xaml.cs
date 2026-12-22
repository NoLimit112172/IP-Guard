using System.Windows;

namespace IPGuard.App;

public partial class App : Application
{
    private EventWaitHandle? _activation;
    private RegisteredWaitHandle? _activationListener;

    public static void ApplyTheme(ResourceDictionary appResources, bool isDark)
    {
        var themeUri = new Uri(
            isDark
                ? "pack://application:,,,/IP-Guard;component/Themes/DarkTheme.xaml"
                : "pack://application:,,,/IP-Guard;component/Themes/LightTheme.xaml",
            UriKind.Absolute);
        var next = new ResourceDictionary { Source = themeUri };
        if (appResources.MergedDictionaries.Count > 0)
            appResources.MergedDictionaries[0] = next;
        else
            appResources.MergedDictionaries.Add(next);
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        bool tray = e.Args.Contains("--tray", StringComparer.OrdinalIgnoreCase);
        // The named event is scoped to this Windows login session. It can only show the window.
        const string eventName = @"Local\IPGuard.3.UI.Live";
        _activation = new EventWaitHandle(false, EventResetMode.AutoReset, eventName, out bool first);
        if (!first)
        {
            if (!tray) _activation.Set();
            Shutdown();
            return;
        }
        var win = new MainWindow(enableTrayAndPolling: true);
        MainWindow = win;
        _activationListener = ThreadPool.RegisterWaitForSingleObject(_activation, (_, _) =>
        {
            if (!Dispatcher.HasShutdownStarted)
                Dispatcher.BeginInvoke(win.RestoreFromTray);
        }, null, Timeout.Infinite, false);
        if (!tray) win.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _activationListener?.Unregister(null);
        _activation?.Dispose();
        base.OnExit(e);
    }
}
