using System.Windows;
using System.Security.Principal;

namespace IPGuard.Setup;

public partial class App : Application
{
    private void Finish(int code)
    {
        Environment.ExitCode=code;
        Shutdown(code);
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.Length == 0)
        {
            ShutdownMode = ShutdownMode.OnMainWindowClose;
            MainWindow = new SetupWindow();
            MainWindow.Show();
            return;
        }
        try
        {
            if (e.Args is ["--verify-package"])
            {
                Package.Verify();
                Finish(0);
                return;
            }
            using var identity = WindowsIdentity.GetCurrent();
            if (e.Args is not ["--apply", var mode, var sid] || sid != identity.User?.Value ||
                !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Finish(11);
                return;
            }
            // Do not pass an arbitrary path, service name, configuration, or executable to the worker.
            int result = mode switch
            {
                "standard" or "stun" => Deployment.Install(sid, mode == "stun"),
                "remove" => Deployment.Remove(sid),
                _ => 11
            };
            Finish(result);
        }
        catch { Finish(12); }
    }
}
