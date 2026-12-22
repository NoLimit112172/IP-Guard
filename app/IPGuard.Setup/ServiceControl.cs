using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace IPGuard.Setup;

internal static class ServiceControl
{
    public const string Name="IPGuard3Service";
    public const string Live="--run-service", Check="--preflight";
    public static string Image(string mode) => $"\"{Deployment.Host}\" {mode}";

    public static string? ImagePath()
    {
        using var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Name);
        return key==null ? null : key.GetValue("ImagePath") as string ?? "";
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Status { public int Type,State,Accepted,ExitCode,ServiceExit,Checkpoint,Hint; }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? host, string? name, int access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr scm,string name,int access);
    [DllImport("advapi32.dll")]
    private static extern bool QueryServiceStatus(IntPtr service, out Status status);
    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);

    public static int State()
    {
        var manager=OpenSCManager(null,null,1);
        if(manager==IntPtr.Zero) throw new InvalidOperationException();
        try
        {
            var svc=OpenService(manager,Name,4);
            if(svc==IntPtr.Zero) throw new InvalidOperationException();
            try { return QueryServiceStatus(svc,out var status) ? status.State : throw new InvalidOperationException(); }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(manager); }
    }

    public static void Run(string file,params string[] args)
    {
        var psi=new ProcessStartInfo(file){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Deployment.Root};
        foreach(var a in args) psi.ArgumentList.Add(a);
        using var proc=Process.Start(psi) ?? throw new InvalidOperationException();
        if(!proc.WaitForExit(180000) || proc.ExitCode!=0) throw new InvalidOperationException();
    }
    public static void Command(string action,params string[] args) =>
        Run(Path.Combine(Environment.SystemDirectory,"sc.exe"),[action,Name,..args]);

    private static void WaitFor(int target)
    {
        for(int i=0;i<120;i++)
        {
            int status=State();
            if(status==target) return;
            if(target==4 && status==1) break;
            Thread.Sleep(350);
        }
        throw new TimeoutException();
    }
    public static void Stop()
    {
        if(State()==1) return;
        if(State()!=3) Command("stop");
        WaitFor(1);
    }

    public static void Start()
    {
        Command("start");
        WaitFor(4);
    }
}
