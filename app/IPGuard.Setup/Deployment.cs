using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using static IPGuard.Setup.ServiceControl;

namespace IPGuard.Setup;

internal static class Deployment
{
    public const string Root=@"C:\Program Files\IP-Guard-3.0";
    public const string Ui=Root+@"\IP-Guard.exe", Host=Root+@"\IPGuard.ServiceHost.exe";
    private const string Data=@"C:\ProgramData\IP-Guard-3.0", StateDir=Data+@"\state";
    private const string Settings=Root+@"\config.json", Marker=Root+@"\public-3.0.id";
    private const string Tag="IP-Guard-3.0.0/windows-x64";

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int InheritHandle; }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool CreateDirectoryW(string path,ref SecurityAttributes attributes);

    private static void CreateProtected(string path,string sid)
    {
        var acl=new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm($"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{sid})");
        var descriptor=GCHandle.Alloc(acl.GetSecurityDescriptorBinaryForm(),GCHandleType.Pinned);
        try
        {
            var attr=new SecurityAttributes{Length=Marshal.SizeOf<SecurityAttributes>(),Descriptor=descriptor.AddrOfPinnedObject()};
            // Atomic create, refusing an existing file, directory or junction.
            if(!CreateDirectoryW(path,ref attr)) throw new IOException();
        }
        finally { descriptor.Free(); }
    }

    private static bool Protected(string dir)
    {
        var info=new DirectoryInfo(dir);
        if(!info.Exists || info.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
        var acl=info.GetAccessControl();
        static bool Trusted(string? id) => id is "S-1-5-18" or "S-1-5-32-544";
        if(!acl.AreAccessRulesProtected || !Trusted(acl.GetOwner(typeof(SecurityIdentifier))?.Value)) return false;
        foreach(FileSystemAccessRule r in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
            if(r.AccessControlType==AccessControlType.Allow && !Trusted(r.IdentityReference.Value) &&
                (r.FileSystemRights & (FileSystemRights.Write | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
                FileSystemRights.TakeOwnership))!=0) return false;
        return true;
    }

    internal static string? Proxy(string? value)
    {
        var match=Regex.Match(value?.Trim() ?? "",@"\A(?:http://)?127\.0\.0\.1:(\d{1,5})/?\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        return match.Success && int.TryParse(match.Groups[1].Value,out int port) && port is >0 and <=65535
            ? $"http://127.0.0.1:{port}" : null;
    }

    private static string? ReadProxy()
    {
        using var key=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        if(key?.GetValue("ProxyEnable") is not 1 || !string.IsNullOrWhiteSpace(key.GetValue("AutoConfigURL") as string))
            return null;
        return Proxy(key.GetValue("ProxyServer") as string);
    }

    internal static string Configuration(string sid,string proxy,bool stun) => JsonSerializer.Serialize(new
    {
        deploymentMode="production-service",allowLiveEnforcement=true,stateDirectory=StateDir,
        protectedInstallDirectory=Root,targetUserSid=sid,routePolicy="ExplicitLoopbackProxy",explicitProxyUri=proxy,
        autoFirewallSyncEnabled=true,autoFirewallUdpRuleEnabled=true,cleanupSupersededFirewallRules=true,
        retainLegacyDenyRules=true,
        policy=new {
            checkIntervalSec=60,roundTimeoutSec=45,requestTimeoutSec=8,claudeTimeoutSec=10,killPollSec=2,
            minSuccessfulProbes=2,requiredProbes=new[]{"claude"},staleSec=180,failClosedEnabled=true,
            consecutiveFailures=2,retryAfterSec=0,killOnStale=true,autoRecoverEnabled=true,
            leakOkChecks=3,leakMinBlockSec=120,unavailableOkChecks=2,unavailableMinBlockSec=45,
            dnsEnabled=true,dnsIntervalSec=180,dnsFailOnCn=true,webRtcEnabled=stun,webRtcIntervalSec=300,
            confirmMismatch=2,blockOnMismatch=false,firewallCheckSec=300
        }
    }, new JsonSerializerOptions{WriteIndented=true});

    private static bool Platform(string sid) =>
        OperatingSystem.IsWindowsVersionAtLeast(10,0,22000) &&
        RuntimeInformation.OSArchitecture==Architecture.X64 &&
        Regex.IsMatch(sid,@"\AS-1-5-21(-\d+){4}\z") &&
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)==@"C:\Program Files" &&
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)==@"C:\ProgramData" &&
        !File.GetAttributes(@"C:\Program Files").HasFlag(FileAttributes.ReparsePoint) &&
        !File.GetAttributes(@"C:\ProgramData").HasFlag(FileAttributes.ReparsePoint);

    private static int Preflight()
    {
        for(int i=0;i<180;i++)
        {
            Thread.Sleep(500);
            string path=StateDir+@"\preflight.txt";
            if(State()!=4) return 20;
            if(!File.Exists(path)) continue;
            string status=File.ReadAllText(path);
            if(status.StartsWith("pass ",StringComparison.Ordinal)) return 0;
            if(status.StartsWith("failed ",StringComparison.Ordinal))
                return status.Split(' ')[1] switch {
                    "hosts" or "legacy" => 19, "proxy"=>15,
                    var stage when stage.StartsWith("firewall",StringComparison.Ordinal) => 18,
                    _ => 17
                };
        }
        return 17;
    }

    private static JsonElement ReadState()
    {
        var file=StateDir+@"\state.json";
        if(File.GetAttributes(file).HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException();
        using var fs=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
        return JsonSerializer.Deserialize<JsonElement>(fs);
    }

    private static bool Clear()
    {
        var hosts=Path.Combine(Environment.SystemDirectory,@"drivers\etc\hosts");
        if(File.ReadAllText(hosts).Contains("IP-GUARD-3.0",StringComparison.OrdinalIgnoreCase)) return false;
        if(!File.Exists(StateDir+@"\state.json")) return true;
        var state=ReadState();
        return !state.GetProperty("blocked").GetBoolean() && !state.GetProperty("pendingClear").GetBoolean()
            && state.GetProperty("enforcement").GetString()=="clear";
    }

    private static bool Healthy(bool stun)
    {
        if(State()!=4 || !File.Exists(StateDir+@"\state.json")) return false;
        var s=ReadState();
        if(s.GetProperty("blocked").GetBoolean() || s.GetProperty("enforcement").GetString()!="clear" ||
           s.GetProperty("route").GetString()!="proxy" || s.GetProperty("verdict").GetString()!="pass" ||
           !s.GetProperty("criticalOk").GetBoolean() || s.GetProperty("dns").GetProperty("status").GetString()!="ok") return false;
        if(stun && s.GetProperty("webrtc").GetProperty("status").GetString() is not ("blocked" or "protected")) return false;
        var fw=s.GetProperty("firewall");
        return fw.ValueKind==JsonValueKind.Object && fw.GetProperty("status").GetString()=="ok" &&
            new[]{"ipv4","ipv6","udp"}.All(k=>fw.GetProperty(k).GetBoolean());
    }

    public static int Install(string sid,bool stun)
    {
        if(!Platform(sid)) return 13;
        if(ImagePath()!=null || Path.Exists(Root) || Path.Exists(Data)) return 14;
        var proxy=ReadProxy();
        if(proxy==null) return 15;
        if(stun && !File.Exists(@"C:\Program Files\nodejs\node.exe")) return 16;
        Package.Verify();
        bool root=false,data=false,created=false,live=false;
        int error=20;
        try
        {
            CreateProtected(Root,sid); root=true;
            CreateProtected(Data,sid); data=true;
            CreateProtected(StateDir,sid);
            if(!Protected(Root) || !Protected(Data) || !Protected(StateDir)) throw new IOException();
            Package.Extract(Root);
            File.WriteAllText(Settings,Configuration(sid,proxy,stun));
            File.WriteAllText(Marker,Tag);
            Command("create","binPath=",Image(Check),"start=","demand","DisplayName=","IP-Guard 3.0");
            created=true;
            Start();
            error=Preflight();
            Stop();
            if(error!=0) throw new InvalidOperationException();
            error=20;
            Command("config","binPath=",Image(Live),"start=","auto");
            if(ImagePath()!=Image(Live)) throw new InvalidDataException();
            Command("failure","reset=","86400","actions=","restart/5000/restart/15000/restart/60000");
            Command("failureflag","1");
            Start();
            live=true;
            // Never auto-remove a live guard or clear a protection event to make setup appear successful.
            for(int i=0;i<190;i++)
            {
                Thread.Sleep(1000);
                if(Healthy(stun)) return 0;
                if(State()!=4 || !Clear()) break;
            }
            return 21;
        }
        catch
        {
            if(live) return 21;
            try
            {
                if(created) { Stop(); Command("delete"); }
                if(root && Protected(Root)) DeletePackageFiles();
                if(data && Protected(Data)) ArchiveData();
            }
            catch { return 24; }
            return error==0 ? 20 : error;
        }
    }

    private static void ArchiveData() => Directory.Move(Data,Data+".backup-"+Guid.NewGuid().ToString("N"));
    private static void DeletePackageFiles()
    {
        foreach(var name in Package.Files) File.Delete(Path.Combine(Root,name));
        File.Delete(Settings);
        File.Delete(Marker);
        if(!Directory.EnumerateFileSystemEntries(Root).Any()) Directory.Delete(Root);
    }

    public static int Remove(string sid)
    {
        if(!Platform(sid) || !Protected(Root) || !Protected(Data) || !Protected(StateDir) ||
            !File.Exists(Marker) || File.ReadAllText(Marker)!=Tag || ImagePath()!=Image(Live)) return 22;
        if(File.GetAttributes(Settings).HasFlag(FileAttributes.ReparsePoint) ||
            JsonSerializer.Deserialize<JsonElement>(File.ReadAllText(Settings)).GetProperty("targetUserSid").GetString()!=sid) return 22;
        Package.Verify(Root);
        if(!Clear() || Process.GetProcessesByName("IP-Guard").Any(p=>p.MainModule?.FileName==Ui)) return 23;
        bool restart=State()==4;
        bool removed=false;
        try
        {
            Stop();
            if(!Clear()) return 23;
            Run(Host,"--remove-owned-firewall");
            Command("delete");
            removed=true;
            ArchiveData();
            DeletePackageFiles();
            return 0;
        }
        catch {return 24;}
        finally
        {
            if(!removed && restart && State()==1) Start();
        }
    }
}
