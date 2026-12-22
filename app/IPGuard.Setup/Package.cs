using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

namespace IPGuard.Setup;

internal static class Package
{
    public static readonly string[] Files = ["IP-Guard.exe", "IPGuard.ServiceHost.exe", "probe-stun.mjs"];
    private static Stream Open(string name) => Assembly.GetExecutingAssembly().GetManifestResourceStream("Payload."+name)
        ?? throw new InvalidDataException("Missing payload");
    private static Dictionary<string,string> Manifest()
    {
        using var s=Open("manifest.json");
        var data=JsonSerializer.Deserialize<Dictionary<string,string>>(s);
        if(data==null || data.Count!=Files.Length || !Files.All(data.ContainsKey)) throw new InvalidDataException();
        return data;
    }
    public static void Verify(string? installed=null)
    {
        var manifest=Manifest();
        foreach (string name in Files)
        {
            if (installed!=null && (File.GetAttributes(Path.Combine(installed,name)) & FileAttributes.ReparsePoint)!=0)
                throw new InvalidDataException();
            using var file=installed==null ? Open(name) : File.OpenRead(Path.Combine(installed,name));
            if (Convert.ToHexString(SHA256.HashData(file))!=manifest[name]) throw new InvalidDataException();
        }
    }

    public static void Extract(string destination)
    {
        foreach (string name in Files)
        {
            using var input=Open(name);
            using var output=new FileStream(Path.Combine(destination,name),FileMode.CreateNew,FileAccess.Write,FileShare.None);
            input.CopyTo(output);
        }
        Verify(destination);
    }
}
