using System.Text;
using System.Text.Json;
using IPGuard.Core.Models;

namespace IPGuard.Core.IO;

public sealed class PortableSettingsStore
{
    public const string SettingsFileName = "settings.json";
    private readonly string _portableDirectory;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public PortableSettingsStore(string portableDirectory)
    {
        _portableDirectory = portableDirectory;
    }

    public string SettingsPath => Path.Combine(_portableDirectory, SettingsFileName);

    public PortableSettings Load()
    {
        try
        {
            var res = SafeFileReader.ReadTextShared(_portableDirectory, SettingsFileName, 64 * 1024);
            if (!res.IsOk || string.IsNullOrWhiteSpace(res.Content))
                return new PortableSettings();

            var loaded = JsonSerializer.Deserialize<PortableSettings>(res.Content, SerializerOptions);
            if (loaded is null)
                return new PortableSettings();

            loaded.Theme = string.Equals(loaded.Theme, "Light", StringComparison.OrdinalIgnoreCase) ? "Light" : "Dark";
            loaded.RefreshIntervalSeconds = loaded.RefreshIntervalSeconds switch
            {
                <= 3 => 3,
                <= 5 => 5,
                <= 10 => 10,
                _ => 30
            };
            return loaded;
        }
        catch
        {
            return new PortableSettings();
        }
    }

    public bool TrySave(PortableSettings settings, out string? error)
    {
        error = null;
        try
        {
            Directory.CreateDirectory(_portableDirectory);
            var full = Path.GetFullPath(SettingsPath);
            if (File.Exists(full) && (File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
            {
                error = "拒绝写入重解析点设置文件";
                return false;
            }

            var json = JsonSerializer.Serialize(settings, SerializerOptions);
            var tmp = full + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            try
            {
                if (File.Exists(full))
                    File.Replace(tmp, full, null);
                else
                    File.Move(tmp, full);
            }
            finally
            {
                if (File.Exists(tmp))
                    File.Delete(tmp);
            }
            return true;
        }
        catch (Exception ex)
        {
            error = ex.GetType().Name;
            return false;
        }
    }
}
