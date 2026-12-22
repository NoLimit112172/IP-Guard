using System.Text;
using IPGuard.Core.Models;

namespace IPGuard.Core.IO;

public readonly record struct SafeReadResult(DataFileStatus Status, string Content)
{
    public bool IsOk => Status == DataFileStatus.Ok;
}

public static class SafeFileReader
{
    public const long MaxStateBytes = 1 * 1024 * 1024;      // 1 MiB
    public const long MaxHeartbeatBytes = 64 * 1024;        // 64 KiB
    public const long MaxFirewallBytes = 256 * 1024;        // 256 KiB
    public const long MaxRoundsBytes = 3 * 1024 * 1024;     // 3 MiB
    public const long MaxLogBytes = 5 * 1024 * 1024;        // 5 MiB
    public const long MaxSidecarBytes = 4 * 1024;           // 4 KiB

    public static bool IsSafeAbsoluteDirectoryPath(string? path, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(path))
            return false;

        var trimmed = path.Trim().Trim('"');
        if (trimmed.Length == 0 || trimmed.IndexOfAny(new[] { '\r', '\n', '\0' }) >= 0)
            return false;

        // Reject UNC/device/relative paths for safety.
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) || trimmed.StartsWith("//", StringComparison.Ordinal))
            return false;

        if (!Path.IsPathFullyQualified(trimmed))
            return false;

        try
        {
            var full = Path.GetFullPath(trimmed);
            if (!Path.IsPathFullyQualified(full))
                return false;

            // Reject parent traversal segments in raw input.
            var segments = trimmed.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            if (segments.Any(s => s == ".."))
                return false;

            if (!Directory.Exists(full))
                return false;

            if (HasReparsePointInPath(full))
                return false;

            normalized = full;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static bool HasReparsePointInPath(string fullPath)
    {
        try
        {
            var current = fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var root = Path.GetPathRoot(fullPath)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) ?? string.Empty;

            while (!string.IsNullOrEmpty(current) && !string.Equals(current, root, StringComparison.OrdinalIgnoreCase))
            {
                if (File.Exists(current) || Directory.Exists(current))
                {
                    var attrs = File.GetAttributes(current);
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                        return true;
                }
                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                    break;
                current = parent;
            }
        }
        catch
        {
            return true;
        }
        return false;
    }

    public static SafeReadResult ReadTextShared(string directory, string fileName, long maxBytes)
    {
        if (string.IsNullOrWhiteSpace(directory) || string.IsNullOrWhiteSpace(fileName))
            return new SafeReadResult(DataFileStatus.UnsafePath, string.Empty);

        if (fileName.Contains('\\') || fileName.Contains('/') || fileName.Contains(".."))
            return new SafeReadResult(DataFileStatus.UnsafePath, string.Empty);

        string fullPath;
        try
        {
            var baseFull = Path.GetFullPath(directory);
            fullPath = Path.GetFullPath(Path.Combine(baseFull, fileName));
            if (!fullPath.StartsWith(baseFull, StringComparison.OrdinalIgnoreCase))
                return new SafeReadResult(DataFileStatus.UnsafePath, string.Empty);
        }
        catch
        {
            return new SafeReadResult(DataFileStatus.UnsafePath, string.Empty);
        }

        if (!File.Exists(fullPath))
            return new SafeReadResult(DataFileStatus.Missing, string.Empty);

        try
        {
            var attrs = File.GetAttributes(fullPath);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
                return new SafeReadResult(DataFileStatus.UnsafePath, string.Empty);
        }
        catch
        {
            return new SafeReadResult(DataFileStatus.Corrupt, string.Empty);
        }

        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                using var stream = new FileStream(
                    fullPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);

                if (stream.Length > maxBytes)
                    return new SafeReadResult(DataFileStatus.TooLarge, string.Empty);

                using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                var text = reader.ReadToEnd();
                if (text.Length > 0 && text[0] == '\uFEFF')
                    text = text[1..];

                return new SafeReadResult(DataFileStatus.Ok, text);
            }
            catch (FileNotFoundException)
            {
                return new SafeReadResult(DataFileStatus.Missing, string.Empty);
            }
            catch (DirectoryNotFoundException)
            {
                return new SafeReadResult(DataFileStatus.Missing, string.Empty);
            }
            catch (IOException) when (attempt < 4)
            {
                Thread.Sleep(25);
            }
            catch
            {
                return new SafeReadResult(DataFileStatus.Corrupt, string.Empty);
            }
        }

        return new SafeReadResult(DataFileStatus.Corrupt, string.Empty);
    }
}
