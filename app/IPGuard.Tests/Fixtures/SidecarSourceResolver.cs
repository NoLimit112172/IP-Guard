using IPGuard.Core.Models;

namespace IPGuard.Core.IO;

public sealed record ResolvedDataSource(
    DataSourceMode Mode,
    string StateDirectory,
    string DisplayLabel,
    string? SidecarNotice = null);

public static class SidecarSourceResolver
{
    public const string SidecarFileName = "preview-source.txt";

    /// <summary>
    /// Resolves the active read-only data source.
    /// Priority:
    /// 1. User explicitly switched to Demo mode in portable settings -> SyntheticDemo.
    /// 2. User manually bound a state directory in portable settings -> RealManual.
    /// 3. Portable sidecar file `preview-source.txt` containing a single absolute state directory path -> RealSidecar.
    /// 4. Default -> SyntheticDemo.
    /// Never creates or modifies preview-source.txt, and never writes into any state directory.
    /// </summary>
    public static ResolvedDataSource Resolve(string portableBaseDir, PortableSettings settings)
    {
        var sidecar = TryReadSidecar(portableBaseDir);
        if (sidecar.HasFile)
        {
            if (sidecar.IsValid)
            {
                return new ResolvedDataSource(
                    DataSourceMode.RealManual,
                    sidecar.NormalizedPath,
                    "真实只读 · preview-source.txt");
            }

            // Sidecar file exists but path is invalid/unavailable -> stay in RealSidecar error state rather than mixing demo data.
            return new ResolvedDataSource(
                DataSourceMode.RealManual,
                sidecar.RawPath,
                "真实只读 · 侧车路径无效",
                sidecar.Notice ?? "preview-source.txt 中的目录路径不可用或包含不安全路径。");
        }

        return new ResolvedDataSource(
            default,
            string.Empty,
            "未绑定目录");
    }

    public readonly record struct SidecarReadOutcome(bool HasFile, bool IsValid, string NormalizedPath, string RawPath, string? Notice);

    public static SidecarReadOutcome TryReadSidecar(string portableBaseDir)
    {
        if (string.IsNullOrWhiteSpace(portableBaseDir) || !Directory.Exists(portableBaseDir))
            return new SidecarReadOutcome(false, false, string.Empty, string.Empty, null);

        var read = SafeFileReader.ReadTextShared(portableBaseDir, SidecarFileName, SafeFileReader.MaxSidecarBytes);
        if (read.Status == DataFileStatus.Missing)
            return new SidecarReadOutcome(false, false, string.Empty, string.Empty, null);

        if (!read.IsOk)
        {
            return new SidecarReadOutcome(true, false, string.Empty, string.Empty,
                "侧车文件 preview-source.txt 无法读取或路径不安全。");
        }

        var nonEmptyLines = read.Content
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0)
            .ToList();

        if (nonEmptyLines.Count == 0)
            return new SidecarReadOutcome(false, false, string.Empty, string.Empty, null);

        if (nonEmptyLines.Count > 1)
        {
            return new SidecarReadOutcome(true, false, string.Empty, nonEmptyLines[0],
                "preview-source.txt 仅允许包含单行 state 目录绝对路径。");
        }

        var raw = nonEmptyLines[0];
        if (SafeFileReader.IsSafeAbsoluteDirectoryPath(raw, out var normalized))
        {
            return new SidecarReadOutcome(true, true, normalized, raw, null);
        }

        return new SidecarReadOutcome(true, false, string.Empty, raw,
            "preview-source.txt 指向的目录不存在、不是绝对路径或包含重解析点。");
    }
}
