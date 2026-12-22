using System.Text;
using System.Text.RegularExpressions;

namespace IPGuard.Engine;

public sealed record HostsInspectionResult(
    bool ManagedSectionPresent,
    bool ManagedSectionValid,
    bool LegacyV2MarkerPresent,
    bool IncompleteManagedMarker,
    bool DuplicateManagedSection,
    bool ModifiedManagedSection,
    bool AddedLeadingSeparator,
    string CleanText,
    string OriginalText);

public sealed record HostsApplyResult(
    bool Success,
    bool Changed,
    string ErrorCode,
    string Message);

/// <summary>
/// Byte-preserving, atomic-replace, concurrency-checked hosts managed section engine for IP-Guard 3.0.
/// - Strictly restricts domains to the fixed Claude/Anthropic allowlist (NEVER GPT/OpenAI/proxy/arbitrary domains).
/// - Uses exclusive 3.0 markers with reversible leading-separator metadata (pad=0/1) so files without trailing newline
///   round-trip byte-for-byte cleanly on block -> unblock without relying on stale full backups.
/// - Refuses BOTH block and unblock if markers are incomplete, duplicated, modified/containing foreign lines, or if
///   legacy 2.x markers exist — NEVER deletes foreign content!
/// - Preserves all unrelated lines, mixed CRLF/LF, comments, and pre-existing BOM byte-for-byte via ISO-8859-1.
/// </summary>
public static partial class HostsManagedFileEngine
{
    public const string BeginMarker = "# >>> IP-GUARD-3.0 BEGIN (managed by ip-guard-3.0) >>>";
    public const string BeginMarkerPadded = "# >>> IP-GUARD-3.0 BEGIN (managed by ip-guard-3.0; pad=1) >>>";
    public const string EndMarker = "# <<< IP-GUARD-3.0 END <<<";

    public const string LegacyV2BeginMarker = "# >>> IP-GUARD BEGIN";
    public const string LegacyV2EndMarker = "# <<< IP-GUARD END <<<";

    public static readonly IReadOnlyList<string> DefaultClaudeDomains = new[]
    {
        "anthropic.com",
        "www.anthropic.com",
        "api.anthropic.com",
        "console.anthropic.com",
        "docs.anthropic.com",
        "status.anthropic.com",
        "statsig.anthropic.com",
        "support.anthropic.com",
        "claude.ai",
        "www.claude.ai",
        "api.claude.ai",
        "cdn.claude.ai",
        "claude.com",
        "www.claude.com",
        "claudeusercontent.com",
        "cdn.claudeusercontent.com"
    };

    private static readonly HashSet<string> AllowedClaudeDomainSet = new(DefaultClaudeDomains, StringComparer.OrdinalIgnoreCase);

    private static readonly Encoding Latin1 = Encoding.GetEncoding(28591);

    [GeneratedRegex(@"^[A-Za-z0-9.-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex ValidHostnameRegex();

    [GeneratedRegex(@"(?ms)^# >>> IP-GUARD-3\.0 BEGIN[^\r\n]*\r?\n.*?^# <<< IP-GUARD-3\.0 END <<<[ \t]*(?:\r?\n|\z)", RegexOptions.CultureInvariant)]
    private static partial Regex ManagedSectionRegex();

    public static IReadOnlyList<string> ValidateAndNormalizeDomains(IReadOnlyList<string>? requestedDomains)
    {
        var source = (requestedDomains is null || requestedDomains.Count == 0)
            ? DefaultClaudeDomains
            : requestedDomains;

        var normalized = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in source)
        {
            var d = (raw ?? string.Empty).Trim().ToLowerInvariant();
            if (d.Length == 0 || !ValidHostnameRegex().IsMatch(d))
                throw new InvalidOperationException("域名清单格式有误");

            if (!AllowedClaudeDomainSet.Contains(d))
                throw new InvalidOperationException($"拒绝写入非受信任 Claude 域名：{d}");

            normalized.Add(d);
        }

        if (normalized.Count == 0)
            throw new InvalidOperationException("封禁域名为空");

        return normalized.ToList();
    }

    public static string BuildManagedSection(IReadOnlyList<string>? domains = null, string? newLine = null, bool padded = false)
    {
        var nl = newLine ?? Environment.NewLine;
        var validDomains = ValidateAndNormalizeDomains(domains);
        var lines = new List<string>(validDomains.Count * 2 + 2) { padded ? BeginMarkerPadded : BeginMarker };
        foreach (var d in validDomains)
        {
            lines.Add("0.0.0.0 " + d);
            lines.Add("::1 " + d);
        }
        lines.Add(EndMarker);
        return string.Join(nl, lines);
    }

    public static HostsInspectionResult InspectBytes(byte[] existingBytes, IReadOnlyList<string>? domains = null)
    {
        var original = existingBytes.Length == 0 ? string.Empty : Latin1.GetString(existingBytes);
        var hits = ManagedSectionRegex().Matches(original);
        var stripped = ManagedSectionRegex().Replace(original, string.Empty);

        bool incomplete = stripped.Contains("# >>> IP-GUARD-3.0 BEGIN", StringComparison.Ordinal) ||
                          stripped.Contains("# <<< IP-GUARD-3.0 END <<<", StringComparison.Ordinal);

        bool legacyV2 = stripped.Contains(LegacyV2BeginMarker, StringComparison.Ordinal) ||
                        stripped.Contains(LegacyV2EndMarker, StringComparison.Ordinal) ||
                        original.Contains(LegacyV2BeginMarker, StringComparison.Ordinal) ||
                        original.Contains(LegacyV2EndMarker, StringComparison.Ordinal);

        bool duplicate = hits.Count > 1;
        bool valid = false;
        bool modified = false;
        bool addedLeadingSep = false;
        string clean = stripped;

        if (!incomplete && hits.Count == 1)
        {
            var hit = hits[0];
            var actualNorm = hit.Value.TrimEnd('\r', '\n').Replace("\r", string.Empty);
            var expectedUnpadded = BuildManagedSection(domains, "\n", padded: false);
            var expectedPadded = BuildManagedSection(domains, "\n", padded: true);

            if (string.Equals(actualNorm, expectedUnpadded, StringComparison.Ordinal))
            {
                valid = true;
                addedLeadingSep = false;
            }
            else if (string.Equals(actualNorm, expectedPadded, StringComparison.Ordinal))
            {
                valid = true;
                addedLeadingSep = true;
                // Remove ONLY the single separator we inserted immediately before BeginMarkerPadded.
                int removeStart = hit.Index;
                if (removeStart >= 2 && original[removeStart - 2] == '\r' && original[removeStart - 1] == '\n')
                    removeStart -= 2;
                else if (removeStart >= 1 && original[removeStart - 1] == '\n')
                    removeStart -= 1;

                clean = original[..removeStart] + original[(hit.Index + hit.Length)..];
            }
            else
            {
                // Foreign/extra/nested/modified content inside 3.0 markers -> NEVER delete!
                valid = false;
                modified = true;
            }
        }
        else if (hits.Count > 1)
        {
            valid = false;
            modified = true;
        }

        return new HostsInspectionResult(
            ManagedSectionPresent: hits.Count > 0 || incomplete,
            ManagedSectionValid: valid && !duplicate && !incomplete && !modified,
            LegacyV2MarkerPresent: legacyV2,
            IncompleteManagedMarker: incomplete,
            DuplicateManagedSection: duplicate,
            ModifiedManagedSection: modified,
            AddedLeadingSeparator: addedLeadingSep,
            CleanText: clean,
            OriginalText: original);
    }

    public static byte[] ComputeDesiredBytes(HostsInspectionResult inspected, bool block, IReadOnlyList<string>? domains = null)
    {
        if (inspected.IncompleteManagedMarker)
            throw new InvalidOperationException("hosts 3.0 管理段不完整，已保留原文件");

        if (inspected.DuplicateManagedSection)
            throw new InvalidOperationException("hosts 检测到重复的 3.0 管理段，拒绝修改或删除");

        if (inspected.ModifiedManagedSection)
            throw new InvalidOperationException("hosts 3.0 管理段包含外部或修改内容，拒绝覆盖或删除");

        if (inspected.LegacyV2MarkerPresent)
            throw new InvalidOperationException("检测到旧版 IP-Guard 2.x hosts 管理段，拒绝并发修改");

        var text = inspected.CleanText;
        if (block)
        {
            bool needsLeadingSep = text.Length > 0 && !text.EndsWith('\n');
            if (needsLeadingSep)
                text += Environment.NewLine;
            text += BuildManagedSection(domains, Environment.NewLine, padded: needsLeadingSep) + Environment.NewLine;
        }
        return Latin1.GetBytes(text);
    }

    /// <summary>
    /// Full atomic-replace, concurrency-checked hosts file update.
    /// Never truncates the target file in-place: writes to a same-directory temp file, flushes to disk,
    /// re-verifies no concurrent edit occurred, atomically replaces/moves, and performs post-write read-back verification.
    /// </summary>
    public static HostsApplyResult ApplyToFile(
        string hostsPath,
        string backupPath,
        bool block,
        IReadOnlyList<string>? domains = null,
        Action<string>? beforeCommitHookForTesting = null)
    {
        try
        {
            if (File.Exists(hostsPath) && (File.GetAttributes(hostsPath) & FileAttributes.ReparsePoint) != 0)
                return new HostsApplyResult(false, false, "REPARSE_POINT", "拒绝更改重解析点 hosts 文件");

            var beforeBytes = File.Exists(hostsPath) ? File.ReadAllBytes(hostsPath) : Array.Empty<byte>();
            var inspected = InspectBytes(beforeBytes, domains);

            // Fail-closed on ANY structural anomaly in BOTH block AND unblock paths — never touch foreign content!
            if (inspected.IncompleteManagedMarker)
                return new HostsApplyResult(false, false, "INCOMPLETE_SECTION", "hosts 3.0 管理段不完整，已保留原文件");

            if (inspected.DuplicateManagedSection)
                return new HostsApplyResult(false, false, "DUPLICATE_SECTION", "hosts 存在多个 3.0 管理段，已保留原文件");

            if (inspected.ModifiedManagedSection)
                return new HostsApplyResult(false, false, "FOREIGN_CONTENT_IN_SECTION", "hosts 3.0 管理段内存在非本程序内容，拒绝修改或删除");

            if (inspected.LegacyV2MarkerPresent)
                return new HostsApplyResult(false, false, "LEGACY_V2_CONFLICT", "检测到旧版 2.x hosts 管理段，拒绝接管修改");

            if ((block && inspected.ManagedSectionValid) || (!block && !inspected.ManagedSectionPresent))
                return new HostsApplyResult(true, false, string.Empty, "hosts 已处于期望状态");

            var payload = ComputeDesiredBytes(inspected, block, domains);

            if (File.Exists(hostsPath) && !string.IsNullOrWhiteSpace(backupPath) && !File.Exists(backupPath))
            {
                var bakDir = Path.GetDirectoryName(backupPath);
                if (!string.IsNullOrEmpty(bakDir)) Directory.CreateDirectory(bakDir);
                File.Copy(hostsPath, backupPath, overwrite: false);
            }

            beforeCommitHookForTesting?.Invoke(hostsPath);

            // Atomic temp write + flush + concurrency verification + replace/move (avoids destructive truncation)
            var fullHostsPath = Path.GetFullPath(hostsPath);
            var targetDir = Path.GetDirectoryName(fullHostsPath)!;
            Directory.CreateDirectory(targetDir);
            var tmpPath = Path.Combine(targetDir, $"{Path.GetFileName(fullHostsPath)}.ipg3.{Guid.NewGuid():N}.tmp");

            try
            {
                using (var tfs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    tfs.Write(payload, 0, payload.Length);
                    tfs.Flush(flushToDisk: true);
                }

                // Re-verify target file did not change concurrently right before atomic commit
                var currentBytes = File.Exists(fullHostsPath) ? File.ReadAllBytes(fullHostsPath) : Array.Empty<byte>();
                if (!currentBytes.AsSpan().SequenceEqual(beforeBytes))
                    return new HostsApplyResult(false, false, "CONCURRENT_MODIFICATION", "hosts 存在并发修改，已保留原文件等待重试");

                if (File.Exists(fullHostsPath))
                {
                    if ((File.GetAttributes(fullHostsPath) & FileAttributes.ReparsePoint) != 0)
                        return new HostsApplyResult(false, false, "REPARSE_POINT", "拒绝更改重解析点 hosts 文件");
                    File.Replace(tmpPath, fullHostsPath, destinationBackupFileName: null, ignoreMetadataErrors: true);
                }
                else
                {
                    File.Move(tmpPath, fullHostsPath);
                }
            }
            finally
            {
                if (File.Exists(tmpPath))
                    try { File.Delete(tmpPath); } catch { }
            }

            // Mandatory post-write read-back verification
            var afterBytes = File.ReadAllBytes(fullHostsPath);
            var after = InspectBytes(afterBytes, domains);
            if ((block && !after.ManagedSectionValid) || (!block && after.ManagedSectionPresent))
                return new HostsApplyResult(false, true, "READBACK_MISMATCH", "hosts 回读校验不一致");

            return new HostsApplyResult(true, true, string.Empty, block ? "hosts 封禁已写入并回读核验" : "hosts 封禁已解除并回读核验");
        }
        catch (Exception ex)
        {
            return new HostsApplyResult(false, false, "HOSTS_IO_ERROR", ex.Message);
        }
    }
}
