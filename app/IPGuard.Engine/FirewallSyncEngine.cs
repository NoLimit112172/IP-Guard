using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace IPGuard.Engine;

public sealed record InstalledAppxCandidate(
    string Name,
    string PackageFamilyName,
    string PackageFullName,
    string Version,
    string PublisherId,
    string Status,
    string SignatureKind,
    bool IsDevelopmentMode,
    string InstallLocation,
    string OwnerUserSid,
    bool ExecutableExists,
    bool HasReparsePoint);

public sealed record FirewallRuleRecord(
    string Name,
    string InstanceId,
    string Group,
    string DisplayName,
    string Description,
    string Program,
    string Direction,
    string Action,
    string Profile,
    string Protocol,
    bool Enabled,
    string LocalPort,
    string RemotePort,
    string LocalAddress,
    IReadOnlyList<string> RemoteAddresses,
    string LocalUser,
    string RemoteUser,
    string RemoteMachine,
    string Authentication,
    string Encryption,
    string ServiceFilter,
    string InterfaceAlias,
    string InterfaceType,
    string EdgeTraversalPolicy,
    string Owner,
    string PrimaryStatus,
    bool Enforced,
    bool IsActiveStore);

public sealed record FirewallAuditOutcome(
    string Status, // ok | missing | unknown
    string Version,
    string Note,
    bool Ipv4,
    bool Ipv6,
    bool Udp,
    bool LegacyV2RulesDetected,
    DateTimeOffset Timestamp);

public sealed record FirewallSyncOutcome(
    bool Success,
    string Summary,
    int AddedCount,
    int CleanedSupersededCount,
    int PreservedCount,
    bool RolledBack,
    IReadOnlyList<FirewallPlanItem> Actions);

/// <summary>
/// Production-grade IP-Guard 3.0 firewall discovery, audit, and add-before-cleanup rule sync algorithm.
/// - Independent 3.0 namespace: IPGuard3-Desktop-{RuleKey}-{Build}-IPv{4|6}
/// - Validates trusted Claude MSIX package (publisher, signature, target user SID, standard WindowsApps path, no reparse point, no multi-candidate).
/// - Opt-in ONLY when explicit local loopback proxy policy is enabled (NEVER auto-enabled for TUN/system-route).
/// - Detects name/ownership collision BEFORE accepting any existing rule (a modified rule sharing our Name ALWAYS fails as conflict!).
/// - Re-verifies ALL required specs (both IPv4 & IPv6) are simultaneously active BEFORE cleaning any superseded rule.
/// - Rollback re-reads persistent store and verifies uniqueness & unmodified ownership before deleting any rule; modified rules are preserved with conflict warning.
/// </summary>
public static partial class FirewallSyncEngine
{
    public const string ExpectedPackageName = "Claude";
    public const string ExpectedPublisherId = "pzs8sxrjxfjjc";
    public const string ExpectedPackageFamily = "Claude_pzs8sxrjxfjjc";

    [GeneratedRegex(@"^Claude_([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)_(x64|x86|arm64)__pzs8sxrjxfjjc$", RegexOptions.CultureInvariant)]
    private static partial Regex ClaudeFullNameRegex();

    [GeneratedRegex(@"^IPGuard3-Desktop-([A-Z0-9]{24})-([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)_(x64|x86|arm64)-(IPv[46]|UDP)$", RegexOptions.CultureInvariant)]
    private static partial Regex V3ManagedRuleNameRegex();

    public static string ComputeV3RuleKey(string protectedInstallDirectory)
    {
        var normalized = protectedInstallDirectory.Trim().TrimEnd('\\', '/').ToLowerInvariant();
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes("ipguard-3.0|" + normalized));
        return Convert.ToHexString(hash, 0, 12);
    }

    public static (bool Found, string Build, string ExecutablePath, string Version, string? RejectionReason) DiscoverSingleTrustedClaude(
        IReadOnlyList<InstalledAppxCandidate> candidates,
        string targetUserSid,
        string windowsAppsRoot = @"C:\Program Files\WindowsApps")
    {
        if (string.IsNullOrWhiteSpace(targetUserSid))
            return (false, string.Empty, string.Empty, string.Empty, "未指定目标用户 SID");

        var matchingFamily = candidates
            .Where(c => string.Equals(c.Name, ExpectedPackageName, StringComparison.Ordinal) &&
                        string.Equals(c.PackageFamilyName, ExpectedPackageFamily, StringComparison.Ordinal) &&
                        string.Equals(c.OwnerUserSid, targetUserSid, StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (matchingFamily.Count == 0)
            return (false, string.Empty, string.Empty, string.Empty, null);

        if (matchingFamily.Count > 1)
            return (false, string.Empty, string.Empty, string.Empty, "检测到多个 Claude 应用包，拒绝模糊匹配");

        var p = matchingFamily[0];
        if (p.Status != "Ok" || p.IsDevelopmentMode || p.PublisherId != ExpectedPublisherId ||
            !(p.SignatureKind is "Developer" or "Enterprise" or "Store"))
        {
            return (false, string.Empty, string.Empty, string.Empty, "应用包状态、发布者或签名来源不受信任");
        }

        var m = ClaudeFullNameRegex().Match(p.PackageFullName);
        if (!m.Success || m.Groups[1].Value != p.Version)
            return (false, string.Empty, string.Empty, string.Empty, "应用包名称与版本号不匹配");

        var expectedRoot = Path.Combine(windowsAppsRoot, p.PackageFullName);
        if (!string.Equals(p.InstallLocation, expectedRoot, StringComparison.Ordinal) || !p.ExecutableExists)
            return (false, string.Empty, string.Empty, string.Empty, "安装路径不在标准 WindowsApps 目录或缺少 Claude.exe");

        if (p.HasReparsePoint)
            return (false, string.Empty, string.Empty, string.Empty, "检测到符号链接或重解析点，拒绝操作");

        var build = $"{m.Groups[1].Value}_{m.Groups[2].Value}";
        var exe = Path.Combine(expectedRoot, "app", "Claude.exe");
        return (true, build, exe, p.Version, null);
    }

    public static FirewallRuleSpec BuildV3RuleSpec(string ruleKey, string build, string family, string windowsAppsRoot = @"C:\Program Files\WindowsApps")
    {
        if (string.Equals(family, "UDP", StringComparison.OrdinalIgnoreCase))
            return BuildV3UdpRuleSpec(ruleKey, build, windowsAppsRoot);

        var ranges = family == "4" ? FirewallRulePlanner.NonLoopbackIpv4Ranges : FirewallRulePlanner.NonLoopbackIpv6Ranges;
        return new FirewallRuleSpec(
            Name: $"IPGuard3-Desktop-{ruleKey}-{build}-IPv{family}",
            Group: $"IP-Guard 3.0 Claude Desktop {ruleKey}",
            DisplayName: $"IP-Guard 3.0 Claude Desktop {build} IPv{family}",
            Description: "IP-Guard 3.0: Block off-host outbound connections for this Claude Desktop executable. Preserve loopback.",
            Program: Path.Combine(windowsAppsRoot, $"Claude_{build}__pzs8sxrjxfjjc", "app", "Claude.exe"),
            Family: family,
            RemoteAddresses: ranges);
    }

    public static FirewallRuleSpec BuildV3UdpRuleSpec(string ruleKey, string build, string windowsAppsRoot = @"C:\Program Files\WindowsApps") =>
        new(
            Name: $"IPGuard3-Desktop-{ruleKey}-{build}-UDP",
            Group: $"IP-Guard 3.0 Claude Desktop {ruleKey}",
            DisplayName: $"IP-Guard 3.0 Claude Desktop {build} UDP",
            Description: "IP-Guard 3.0: Block outbound UDP connections for this Claude Desktop executable.",
            Program: Path.Combine(windowsAppsRoot, $"Claude_{build}__pzs8sxrjxfjjc", "app", "Claude.exe"),
            Family: "UDP",
            RemoteAddresses: new[] { "Any" });

    public static bool IsUnrestricted(string value) =>
        string.Equals(value, "Any", StringComparison.OrdinalIgnoreCase);

    public static string ClassifyAddressScope(IReadOnlyList<string> ranges)
    {
        var scope = string.Join(",", ranges.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
        if (string.Equals(scope, "Any", StringComparison.OrdinalIgnoreCase)) return "all";
        if (string.Equals(scope, "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255", StringComparison.OrdinalIgnoreCase)) return "ipv4";
        if (string.Equals(scope, "::,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", StringComparison.OrdinalIgnoreCase)) return "ipv6";
        return "other";
    }

    public static bool MatchesStrictRuleScope(FirewallRuleRecord rule, FirewallRuleSpec spec)
    {
        if (!rule.Enabled ||
            !string.Equals(rule.Direction, "Outbound", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(rule.Action, "Block", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(rule.Profile, "Any", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(rule.Program, spec.Program, StringComparison.Ordinal))
        {
            return false;
        }

        bool isUdpSpec = string.Equals(spec.Family, "UDP", StringComparison.OrdinalIgnoreCase);
        if (isUdpSpec)
        {
            if (!(rule.Protocol is "UDP" or "17"))
                return false;
        }
        else if (!(rule.Protocol is "Any" or "256"))
        {
            return false;
        }

        if (!IsUnrestricted(rule.LocalPort) || !IsUnrestricted(rule.RemotePort) || !IsUnrestricted(rule.LocalAddress))
            return false;

        if (!IsUnrestricted(rule.LocalUser) || !IsUnrestricted(rule.RemoteUser) || !IsUnrestricted(rule.RemoteMachine) ||
            !string.Equals(rule.Authentication, "NotRequired", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(rule.Encryption, "NotRequired", StringComparison.OrdinalIgnoreCase) ||
            !IsUnrestricted(rule.ServiceFilter) || !IsUnrestricted(rule.InterfaceAlias) || !IsUnrestricted(rule.InterfaceType))
        {
            return false;
        }

        var actual = string.Join(",", rule.RemoteAddresses.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
        var expected = string.Join(",", spec.RemoteAddresses.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
        return string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsExactOwnedUnmodifiedV3Rule(FirewallRuleRecord rule, string ruleKey, string windowsAppsRoot, out string build)
    {
        build = string.Empty;
        var m = V3ManagedRuleNameRegex().Match(rule.Name);
        if (!m.Success || !string.Equals(m.Groups[1].Value, ruleKey, StringComparison.Ordinal))
            return false;

        build = $"{m.Groups[2].Value}_{m.Groups[3].Value}";
        var suffix = m.Groups[4].Value;
        var family = suffix == "IPv4" ? "4" : suffix == "IPv6" ? "6" : "UDP";
        var expected = BuildV3RuleSpec(ruleKey, build, family, windowsAppsRoot);

        return rule.Name == expected.Name &&
               rule.Group == expected.Group &&
               rule.DisplayName == expected.DisplayName &&
               rule.Description == expected.Description &&
               string.Equals(rule.EdgeTraversalPolicy, "Block", StringComparison.OrdinalIgnoreCase) &&
               string.IsNullOrEmpty(rule.Owner) &&
               MatchesStrictRuleScope(rule, expected);
    }

    /// <summary>
    /// Pure read-only audit of active rules matching the current trusted Claude executable (IPv4, IPv6, UDP + profile state).
    /// </summary>
    public static FirewallAuditOutcome AuditActiveRules(
        IReadOnlyList<InstalledAppxCandidate> packages,
        string targetUserSid,
        bool allFirewallProfilesEnabled,
        bool firewallProfilesReadable,
        IReadOnlyList<FirewallRuleRecord> activeRules,
        DateTimeOffset now,
        string windowsAppsRoot = @"C:\Program Files\WindowsApps")
    {
        bool legacyDetected = activeRules.Any(r => r.Name.StartsWith("IPGuard-Desktop-", StringComparison.Ordinal) || r.Name.StartsWith("IPGuard-Claude-ProxyOnly-", StringComparison.OrdinalIgnoreCase));

        var disc = DiscoverSingleTrustedClaude(packages, targetUserSid, windowsAppsRoot);
        if (disc.RejectionReason is not null)
            return new FirewallAuditOutcome("unknown", string.Empty, $"应用包校验拒绝：{disc.RejectionReason}", false, false, false, legacyDetected, now);

        if (!disc.Found)
            return new FirewallAuditOutcome("unknown", string.Empty, "无法确认目标用户的 Claude Desktop 安装版本", false, false, false, legacyDetected, now);

        if (!firewallProfilesReadable)
            return new FirewallAuditOutcome("unknown", disc.Version, "无法读取生效的防火墙策略", false, false, false, legacyDetected, now);

        bool ipv4 = false, ipv6 = false, udp = false;
        foreach (var r in activeRules)
        {
            if (!r.IsActiveStore || !r.Enabled ||
                !string.Equals(r.Program, disc.ExecutablePath, StringComparison.Ordinal) ||
                !string.Equals(r.Direction, "Outbound", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(r.Action, "Block", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(r.Profile, "Any", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(r.PrimaryStatus, "OK", StringComparison.OrdinalIgnoreCase) ||
                !r.Enforced)
            {
                continue;
            }

            if (!IsUnrestricted(r.LocalPort) || !IsUnrestricted(r.RemotePort) || !IsUnrestricted(r.LocalAddress) ||
                !IsUnrestricted(r.InterfaceAlias) || !IsUnrestricted(r.InterfaceType) || !IsUnrestricted(r.ServiceFilter))
            {
                continue;
            }

            var scope = ClassifyAddressScope(r.RemoteAddresses);
            if (r.Protocol is "UDP" or "17" && scope == "all")
            {
                udp = true;
            }
            else if (r.Protocol is "Any" or "256" or "TCP" or "6")
            {
                if (scope == "ipv4") ipv4 = true;
                else if (scope == "ipv6") ipv6 = true;
            }
        }

        var missing = new List<string>();
        if (!allFirewallProfilesEnabled) missing.Add("部分防火墙配置未启用");
        if (!ipv4) missing.Add("IPv4");
        if (!ipv6) missing.Add("IPv6");
        if (!udp) missing.Add("UDP");

        if (missing.Count > 0)
            return new FirewallAuditOutcome("missing", disc.Version, "当前路径未核实 " + string.Join("、", missing), ipv4, ipv6, udp, legacyDetected, now);

        return new FirewallAuditOutcome("ok", disc.Version, "当前路径匹配 IPv4、IPv6 和 UDP 规则", ipv4, ipv6, udp, legacyDetected, now);
    }

    /// <summary>
    /// Synchronizes 3.0 anti-direct-connection rules with strict collision rejection, simultaneous dual-family ActiveStore verification,
    /// safe ownership-rechecked rollback, and add-before-cleanup ordering.
    /// </summary>
    public static FirewallSyncOutcome SynchronizeRules(
        string ruleKey,
        bool isAutoSyncExplicitlyEnabled,
        bool isLocalLoopbackProxyMode,
        bool cleanupSupersededAfterVerified,
        IReadOnlyList<InstalledAppxCandidate> packages,
        string targetUserSid,
        Func<IReadOnlyList<FirewallRuleRecord>> getActiveRules,
        Func<IReadOnlyList<FirewallRuleRecord>> getPersistentRules,
        Action<FirewallRuleSpec> addPersistentRule,
        Action<string> removePersistentRule,
        string windowsAppsRoot = @"C:\Program Files\WindowsApps",
        bool includeUdpRule = false)
    {
        var actions = new List<FirewallPlanItem>();

        if (!isAutoSyncExplicitlyEnabled)
            return new FirewallSyncOutcome(true, "自动补防火墙规则默认关闭，已跳过写入。", 0, 0, 0, false, actions);

        if (!isLocalLoopbackProxyMode)
            return new FirewallSyncOutcome(false, "仅在本机回环代理模式下允许启用防直连防火墙同步（当前路由不适用）。", 0, 0, 0, false, actions);

        var disc = DiscoverSingleTrustedClaude(packages, targetUserSid, windowsAppsRoot);
        if (disc.RejectionReason is not null)
            return new FirewallSyncOutcome(false, $"应用包安全校验失败：{disc.RejectionReason}", 0, 0, 0, false, actions);

        if (!disc.Found)
            return new FirewallSyncOutcome(true, "未找到受支持的 Claude Desktop 应用包，未做更改。", 0, 0, 0, false, actions);

        var specsList = new List<FirewallRuleSpec>
        {
            BuildV3RuleSpec(ruleKey, disc.Build, "4", windowsAppsRoot),
            BuildV3RuleSpec(ruleKey, disc.Build, "6", windowsAppsRoot)
        };
        if (includeUdpRule)
            specsList.Add(BuildV3UdpRuleSpec(ruleKey, disc.Build, windowsAppsRoot));
        var specs = specsList.ToArray();

        var activeNow = getActiveRules();
        var persistentNow = getPersistentRules();

        // Pre-flight collision check: ANY rule sharing our exact rule Name in persistent OR active store MUST be
        // uniquely owned and unmodified! A modified/foreign rule with our ID MUST fail as conflict (never treated as ours!).
        foreach (var spec in specs)
        {
            var sameNamePersistent = persistentNow.Where(r => string.Equals(r.Name, spec.Name, StringComparison.OrdinalIgnoreCase)).ToList();
            if (sameNamePersistent.Count > 1)
                return new FirewallSyncOutcome(false, $"检测到同名重复规则冲突（已保留既有保护）：{spec.Name}", 0, 0, sameNamePersistent.Count, false, actions);

            if (sameNamePersistent.Count == 1 && !IsExactOwnedUnmodifiedV3Rule(sameNamePersistent[0], ruleKey, windowsAppsRoot, out _))
                return new FirewallSyncOutcome(false, $"检测到同名外部或被修改规则冲突（禁止覆盖或清旧）：{spec.Name}", 0, 0, 1, false, actions);

            var sameNameActive = activeNow.Where(r => string.Equals(r.Name, spec.Name, StringComparison.OrdinalIgnoreCase)).ToList();
            if (sameNameActive.Count > 1 || (sameNameActive.Count == 1 && !IsExactOwnedUnmodifiedV3Rule(sameNameActive[0], ruleKey, windowsAppsRoot, out _)))
                return new FirewallSyncOutcome(false, $"ActiveStore 检测到同名外部或被修改规则冲突（禁止覆盖或清旧）：{spec.Name}", 0, 0, sameNameActive.Count, false, actions);
        }

        var createdNames = new List<string>();
        try
        {
            // Phase 1: Add & verify every missing spec
            foreach (var spec in specs)
            {
                bool alreadyOwnedAndActive = activeNow.Any(r =>
                    r.IsActiveStore &&
                    string.Equals(r.PrimaryStatus, "OK", StringComparison.OrdinalIgnoreCase) &&
                    r.Enforced &&
                    IsExactOwnedUnmodifiedV3Rule(r, ruleKey, windowsAppsRoot, out _) &&
                    MatchesStrictRuleScope(r, spec));

                if (alreadyOwnedAndActive)
                {
                    actions.Add(new FirewallPlanItem("KEEP", spec.Name, spec.DisplayName, "当前版本已有受管生效规则"));
                    continue;
                }

                // Re-check persistent store before adding so no collision can slip in
                var currentPersistent = getPersistentRules();
                if (currentPersistent.Any(r => string.Equals(r.Name, spec.Name, StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException($"规则 ID 冲突已存在（拒绝覆盖）：{spec.Name}");

                addPersistentRule(spec);
                createdNames.Add(spec.Name);

                var afterAddActive = getActiveRules();
                var verified = afterAddActive.Where(r =>
                    string.Equals(r.Name, spec.Name, StringComparison.Ordinal) &&
                    r.IsActiveStore &&
                    string.Equals(r.PrimaryStatus, "OK", StringComparison.OrdinalIgnoreCase) &&
                    r.Enforced &&
                    IsExactOwnedUnmodifiedV3Rule(r, ruleKey, windowsAppsRoot, out _) &&
                    MatchesStrictRuleScope(r, spec)).ToList();

                if (verified.Count != 1)
                    throw new InvalidOperationException($"新增规则未在 ActiveStore 唯一生效：{spec.Name}");

                actions.Add(new FirewallPlanItem("ADD_VERIFIED", spec.Name, spec.DisplayName, "已新增并在 ActiveStore 核验生效"));
            }

            // Mandatory simultaneous post-Phase-1 verification: re-read ActiveStore and confirm BOTH IPv4 AND IPv6 are active together!
            var finalActiveCheck = getActiveRules();
            foreach (var spec in specs)
            {
                var matching = finalActiveCheck.Where(r =>
                    string.Equals(r.Name, spec.Name, StringComparison.Ordinal) &&
                    r.IsActiveStore &&
                    string.Equals(r.PrimaryStatus, "OK", StringComparison.OrdinalIgnoreCase) &&
                    r.Enforced &&
                    IsExactOwnedUnmodifiedV3Rule(r, ruleKey, windowsAppsRoot, out _) &&
                    MatchesStrictRuleScope(r, spec)).ToList();

                if (matching.Count != 1)
                    throw new InvalidOperationException($"联合复核失败：规则 {spec.Name} 在新增完成后已失效或存在冲突，禁止清理旧规则");
            }
        }
        catch (Exception ex)
        {
            // Safe rollback: re-read persistent store for EACH created rule and verify uniqueness + unmodified ownership BEFORE deleting!
            int rolledBackCount = 0;
            int rollbackConflicts = 0;
            foreach (var name in createdNames)
            {
                try
                {
                    var latestPersistent = getPersistentRules();
                    var matches = latestPersistent.Where(r => string.Equals(r.Name, name, StringComparison.OrdinalIgnoreCase)).ToList();
                    if (matches.Count == 1 && IsExactOwnedUnmodifiedV3Rule(matches[0], ruleKey, windowsAppsRoot, out _))
                    {
                        removePersistentRule(name);
                        rolledBackCount++;
                        actions.Add(new FirewallPlanItem("ROLLBACK_DELETED", name, name, "已安全回滚本次新增且未改动的规则"));
                    }
                    else
                    {
                        rollbackConflicts++;
                        actions.Add(new FirewallPlanItem("ROLLBACK_PRESERVED_CONFLICT", name, name, "回滚复核发现规则已被外部修改或重复，已保留并待人工核查"));
                    }
                }
                catch
                {
                    rollbackConflicts++;
                    actions.Add(new FirewallPlanItem("ROLLBACK_ERROR", name, name, "回滚删除失败，已保留既有状态待人工核查"));
                }
            }

            var conflictSuffix = rollbackConflicts > 0 ? $"（其中 {rollbackConflicts} 条因外部改动/冲突已保留，待人工核查）" : string.Empty;
            return new FirewallSyncOutcome(
                Success: false,
                Summary: $"防火墙补规则失败，已保留旧版保护，安全回滚 {rolledBackCount}/{createdNames.Count} 条本次新增{conflictSuffix}：{ex.Message}",
                AddedCount: 0,
                CleanedSupersededCount: 0,
                PreservedCount: rollbackConflicts,
                RolledBack: rolledBackCount > 0 && rollbackConflicts == 0,
                Actions: actions);
        }

        // Phase 2: ONLY after BOTH IPv4 & IPv6 new rules are simultaneously verified active, clean strictly verified unmodified old rules.
        int cleaned = 0, preserved = 0;
        if (cleanupSupersededAfterVerified)
        {
            var prefix = $"IPGuard3-Desktop-{ruleKey}-";
            var latestPersistent = getPersistentRules()
                .Where(r => r.Name.StartsWith(prefix, StringComparison.Ordinal))
                .ToList();

            var candidatesToClean = latestPersistent
                .Where(r => !specs.Any(s => string.Equals(s.Name, r.Name, StringComparison.Ordinal)))
                .Select(r => r.Name)
                .Distinct(StringComparer.Ordinal)
                .ToList();

            foreach (var oldName in candidatesToClean)
            {
                // Re-verify right before each deletion: both new rules still active, and old rule is unique & unmodified!
                var recheckActive = getActiveRules();
                bool bothNewStillActive = specs.All(spec => recheckActive.Any(r =>
                    string.Equals(r.Name, spec.Name, StringComparison.Ordinal) &&
                    r.IsActiveStore &&
                    string.Equals(r.PrimaryStatus, "OK", StringComparison.OrdinalIgnoreCase) &&
                    r.Enforced &&
                    IsExactOwnedUnmodifiedV3Rule(r, ruleKey, windowsAppsRoot, out _) &&
                    MatchesStrictRuleScope(r, spec)));

                if (!bothNewStillActive)
                {
                    preserved++;
                    actions.Add(new FirewallPlanItem("ABORT_CLEAN_NEW_LOST", oldName, oldName, "清理前复核发现新规则已失效，停止清理以保留旧保护"));
                    return new FirewallSyncOutcome(false, "清理旧规则前复核发现新规则不再同时生效，已中止清理并保留旧保护。", createdNames.Count, cleaned, preserved, false, actions);
                }

                var recheckPersistent = getPersistentRules().Where(r => string.Equals(r.Name, oldName, StringComparison.OrdinalIgnoreCase)).ToList();
                if (recheckPersistent.Count != 1 || !IsExactOwnedUnmodifiedV3Rule(recheckPersistent[0], ruleKey, windowsAppsRoot, out _))
                {
                    preserved++;
                    actions.Add(new FirewallPlanItem("PRESERVE", oldName, oldName, "旧规则已被修改、重复或归属不完全匹配，已保留"));
                    continue;
                }

                try
                {
                    removePersistentRule(oldName);
                    cleaned++;
                    actions.Add(new FirewallPlanItem("CLEAN_OLD", oldName, recheckPersistent[0].DisplayName, "新版本已联合生效，已清理旧版本受管规则"));
                }
                catch
                {
                    preserved++;
                    actions.Add(new FirewallPlanItem("PRESERVE_ON_ERR", oldName, oldName, "清理旧规则失败，已保留并告警"));
                }
            }
        }

        return new FirewallSyncOutcome(
            true,
            $"同步完成：新增核验 {createdNames.Count} 条，清理旧版 {cleaned} 条，保留 {preserved} 条。",
            createdNames.Count,
            cleaned,
            preserved,
            false,
            actions);
    }
}
