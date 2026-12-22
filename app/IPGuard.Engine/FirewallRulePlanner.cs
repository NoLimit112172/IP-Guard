using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace IPGuard.Engine;

public sealed record FirewallPackageTarget(
    string Name,
    string PackageFamilyName,
    string PackageFullName,
    string Version,
    string PublisherId,
    string Status,
    string SignatureKind,
    bool IsDevelopmentMode,
    string InstallLocation,
    bool ExecutableExists,
    bool HasReparsePoint);

public sealed record FirewallRuleSpec(
    string Name,
    string Group,
    string DisplayName,
    string Description,
    string Program,
    string Family,
    IReadOnlyList<string> RemoteAddresses);

public sealed class SimulatedFirewallRule
{
    public string Name { get; set; } = string.Empty;
    public string Group { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Program { get; set; } = string.Empty;
    public string Direction { get; set; } = "Outbound";
    public string Action { get; set; } = "Block";
    public string Profile { get; set; } = "Any";
    public string Protocol { get; set; } = "Any";
    public bool Enabled { get; set; } = true;
    public string EdgeTraversalPolicy { get; set; } = "Block";
    public string Owner { get; set; } = string.Empty;
    public string PrimaryStatus { get; set; } = "OK";
    public bool Enforced { get; set; } = true;
    public IReadOnlyList<string> RemoteAddresses { get; set; } = Array.Empty<string>();
}

public sealed record FirewallPlanItem(string Action, string RuleName, string DisplayName, string Detail);

public sealed record FirewallSyncPlanResult(
    bool Success,
    string Summary,
    IReadOnlyList<FirewallPlanItem> Actions,
    int CreatedCount,
    int RemovedCount,
    int PreservedCount);

/// <summary>
/// Pure offline C# port of firewall-sync.ps1 rule planning & transactional simulation.
/// Never reads or modifies the real Windows Firewall.
/// </summary>
public static partial class FirewallRulePlanner
{
    public static readonly IReadOnlyList<string> NonLoopbackIpv4Ranges = new[]
    {
        "0.0.0.0-126.255.255.255",
        "128.0.0.0-255.255.255.255"
    };

    public static readonly IReadOnlyList<string> NonLoopbackIpv6Ranges = new[]
    {
        "::",
        "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    };

    [GeneratedRegex(@"^Claude_([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)_(x64|x86|arm64)__pzs8sxrjxfjjc$", RegexOptions.CultureInvariant)]
    private static partial Regex ClaudeFullNameRegex();

    [GeneratedRegex(@"^IPGuard-Desktop-([A-Z0-9]+)-([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)_(x64|x86|arm64)-IPv([46])$", RegexOptions.CultureInvariant)]
    private static partial Regex ManagedRuleNameRegex();

    public static string ComputeRuleKey(string directory, string? programFilesOverride = null)
    {
        var programFiles = programFilesOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var prefix = Path.Combine(programFiles, "IP-Guard-FW-");
        var pattern = "^" + Regex.Escape(prefix) + @"([0-9a-f]{24})-[0-9a-f]{32}$";
        var m = Regex.Match(directory, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (m.Success)
            return m.Groups[1].Value.ToUpperInvariant();

        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(directory.ToLowerInvariant()));
        return Convert.ToHexString(bytes, 0, 12);
    }

    public static string ValidateClaudeTarget(FirewallPackageTarget? target, string windowsAppsRoot)
    {
        if (target is null)
            return string.Empty;

        if (target.Name != "Claude" || target.PackageFamilyName != "Claude_pzs8sxrjxfjjc")
            return string.Empty;

        if (target.Status != "Ok" ||
            target.IsDevelopmentMode ||
            target.PublisherId != "pzs8sxrjxfjjc" ||
            !(target.SignatureKind is "Developer" or "Enterprise" or "Store"))
        {
            throw new InvalidOperationException("Unexpected package metadata");
        }

        var m = ClaudeFullNameRegex().Match(target.PackageFullName);
        if (!m.Success || m.Groups[1].Value != target.Version)
            throw new InvalidOperationException("Unexpected package full name or version");

        var expectedRoot = Path.Combine(windowsAppsRoot, target.PackageFullName);
        if (!string.Equals(target.InstallLocation, expectedRoot, StringComparison.Ordinal) || !target.ExecutableExists)
            throw new InvalidOperationException("Unexpected install location or missing executable");

        if (target.HasReparsePoint)
            throw new InvalidOperationException("Reparse point detected in package path");

        return $"{m.Groups[1].Value}_{m.Groups[2].Value}";
    }

    public static FirewallRuleSpec CreateRuleSpec(string ruleKey, string build, string family, string windowsAppsRoot)
    {
        var ranges = family == "4" ? NonLoopbackIpv4Ranges : NonLoopbackIpv6Ranges;
        return new FirewallRuleSpec(
            Name: $"IPGuard-Desktop-{ruleKey}-{build}-IPv{family}",
            Group: $"IP-Guard Claude Desktop {ruleKey}",
            DisplayName: $"IP-Guard Claude Desktop {build} IPv{family}",
            Description: "Block off-host connections for this Claude Desktop executable. Preserve loopback.",
            Program: Path.Combine(windowsAppsRoot, $"Claude_{build}__pzs8sxrjxfjjc", "app", "Claude.exe"),
            Family: family,
            RemoteAddresses: ranges);
    }

    public static bool MatchesScope(SimulatedFirewallRule rule, FirewallRuleSpec spec)
    {
        if (rule.Direction != "Outbound" || rule.Action != "Block" || !rule.Enabled || rule.Profile != "Any")
            return false;
        if (!string.Equals(rule.Program, spec.Program, StringComparison.Ordinal))
            return false;
        if (!(rule.Protocol is "Any" or "256"))
            return false;

        var actual = string.Join(",", rule.RemoteAddresses.OrderBy(x => x, StringComparer.Ordinal));
        var expected = string.Join(",", spec.RemoteAddresses.OrderBy(x => x, StringComparer.Ordinal));
        return string.Equals(actual, expected, StringComparison.Ordinal);
    }

    public static FirewallSyncPlanResult PlanOrSimulateApply(
        string ruleKey,
        FirewallPackageTarget? target,
        Dictionary<string, SimulatedFirewallRule> simulatedStore,
        bool applyToSimulator,
        string windowsAppsRoot = @"C:\Program Files\WindowsApps",
        Func<FirewallRuleSpec, bool>? simulateRuleActivationFailure = null)
    {
        var actions = new List<FirewallPlanItem>();
        var build = ValidateClaudeTarget(target, windowsAppsRoot);
        if (string.IsNullOrEmpty(build))
        {
            return new FirewallSyncPlanResult(true, "未找到受支持的 Claude Desktop 应用包，未做更改。", actions, 0, 0, 0);
        }

        var specs = new[]
        {
            CreateRuleSpec(ruleKey, build, "4", windowsAppsRoot),
            CreateRuleSpec(ruleKey, build, "6", windowsAppsRoot)
        };

        var activeForProgram = simulatedStore.Values
            .Where(r => string.Equals(r.Program, specs[0].Program, StringComparison.Ordinal) &&
                        r.PrimaryStatus == "OK" && r.Enforced)
            .ToList();

        var created = new List<string>();
        try
        {
            foreach (var spec in specs)
            {
                if (activeForProgram.Any(r => MatchesScope(r, spec)))
                {
                    actions.Add(new FirewallPlanItem("KEEP", spec.Name, spec.DisplayName, "已有生效匹配规则"));
                    continue;
                }

                if (!applyToSimulator)
                {
                    actions.Add(new FirewallPlanItem("PLAN_ADD", spec.Name, spec.DisplayName, "缺少匹配规则（预览未写入）"));
                    continue;
                }

                if (simulatedStore.ContainsKey(spec.Name))
                    throw new InvalidOperationException($"Rule ID already in use: {spec.Name}");

                bool failsActivation = simulateRuleActivationFailure?.Invoke(spec) ?? false;
                var added = new SimulatedFirewallRule
                {
                    Name = spec.Name,
                    Group = spec.Group,
                    DisplayName = spec.DisplayName,
                    Description = spec.Description,
                    Program = spec.Program,
                    RemoteAddresses = spec.RemoteAddresses,
                    Enforced = !failsActivation
                };
                simulatedStore[spec.Name] = added;
                created.Add(spec.Name);

                if (added.PrimaryStatus != "OK" || !added.Enforced || !MatchesScope(added, spec))
                    throw new InvalidOperationException($"Simulated rule not active: {spec.Name}");

                actions.Add(new FirewallPlanItem("SIM_ADD", spec.Name, spec.DisplayName, "已在模拟存储中新增并核验（未修改系统防火墙）"));
            }
        }
        catch (Exception ex)
        {
            foreach (var name in created)
                simulatedStore.Remove(name);
            return new FirewallSyncPlanResult(false, $"模拟补规则失败并已回滚本次新增（{ex.Message}）", actions, 0, 0, 0);
        }

        var summary = applyToSimulator
            ? $"模拟存储已新增并核验 {created.Count} 条规则（未触碰真实系统防火墙）。"
            : $"计划补充 {actions.Count(a => a.Action == "PLAN_ADD")} 条规则，已有 {actions.Count(a => a.Action == "KEEP")} 条生效。";
        return new FirewallSyncPlanResult(true, summary, actions, created.Count, 0, actions.Count(a => a.Action == "KEEP"));
    }

    public static FirewallSyncPlanResult SimulateRemoveManaged(
        string ruleKey,
        Dictionary<string, SimulatedFirewallRule> simulatedStore,
        string windowsAppsRoot = @"C:\Program Files\WindowsApps")
    {
        var actions = new List<FirewallPlanItem>();
        var prefix = $"IPGuard-Desktop-{ruleKey}-";
        var candidates = simulatedStore.Values
            .Where(r => r.Name.StartsWith(prefix, StringComparison.Ordinal))
            .ToList();

        int removed = 0, preserved = 0;
        foreach (var rule in candidates)
        {
            var m = ManagedRuleNameRegex().Match(rule.Name);
            if (!m.Success || m.Groups[1].Value != ruleKey)
            {
                preserved++;
                actions.Add(new FirewallPlanItem("PRESERVE", rule.Name, rule.DisplayName, "命名不匹配，已保留"));
                continue;
            }

            var build = $"{m.Groups[2].Value}_{m.Groups[3].Value}";
            var family = m.Groups[4].Value;
            var expected = CreateRuleSpec(ruleKey, build, family, windowsAppsRoot);

            bool unmodified = rule.Name == expected.Name &&
                              rule.Group == expected.Group &&
                              rule.DisplayName == expected.DisplayName &&
                              rule.Description == expected.Description &&
                              rule.EdgeTraversalPolicy == "Block" &&
                              string.IsNullOrEmpty(rule.Owner) &&
                              MatchesScope(rule, expected);

            if (!unmodified)
            {
                preserved++;
                actions.Add(new FirewallPlanItem("PRESERVE", rule.Name, rule.DisplayName, "规则已被修改或归属不明，已保留"));
                continue;
            }

            simulatedStore.Remove(rule.Name);
            removed++;
            actions.Add(new FirewallPlanItem("SIM_REMOVE", rule.Name, rule.DisplayName, "已从模拟存储清理受管规则"));
        }

        return new FirewallSyncPlanResult(
            true,
            $"模拟清理完成：移除 {removed} 条，保留 {preserved} 条修改/外部规则。",
            actions,
            0,
            removed,
            preserved);
    }
}
