using System.Net;
using System.Text.Json;
using IPGuard.Engine;

namespace IPGuard.Service.Adapters;

/// <summary>
/// Pure, offline-testable parsers & security evaluators shared by Windows production adapters and unit tests.
/// Handles PowerShell 5.1 single-object vs array JSON, UTF-8 BOM, IPv6 range normalization,
/// failure-as-unknown (never pretending empty array on error), and pure NTFS write-bitmask ACL evaluation.
/// </summary>
public static partial class AdapterDataParsers
{
    public const string BuiltinAdministratorsSid = "S-1-5-32-544";
    public const string LocalSystemSid = "S-1-5-18";
    public const string BuiltinUsersSid = "S-1-5-32-545";
    public const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    // Exact Win32 NTFS file/directory access mask bits — deliberately EXCLUDES Read/Execute bits!
    public const uint RightWriteDataOrAddFile = 0x00000002;
    public const uint RightAppendDataOrAddSubdir = 0x00000004;
    public const uint RightWriteExtendedAttributes = 0x00000010;
    public const uint RightDeleteChild = 0x00000040;
    public const uint RightWriteAttributes = 0x00000100;
    public const uint RightDelete = 0x00010000;
    public const uint RightWriteDac = 0x00040000;
    public const uint RightWriteOwner = 0x00080000;
    public const uint RightReadAndExecute = 0x001200A9;

    public const uint PureWriteRightsMask =
        RightWriteDataOrAddFile |
        RightAppendDataOrAddSubdir |
        RightWriteExtendedAttributes |
        RightDeleteChild |
        RightWriteAttributes |
        RightDelete |
        RightWriteDac |
        RightWriteOwner;

    public const uint SiblingCreateOnlyMask =
        RightWriteDataOrAddFile | RightAppendDataOrAddSubdir;

    public sealed record AclRuleDto(
        string Sid,
        bool IsAllow,
        uint RawRights,
        bool HasInheritance);

    /// <summary>
    /// Evaluates whether a path's owner + ACE list restricts mutation strictly to Administrators / SYSTEM / TrustedInstaller.
    /// On Windows system parent directories like C:\ProgramData, non-inherited sibling-create rights for Users do not allow
    /// replacing or modifying an already-existing Admin-owned child subtree and are handled accurately.
    /// </summary>
    public static bool EvaluateStrictAdminAcl(
        string ownerSid,
        IReadOnlyList<AclRuleDto> rules,
        bool isProgramDataRootParent = false)
    {
        if (!IsTrustedOwnerSid(ownerSid))
            return false;

        foreach (var r in rules)
        {
            if (!r.IsAllow) continue;
            uint writeBits = r.RawRights & PureWriteRightsMask;
            if (writeBits == 0) continue; // Pure read/execute ACE -> ALLOWED!

            if (IsTrustedOwnerSid(r.Sid))
                continue;

            // Standard Windows C:\ProgramData grants Users non-inherited CreateFiles/CreateDirectories to create sibling folders,
            // without granting Delete/ChangePermissions/TakeOwnership or inherited write into existing Admin-owned subtrees.
            if (isProgramDataRootParent &&
                !r.HasInheritance &&
                (writeBits & ~SiblingCreateOnlyMask) == 0)
            {
                continue;
            }

            return false;
        }

        return true;
    }

    private static bool IsTrustedOwnerSid(string sid) =>
        string.Equals(sid, BuiltinAdministratorsSid, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(sid, LocalSystemSid, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(sid, TrustedInstallerSid, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Parses JSON output from fixed Get-AppxPackage query.
    /// Throws on invalid/corrupt payload so query failure is NEVER mistaken for "no package installed".
    /// </summary>
    public static IReadOnlyList<InstalledAppxCandidate> ParseAppxPackagesJson(string json, string targetUserSid)
    {
        if (json is null) throw new InvalidDataException("Appx query returned null");
        var trimmed = StripBom(json).Trim();
        if (trimmed.Length == 0 || trimmed == "null")
            throw new InvalidDataException("Appx query did not return a result");

        using var doc = JsonDocument.Parse(trimmed);
        var list = new List<InstalledAppxCandidate>();
        foreach (var el in EnumerateSingleOrArray(doc.RootElement))
        {
            if (el.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Unexpected Appx JSON item");

            list.Add(new InstalledAppxCandidate(
                Name: Str(el, "Name"),
                PackageFamilyName: Str(el, "PackageFamilyName"),
                PackageFullName: Str(el, "PackageFullName"),
                Version: Str(el, "Version"),
                PublisherId: Str(el, "PublisherId"),
                Status: Str(el, "Status"),
                SignatureKind: Str(el, "SignatureKind"),
                IsDevelopmentMode: Bool(el, "IsDevelopmentMode"),
                InstallLocation: Str(el, "InstallLocation"),
                OwnerUserSid: targetUserSid,
                ExecutableExists: Bool(el, "ExecutableExists"),
                HasReparsePoint: Bool(el, "HasReparsePoint")));
        }
        return list;
    }

    /// <summary>
    /// Parses JSON output from fixed Get-NetFirewallProfile query.
    /// </summary>
    public static (bool Readable, bool AllProfilesEnabled) ParseFirewallProfilesJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return (false, false);

        try
        {
            using var doc = JsonDocument.Parse(StripBom(json).Trim());
            var items = EnumerateSingleOrArray(doc.RootElement).ToList();
            if (items.Count != 3 ||
                !new HashSet<string>(items.Select(el => Str(el, "Name")), StringComparer.OrdinalIgnoreCase)
                    .SetEquals(new[] { "Domain", "Private", "Public" }))
                return (false, false);

            bool allEnabled = items.All(el =>
                el.ValueKind == JsonValueKind.Object &&
                (Bool(el, "Enabled") || string.Equals(Str(el, "Enabled"), "True", StringComparison.OrdinalIgnoreCase)));
            return (true, allEnabled);
        }
        catch
        {
            return (false, false);
        }
    }

    /// <summary>
    /// Parses JSON output from fixed Get-NetFirewallRule + all 7 filter cmdlets for a specific policy store (ActiveStore or PersistentStore).
    /// Throws on invalid JSON so failures report unknown instead of empty array!
    /// </summary>
    public static IReadOnlyList<FirewallRuleRecord> ParseFirewallRulesJson(string json, bool isActiveStore)
    {
        if (json is null) throw new InvalidDataException("Firewall rules query returned null");
        var trimmed = StripBom(json).Trim();
        if (trimmed.Length == 0 || trimmed == "null")
            throw new InvalidDataException("Firewall rules query did not return a result");

        using var doc = JsonDocument.Parse(trimmed);
        var list = new List<FirewallRuleRecord>();
        foreach (var el in EnumerateSingleOrArray(doc.RootElement))
        {
            if (el.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Unexpected firewall rule JSON item");

            // Missing scope fields must not silently become "Any".
            foreach (var prop in new[] { "LocalPort", "RemotePort", "LocalAddress", "RemoteAddress",
                         "LocalUser", "RemoteUser", "RemoteMachine", "Service", "InterfaceAlias",
                         "InterfaceType", "Authentication", "Encryption", "EdgeTraversalPolicy" })
                if (StrList(el, prop).Count == 0)
                    throw new InvalidDataException($"Missing firewall scope field: {prop}");

            var remoteRaw = StrList(el, "RemoteAddress");
            var normalizedRemote = remoteRaw.Select(NormalizeFirewallAddressRange).ToArray();

            var enfList = StrList(el, "EnforcementStatus");
            bool enforced = enfList.Any(x => string.Equals(x, "Enforced", StringComparison.OrdinalIgnoreCase)) ||
                            Bool(el, "Enforced");

            // Keep package-scoped names visible to collision detection. They cannot
            // qualify as unrestricted program-based protection or owned V3 rules.
            var pkgFilter = Str(el, "Package");
            bool appOnly = string.IsNullOrEmpty(pkgFilter) ||
                string.Equals(pkgFilter, "Any", StringComparison.OrdinalIgnoreCase);

            list.Add(new FirewallRuleRecord(
                Name: Str(el, "Name"),
                InstanceId: Str(el, "InstanceID"),
                Group: Str(el, "Group"),
                DisplayName: Str(el, "DisplayName"),
                Description: Str(el, "Description"),
                Program: appOnly ? Str(el, "Program") : string.Empty,
                Direction: Str(el, "Direction"),
                Action: Str(el, "Action"),
                Profile: Str(el, "Profile"),
                Protocol: Str(el, "Protocol"),
                Enabled: Bool(el, "Enabled") || string.Equals(Str(el, "Enabled"), "True", StringComparison.OrdinalIgnoreCase),
                LocalPort: JoinOrAny(StrList(el, "LocalPort")),
                RemotePort: JoinOrAny(StrList(el, "RemotePort")),
                LocalAddress: JoinOrAny(StrList(el, "LocalAddress")),
                RemoteAddresses: normalizedRemote.Length > 0 ? normalizedRemote : new[] { "Any" },
                LocalUser: JoinOrAny(StrList(el, "LocalUser")),
                RemoteUser: JoinOrAny(StrList(el, "RemoteUser")),
                RemoteMachine: JoinOrAny(StrList(el, "RemoteMachine")),
                Authentication: NormalizeOrDefault(Str(el, "Authentication"), "NotRequired"),
                Encryption: NormalizeOrDefault(Str(el, "Encryption"), "NotRequired"),
                ServiceFilter: JoinOrAny(StrList(el, "Service")),
                InterfaceAlias: JoinOrAny(StrList(el, "InterfaceAlias")),
                InterfaceType: JoinOrAny(StrList(el, "InterfaceType")),
                EdgeTraversalPolicy: NormalizeOrDefault(Str(el, "EdgeTraversalPolicy"), "Block"),
                Owner: Str(el, "Owner"),
                PrimaryStatus: Str(el, "PrimaryStatus"),
                Enforced: enforced,
                IsActiveStore: isActiveStore));
        }
        return list;
    }

    /// <summary>
    /// Canonicalizes IPv4 and IPv6 firewall address ranges (e.g. "::/128" -> "::", "::2-FFFF:...:FFFF" -> "::2-ffff:...:ffff").
    /// </summary>
    public static string NormalizeFirewallAddressRange(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "Any";
        var s = raw.Trim();
        if (s == "*" || string.Equals(s, "Any", StringComparison.OrdinalIgnoreCase)) return "Any";
        if (string.Equals(s, "::/128", StringComparison.OrdinalIgnoreCase) || s == "0:0:0:0:0:0:0:0" || s == "::")
            return "::";

        int dash = s.IndexOf('-');
        if (dash > 0 && dash < s.Length - 1)
        {
            var left = NormalizeSingleIp(s[..dash]);
            var right = NormalizeSingleIp(s[(dash + 1)..]);
            return $"{left}-{right}";
        }

        return NormalizeSingleIp(s);
    }

    private static string NormalizeSingleIp(string token)
    {
        var t = token.Trim();
        if (IPAddress.TryParse(t, out var ip))
            return ip.ToString().ToLowerInvariant();
        return t.ToLowerInvariant();
    }

    private static string StripBom(string s) => s.Length > 0 && s[0] == '\uFEFF' ? s[1..] : s;

    private static IEnumerable<JsonElement> EnumerateSingleOrArray(JsonElement el)
    {
        if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray()) yield return item;
        }
        else if (el.ValueKind == JsonValueKind.Object)
        {
            yield return el;
        }
        else if (el.ValueKind != JsonValueKind.Null)
        {
            throw new InvalidDataException($"Unexpected JSON kind: {el.ValueKind}");
        }
    }

    private static string Str(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var v)) return string.Empty;
        if (v.ValueKind == JsonValueKind.String) return v.GetString() ?? string.Empty;
        if (v.ValueKind == JsonValueKind.Number) return v.GetRawText();
        return string.Empty;
    }

    private static bool Bool(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.True;

    private static List<string> StrList(JsonElement el, string prop)
    {
        var res = new List<string>();
        if (!el.TryGetProperty(prop, out var v)) return res;
        if (v.ValueKind == JsonValueKind.String)
        {
            var s = v.GetString();
            if (!string.IsNullOrEmpty(s)) res.Add(s);
        }
        else if (v.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in v.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var s = item.GetString();
                    if (!string.IsNullOrEmpty(s)) res.Add(s);
                }
            }
        }
        return res;
    }

    private static string JoinOrAny(List<string> items) =>
        items.Count == 0 ? "Any" : string.Join(",", items);

    private static string NormalizeOrDefault(string val, string def) =>
        string.IsNullOrWhiteSpace(val) ? def : val;
}
