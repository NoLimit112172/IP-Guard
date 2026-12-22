using System.Text.RegularExpressions;
using IPGuard.Service.Configuration;
using IPGuard.Service.Ports;

namespace IPGuard.Service.Probes;

public sealed record TargetUserProxyRegistrySnapshot(
    bool HiveLoaded,
    bool Readable,
    bool ProxyEnable,
    string? ProxyServer,
    string? AutoConfigUrl);

/// <summary>
/// Pure shared route & proxy policy evaluation used identically by WindowsProxyPolicyResolver and offline tests.
/// Hard rule: TargetUserProxy NEVER degrades to direct/system route when proxy is disabled, empty, PAC, or unreadable!
/// System/direct route is ONLY permitted when config.RoutePolicy == NetworkRoutePolicy.SystemRoute.
/// </summary>
public static partial class ProxyPolicyEvaluator
{
    [GeneratedRegex(@"(?:^|;)\s*https=([^;]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HttpsProxyEntryRegex();

    public static ResolvedRoute Evaluate(GuardServiceConfig config, TargetUserProxyRegistrySnapshot? targetUserSnapshot)
    {
        switch (config.RoutePolicy)
        {
            case NetworkRoutePolicy.SystemRoute:
                return new ResolvedRoute(true, "system", null, false, null);

            case NetworkRoutePolicy.ExplicitLoopbackProxy:
                if (!GuardServiceConfig.IsValidLoopbackProxyUri(config.ExplicitProxyUri, out _))
                    return new ResolvedRoute(false, "unknown", null, false, "INVALID_EXPLICIT_PROXY");
                var expUri = new Uri(config.ExplicitProxyUri.Trim());
                return new ResolvedRoute(true, "proxy", expUri.ToString(), expUri.Scheme == "http" && expUri.IsLoopback, null);

            case NetworkRoutePolicy.TargetUserProxy:
                return EvaluateTargetUserProxy(config.TargetUserSid, targetUserSnapshot);

            default:
                return new ResolvedRoute(false, "unknown", null, false, "UNKNOWN_ROUTE_POLICY");
        }
    }

    public static ResolvedRoute EvaluateTargetUserProxy(string targetUserSid, TargetUserProxyRegistrySnapshot? snap)
    {
        if (string.IsNullOrWhiteSpace(targetUserSid))
            return new ResolvedRoute(false, "unknown", null, false, "MISSING_TARGET_USER_SID");

        if (snap is null || !snap.HiveLoaded)
            return new ResolvedRoute(false, "unknown", null, false, "TARGET_USER_HIVE_UNLOADED");

        if (!snap.Readable)
            return new ResolvedRoute(false, "unknown", null, false, "PROXY_REGISTRY_UNREADABLE");

        if (!string.IsNullOrWhiteSpace(snap.AutoConfigUrl))
            return new ResolvedRoute(false, "unknown", null, false, "PAC_UNVERIFIED");

        // CRITICAL: Never silently fall back to direct/system route when TargetUserProxy sees ProxyEnable == false!
        if (!snap.ProxyEnable)
            return new ResolvedRoute(false, "unknown", null, false, "TARGET_USER_PROXY_DISABLED");

        var raw = (snap.ProxyServer ?? string.Empty).Trim();
        if (raw.Contains('='))
        {
            var m = HttpsProxyEntryRegex().Match(raw);
            if (!m.Success)
                return new ResolvedRoute(false, "unknown", null, false, "UNSUPPORTED_HTTPS_PROXY");
            raw = m.Groups[1].Value.Trim();
        }

        if (string.IsNullOrWhiteSpace(raw))
            return new ResolvedRoute(false, "unknown", null, false, "EMPTY_PROXY");

        if (!raw.Contains("://", StringComparison.Ordinal))
            raw = "http://" + raw;

        if (!GuardServiceConfig.IsValidProxyUri(raw, requireLoopback: false, out _))
            return new ResolvedRoute(false, "unknown", null, false, "UNSUPPORTED_PROXY_FORMAT");

        var uri = new Uri(raw);
        return new ResolvedRoute(true, "proxy", uri.ToString(), uri.Scheme == "http" && uri.IsLoopback, null);
    }
}
