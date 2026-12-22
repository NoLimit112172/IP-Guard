using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using IPGuard.Engine;

namespace IPGuard.Service.Configuration;

public sealed class StrictNetworkRoutePolicyJsonConverter : JsonConverter<NetworkRoutePolicy>
{
    public override NetworkRoutePolicy Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String)
            throw new JsonException("routePolicy 必须为明确的字符串枚举值（禁止数字或空值）");

        var raw = reader.GetString();
        if (string.IsNullOrWhiteSpace(raw))
            throw new JsonException("routePolicy 不能为空字符串");

        return raw.Trim() switch
        {
            "ExplicitLoopbackProxy" => NetworkRoutePolicy.ExplicitLoopbackProxy,
            "TargetUserProxy" => NetworkRoutePolicy.TargetUserProxy,
            "SystemRoute" => NetworkRoutePolicy.SystemRoute,
            _ => throw new JsonException($"未知的 routePolicy 值：{raw}")
        };
    }

    public override void Write(Utf8JsonWriter writer, NetworkRoutePolicy value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.ToString());
}

[JsonConverter(typeof(StrictNetworkRoutePolicyJsonConverter))]
public enum NetworkRoutePolicy
{
    /// <summary>
    /// Explicit local loopback proxy configured in protected service config.
    /// Fails closed if proxy is unreachable; NEVER silently falls back to direct connection.
    /// </summary>
    ExplicitLoopbackProxy,

    /// <summary>
    /// Reads the designated interactive user's SID WinINET proxy (never SYSTEM HKCU).
    /// Fails closed if target user SID is invalid or PAC/unrecognized proxy is set.
    /// </summary>
    TargetUserProxy,

    /// <summary>
    /// Explicit system route (e.g. TUN mode). Auto-firewall anti-direct sync is strictly disallowed in this mode.
    /// </summary>
    SystemRoute
}

public sealed class ProbeEndpointConfig
{
    public string Name { get; init; } = string.Empty;
    public string Url { get; init; } = string.Empty;
    public string Kind { get; init; } = "trace"; // trace | regex
    public string? ResolveHost { get; init; }
    public bool FollowRedirects { get; init; } = true;
    public bool Enabled { get; init; } = true;
}

public sealed class GuardServiceConfig
{
    /// <summary>
    /// Must be "production-service" AND AllowLiveEnforcement == true to pass ProductionSafetyGate.
    /// Defaults to "sandbox" with live enforcement disabled.
    /// </summary>
    public string DeploymentMode { get; init; } = "sandbox";
    public bool AllowLiveEnforcement { get; init; } = false;

    /// <summary>
    /// Isolated 3.0 state directory (default %ProgramData%\IP-Guard-3.0\state, strictly separate from 2.x).
    /// </summary>
    public string StateDirectory { get; init; } = @"C:\ProgramData\IP-Guard-3.0\state";

    /// <summary>
    /// Protected install directory expected in production (default %ProgramFiles%\IP-Guard-3.0).
    /// </summary>
    public string ProtectedInstallDirectory { get; init; } = @"C:\Program Files\IP-Guard-3.0";

    /// <summary>
    /// Explicit target Windows user SID (e.g. S-1-5-21-...) so SYSTEM service never confuses its own account with the user.
    /// </summary>
    public string TargetUserSid { get; init; } = string.Empty;

    public NetworkRoutePolicy RoutePolicy { get; init; } = NetworkRoutePolicy.ExplicitLoopbackProxy;

    /// <summary>
    /// Loopback proxy URI when RoutePolicy == ExplicitLoopbackProxy.
    /// Credentials/userinfo are strictly forbidden.
    /// </summary>
    public string ExplicitProxyUri { get; init; } = string.Empty;

    /// <summary>
    /// Opt-in ONLY when RoutePolicy == ExplicitLoopbackProxy. Default false!
    /// </summary>
    public bool AutoFirewallSyncEnabled { get; init; } = false;
    /// <summary>
    /// Opt-in ONLY when AutoFirewallSyncEnabled == true AND RoutePolicy == ExplicitLoopbackProxy. Default false!
    /// Adds a matching outbound UDP/Any block rule for the exact trusted Claude Desktop executable.
    /// </summary>
    public bool AutoFirewallUdpRuleEnabled { get; init; } = false;
    public bool CleanupSupersededFirewallRules { get; init; } = true;

    // Opt-in only for a handoff from disabled 2.x tasks. Static deny rules remain in place.
    public bool RetainLegacyDenyRules { get; init; } = false;
    public GuardPolicyConfig Policy { get; init; } = new();

    public IReadOnlyList<ProbeEndpointConfig> Probes { get; init; } = DefaultProbes;
    public IReadOnlyDictionary<string, string> ProbeFallbackUrls { get; init; } = DefaultFallbacks;

    /// <summary>
    /// Fixed verified Claude process targets ONLY (never OpenAI/ChatGPT/Codex/proxy!).
    /// </summary>
    public IReadOnlyList<string> KillProcessNames { get; init; } = new[] { "Claude", "claude" };
    public int KillGraceMs { get; init; } = 1200;

    /// <summary>
    /// Fixed Claude/Anthropic domain list ONLY.
    /// </summary>
    public IReadOnlyList<string> BlockedClaudeDomains { get; init; } = HostsManagedFileEngine.DefaultClaudeDomains;

    public static readonly IReadOnlyList<ProbeEndpointConfig> DefaultProbes = new[]
    {
        new ProbeEndpointConfig { Name = "cloudflare", Url = "https://1.1.1.1/cdn-cgi/trace", Kind = "trace", Enabled = true },
        new ProbeEndpointConfig { Name = "claude", Url = "https://claude.ai/cdn-cgi/trace", Kind = "trace", ResolveHost = "claude.ai", FollowRedirects = false, Enabled = true },
        new ProbeEndpointConfig { Name = "openai", Url = "https://chatgpt.com/cdn-cgi/trace", Kind = "trace", ResolveHost = "chatgpt.com", Enabled = true },
        new ProbeEndpointConfig { Name = "cn", Url = "https://my.ip.cn/", Kind = "regex", FollowRedirects = false, Enabled = true }
    };

    public static readonly IReadOnlyDictionary<string, string> DefaultFallbacks = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["claude"] = "https://www.anthropic.com/cdn-cgi/trace",
        ["openai"] = "https://api.openai.com/cdn-cgi/trace",
        ["cn"] = "https://2026.ip138.com/"
    };

    public static readonly HashSet<string> AllowedClaudeProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Claude", "claude"
    };

    public static readonly HashSet<string> AllowedTrustedProbeHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "1.1.1.1", "claude.ai", "www.anthropic.com", "chatgpt.com", "api.openai.com", "my.ip.cn", "2026.ip138.com"
    };

    private static readonly Regex SidRegex = new(@"^S-1-5-21(-\d+){4}$", RegexOptions.CultureInvariant);

    public static (bool Valid, string? Error) Validate(GuardServiceConfig cfg, bool requireProductionFlags)
    {
        if (cfg is null)
            return (false, "配置为空");

        if (!Enum.IsDefined(typeof(NetworkRoutePolicy), cfg.RoutePolicy))
            return (false, "配置 routePolicy 枚举值无效");

        if (string.IsNullOrWhiteSpace(cfg.StateDirectory) ||
            cfg.StateDirectory.StartsWith(@"\\", StringComparison.Ordinal) ||
            !Path.IsPathFullyQualified(cfg.StateDirectory) ||
            cfg.StateDirectory.Contains("..", StringComparison.Ordinal))
        {
            return (false, "stateDirectory 必须为合法本地绝对路径且不含路径穿越");
        }

        if (requireProductionFlags)
        {
            if (!string.Equals(cfg.DeploymentMode, "production-service", StringComparison.Ordinal))
                return (false, "配置 deploymentMode 非 production-service，拒绝启动生产守护");
            if (!cfg.AllowLiveEnforcement)
                return (false, "配置 allowLiveEnforcement 为 false，拒绝启用实机执行");
            if (!SidRegex.IsMatch(cfg.TargetUserSid))
                return (false, "生产模式必须指定有效的目标用户 SID（避免将 SYSTEM 环境误当用户环境）");

            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            var expectedStateRoot = Path.GetFullPath(Path.Combine(programData, "IP-Guard-3.0"));
            var fullState = Path.GetFullPath(cfg.StateDirectory);
            if (!fullState.StartsWith(expectedStateRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(fullState, expectedStateRoot, StringComparison.OrdinalIgnoreCase))
            {
                return (false, "生产模式 stateDirectory 必须位于受保护的 ProgramData\\IP-Guard-3.0 目录内");
            }
        }

        if (cfg.RoutePolicy == NetworkRoutePolicy.ExplicitLoopbackProxy)
        {
            if (requireProductionFlags && string.IsNullOrWhiteSpace(cfg.ExplicitProxyUri))
                return (false, "ExplicitLoopbackProxy 模式必须配置明确的本机回环代理地址");
            if (!string.IsNullOrWhiteSpace(cfg.ExplicitProxyUri) && !IsValidLoopbackProxyUri(cfg.ExplicitProxyUri, out var proxyErr))
                return (false, proxyErr);
        }

        if (cfg.AutoFirewallSyncEnabled && cfg.RoutePolicy != NetworkRoutePolicy.ExplicitLoopbackProxy)
            return (false, "仅 ExplicitLoopbackProxy 模式允许开启自动补防火墙规则");

        if (cfg.AutoFirewallUdpRuleEnabled && (!cfg.AutoFirewallSyncEnabled || cfg.RoutePolicy != NetworkRoutePolicy.ExplicitLoopbackProxy))
            return (false, "仅在启用自动补防火墙且为 ExplicitLoopbackProxy 模式时允许开启独立 UDP 防护同步");

        foreach (var p in cfg.KillProcessNames)
        {
            if (!AllowedClaudeProcessNames.Contains(p))
                return (false, $"禁止将非 Claude 进程加入终止目标：{p}");
        }

        try
        {
            HostsManagedFileEngine.ValidateAndNormalizeDomains(cfg.BlockedClaudeDomains);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }

        foreach (var probe in cfg.Probes)
        {
            if (!Uri.TryCreate(probe.Url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                return (false, $"探针 URL 必须使用合法 https://：{probe.Name}");
            if (requireProductionFlags && !AllowedTrustedProbeHosts.Contains(uri.Host))
                return (false, $"生产模式禁止将探针指向非白名单主机：{uri.Host}");
        }

        if (requireProductionFlags)
        {
            foreach (var fbUrl in cfg.ProbeFallbackUrls.Values)
            {
                if (!Uri.TryCreate(fbUrl, UriKind.Absolute, out var furi) || furi.Scheme != Uri.UriSchemeHttps ||
                    !AllowedTrustedProbeHosts.Contains(furi.Host))
                {
                    return (false, $"生产模式禁止将备用探针指向非白名单主机：{fbUrl}");
                }
            }
        }

        return (true, null);
    }

    public static bool IsValidProxyUri(string raw, bool requireLoopback, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            error = "代理地址为空";
            return false;
        }
        if (!Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            error = "代理 URI 格式无效";
            return false;
        }
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            error = "禁止在代理 URI 中携带账号凭据";
            return false;
        }
        if (uri.Scheme is not ("http" or "https" or "socks5" or "socks5h"))
        {
            error = "不支持的代理协议";
            return false;
        }
        if (uri.Port < 1 || uri.AbsolutePath != "/" || uri.Query.Length > 0 || uri.Fragment.Length > 0)
        {
            error = "代理端口或路径无效";
            return false;
        }
        if (requireLoopback && !uri.IsLoopback)
        {
            error = "仅允许本机回环代理地址（127.0.0.1 / ::1 / localhost）";
            return false;
        }
        return true;
    }

    public static bool IsValidLoopbackProxyUri(string raw, out string? error) =>
        IsValidProxyUri(raw, requireLoopback: true, out error);

    public static readonly JsonSerializerOptions StrictJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new StrictNetworkRoutePolicyJsonConverter() }
    };

    public static (GuardServiceConfig? Config, string? Error) ParseFromJson(string json, bool requireProductionFlags)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(json))
                return (null, "配置文件内容为空");

            // Strip UTF-8 BOM if present
            if (json[0] == '\uFEFF') json = json[1..];

            using (var doc = JsonDocument.Parse(json))
            {
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                    return (null, "配置文件根节点必须为 JSON 对象");

                // Require explicit string routePolicy so omitted/null/numeric values can NEVER silently default!
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                bool hasRoutePolicy = false;
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    if (!names.Add(prop.Name)) return (null, "配置字段重复，拒绝启动");
                    if (string.Equals(prop.Name, "routePolicy", StringComparison.OrdinalIgnoreCase))
                    {
                        hasRoutePolicy = true;
                        if (prop.Value.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(prop.Value.GetString()))
                            return (null, "配置 routePolicy 必须为非空字符串枚举值");
                    }
                }
                if (!hasRoutePolicy)
                    return (null, "配置缺少显式 routePolicy 字段");
            }

            var cfg = JsonSerializer.Deserialize<GuardServiceConfig>(json, StrictJsonOptions);
            if (cfg is null)
                return (null, "配置文件内容为空");

            var (ok, err) = Validate(cfg, requireProductionFlags);
            return ok ? (cfg, null) : (null, err);
        }
        catch (JsonException ex)
        {
            return (null, $"配置文件 JSON 解析失败：{ex.Message}");
        }
        catch (Exception ex)
        {
            return (null, $"配置文件解析失败：{ex.GetType().Name}");
        }
    }

    public static (GuardServiceConfig? Config, string? Error) LoadFromProtectedFile(string path, bool requireProductionFlags)
    {
        try
        {
            if (!File.Exists(path))
                return (null, "配置文件不存在");
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                return (null, "拒绝读取重解析点配置文件");
            var fi = new FileInfo(path);
            if (fi.Length > 256 * 1024)
                return (null, "配置文件超过大小上限");

            var json = File.ReadAllText(path);
            return ParseFromJson(json, requireProductionFlags);
        }
        catch (Exception ex)
        {
            return (null, $"配置文件读取失败：{ex.GetType().Name}");
        }
    }
}
