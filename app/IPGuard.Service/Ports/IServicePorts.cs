using IPGuard.Engine;
using IPGuard.Service.Configuration;

namespace IPGuard.Service.Ports;

public interface IClock
{
    DateTimeOffset Now { get; }
    Task DelayAsync(TimeSpan delay, CancellationToken ct);
}

public sealed class SystemClock : IClock
{
    public DateTimeOffset Now => DateTimeOffset.Now;
    public Task DelayAsync(TimeSpan delay, CancellationToken ct) => Task.Delay(delay, ct);
}

public sealed record ResolvedRoute(
    bool Valid,
    string RouteKind, // "proxy" | "system" | "unknown"
    string? ProxyUri,
    bool IsLoopbackHttpProxy,
    string? ErrorCode);

public interface IProxyPolicyResolver
{
    ResolvedRoute Resolve(GuardServiceConfig config);
}

public enum ProbeTransportError
{
    None,
    DnsFailure,      // curlExit = 6
    ConnectFailure,  // curlExit = 7
    Timeout,         // curlExit = 28
    TlsFailure,      // curlExit = 35
    EmptyResponse,   // curlExit = 52
    NetworkReceive,  // curlExit = 56
    HttpError,       // curlExit = 22
    InvalidRequest,
    Cancelled
}

public sealed record HttpProbeRequest(
    string Url,
    string RouteKind,
    string? ProxyUri,
    int TimeoutSec,
    bool FollowRedirects,
    string? ResolveHost = null,
    string? ResolveIp = null,
    bool ClaudePlatformRecovery = false,
    IReadOnlyDictionary<string, string>? Headers = null);

public sealed record HttpProbeResponse(
    bool Success,
    string Body,
    ProbeTransportError Error,
    int? CurlCompatibleExitCode,
    long ElapsedMs)
{
    public static int? MapExitCode(ProbeTransportError err) => err switch
    {
        ProbeTransportError.None => 0,
        ProbeTransportError.DnsFailure => 6,
        ProbeTransportError.ConnectFailure => 7,
        ProbeTransportError.HttpError => 22,
        ProbeTransportError.Timeout => 28,
        ProbeTransportError.TlsFailure => 35,
        ProbeTransportError.EmptyResponse => 52,
        ProbeTransportError.NetworkReceive => 56,
        _ => null
    };
}

public interface IHttpProbeTransport
{
    Task<HttpProbeResponse> SendAsync(HttpProbeRequest request, CancellationToken ct);
    Task<IReadOnlyList<string>> ResolveDohIpv4Async(string host, ResolvedRoute route, int timeoutSec, CancellationToken ct);
}

public sealed record GeoLookupResult(bool Found, string CountryCode, string Source);

public interface IGeoLookupClient
{
    Task<GeoLookupResult> LookupSingleAsync(string ip, ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct);
    Task<IReadOnlyDictionary<string, GeoLookupResult>> LookupBatchAsync(IReadOnlyList<string> ips, ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct);
}

public sealed record DnsProbeOutcome(
    DateTimeOffset Timestamp,
    bool Enabled,
    string Status, // ok | leak | unknown
    IReadOnlyList<string> Servers,
    IReadOnlyList<string> BadEntries,
    int GeoMissing,
    string Note);

public interface IDnsLeakProbeClient
{
    Task<DnsProbeOutcome> CheckAsync(ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct);
}

public sealed record StunProbeOutcome(
    DateTimeOffset Timestamp,
    bool Enabled,
    string Status, // protected | blocked | leak | unknown
    string MappedIp,
    string Note,
    bool RejectVerified,
    bool FirewallVerified);

public interface IStunProbeClient
{
    Task<StunProbeOutcome> CheckAsync(
        IReadOnlyList<string> expectedHttpIps,
        Func<CancellationToken, Task<FirewallAuditOutcome>> auditFirewallAsync,
        DateTimeOffset deadline,
        CancellationToken ct);
}

public sealed record ProcessStopResult(
    bool Success,
    int KilledCount,
    int RemainingCount,
    string? ErrorMessage);

public interface IProcessTerminator
{
    Task<ProcessStopResult> StopVerifiedClaudeProcessesAsync(
        IReadOnlyList<string> allowedNames,
        int graceMs,
        CancellationToken ct);
}

public interface IHostsFilePort
{
    HostsInspectionResult Inspect(IReadOnlyList<string>? domains = null);
    HostsApplyResult Apply(bool block, IReadOnlyList<string>? domains = null);
}

public interface IFirewallPlatformPort
{
    Task<IReadOnlyList<InstalledAppxCandidate>> ListClaudePackagesAsync(string targetUserSid, CancellationToken ct);
    Task<(bool Readable, bool AllProfilesEnabled)> CheckFirewallProfilesAsync(CancellationToken ct);
    Task<IReadOnlyList<FirewallRuleRecord>> GetActiveRulesAsync(CancellationToken ct);
    Task<IReadOnlyList<FirewallRuleRecord>> GetPersistentRulesAsync(CancellationToken ct);
    Task AddPersistentRuleAsync(FirewallRuleSpec spec, CancellationToken ct);
    Task RemovePersistentRuleAsync(string ruleName, CancellationToken ct);
}

public interface INetworkFingerprintProvider
{
    string GetFingerprint(GuardServiceConfig config);
}

public interface IExclusiveLockPort
{
    IDisposable? TryAcquire(string lockName);
}

public sealed record HostSecuritySnapshot(
    bool IsInvokedByScm,
    bool IsElevatedAdministrator,
    bool InstallDirUnderProgramFiles,
    bool InstallDirHasReparsePoint,
    bool InstallDirAdminProtectedAcl,
    bool ConfigFileHasReparsePoint,
    bool ConfigFileAdminProtectedAcl,
    bool StateDirHasReparsePoint,
    string ActualInstallDirectory,
    string ActualConfigPath,
    bool ExecutableAdminProtectedAcl = true,
    bool ParentDirsAdminProtectedAcl = true,
    bool StateDirAdminProtectedAcl = true,
    bool StateContentsAdminProtectedAcl = true);

public interface IHostSecurityInspector
{
    HostSecuritySnapshot Inspect(GuardServiceConfig config, string installDirectory, string configPath);
}

public enum LegacyConflictStatus
{
    Clear,
    ConflictDetected,
    Unknown
}

public sealed record LegacyConflictReport(
    LegacyConflictStatus Status,
    IReadOnlyList<string> Findings);

public interface ILegacyConflictDetector
{
    LegacyConflictReport Detect(GuardServiceConfig config);
}

public enum ManualCommandKind
{
    Block,
    Unblock
}

public sealed record ManualCommandOutcome(bool Accepted, bool ExecutedOk, string Code);

public sealed record ManualControlCommand(
    ManualCommandKind Kind,
    string CallerSid,
    bool CallerIsAdministrator,
    DateTimeOffset RequestedAt,
    TaskCompletionSource<ManualCommandOutcome>? Completion = null,
    DateTimeOffset? ExpiresAt = null,
    long? RequestGeneration = null,
    CancellationToken CommandToken = default,
    bool IsRemoteNetworkLogon = false);

public interface IManualControlChannel
{
    bool TryDequeue(out ManualControlCommand? command);
}
