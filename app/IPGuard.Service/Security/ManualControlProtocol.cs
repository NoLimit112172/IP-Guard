using IPGuard.Service.Configuration;
using IPGuard.Service.Ports;

namespace IPGuard.Service.Security;

/// <summary>
/// Pure, offline-testable manual control validation & protocol helper shared by WindowsAdminNamedPipeControl,
/// GuardCoordinator, and unit tests.
/// Guarantees:
/// - Only fixed "BLOCK" / "UNBLOCK" tokens accepted.
/// - Remote / network logon sessions (S-1-5-2) strictly rejected (local-only control).
/// - Expired, client-disconnected/cancelled, or stale-generation requests are NEVER applied lazily (especially UNBLOCK!).
/// - Replies "OK" ONLY after real verified execution — NEVER returns queued ACK as success.
/// </summary>
public static class ManualControlProtocol
{
    public const string NetworkLogonSid = "S-1-5-2";
    public static readonly TimeSpan DefaultReadTimeout = TimeSpan.FromSeconds(3);
    public static readonly TimeSpan DefaultExecutionTimeout = TimeSpan.FromSeconds(15);

    public static bool TryParseCommandToken(string? raw, out ManualCommandKind kind)
    {
        kind = default;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        switch (raw.Trim())
        {
            case "BLOCK":
                kind = ManualCommandKind.Block;
                return true;
            case "UNBLOCK":
                kind = ManualCommandKind.Unblock;
                return true;
            default:
                return false;
        }
    }

    public static (bool Allowed, string RejectCode) ValidateBeforeApply(
        ManualControlCommand cmd,
        GuardServiceConfig config,
        DateTimeOffset now,
        long currentControlGeneration,
        bool isLegacyHalted)
    {
        if (isLegacyHalted)
            return (false, "LEGACY_CONFLICT_HALTED");

        if (cmd.IsRemoteNetworkLogon)
            return (false, "REMOTE_CONTROL_FORBIDDEN");

        if (!ProductionSafetyGate.IsAuthorizedManualCommand(cmd, config))
            return (false, "UNAUTHORIZED");

        if (cmd.CommandToken.IsCancellationRequested)
            return (false, "CLIENT_CANCELLED_OR_DISCONNECTED");

        if (cmd.ExpiresAt.HasValue && now > cmd.ExpiresAt.Value)
            return (false, "COMMAND_EXPIRED");

        if (cmd.RequestGeneration.HasValue && cmd.RequestGeneration.Value != currentControlGeneration)
            return (false, "STALE_GENERATION");

        return (true, string.Empty);
    }

    public static string FormatReply(ManualCommandOutcome outcome) =>
        outcome.Accepted && outcome.ExecutedOk
            ? "OK\n"
            : $"ERROR:{outcome.Code}\n";
}
