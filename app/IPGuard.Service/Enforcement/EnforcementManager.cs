using IPGuard.Engine;
using IPGuard.Service.Configuration;
using IPGuard.Service.Persistence;
using IPGuard.Service.Ports;

namespace IPGuard.Service.Enforcement;

/// <summary>
/// Production enforcement manager coordinating hosts managed-section blocking and verified Claude-only process termination.
/// - State-first pending persistence before applying OS actions.
/// - Partial failure keeps blocked=true, enforcement="error", clears okStreak, and retries on watchdog reconcile.
/// - NEVER silently clears failed unblocks using stale passing rounds!
/// </summary>
public sealed class EnforcementManager
{
    private readonly GuardServiceConfig _config;
    private readonly IHostsFilePort _hosts;
    private readonly IProcessTerminator _processTerminator;
    private readonly GuardStateStore _store;
    private readonly GuardRuleEngine _engine;

    public EnforcementManager(
        GuardServiceConfig config,
        IHostsFilePort hosts,
        IProcessTerminator processTerminator,
        GuardStateStore store,
        GuardRuleEngine engine)
    {
        _config = config;
        _hosts = hosts;
        _processTerminator = processTerminator;
        _store = store;
        _engine = engine;
    }

    public async Task SetBlockStateAsync(
        EngineState state,
        bool desiredBlock,
        string origin,
        DateTimeOffset now,
        FirewallAuditOutcome? latestFirewall,
        CancellationToken ct)
    {
        if (desiredBlock && !state.Blocked)
        {
            // Invalidate in-flight workers started before a watchdog/manual block!
            state.ActionId = Guid.NewGuid().ToString("N");
            state.OkStreak = 0;
        }

        state.RecoveryGoal = desiredBlock ? _engine.GetRecoveryPolicy(state).Goal : 0;
        state.Enforcement = "pending";
        state.PendingClear = !desiredBlock;
        if (desiredBlock)
        {
            state.Blocked = true;
            state.Since ??= now;
        }

        _store.SaveState(state, latestFirewall);
        await SyncEnforcementAsync(state, desiredBlock, origin, now, ct);
        _store.SaveState(state, latestFirewall);

        if (state.Enforcement == "error")
            return;

        if (desiredBlock)
        {
            var reasonCodes = state.Reasons.Count > 0
                ? string.Join(" | ", state.Reasons.Select(r => r.Split(':', 2)[0].Trim()))
                : "PROTECT";
            _store.WriteControllerLog(now, "ERROR", $"BLOCK: {origin} {reasonCodes}");
        }
        else
        {
            _store.WriteControllerLog(now, "INFO", $"UNBLOCK: {origin}");
        }
    }

    public async Task SyncEnforcementAsync(
        EngineState state,
        bool desiredBlock,
        string origin,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var errors = new List<string>();

        var hostsRes = _hosts.Apply(desiredBlock, _config.BlockedClaudeDomains);
        if (!hostsRes.Success)
            errors.Add($"hosts:{hostsRes.ErrorCode}");

        if (desiredBlock)
        {
            var killRes = await _processTerminator.StopVerifiedClaudeProcessesAsync(
                _config.KillProcessNames,
                Math.Clamp(_config.KillGraceMs, 100, 3000),
                ct);
            if (killRes.KilledCount > 0)
                _store.WriteControllerLog(now, "WARN", $"KILL: 结束进程数 {killRes.KilledCount}");
            if (!killRes.Success)
                errors.Add($"process:{killRes.ErrorMessage ?? "STILL_RUNNING"}");
        }

        if (errors.Count > 0)
        {
            state.Enforcement = "error";
            state.EnforcementError = string.Join(" / ", errors);
            state.Blocked = true; // Fail-closed: never leave unblocked on failed clear or partial block!
            state.PendingClear = !desiredBlock;
            state.OkStreak = 0;
            _store.WriteControllerLog(now, "ERROR", $"ACTION_ERROR {origin} {state.EnforcementError}");
            return;
        }

        state.EnforcementError = string.Empty;
        state.PendingClear = false;
        state.Blocked = desiredBlock;

        if (desiredBlock)
        {
            state.Enforcement = "blocked";
        }
        else
        {
            state.Enforcement = "clear";
            state.Since = null;
            state.Reasons.Clear();
            state.OkStreak = 0;
            state.Manual = false;
        }
    }

    public async Task ReconcileWatchdogAsync(
        EngineState state,
        DateTimeOffset now,
        FirewallAuditOutcome? latestFirewall,
        CancellationToken ct)
    {
        if (state.Blocked)
        {
            // Never complete a stale, failed auto-clear without fresh passing rounds!
            if (state.PendingClear)
            {
                state.PendingClear = false;
                state.OkStreak = 0;
            }

            var prevEnforcement = state.Enforcement;
            await SyncEnforcementAsync(state, desiredBlock: true, "retry", now, ct);
            if (state.Enforcement != prevEnforcement || state.Enforcement == "error")
                _store.SaveState(state, latestFirewall);
        }
        else
        {
            var info = _hosts.Inspect(_config.BlockedClaudeDomains);
            if (info.IncompleteManagedMarker || info.LegacyV2MarkerPresent || info.DuplicateManagedSection || info.ModifiedManagedSection)
            {
                state.Enforcement = "error";
                state.EnforcementError = info.LegacyV2MarkerPresent ? "LEGACY_V2_CONFLICT"
                    : info.DuplicateManagedSection ? "DUPLICATE_SECTION"
                    : info.ModifiedManagedSection ? "FOREIGN_CONTENT_IN_SECTION"
                    : "INCOMPLETE_SECTION";
                _store.SaveState(state, latestFirewall);
                return;
            }

            if (info.ManagedSectionPresent)
            {
                state.Reasons = new List<string> { "ORPHAN_HOSTS" };
                state.OkStreak = 0;
                await SetBlockStateAsync(state, desiredBlock: true, "reconcile", now, latestFirewall, ct);
            }
            else if (state.Enforcement != "clear")
            {
                state.Enforcement = "clear";
                state.EnforcementError = string.Empty;
                _store.SaveState(state, latestFirewall);
            }
        }
    }

    public async Task EnforceAntiReopenWhileBlockedAsync(
        EngineState state,
        DateTimeOffset now,
        FirewallAuditOutcome? latestFirewall,
        CancellationToken ct)
    {
        if (!state.Blocked) return;

        var res = await _processTerminator.StopVerifiedClaudeProcessesAsync(
            _config.KillProcessNames,
            Math.Clamp(_config.KillGraceMs, 100, 3000),
            ct);

        if (res.KilledCount > 0)
            _store.WriteControllerLog(now, "WARN", $"KILL: 结束进程数 {res.KilledCount}");

        if (!res.Success)
        {
            state.Enforcement = "error";
            state.EnforcementError = $"process:{res.ErrorMessage ?? "STILL_RUNNING"}";
            _store.SaveState(state, latestFirewall);
        }
    }
}
