using IPGuard.Engine;
using IPGuard.Service.Configuration;
using IPGuard.Service.Enforcement;
using IPGuard.Service.Persistence;
using IPGuard.Service.Ports;
using IPGuard.Service.Probes;
using IPGuard.Service.Security;

namespace IPGuard.Service.Runtime;

public sealed record FirewallBackgroundWorkResult(
    long Generation,
    FirewallAuditOutcome Audit,
    FirewallSyncOutcome? Sync);

/// <summary>
/// Full non-overlapping IP-Guard 3.0 background daemon coordinator.
/// - Independent 2s heartbeat, probe orchestration, urgent leak blocking, and anti-reopen watchdog
///   (NEVER blocked by hung probes OR hung firewall queries!).
/// - Single-slot, timeout-bounded (25s), cancellable background firewall audit/sync job:
///   zero concurrent writes, timed-out/cancelled old jobs cannot write rules or overwrite newer results,
///   and state/firewall snapshots are written back exclusively on the main controller thread.
/// - Network change / >15s sleep-wake / clock rollback cancels both in-flight probes AND firewall jobs,
///   clears cached DNS/STUN & streaks, and schedules forced recheck in 2s.
/// - Exact 60s normal / 12s first-miss / 4s recovery / 20s outage-cap / 3s post-unblock scheduling.
/// - Runtime legacy 2.x conflict isolation if a legacy task/guard restarts mid-run.
/// </summary>
public sealed class GuardCoordinator
{
    public const int FirewallJobTimeoutSec = 25;

    private readonly GuardServiceConfig _config;
    private readonly IClock _clock;
    private readonly GuardRuleEngine _engine;
    private readonly GuardStateStore _store;
    private readonly ProbeOrchestrator _probes;
    private readonly EnforcementManager _enforcement;
    private readonly IFirewallPlatformPort _firewall;
    private readonly INetworkFingerprintProvider _netFingerprint;
    private readonly IManualControlChannel? _manualControl;
    private readonly ILegacyConflictDetector? _runtimeLegacyDetector;
    private readonly string _runtimeModeLabel;
    private readonly string _ruleKey;

    private EngineState _state = new();
    private FirewallAuditOutcome? _latestFirewall;
    private DateTimeOffset _startedAt;
    private DateTimeOffset _lastTick;
    private DateTimeOffset _nextProbeAt;
    private DateTimeOffset _nextAuditAt;
    private DateTimeOffset _nextReconcileAt;
    private string _lastNetworkKey = string.Empty;
    private bool _forceRefresh = true;
    private bool _initialized;
    private bool _legacyRuntimeHalted;
    private long _controlGeneration = 1;

    // Non-overlapping in-flight probe tracking
    private Task<EngineVerdictInput>? _inFlightProbeTask;
    private CancellationTokenSource? _inFlightProbeCts;
    private ProbeCheckpointStore? _inFlightCheckpoint;
    private InFlightProbeJob? _inFlightJob;

    // Single-slot, timeout-bounded, cancellable background firewall audit/sync tracking
    private Task<FirewallBackgroundWorkResult>? _inFlightFirewallTask;
    private CancellationTokenSource? _inFlightFirewallCts;
    private DateTimeOffset _inFlightFirewallStartedAt;
    private long _firewallGeneration;
    private readonly object _auditGate = new();
    private Task<FirewallAuditOutcome>? _startupAudit;

    // Single-slot, non-blocking background runtime legacy 2.x conflict detector (60s cadence to avoid high-frequency polling)
    private Task<LegacyConflictReport>? _inFlightLegacyTask;
    private DateTimeOffset _inFlightLegacyStartedAt;
    private DateTimeOffset _nextLegacyCheckAt;

    public GuardCoordinator(
        GuardServiceConfig config,
        IClock clock,
        GuardRuleEngine engine,
        GuardStateStore store,
        ProbeOrchestrator probes,
        EnforcementManager enforcement,
        IFirewallPlatformPort firewall,
        INetworkFingerprintProvider netFingerprint,
        IManualControlChannel? manualControl = null,
        string runtimeModeLabel = "service-candidate",
        ILegacyConflictDetector? runtimeLegacyDetector = null)
    {
        _config = config;
        _clock = clock;
        _engine = engine;
        _store = store;
        _probes = probes;
        _enforcement = enforcement;
        _firewall = firewall;
        _netFingerprint = netFingerprint;
        _manualControl = manualControl;
        _runtimeModeLabel = runtimeModeLabel;
        _runtimeLegacyDetector = runtimeLegacyDetector;
        _ruleKey = FirewallSyncEngine.ComputeV3RuleKey(config.ProtectedInstallDirectory);
    }

    public EngineState State => _state;
    public FirewallAuditOutcome? LatestFirewall => _latestFirewall;
    public DateTimeOffset NextProbeAt => _nextProbeAt;
    public bool HasInFlightProbe => _inFlightProbeTask is not null;
    public bool HasInFlightFirewallJob => _inFlightFirewallTask is not null;
    public bool IsLegacyConflictHalted => _legacyRuntimeHalted;
    public long ControlGeneration => Volatile.Read(ref _controlGeneration);

    public async Task InitializeAsync(CancellationToken ct)
    {
        _startedAt = _clock.Now;
        _lastTick = _startedAt;
        _nextProbeAt = _startedAt;
        _nextAuditAt = _startedAt;
        _nextReconcileAt = _startedAt;

        _store.EnsureDirectory();
        _state = _store.LoadPersistedStateForStartup();
        _latestFirewall = new FirewallAuditOutcome("unknown", string.Empty, "等待本轮核验", false, false, false, false, _startedAt);
        _store.WriteControllerLog(_startedAt, "INFO", "IP-Guard 3.0 后台启动");
        _store.SaveState(_state, _latestFirewall);
        _store.SaveHeartbeat(_startedAt, _startedAt, Environment.ProcessId, _runtimeModeLabel);

        // Immediately reconcile persisted block/orphan state on crash recovery startup
        await _enforcement.ReconcileWatchdogAsync(_state, _startedAt, _latestFirewall, ct);
        _nextReconcileAt = _startedAt.AddSeconds(15);
        _nextLegacyCheckAt = _startedAt.AddSeconds(15);
        _initialized = true;
    }

    /// <summary>
    /// Executes one deterministic non-blocking controller watchdog tick.
    /// Heartbeat, probes, urgent leak blocking, and anti-reopen are NEVER blocked by a stalled firewall API.
    /// </summary>
    public async Task TickAsync(CancellationToken ct)
    {
        if (!_initialized)
            await InitializeAsync(ct);

        var now = _clock.Now;
        int intervalSec = Math.Max(10, _config.Policy.CheckIntervalSec);

        // 0. Check runtime legacy 2.x conflict FIRST — BEFORE heartbeat refresh, manual commands, or probe results!
        if (_legacyRuntimeHalted || PollInFlightLegacyCheck(now))
        {
            RejectAllQueuedManualCommands(now, "LEGACY_CONFLICT_HALTED");
            return;
        }

        // 1. Always write heartbeat FIRST (only while NOT halted by legacy 2.x conflict!)
        _store.SaveHeartbeat(now, _startedAt, Environment.ProcessId, _runtimeModeLabel);

        // 2. Process any authorized, non-expired, non-cancelled manual block/unblock commands
        await ProcessManualCommandsAsync(now, ct);

        // 3. Detect network change, sleep/wake > 15s, or backward clock jump
        string currentNet;
        try { currentNet = _netFingerprint.GetFingerprint(_config); }
        catch { currentNet = "unavailable"; }

        bool netChanged = !string.IsNullOrEmpty(_lastNetworkKey) && !string.Equals(_lastNetworkKey, currentNet, StringComparison.Ordinal);
        bool clockJump = (now - _lastTick).TotalSeconds > 15.0 || now < _lastTick;
        if (netChanged || clockJump)
        {
            _store.WriteControllerLog(now, "WARN", "网络发生变化或系统唤醒，丢弃旧采样并复检");
            CancelInFlightProbe();
            CancelInFlightFirewallJob();
            _forceRefresh = true;
            _nextProbeAt = now.AddSeconds(2);
            _nextAuditAt = now;

            _state.ActionId = Guid.NewGuid().ToString("N");
            _state.Verdict = "unknown";
            _state.Warnings = new List<string> { "NETWORK_CHANGED: 等待新网络复检" };
            _state.LastVerdictOk = false;
            _state.OkStreak = 0;
            _state.FailStreak = 0;
            _state.Dns = null;
            _state.WebRtc = null;
            _store.SaveState(_state, _latestFirewall);
        }
        _lastNetworkKey = currentNet;
        _lastTick = now;

        // 4. Poll background firewall job (non-blocking; main-thread writeback!)
        PollInFlightFirewallJob(now);

        // 5. Poll completed / timed-out / urgent-leak in-flight probe (non-blocking)
        await PollInFlightProbeAsync(now, intervalSec, ct);

        // 6. Watchdog reconcile (every 15s) + launch non-blocking runtime legacy conflict check + continuous anti-reopen + stale protection
        bool ranReconcile = false;
        if (now >= _nextReconcileAt)
        {
            _nextReconcileAt = now.AddSeconds(15);
            ranReconcile = true;

            StartInFlightLegacyCheckIfNeeded(now);
            if (PollInFlightLegacyCheck(now))
            {
                RejectAllQueuedManualCommands(now, "LEGACY_CONFLICT_HALTED");
                return;
            }

            await _enforcement.ReconcileWatchdogAsync(_state, now, _latestFirewall, ct);
        }

        if (_state.Blocked)
        {
            if (!ranReconcile)
                await _enforcement.EnforceAntiReopenWhileBlockedAsync(_state, now, _latestFirewall, ct);
        }
        else
        {
            var staleDecision = _engine.EvaluateWatchdogStale(_state, _startedAt, now, _inFlightJob);
            if (staleDecision == GuardDecision.Block)
            {
                await _enforcement.SetBlockStateAsync(_state, desiredBlock: true, "stale", now, _latestFirewall, ct);
            }
        }

        // 7. Launch next non-overlapping probe round BEFORE firewall dispatch so probes are never starved
        if (_inFlightProbeTask is null && now >= _nextProbeAt)
        {
            _nextProbeAt = now.AddSeconds(intervalSec);
            StartInFlightProbe(now, _forceRefresh, ct);
            _forceRefresh = false;
        }

        // 8. Launch single-slot background firewall audit/sync job if due (NEVER awaited inline!)
        if (_inFlightFirewallTask is null && now >= _nextAuditAt)
        {
            _nextAuditAt = now.AddSeconds(Math.Max(60, _config.Policy.FirewallCheckSec));
            StartInFlightFirewallJob(now, ct);
        }
    }

    public async Task RunLoopAsync(CancellationToken ct)
    {
        if (!_initialized)
            await InitializeAsync(ct);

        int pollSec = Math.Max(1, _config.Policy.KillPollSec);
        try
        {
            while (!ct.IsCancellationRequested && !_legacyRuntimeHalted)
            {
                await TickAsync(ct);
                if (_legacyRuntimeHalted)
                    break;
                await _clock.DelayAsync(TimeSpan.FromSeconds(pollSec), ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Clean shutdown
        }
        finally
        {
            CancelInFlightProbe();
            CancelInFlightFirewallJob();
            RejectAllQueuedManualCommands(_clock.Now, _legacyRuntimeHalted ? "LEGACY_CONFLICT_HALTED" : "SERVICE_STOPPING");
            _store.WriteControllerLog(_clock.Now, "INFO",
                _legacyRuntimeHalted ? "IP-Guard 3.0 后台因旧版冲突已安全退环" : "IP-Guard 3.0 后台已安全停止");
            _store.SaveState(_state, _latestFirewall);
        }
    }

    private void StartInFlightLegacyCheckIfNeeded(DateTimeOffset now)
    {
        if (_runtimeLegacyDetector is null || _inFlightLegacyTask is not null || now < _nextLegacyCheckAt)
            return;
        _nextLegacyCheckAt = now.AddSeconds(60);
        _inFlightLegacyStartedAt = now;
        _inFlightLegacyTask = Task.Run(() =>
        {
            try { return _runtimeLegacyDetector.Detect(_config); }
            catch { return new LegacyConflictReport(LegacyConflictStatus.Unknown, new[] { "runtime-detect-exception" }); }
        });
    }

    private bool PollInFlightLegacyCheck(DateTimeOffset now)
    {
        if (_inFlightLegacyTask is null)
            return false;

        bool timedOut = (now - _inFlightLegacyStartedAt).TotalSeconds >= 10;
        if (!_inFlightLegacyTask.IsCompleted && !timedOut)
            return false;

        LegacyConflictReport rep;
        if (_inFlightLegacyTask.IsCompleted)
        {
            try { rep = _inFlightLegacyTask.GetAwaiter().GetResult(); }
            catch { rep = new LegacyConflictReport(LegacyConflictStatus.Unknown, new[] { "runtime-detect-failed" }); }
        }
        else
        {
            rep = new LegacyConflictReport(LegacyConflictStatus.Unknown, new[] { "runtime-detect-timeout" });
        }

        _inFlightLegacyTask = null;

        if (rep.Status != LegacyConflictStatus.Clear)
        {
            _legacyRuntimeHalted = true;
            Interlocked.Increment(ref _controlGeneration);
            CancelInFlightProbe();
            CancelInFlightFirewallJob();
            RejectAllQueuedManualCommands(now, "LEGACY_CONFLICT_HALTED");
            _state.ActionId = Guid.NewGuid().ToString("N");
            _state.Enforcement = "error";
            _state.EnforcementError = rep.Status == LegacyConflictStatus.ConflictDetected
                ? "LEGACY_V2_CONFLICT_RUNTIME"
                : "LEGACY_V2_UNKNOWN_RUNTIME";
            _state.Verdict = "unknown";
            _store.WriteControllerLog(now, "ERROR", $"ACTION_ERROR reconcile {_state.EnforcementError}");
            _store.SaveState(_state, _latestFirewall);
            return true;
        }
        return false;
    }

    private void RejectAllQueuedManualCommands(DateTimeOffset now, string code)
    {
        if (_manualControl is null) return;
        while (_manualControl.TryDequeue(out var cmd) && cmd is not null)
        {
            _store.WriteControllerLog(now, "WARN", $"MANUAL_REJECTED: {code}");
            cmd.Completion?.TrySetResult(new ManualCommandOutcome(false, false, code));
        }
    }

    private async Task ProcessManualCommandsAsync(DateTimeOffset now, CancellationToken ct)
    {
        if (_manualControl is null) return;

        while (_manualControl.TryDequeue(out var cmd) && cmd is not null)
        {
            // Re-check legacy halt, expiry, client cancellation, generation, local-only identity & admin auth RIGHT BEFORE APPLY!
            var (allowed, rejectCode) = ManualControlProtocol.ValidateBeforeApply(
                cmd, _config, now, Volatile.Read(ref _controlGeneration), _legacyRuntimeHalted);

            if (!allowed)
            {
                _store.WriteControllerLog(now, "WARN", $"MANUAL_REJECTED: {rejectCode}");
                cmd.Completion?.TrySetResult(new ManualCommandOutcome(false, false, rejectCode));
                continue;
            }

            bool block = cmd.Kind == ManualCommandKind.Block;
            CancelInFlightProbe();
            _engine.ApplyManualLock(_state, block, now);
            await _enforcement.SetBlockStateAsync(_state, block, "manual", now, _latestFirewall, ct);
            bool ok = _state.Enforcement != "error";
            cmd.Completion?.TrySetResult(new ManualCommandOutcome(true, ok, ok ? "OK" : (_state.EnforcementError ?? "ERROR")));
            if (!block && ok)
            {
                _forceRefresh = true;
                _nextProbeAt = now.AddSeconds(3);
            }
        }
    }

    private void StartInFlightProbe(DateTimeOffset now, bool forceRefresh, CancellationToken hostCt)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(hostCt);
        var cp = new ProbeCheckpointStore();
        var actionId = _state.ActionId;
        int limitSec = Math.Max(10, _config.Policy.RoundTimeoutSec);

        _inFlightProbeCts = cts;
        _inFlightCheckpoint = cp;
        _inFlightJob = new InFlightProbeJob(now, limitSec, actionId);
        _inFlightProbeTask = Task.Run(
            () => _probes.ExecuteRoundAsync(_state, actionId, forceRefresh, RunBoundedAuditForStunAsync, cp, cts.Token),
            cts.Token);
    }

    private void StartInFlightFirewallJob(DateTimeOffset now, CancellationToken hostCt)
    {
        long gen = Interlocked.Increment(ref _firewallGeneration);
        var cts = CancellationTokenSource.CreateLinkedTokenSource(hostCt);
        _inFlightFirewallCts = cts;
        _inFlightFirewallStartedAt = now;

        _inFlightFirewallTask = Task.Run(
            () => ExecuteFirewallBackgroundJobAsync(gen, now, cts.Token),
            CancellationToken.None);
    }

    private async Task<FirewallBackgroundWorkResult> ExecuteFirewallBackgroundJobAsync(long gen, DateTimeOffset startedAt, CancellationToken ct)
    {
        FirewallSyncOutcome? syncResult = null;
        // With an explicitly migrated policy, keep verified matching deny rules.
        // Audit afresh on every interval. A new Claude build or a missing filter
        // falls through to the normal v3 add-and-verify workflow.
        if (_config.RetainLegacyDenyRules && _config.AutoFirewallSyncEnabled)
        {
            Task<FirewallAuditOutcome> current;
            lock (_auditGate) current = _startupAudit = RunAuditOnlyInternalAsync(ct);
            try
            {
                var auditBefore = await current;
                ct.ThrowIfCancellationRequested();
                if (auditBefore.Status == "ok" && auditBefore.LegacyV2RulesDetected)
                    return new FirewallBackgroundWorkResult(gen, auditBefore,
                        new FirewallSyncOutcome(true, "当前 Claude 的 IPv4、IPv6、UDP 规则均已生效，保留现有规则", 0, 0, 3, false, Array.Empty<FirewallPlanItem>()));
            }
            catch (Exception) when (!ct.IsCancellationRequested)
            {
                return new FirewallBackgroundWorkResult(gen, new FirewallAuditOutcome("unknown", "", "读取防火墙失败，保留现有规则",false,false,false,false,_clock.Now),null);
            }
        }
        if (_config.AutoFirewallSyncEnabled && !ct.IsCancellationRequested && Volatile.Read(ref _firewallGeneration) == gen)
        {
            try
            {
                var pkgs = await _firewall.ListClaudePackagesAsync(_config.TargetUserSid, ct);
                ct.ThrowIfCancellationRequested();
                if (Volatile.Read(ref _firewallGeneration) != gen)
                    throw new OperationCanceledException();

                // Guard every read/write inside sync with generation + cancellation so an abandoned/timed-out job NEVER mutates rules!
                syncResult = FirewallSyncEngine.SynchronizeRules(
                    ruleKey: _ruleKey,
                    isAutoSyncExplicitlyEnabled: _config.AutoFirewallSyncEnabled,
                    isLocalLoopbackProxyMode: _config.RoutePolicy == NetworkRoutePolicy.ExplicitLoopbackProxy,
                    cleanupSupersededAfterVerified: _config.CleanupSupersededFirewallRules,
                    packages: pkgs,
                    targetUserSid: _config.TargetUserSid,
                    getActiveRules: () =>
                    {
                        ct.ThrowIfCancellationRequested();
                        if (Volatile.Read(ref _firewallGeneration) != gen) throw new OperationCanceledException();
                        return _firewall.GetActiveRulesAsync(ct).GetAwaiter().GetResult();
                    },
                    getPersistentRules: () =>
                    {
                        ct.ThrowIfCancellationRequested();
                        if (Volatile.Read(ref _firewallGeneration) != gen) throw new OperationCanceledException();
                        return _firewall.GetPersistentRulesAsync(ct).GetAwaiter().GetResult();
                    },
                    addPersistentRule: spec =>
                    {
                        ct.ThrowIfCancellationRequested();
                        if (Volatile.Read(ref _firewallGeneration) != gen) throw new OperationCanceledException();
                        _firewall.AddPersistentRuleAsync(spec, ct).GetAwaiter().GetResult();
                    },
                    removePersistentRule: name =>
                    {
                        ct.ThrowIfCancellationRequested();
                        if (Volatile.Read(ref _firewallGeneration) != gen) throw new OperationCanceledException();
                        _firewall.RemovePersistentRuleAsync(name, ct).GetAwaiter().GetResult();
                    },
                    includeUdpRule: _config.AutoFirewallUdpRuleEnabled);
            }
            catch (OperationCanceledException)
            {
                return new FirewallBackgroundWorkResult(gen,
                    new FirewallAuditOutcome("unknown", string.Empty, "防火墙核验已取消或超时", false, false, false, false, _clock.Now),
                    null);
            }
            catch
            {
                syncResult = new FirewallSyncOutcome(false, "防火墙自动补规则异常，已保留既有规则", 0, 0, 0, false, Array.Empty<FirewallPlanItem>());
            }
        }

        FirewallAuditOutcome audit;
        try
        {
            ct.ThrowIfCancellationRequested();
            audit = await RunAuditOnlyInternalAsync(ct);
        }
        catch
        {
            audit = new FirewallAuditOutcome("unknown", string.Empty, "防火墙核验超时或失败", false, false, false, false, _clock.Now);
        }

        return new FirewallBackgroundWorkResult(gen, audit, syncResult);
    }

    private void PollInFlightFirewallJob(DateTimeOffset now)
    {
        if (_inFlightFirewallTask is null)
            return;

        bool timedOut = (now - _inFlightFirewallStartedAt).TotalSeconds >= (_runtimeModeLabel == "production-service" ? 150 : FirewallJobTimeoutSec);
        if (!_inFlightFirewallTask.IsCompleted && !timedOut)
            return;

        FirewallAuditOutcome audit;
        FirewallSyncOutcome? sync = null;
        long activeGen = Volatile.Read(ref _firewallGeneration);

        if (_inFlightFirewallTask.IsCompleted && !timedOut)
        {
            try
            {
                var res = _inFlightFirewallTask.GetAwaiter().GetResult();
                if (res.Generation != activeGen)
                {
                    // Stale/superseded generation -> discard completely!
                    ClearFirewallJobFields();
                    return;
                }
                audit = res.Audit;
                sync = res.Sync;
            }
            catch
            {
                audit = new FirewallAuditOutcome("unknown", string.Empty, "防火墙核验超时或失败", false, false, false, false, now);
            }
        }
        else
        {
            // Hard timeout: bump generation & cancel so the hung background call can NEVER write rules or overwrite future state!
            Interlocked.Increment(ref _firewallGeneration);
            try { _inFlightFirewallCts?.Cancel(); } catch { }
            audit = new FirewallAuditOutcome("unknown", string.Empty, "防火墙核验超时或失败", false, false, false, false, now);
            _store.WriteControllerLog(now, "WARN", "FIREWALL_AUDIT_TIMEOUT: 防火墙核验超时，已标记未知");
        }

        ClearFirewallJobFields();

        // Main-thread-only writeback!
        if (sync is not null)
            _store.WriteControllerLog(now, sync.Success ? "INFO" : "WARN", $"FIREWALL_SYNC: {sync.Summary}");

        _latestFirewall = audit;
        _state.Firewall = new EngineFirewallInput
        {
            Status = audit.Status,
            Timestamp = audit.Timestamp,
            Ipv4 = audit.Ipv4,
            Ipv6 = audit.Ipv6,
            Udp = audit.Udp
        };
        _store.SaveFirewallAudit(audit);
        _store.SaveState(_state, _latestFirewall);
    }

    private async Task PollInFlightProbeAsync(DateTimeOffset now, int intervalSec, CancellationToken ct)
    {
        if (_inFlightProbeTask is null || _inFlightJob is null || _inFlightCheckpoint is null)
            return;

        var job = _inFlightJob.Value;
        var (savedCp, isUrgent) = _inFlightCheckpoint.Read();
        bool timedOut = (now - job.StartedAt).TotalSeconds >= job.LimitSeconds;
        bool done = _inFlightProbeTask.IsCompleted || timedOut || isUrgent;

        if (!done)
            return;

        EngineVerdictInput result;
        if (_inFlightProbeTask.IsCompleted)
        {
            try { result = await _inFlightProbeTask; }
            catch { result = savedCp ?? MakeProbeTimeoutVerdict(now, job.ActionId); }
        }
        else if (isUrgent && savedCp is not null)
        {
            result = savedCp;
        }
        else
        {
            result = savedCp ?? MakeProbeTimeoutVerdict(now, job.ActionId);
        }

        CancelInFlightProbe();

        if (!string.Equals(result.ActionId, _state.ActionId, StringComparison.Ordinal))
        {
            _store.WriteControllerLog(now, "INFO", "保护状态已变化，忽略早先启动的检测结果");
            return;
        }

        bool wasBlocked = _state.Blocked;
        string prevVerdict = _state.Verdict;
        bool duplicate = !string.IsNullOrEmpty(result.RoundId) && string.Equals(result.RoundId, _state.LastRoundId, StringComparison.Ordinal);

        var decision = _engine.EvaluateRound(_state, result, now);

        if (prevVerdict != _state.Verdict || _state.Blocked || _state.Verdict != "pass" || _state.Warnings.Count > 0)
        {
            int okCount = _state.Probes.Count(p => p.Ok);
            var codes = _state.Warnings.Concat(_state.LastProblems)
                .Select(s => s.Split(':', 2)[0].Trim())
                .Where(s => s.Length > 0)
                .Distinct(StringComparer.Ordinal);
            var claude = _state.Probes.FirstOrDefault(p => p.Name == "claude");
            var detail = (claude is not null && !claude.Ok)
                ? $" claudeMiss={_state.FailStreak} tries={claude.Attempts} elapsedMs={claude.ElapsedMs}" +
                  (claude.CurlExit.HasValue ? $" curlExit={claude.CurlExit.Value}" : string.Empty)
                : string.Empty;

            _store.WriteControllerLog(now, "INFO",
                $"CHECK {_state.Verdict} paths={_state.Route} probes={okCount}/{_state.Probes.Count} okStreak={_state.OkStreak} {string.Join(",", codes)}{detail}");
        }

        if (decision == GuardDecision.Block)
            await _enforcement.SetBlockStateAsync(_state, desiredBlock: true, "auto", now, _latestFirewall, ct);
        else if (decision == GuardDecision.Clear)
            await _enforcement.SetBlockStateAsync(_state, desiredBlock: false, "auto", now, _latestFirewall, ct);
        else
            _store.SaveState(_state, _latestFirewall);

        if (!duplicate)
            _store.AppendRound(_state, decision, now);

        // Scheduling intervals separated from minimum block duration (matching guard.ps1 & QA.md)
        if (!_state.Blocked && _state.FailStreak == 1 && _config.Policy.RetryAfterSec > 0)
        {
            _nextProbeAt = now.AddSeconds(_engine.GetProbeRetryDelaySeconds());
        }
        else if (_state.Blocked && !_state.Manual && _config.Policy.AutoRecoverEnabled)
        {
            var policy = _engine.GetRecoveryPolicy(_state);
            if (!wasBlocked || (_state.LastVerdictOk && _state.OkStreak > 0))
            {
                double delay = 4.0;
                if (_state.OkStreak >= policy.Goal)
                {
                    double blockAge = GuardRuleEngine.GetAgeSeconds(_state.Since, now);
                    delay = Math.Min(intervalSec, Math.Max(2.0, policy.MinBlockSeconds - blockAge));
                }
                _nextProbeAt = now.AddSeconds(delay);
            }
            else if (_engine.IsAvailabilityBlock(_state))
            {
                _nextProbeAt = now.AddSeconds(Math.Min(intervalSec, 20));
            }
        }
        else if (!_state.Blocked && (wasBlocked || _state.Probes.Any(p => p.Recovery)))
        {
            _nextProbeAt = now.AddSeconds(3);
            _forceRefresh = true;
        }
    }

    private async Task<FirewallAuditOutcome> RunBoundedAuditForStunAsync(CancellationToken ct)
    {
        using var bounded = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bounded.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            Task<FirewallAuditOutcome>? shared;
            lock (_auditGate) shared = _startupAudit;
            // Share an in-flight read or this same round's fresh audit; never accept stale evidence.
            var task = shared != null && !shared.IsFaulted && !shared.IsCanceled &&
                (!shared.IsCompleted || (shared.IsCompletedSuccessfully &&
                  (_clock.Now - shared.Result.Timestamp).TotalSeconds is >= 0 and < 15 && shared.Result.Status == "ok"))
                ? shared : RunAuditOnlyInternalAsync(bounded.Token);
            var completed = await Task.WhenAny(task, _clock.DelayAsync(TimeSpan.FromSeconds(10), bounded.Token));
            if (completed == task)
                return await task;
            return new FirewallAuditOutcome("unknown", string.Empty, "防火墙核验超时", false, false, false, false, _clock.Now);
        }
        catch
        {
            return new FirewallAuditOutcome("unknown", string.Empty, "防火墙核验超时或失败", false, false, false, false, _clock.Now);
        }
    }

    private async Task<FirewallAuditOutcome> RunAuditOnlyInternalAsync(CancellationToken ct)
    {
        var now = _clock.Now;
        var packages = _firewall.ListClaudePackagesAsync(_config.TargetUserSid, ct);
        var profiles = _firewall.CheckFirewallProfilesAsync(ct);
        var rules = _firewall.GetActiveRulesAsync(ct);
        await Task.WhenAll(packages, profiles, rules);
        ct.ThrowIfCancellationRequested();
        var pkgs = await packages;
        var (readable, allEnabled) = await profiles;
        var active = await rules;
        return FirewallSyncEngine.AuditActiveRules(pkgs, _config.TargetUserSid, allEnabled, readable, active, now);
    }

    /// <summary>
    /// Explicit synchronous audit/sync entry point retained for direct unit tests and sandbox scenarios.
    /// </summary>
    public async Task<FirewallSyncOutcome?> RunFirewallAuditAndOptionalSyncAsync(DateTimeOffset now, CancellationToken ct)
    {
        long gen = Interlocked.Increment(ref _firewallGeneration);
        var res = await ExecuteFirewallBackgroundJobAsync(gen, now, ct);
        if (res.Sync is not null)
            _store.WriteControllerLog(now, res.Sync.Success ? "INFO" : "WARN", $"FIREWALL_SYNC: {res.Sync.Summary}");

        _latestFirewall = res.Audit;
        _state.Firewall = new EngineFirewallInput
        {
            Status = res.Audit.Status,
            Timestamp = res.Audit.Timestamp,
            Ipv4 = res.Audit.Ipv4,
            Ipv6 = res.Audit.Ipv6,
            Udp = res.Audit.Udp
        };
        _store.SaveFirewallAudit(res.Audit);
        _store.SaveState(_state, _latestFirewall);
        return res.Sync;
    }

    private void CancelInFlightProbe()
    {
        try { _inFlightProbeCts?.Cancel(); } catch { }
        try { _inFlightProbeCts?.Dispose(); } catch { }
        _inFlightProbeCts = null;
        _inFlightProbeTask = null;
        _inFlightCheckpoint = null;
        _inFlightJob = null;
    }

    private void CancelInFlightFirewallJob()
    {
        Interlocked.Increment(ref _firewallGeneration);
        try { _inFlightFirewallCts?.Cancel(); } catch { }
        ClearFirewallJobFields();
    }

    private void ClearFirewallJobFields()
    {
        try { _inFlightFirewallCts?.Dispose(); } catch { }
        _inFlightFirewallCts = null;
        _inFlightFirewallTask = null;
    }

    private static EngineVerdictInput MakeProbeTimeoutVerdict(DateTimeOffset now, string actionId) => new()
    {
        RoundId = Guid.NewGuid().ToString("N"),
        ActionId = actionId,
        Timestamp = now,
        Ok = false,
        CriticalOk = false,
        Verdict = "unknown",
        Route = "unknown",
        Warnings = new[] { "PROBE_TIMEOUT: 整轮超时或探测未返回有效证据" }
    };
}
