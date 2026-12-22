using IPGuard.Engine;

namespace IPGuard.Service;

// Tests only. No SCM or OS adapters are used.
public sealed class GuardServiceHost
{
    private readonly GuardRuleEngine _engine;
    private readonly IGuardExecutor _executor;
    private readonly EngineState _state = new();

    public GuardServiceHost(GuardRuleEngine engine, IGuardExecutor executor)
    {
        if (!executor.IsSimulationOnly)
            throw new InvalidOperationException("Test host strictly permits simulation-only executors.");

        _engine = engine;
        _executor = executor;
    }

    public EngineState CurrentState => _state;
    public IGuardExecutor Executor => _executor;

    public GuardDecision ProcessSimulatedRound(EngineVerdictInput verdict, DateTimeOffset now)
    {
        var decision = _engine.EvaluateRound(_state, verdict, now);
        if (decision == GuardDecision.Block)
        {
            _state.Blocked = true;
            _state.Since ??= now;
            _state.Enforcement = "blocked";
            _executor.ApplyBlock("auto", _state.Reasons, now);
        }
        else if (decision == GuardDecision.Clear)
        {
            _state.Blocked = false;
            _state.Since = null;
            _state.Reasons.Clear();
            _state.OkStreak = 0;
            _state.Enforcement = "clear";
            _executor.ApplyUnblock("auto", now);
        }
        return decision;
    }

    public GuardDecision TickSimulatedWatchdog(DateTimeOffset startedAt, DateTimeOffset now, InFlightProbeJob? activeJob = null)
    {
        var decision = _engine.EvaluateWatchdogStale(_state, startedAt, now, activeJob);
        if (decision == GuardDecision.Block)
        {
            _state.Blocked = true;
            _state.Since ??= now;
            _state.Enforcement = "blocked";
            _executor.ApplyBlock("stale", _state.Reasons, now);
        }
        return decision;
    }

}
