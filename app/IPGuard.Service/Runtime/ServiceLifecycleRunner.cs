namespace IPGuard.Service.Runtime;

public interface IScmStatusReporter
{
    void ReportStartPending(uint checkPoint, uint waitHintMs);
    void ReportRunning();
    void ReportStopPending(uint checkPoint, uint waitHintMs);
    void ReportStopped(uint win32ExitCode);
}

public sealed record ServiceRuntimeSession(
    Func<CancellationToken, Task> RunLoopAsync,
    IReadOnlyList<IDisposable> OwnedResources) : IDisposable
{
    public void Dispose()
    {
        // Dispose in reverse order (control pipe first, then mutex/locks)
        for (int i = OwnedResources.Count - 1; i >= 0; i--)
        {
            try { OwnedResources[i].Dispose(); } catch { }
        }
    }
}

/// <summary>
/// Shared, offline-testable Windows Service lifecycle state machine.
/// Guarantees SERVICE_RUNNING is NEVER reported before ACL, config, 2.x exclusion, mutex,
/// and coordinator initialization ALL succeed.
/// On startup denial/failure, transitions directly from START_PENDING -> STOPPED with non-zero exit code.
/// On stop/cancellation/runtime-conflict exit, transitions RUNNING -> STOP_PENDING -> disposes resources -> STOPPED.
/// </summary>
public sealed class ServiceLifecycleRunner
{
    public const uint ExitCodeAccessDenied = 5;
    public const uint ExitCodeInvalidData = 13;
    public const uint ExitCodeAlreadyExists = 183;
    public const uint ExitCodeGenericFailure = 1;

    private readonly IScmStatusReporter _reporter;

    public ServiceLifecycleRunner(IScmStatusReporter reporter)
    {
        _reporter = reporter;
    }

    public async Task<uint> ExecuteAsync(
        Func<Action<uint, uint>, CancellationToken, Task<ServiceRuntimeSession>> startupAndInitializeAsync,
        CancellationToken stopToken)
    {
        uint checkPoint = 1;
        _reporter.ReportStartPending(checkPoint, 10_000);

        void BumpStartPending(uint nextCheckPoint, uint waitHintMs)
        {
            checkPoint = Math.Max(checkPoint + 1, nextCheckPoint);
            _reporter.ReportStartPending(checkPoint, waitHintMs);
        }

        ServiceRuntimeSession? session = null;
        uint exitCode = 0;

        try
        {
            stopToken.ThrowIfCancellationRequested();
            session = await startupAndInitializeAsync(BumpStartPending, stopToken);
            stopToken.ThrowIfCancellationRequested();

            // ONLY report RUNNING after ALL startup gates, exclusive lock, and coordinator initialization succeeded!
            _reporter.ReportRunning();

            await session.RunLoopAsync(stopToken);
            exitCode = 0;
        }
        catch (OperationCanceledException) when (stopToken.IsCancellationRequested)
        {
            exitCode = 0;
        }
        catch (UnauthorizedAccessException)
        {
            exitCode = ExitCodeAccessDenied;
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("Duplicate", StringComparison.OrdinalIgnoreCase))
        {
            exitCode = ExitCodeAlreadyExists;
        }
        catch (InvalidDataException)
        {
            exitCode = ExitCodeInvalidData;
        }
        catch
        {
            exitCode = ExitCodeGenericFailure;
        }
        finally
        {
            if (session is not null)
            {
                _reporter.ReportStopPending(1, 5_000);
                session.Dispose();
            }
            _reporter.ReportStopped(exitCode);
        }

        return exitCode;
    }
}
