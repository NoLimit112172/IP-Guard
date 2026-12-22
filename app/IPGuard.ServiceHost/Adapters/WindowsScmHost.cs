using System.Runtime.InteropServices;
using IPGuard.Service.Runtime;

namespace IPGuard.ServiceHost.Adapters;

/// <summary>
/// Zero-dependency native Win32 SCM host (advapi32.dll) delegating exact START_PENDING -> RUNNING -> STOP_PENDING -> STOPPED
/// state transitions to shared offline-testable ServiceLifecycleRunner.
/// Guarantees SERVICE_RUNNING is NEVER reported before startup gates, 2.x exclusion, and coordinator initialization succeed!
/// </summary>
public sealed class WindowsScmHost : IScmStatusReporter
{
    public const string DefaultServiceName = "IPGuard3Service";

    private const uint SERVICE_WIN32_OWN_PROCESS = 0x00000010;
    private const uint SERVICE_STOPPED = 0x00000001;
    private const uint SERVICE_START_PENDING = 0x00000002;
    private const uint SERVICE_STOP_PENDING = 0x00000003;
    private const uint SERVICE_RUNNING = 0x00000004;

    private const uint SERVICE_ACCEPT_STOP = 0x00000001;
    private const uint SERVICE_ACCEPT_SHUTDOWN = 0x00000004;
    private const uint SERVICE_ACCEPT_POWEREVENT = 0x00000040;

    private const uint SERVICE_CONTROL_STOP = 0x00000001;
    private const uint SERVICE_CONTROL_INTERROGATE = 0x00000004;
    private const uint SERVICE_CONTROL_SHUTDOWN = 0x00000005;
    private const uint SERVICE_CONTROL_POWEREVENT = 0x0000000D;
    private const uint NO_ERROR = 0;

    private delegate void ServiceMainCallback(uint argc, IntPtr argv);
    private delegate uint ServiceControlHandlerEx(uint control, uint eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SERVICE_TABLE_ENTRY
    {
        public string? lpServiceName;
        public ServiceMainCallback? lpServiceProc;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcherW([In] SERVICE_TABLE_ENTRY[] lpServiceStartTable);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(string lpServiceName, ServiceControlHandlerEx lpHandlerProc, IntPtr lpContext);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetServiceStatus(IntPtr hServiceStatus, ref SERVICE_STATUS lpServiceStatus);

    private readonly string _serviceName;
    private readonly Func<Action<uint, uint>, CancellationToken, Task<ServiceRuntimeSession>> _startupFactory;
    private readonly Action? _onPowerResume;
    private readonly object _statusLock = new();

    private CancellationTokenSource? _cts;
    private IntPtr _statusHandle;
    private SERVICE_STATUS _status;
    private ServiceControlHandlerEx? _handlerDelegate;

    public WindowsScmHost(
        string serviceName,
        Func<Action<uint, uint>, CancellationToken, Task<ServiceRuntimeSession>> startupFactory,
        Action? onPowerResume = null)
    {
        _serviceName = serviceName;
        _startupFactory = startupFactory;
        _onPowerResume = onPowerResume;
    }

    public bool RunUnderScm()
    {
        ServiceMainCallback mainProc = ServiceMain;
        var table = new[]
        {
            new SERVICE_TABLE_ENTRY { lpServiceName = _serviceName, lpServiceProc = mainProc },
            new SERVICE_TABLE_ENTRY { lpServiceName = null, lpServiceProc = null }
        };
        return StartServiceCtrlDispatcherW(table);
    }

    public void ReportStartPending(uint checkPoint, uint waitHintMs)
    {
        lock (_statusLock)
        {
            if (_statusHandle == IntPtr.Zero) return;
            _status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
            _status.dwCurrentState = SERVICE_START_PENDING;
            _status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
            _status.dwCheckPoint = checkPoint;
            _status.dwWaitHint = waitHintMs;
            _status.dwWin32ExitCode = NO_ERROR;
            SetServiceStatus(_statusHandle, ref _status);
        }
    }

    public void ReportRunning()
    {
        lock (_statusLock)
        {
            if (_statusHandle == IntPtr.Zero) return;
            _status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
            _status.dwCurrentState = SERVICE_RUNNING;
            _status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT;
            _status.dwCheckPoint = 0;
            _status.dwWaitHint = 0;
            _status.dwWin32ExitCode = NO_ERROR;
            SetServiceStatus(_statusHandle, ref _status);
        }
    }

    public void ReportStopPending(uint checkPoint, uint waitHintMs)
    {
        lock (_statusLock)
        {
            if (_statusHandle == IntPtr.Zero) return;
            _status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
            _status.dwCurrentState = SERVICE_STOP_PENDING;
            _status.dwControlsAccepted = 0;
            _status.dwCheckPoint = checkPoint;
            _status.dwWaitHint = waitHintMs;
            SetServiceStatus(_statusHandle, ref _status);
        }
    }

    public void ReportStopped(uint win32ExitCode)
    {
        lock (_statusLock)
        {
            if (_statusHandle == IntPtr.Zero) return;
            _status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
            _status.dwCurrentState = SERVICE_STOPPED;
            _status.dwControlsAccepted = 0;
            _status.dwCheckPoint = 0;
            _status.dwWaitHint = 0;
            _status.dwWin32ExitCode = win32ExitCode;
            SetServiceStatus(_statusHandle, ref _status);
        }
    }

    private void ServiceMain(uint argc, IntPtr argv)
    {
        _handlerDelegate = ControlHandler;
        _statusHandle = RegisterServiceCtrlHandlerExW(_serviceName, _handlerDelegate, IntPtr.Zero);
        if (_statusHandle == IntPtr.Zero)
            return;

        _cts = new CancellationTokenSource();
        try
        {
            var runner = new ServiceLifecycleRunner(this);
            runner.ExecuteAsync(_startupFactory, _cts.Token).GetAwaiter().GetResult();
        }
        finally
        {
            _cts.Dispose();
            _cts = null;
        }
    }

    private uint ControlHandler(uint control, uint eventType, IntPtr eventData, IntPtr context)
    {
        switch (control)
        {
            case SERVICE_CONTROL_STOP:
            case SERVICE_CONTROL_SHUTDOWN:
                ReportStopPending(1, 5000);
                try { _cts?.Cancel(); } catch { }
                return NO_ERROR;

            case SERVICE_CONTROL_POWEREVENT:
                if (eventType is 0x12 or 0x07)
                    _onPowerResume?.Invoke();
                return NO_ERROR;

            case SERVICE_CONTROL_INTERROGATE:
                lock (_statusLock)
                {
                    if (_statusHandle != IntPtr.Zero)
                        SetServiceStatus(_statusHandle, ref _status);
                }
                return NO_ERROR;

            default:
                return NO_ERROR;
        }
    }
}
