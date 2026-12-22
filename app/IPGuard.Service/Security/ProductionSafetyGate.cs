using IPGuard.Service.Configuration;
using IPGuard.Service.Ports;

namespace IPGuard.Service.Security;

public sealed record SafetyGateResult(
    bool Allowed,
    IReadOnlyList<string> Denials);

/// <summary>
/// Multi-layer fail-closed production gate.
/// Production adapters MUST NOT initialize or execute unless ALL gates pass.
/// Unknown legacy conflict status or insecure ACLs ALWAYS fail closed.
/// </summary>
public static class ProductionSafetyGate
{
    public static SafetyGateResult Evaluate(
        bool explicitRunServiceFlag,
        GuardServiceConfig config,
        string installDirectory,
        string configPath,
        IHostSecurityInspector securityInspector,
        ILegacyConflictDetector legacyDetector)
    {
        var denials = new List<string>();

        if (!explicitRunServiceFlag)
            denials.Add("GATE_FLAG: 缺少显式 --run-service 启动标志（默认启动禁止执行实机操作）");

        var (cfgValid, cfgErr) = GuardServiceConfig.Validate(config, requireProductionFlags: true);
        if (!cfgValid)
            denials.Add($"GATE_CONFIG: {cfgErr}");

        HostSecuritySnapshot sec;
        try
        {
            sec = securityInspector.Inspect(config, installDirectory, configPath);
        }
        catch
        {
            denials.Add("GATE_SECURITY_UNKNOWN: 无法核实宿主安全边界，按故障关闭原则拒绝启动");
            return new SafetyGateResult(false, denials);
        }

        if (!sec.IsInvokedByScm)
            denials.Add("GATE_SCM: 生产守护仅允许由 Windows 服务控制管理器 (SCM) 启动");

        if (!sec.IsElevatedAdministrator)
            denials.Add("GATE_PRIVILEGE: 生产守护必须运行在受保护的管理员/服务账户上下文");

        if (!sec.InstallDirUnderProgramFiles || !string.Equals(
                NormalizeDir(sec.ActualInstallDirectory),
                NormalizeDir(config.ProtectedInstallDirectory),
                StringComparison.OrdinalIgnoreCase))
        {
            denials.Add("GATE_INSTALL_DIR: 安装目录不在管理员保护的固定 Program Files 目录内");
        }

        if (sec.InstallDirHasReparsePoint || !sec.InstallDirAdminProtectedAcl || !sec.ExecutableAdminProtectedAcl || !sec.ParentDirsAdminProtectedAcl)
            denials.Add("GATE_INSTALL_ACL: 安装目录、可执行文件或父目录链包含重解析点或未收紧为管理员/SYSTEM 独占写权限");

        if (sec.ConfigFileHasReparsePoint || !sec.ConfigFileAdminProtectedAcl)
            denials.Add("GATE_CONFIG_ACL: 配置文件包含重解析点或可被普通用户修改（禁止用户可写文件控制管理员行为）");

        if (sec.StateDirHasReparsePoint || !sec.StateDirAdminProtectedAcl || !sec.StateContentsAdminProtectedAcl)
            denials.Add("GATE_STATE_DIR: 受保护状态目录或其内容包含重解析点或可被非管理员修改");

        // Strictly exclude active legacy 2.x guard; UNKNOWN MUST FAIL CLOSED!
        LegacyConflictReport legacy;
        try
        {
            legacy = legacyDetector.Detect(config);
        }
        catch
        {
            denials.Add("GATE_LEGACY_UNKNOWN: 旧版 2.x 冲突检测异常，状态未知，拒绝启动");
            return new SafetyGateResult(false, denials);
        }

        if (legacy.Status == LegacyConflictStatus.ConflictDetected)
        {
            denials.Add("GATE_LEGACY_CONFLICT: 检测到活跃旧版 IP-Guard 2.x 任务/进程/锁或冲突规则，禁止并发接管");
            foreach (var f in legacy.Findings)
                denials.Add("  - " + f);
        }
        else if (legacy.Status != LegacyConflictStatus.Clear)
        {
            denials.Add("GATE_LEGACY_UNKNOWN: 无法确认旧版 2.x 是否已完全停用，状态未知，拒绝启动");
        }

        return new SafetyGateResult(denials.Count == 0, denials);
    }

    public static bool IsAuthorizedManualCommand(ManualControlCommand cmd, GuardServiceConfig config)
    {
        if (!cmd.CallerIsAdministrator)
            return false;

        if (!string.IsNullOrWhiteSpace(config.TargetUserSid) &&
            !string.Equals(cmd.CallerSid, config.TargetUserSid, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    private static string NormalizeDir(string p) =>
        Path.GetFullPath(p.Trim()).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
}
