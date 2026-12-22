using System.IO;
using System.Text.Json;
using IPGuard.Core.IO;
using IPGuard.Core.Models;

namespace IPGuard.App.Views;

internal sealed record ServicePolicyDisplay(string Retry, IReadOnlyList<(string Label,string Value)> Rows)
{
    public static ServicePolicyDisplay? Read(GuardSnapshot snapshot)
    {
        if (!snapshot.ServiceOnline || snapshot.Heartbeat.StartedAt is not { } start) return null;
        const string root = @"C:\Program Files\IP-Guard-3.0";
        const string file = "config.json";
        try
        {
            if (SafeFileReader.HasReparsePointInPath(root)) return null;
            var text = SafeFileReader.ReadTextShared(root, file, 256 * 1024);
            // The service reads its policy once on start. A later edit is not proof of a live change.
            if (!text.IsOk || File.GetLastWriteTimeUtc(Path.Combine(root,file)) > start.UtcDateTime) return null;
            using var doc = JsonDocument.Parse(text.Content);
            var p = doc.RootElement.GetProperty("policy");
            int Number(string name) => p.GetProperty(name).GetInt32();
            bool Enabled(string name) => p.GetProperty(name).GetBoolean();
            string Interval(string enabled, string seconds) => Enabled(enabled) ? $"{Number(seconds)} 秒" : "关闭";
            int interval = Number("checkIntervalSec"), delay = Number("retryAfterSec");
            int threshold = Math.Max(1, Number("consecutiveFailures"));
            var retry = delay > 0 ? $"首次缺测后 {Math.Clamp(delay,3,30)} 秒复检" : $"首次缺测等到下个常规周期复检（每 {interval} 秒）";
            string rule = !Enabled("failClosedEnabled") ? "未启用缺测熔断" :
                threshold == 1 ? "首次缺测触发熔断" : $"{retry}，连续 {threshold} 轮失败触发熔断";
            string Recover(string seconds, string rounds) => Enabled("autoRecoverEnabled")
                ? $"熔断满 {Number(seconds)} 秒且连续 {Number(rounds)} 轮完整通过" : "仅手动解除";
            return new(rule, new (string,string)[] {
                ("常规巡检 / 单轮超时", $"每 {interval} 秒 · 上限 {Number("roundTimeoutSec")} 秒（Claude 单次 {Number("claudeTimeoutSec")} 秒）"),
                ("确认出口泄露", "当轮立即熔断"),
                ("泄露恢复条件", Recover("leakMinBlockSec","leakOkChecks")),
                ("断线或缺测", rule),
                ("缺测恢复条件", Recover("unavailableMinBlockSec","unavailableOkChecks")),
                ("关键验证过期", Enabled("killOnStale") && Enabled("failClosedEnabled") ? $"超过 {Number("staleSec")} 秒触发过期保护" : "关闭"),
                ("DNS / STUN / 防火墙周期", $"{Interval("dnsEnabled","dnsIntervalSec")} / {Interval("webRtcEnabled","webRtcIntervalSec")} / {Number("firewallCheckSec")} 秒")
            });
        }
        catch(Exception e) when (e is IOException or UnauthorizedAccessException or KeyNotFoundException or InvalidOperationException or JsonException or FormatException)
        {
            return null;
        }
    }
}