using System.Runtime.InteropServices;
using System.Windows;

namespace IPGuard.App.Services;

/// <summary>
/// User-triggered clipboard helper with retry for transient Windows clipboard lock contention.
/// Must ONLY be invoked in response to an explicit user click.
/// </summary>
public static class SafeClipboardHelper
{
    public static (bool Success, string? ErrorMessage) TrySetTextWithRetry(string text, int maxAttempts = 6)
    {
        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            try
            {
                Clipboard.SetDataObject(text, true);
                return (true, null);
            }
            catch (COMException ex) when (attempt < maxAttempts)
            {
                Thread.Sleep(55 * attempt);
                _ = ex;
            }
            catch (Exception ex)
            {
                if (attempt == maxAttempts)
                    return (false, $"剪贴板暂被占用或拒绝访问（{ex.GetType().Name}）");
                Thread.Sleep(55 * attempt);
            }
        }
        return (false, "剪贴板被其他程序占用，请重试或手动复制。");
    }
}
