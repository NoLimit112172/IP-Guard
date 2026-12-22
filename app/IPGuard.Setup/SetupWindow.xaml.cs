using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Windows;

namespace IPGuard.Setup;

public partial class SetupWindow : Window
{
    private bool busy;
    public SetupWindow()
    {
        InitializeComponent();
        Closing += (_,e) => e.Cancel = busy;
    }

    private async void InstallClick(object sender, RoutedEventArgs args) =>
        await ApplyAsync(Stun.IsChecked == true ? "stun" : "standard");

    private async void RemoveClick(object sender, RoutedEventArgs args)
    {
        if (MessageBox.Show(this,"请先解除熔断，并从托盘退出面板。卸载将停止守护并删除本次安装的受管规则，历史记录保留在本机。继续吗？",
            "卸载 IP-Guard 3.0",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)==MessageBoxResult.Yes)
            await ApplyAsync("remove");
    }

    private async Task ApplyAsync(string mode)
    {
        if (busy) return;
        busy=true;
        Install.IsEnabled=Remove.IsEnabled=Stun.IsEnabled=false;
        Progress.Visibility=Visibility.Visible;
        var removing=mode=="remove";
        Status.Text=removing ? "正在核对服务、保护状态和规则归属…" : "正在验证文件、系统代理和出口，首次核验防火墙可能需要几分钟。请勿关闭计算机。";
        try
        {
            using var id=WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Status.Text="请用当前账户正常双击安装包，点击按钮后再确认 Windows 提权。";
                return;
            }
            var info=new ProcessStartInfo(Environment.ProcessPath!) {
                UseShellExecute=true, Verb="runas", WorkingDirectory=Environment.SystemDirectory,
                Arguments=$"--apply {mode} {id.User!.Value}"
            };
            using var proc=Process.Start(info) ?? throw new InvalidOperationException();
            await proc.WaitForExitAsync();
            int rc=proc.ExitCode;
            Status.Text=rc switch {
                0 => removing ? "已卸载。历史数据保存在原 ProgramData 目录旁的备份目录。" :
                                "安装完成。请在面板检查心跳、出口和防火墙状态。",
                11 => "请使用同一个 Windows 管理员账户授权。暂不支持切换账户提权。",
                12 => "无法验证安装包或 Windows 权限。请重新核对文件和系统要求。",
                13 => "仅支持默认系统目录下的 Windows 11 x64 和当前本机账户。",
                14 => "检测到已有服务或目录。请先用原安装包卸载，勿覆盖正在运行的版本。",
                15 => "请在 Windows 启用本机 HTTP 代理，地址使用 127.0.0.1 并设置有效端口，关闭 PAC。",
                16 => "请安装 64 位 Node.js 至默认目录，或取消 STUN 选项。",
                17 => "出口预检失败。请检查系统代理、Claude、OpenAI、DNS 及网络连接。",
                18 => "请检查 Claude Desktop MSIX 安装、Windows 防火墙及用户权限。",
                19 => "请先解除旧版熔断、停用旧守护并检查 hosts 管理段。",
                20 => "未完成安装。请检查系统服务权限、旧版冲突和安装目录。",
                21 => "暂未确认全部保护。请立即查看面板，注意未验证的防火墙或熔断状态。",
                22 => "仅支持卸载由相同版本安装包安装、属于本账户且文件校验通过的服务。",
                23 => "请先解除熔断、确认保护状态正常，再从托盘退出面板。",
                24 => "未能完整清理服务或规则。请检查服务状态后重新运行此安装包。",
                _ => "操作未完成，请核对服务状态和系统要求。"
            };
            if (rc==0 || rc==21)
            {
                try { UpdateShortcuts(removing); }
                catch { Status.Text+=" 快捷方式未能完整更新。"; }
                if (!removing)
                {
                    try { Process.Start(new ProcessStartInfo(Deployment.Ui,"--live") {UseShellExecute=true,WorkingDirectory=Deployment.Root}); }
                    catch { Status.Text+=" 请从安装目录手动打开面板。"; }
                }
            }
        }
        catch (Win32Exception e) when (e.NativeErrorCode==1223) { Status.Text="已取消管理员确认。"; }
        catch { Status.Text="无法启动或确认安装进程，请检查本机服务状态。"; }
        finally
        {
            busy=false;
            Install.IsEnabled=Remove.IsEnabled=Stun.IsEnabled=true;
            Progress.Visibility=Visibility.Hidden;
        }
    }

    // The non-elevated parent touches only this user's shell folders.
    private static void UpdateShortcuts(bool remove)
    {
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true)!)!;
        foreach (var folder in new[]{Environment.SpecialFolder.Startup,Environment.SpecialFolder.DesktopDirectory})
        {
            var directory=Environment.GetFolderPath(folder);
            if (string.IsNullOrEmpty(directory)) continue;
            var path=Path.Combine(directory,"IP-Guard 3.0.lnk");
            dynamic link=shell.CreateShortcut(path);
            if (File.Exists(path) && !string.Equals((string)link.TargetPath,Deployment.Ui,StringComparison.OrdinalIgnoreCase)) continue;
            if (remove)
            {
                if(File.Exists(path)) File.Delete(path);
                continue;
            }
            link.TargetPath=Deployment.Ui;
            link.WorkingDirectory=Deployment.Root;
            link.Arguments=folder==Environment.SpecialFolder.Startup ? "--live --tray" : "--live";
            link.IconLocation=Deployment.Ui+",0";
            link.Save();
        }
    }
}
