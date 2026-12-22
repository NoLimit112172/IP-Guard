using System.IO;
using System.Text;
using System.Windows;
using IPGuard.App.Services;
using Microsoft.Win32;

namespace IPGuard.App.Views;

public partial class DiagnosticsDialogWindow : Window
{
    private readonly string _reportText;

    public DiagnosticsDialogWindow(string reportText, string initialStatus)
    {
        InitializeComponent();
        _reportText = reportText;
        ReportBox.Text = reportText;
        StatusText.Text = initialStatus;
        Loaded += (_, _) =>
        {
            ReportBox.Focus();
            ReportBox.SelectAll();
        };
    }

    private void OnRetryCopyClick(object sender, RoutedEventArgs e)
    {
        var (ok, err) = SafeClipboardHelper.TrySetTextWithRetry(_reportText);
        StatusText.Text = ok
            ? "已成功复制到剪贴板。"
            : $"仍无法写入剪贴板：{err}（可直接在下方框中按 Ctrl+C 手动复制，或保存为 TXT）";
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog
        {
            Title = "保存脱敏诊断报告",
            Filter = "文本文件 (*.txt)|*.txt",
            FileName = $"IP-Guard-3.0-诊断-{DateTime.Now:yyyyMMdd-HHmmss}.txt",
            AddExtension = true
        };
        if (dlg.ShowDialog(this) == true)
        {
            try
            {
                File.WriteAllText(dlg.FileName, _reportText, new UTF8Encoding(false));
                StatusText.Text = $"已保存脱敏诊断报告至：{Path.GetFileName(dlg.FileName)}";
            }
            catch (Exception ex)
            {
                StatusText.Text = $"保存失败（{ex.GetType().Name}），请换一个可写位置重试。";
            }
        }
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}
