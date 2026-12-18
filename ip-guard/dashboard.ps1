#requires -Version 5.1
<#
  ip-guard / dashboard.ps1 —— WPF 状态面板(卡片式暗色界面, 正文为只读排版而非文本框)
  双击 面板.cmd 打开; -Tray 只显示托盘(后台守护)
#>
param([switch]$Tray)

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$Root = Split-Path -Parent $PSCommandPath
if (-not $Root) { $Root = (Get-Location).Path }
$StateFile = Join-Path $Root 'state\state.json'
$Guard = Join-Path $Root 'guard.ps1'
$LogFile = Join-Path $Root 'state\guard.log'
$CfgFile = Join-Path $Root 'config.json'
$Maintenance = Join-Path $Root 'maintenance.ps1'
$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$HeartbeatFile = Join-Path $Root 'state\heartbeat.json'
$FirewallFile = Join-Path $Root 'state\firewall.json'
$InstallFile = Join-Path $Root 'state\install-result.json'
$PanelDir = Join-Path $env:LOCALAPPDATA 'IP-Guard'
$DbgFile = Join-Path $PanelDir 'panel-debug.log'
try {
  [void][System.IO.Directory]::CreateDirectory($PanelDir)
} catch { }
function Dbg([string]$m) { try { Add-Content -LiteralPath $DbgFile -Value ((Get-Date).ToString('HH:mm:ss.fff') + ' ' + $m) } catch { } }
try { [System.AppDomain]::CurrentDomain.add_UnhandledException({ param($s, $e) Dbg ('UNHANDLED ' + $e.ExceptionObject.ToString()) }) } catch { }

$Cfg = $null
try { $Cfg = Get-Content -LiteralPath $CfgFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
$Interval = 60
if ($Cfg -and $Cfg.checkIntervalSec) { $Interval = [int]$Cfg.checkIntervalSec }

$script:Mtx = New-Object System.Threading.Mutex($false, 'Local\ipguard-dashboard-single')
$script:MtxOk = $false
try { $script:MtxOk = $script:Mtx.WaitOne(0) } catch { $script:MtxOk = $true }
if (-not $script:MtxOk) {
  if ($Tray) { exit }
  try { $ev = [System.Threading.EventWaitHandle]::OpenExisting('Local\ipguard-dashboard-show'); [void]$ev.Set(); $ev.Dispose() } catch { }
  exit
}
$script:ShowEvt = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::AutoReset, 'Local\ipguard-dashboard-show')

# ---------- palette ----------
function Br([int]$r, [int]$g, [int]$b) {
  $c = [System.Windows.Media.Color]::FromRgb([byte]$r, [byte]$g, [byte]$b)
  $br = New-Object System.Windows.Media.SolidColorBrush($c)
  $br.Freeze()
  return $br
}
$B_TEXT = Br 230 234 242
$B_NAME = Br 185 202 222
$B_MUTED = Br 149 169 191
$B_GREEN = Br 98 231 207
$B_RED = Br 248 113 113
$B_ORANGE = Br 251 191 36
$B_CHIP = Br 185 202 222

$dwmCode = @(
  'using System;',
  'using System.Runtime.InteropServices;',
  'public class DwmDark2 {',
  '  [DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(IntPtr h, int a, ref int v, int s);',
  '  [DllImport("user32.dll")] public static extern bool DestroyIcon(IntPtr h);',
  '}'
) -join [string][char]10
Add-Type -TypeDefinition $dwmCode

$script:LastHicon = [IntPtr]::Zero
function New-DotIcon([System.Drawing.Color]$c) {
  try {
    $bmp = New-Object System.Drawing.Bitmap 16, 16
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)
    $b = New-Object System.Drawing.SolidBrush $c
    $shape = [System.Drawing.Point[]]@(
      [Drawing.Point]::new(8,0),[Drawing.Point]::new(15,3),[Drawing.Point]::new(14,10),
      [Drawing.Point]::new(12,13),[Drawing.Point]::new(8,16),[Drawing.Point]::new(4,13),
      [Drawing.Point]::new(2,10),[Drawing.Point]::new(1,3))
    $g.FillPolygon($b,$shape)
    $pen=[Drawing.Pen]::new([Drawing.Color]::FromArgb(11,22,33),1.85)
    $g.DrawLines($pen,[Drawing.Point[]]@([Drawing.Point]::new(5,7),[Drawing.Point]::new(7,9),[Drawing.Point]::new(11,5)))
    $pen.Dispose()
    $b.Dispose(); $g.Dispose()
    $hicon = $bmp.GetHicon()
    $bmp.Dispose()
    $script:LastHicon = $hicon
    return [System.Drawing.Icon]::FromHandle($hicon)
  } catch { return [System.Drawing.SystemIcons]::Application }
}

$script:WaitingSince = $null
$script:LastGuardPid = 0
function Read-PanelJson([string]$path) {
  try {
    $b = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)
    if ($b) { return ($b | ConvertFrom-Json -ErrorAction Stop) }
  } catch { }
  return $null
}
function Get-PanelDate($value) {
  if (-not $value) { return $null }
  try {
    if ($value -is [datetime]) { return $value.ToLocalTime() }
    return [datetimeoffset]::Parse([string]$value, [cultureinfo]::InvariantCulture).LocalDateTime
  } catch { return $null }
}
function Get-Snapshot {
  $hb = Read-PanelJson $HeartbeatFile
  $j = Read-PanelJson $StateFile
  $now = Get-Date
  $s = @{
    hasFile = $null -ne $j; blocked = [bool]$j.blocked; verdict = [string]$j.verdict
    verdictOk = $j.lastVerdictOk -eq $true; lastCheck = Get-PanelDate $j.lastCheck
    age = 999999.0; problems = @($j.lastProblems | Where-Object { $_ })
    warnings = @($j.warnings | Where-Object { $_ }); probes = @($j.probes | Where-Object { $_ })
    dns = $j.dns; webrtc = $j.webrtc; enforcement = [string]$j.enforcement
    enforcementError = [string]$j.enforcementError; firewall = $j.firewall
    running = $false; waiting = $false; startupTimeout = $false; stale = $true
    recoveryGoal = $j.recoveryGoal
    manual = [bool]$j.manual; reasons = @($j.reasons | Where-Object { $_ }); okStreak = [int]$j.okStreak; legacy = $null -ne $j -and -not $j.verdict
  }
  if (-not $s.firewall) { $s.firewall = Read-PanelJson $FirewallFile }
  $install = if ($InstallFile) { Read-PanelJson $InstallFile }
  $s.firewallSync = ($true.Equals($install.ok) -and $true.Equals($install.firewallSync))
  if ($s.lastCheck) {
    $s.age = ($now - $s.lastCheck).TotalSeconds
    $ttl = [int]$Cfg.failClosed.staleSec
    if ($ttl -le 0) { $ttl = [math]::Max(150, $Interval * 2.5) }
    $s.stale = $s.age -gt $ttl -or $s.age -lt -5
  }
  $beat = Get-PanelDate $hb.ts
  if (-not $beat) { $beat = Get-PanelDate $j.heartbeat }
  if ($beat) {
    $age = ($now - $beat).TotalSeconds
    $s.running = $age -ge -5 -and $age -le [math]::Max(15, (5 * [int]$Cfg.killPollSec))
  }
  if ($hb.pid -and $script:LastGuardPid -ne $hb.pid) {
    $script:LastGuardPid = $hb.pid
    $script:WaitingSince = $null
    $script:GuardStart = Get-PanelDate $hb.startedAt
    if (-not $script:GuardStart) {
      try { $script:GuardStart = (Get-Process -Id $hb.pid -ErrorAction Stop).StartTime } catch { }
    }
  }
  $s.waiting = $s.running -and (-not $s.lastCheck -or ($script:GuardStart -and $s.lastCheck -lt $script:GuardStart))
  if ($s.waiting) {
    if (-not $script:WaitingSince) { $script:WaitingSince = $now }
    $s.startupTimeout = ($now - $script:WaitingSince).TotalSeconds -gt [math]::Max(90, $Interval * 1.5)
  } else { $script:WaitingSince = $null }
  return $s
}
function Test-PanelStunBlock($rt) {
  return ($true.Equals($Cfg.webrtc.enabled) -and $true.Equals($rt.enabled) -and
          $rt.status -ceq 'blocked' -and $rt.note -ceq 'clash-reject' -and
          $true.Equals($rt.rejectVerified) -and $true.Equals($rt.firewallVerified) -and
          $rt.ip -is [string] -and $rt.ip.Length -eq 0)
}
function Get-PanelSummary($s) {
  $stunBlocked = Test-PanelStunBlock $s.webrtc
  # One source for header, status colour and tray tooltip.
  $tone = 'warn'
  $title = '数据不足'
  $sub = '等待关键探针复查'
  $target = @($s.probes | Where-Object { $_.name -eq 'claude' -and $_.ok -eq $true -and $_.ip -and -not $_.fallback })
  if ($s.enforcement -eq 'error' -or $s.enforcementError) {
    $tone = 'bad'; $title = '执行失败'; $sub = '封禁状态未能核实，请检查日志'
  } elseif ($s.legacy) {
    $title = '旧版状态 · 待重启更新'
    $sub = $(if ($s.blocked) { '旧版记录为已熔断，等待新版复核' } else { '重启守护后查看新版检测结果' })
    if ($s.blocked) { $tone = 'bad' }
  } elseif (-not $s.running) {
    $tone = 'off'; $title = '守护未运行'; $sub = '未收到有效心跳，历史记录仅供参考'
    if ($s.blocked) { $tone = 'bad'; $sub = '心跳中断，上次记录为已熔断' }
  } elseif ($s.enforcement -eq 'pending') {
    $title = $(if ($s.blocked) { '正在熔断' } else { '正在核验封禁状态' })
    $sub = '等待执行结果'
  } elseif ($s.blocked) {
    $tone = 'bad'
    $title = $(if ($s.enforcement -eq 'blocked') { '已熔断' } else { '熔断待核实' })
    $sub = '等待新的检测结果'
    $goal = $Cfg.autoRecover.okChecks
    if (($s.recoveryGoal -is [int] -or $s.recoveryGoal -is [long]) -and $s.recoveryGoal -gt 0) { $goal = $s.recoveryGoal }
    if ($Cfg.autoRecover.enabled -and $goal) {
      $sub = '恢复检查已通过 ' + $s.okStreak + ' / ' + $goal + ' 轮'
    }
    if ($s.stale) { $sub = '检测结果已过期，等待复查' }
  } elseif ($s.waiting) {
    if ($s.startupTimeout) { $title = '启动超时'; $sub = '守护有心跳，尚未完成首次检测' }
    else { $title = '正在启动'; $sub = '等待本次启动后的首次检测' }
  } elseif ($s.stale) {
    $title = '检测已过期'; $sub = '守护有心跳，检测结果需要刷新'
  } elseif ($s.verdict -eq 'fail' -or $s.problems.Count -gt 0) {
    $tone = 'bad'; $title = '检测异常'; $sub = '尚未确认熔断，详见下方记录'
  } elseif (-not $target.Count) {
    $sub = 'Claude 探针未取得有效出口'
  } elseif ($s.verdict -ne 'pass' -or -not $s.verdictOk) {
    $sub = '当前证据不足，暂停自动解封'
  } elseif ($s.enforcement -ne 'clear') {
    $sub = '尚未核实实际封禁状态'
  } elseif ($s.firewall.status -eq 'missing') {
    $title = '防火墙规则缺失'; $sub = '请核对当前 Claude 版本的规则'
  } elseif ($s.firewall.status -ne 'ok') {
    $title = '防火墙待核实'; $sub = '未取得完整的规则检查结果'
  } elseif ($s.warnings.Count -gt 0 -or @($s.probes | Where-Object { -not $_.ok }).Count -gt 0) {
    $title = '检测有提示'; $sub = '部分项目需复查'
  } elseif (($Cfg.dns.enabled -and ($s.dns.status -ne 'ok' -or -not $s.dns.servers -or $s.dns.bad)) -or
            ($Cfg.webrtc.enabled -and -not $stunBlocked -and ($s.webrtc.status -ne 'protected' -or -not $s.webrtc.ip -or $s.webrtc.note -in @('stun-no-response','no-public-mapping')))) {
    $sub = 'DNS 或 STUN 结果未确认'
  } else {
    $tone = 'ok'; $title = '本轮检测通过'; $sub = $(if ($stunBlocked) { '守护运行中 · STUN 已阻断' } else { '守护运行中' })
  }
  return @{ tone = $tone; title = $title; sub = $sub }
}


# A static, procedural illustration. Paths and highlights are decorative, not routes.
function New-Globe {
  if (-not ('GuardArt' -as [type])) {
    $refs = @([System.Windows.Point].Assembly.Location,[System.Windows.Media.Brush].Assembly.Location,'System.dll')
    Add-Type -ReferencedAssemblies $refs -TypeDefinition @'
using System;
using System.Windows;
using System.Windows.Media;
public static class GuardArt {
    const double X=306, Y=143, R=155, D=Math.PI/180;
    static SolidColorBrush ColorOf(string s) { return new SolidColorBrush((Color)ColorConverter.ConvertFromString(s)); }
    static void Stroke(DrawingContext c,string d,string col,double w) {
        c.DrawGeometry(null,new Pen(ColorOf(col),w),Geometry.Parse(d));
    }
    static void Glow(DrawingContext c,Point o,double r,string col) {
        var a=ColorOf(col).Color;
        var g=new RadialGradientBrush(a,Color.FromArgb(0,a.R,a.G,a.B));
        c.DrawEllipse(g,null,o,r,r);
    }
    static void Node(DrawingContext c, double x,double y,double r) {
        var p=new Point(x,y);
        Glow(c,p,8*r,"#7333ECD4");
        c.DrawEllipse(ColorOf("#4217E3CC"),new Pen(ColorOf("#876CFCE0"),.8),p,2.45*r,2.45*r);
        c.DrawEllipse(ColorOf("#CDFFF4"),null,p,r,r);
    }
    static bool Inside(double[] poly,double x,double y) {
        bool inside=false;
        for (int i=0,j=poly.Length-2;i<poly.Length;j=i,i+=2)
            if ((poly[i+1]>y)!=(poly[j+1]>y) && x < (poly[j]-poly[i])*(y-poly[i+1])/(poly[j+1]-poly[i+1])+poly[i]) inside=!inside;
        return inside;
    }
    static Point Project(double lon,double lat) {
        double a=lon*D,b=lat*D,tilt=18*D;
        double z=Math.Cos(a)*Math.Cos(b),x=Math.Sin(a)*Math.Cos(b),y=z*Math.Sin(tilt)-Math.Sin(b)*Math.Cos(tilt);
        double u=-12*D;
        return new Point(X+R*(x*Math.Cos(u)-y*Math.Sin(u)),Y+R*(x*Math.Sin(u)+y*Math.Cos(u)));
    }
    public static DrawingImage Create() {
        var g=new DrawingGroup();
        using(var c=g.Open()) {
            c.PushClip(new RectangleGeometry(new Rect(0,0,500,156)));
            c.DrawRectangle(Brushes.Transparent,null,new Rect(0,0,500,156));
            Glow(c,new Point(304,104),219,"#3822AFA8");
            var rng=new Random(769);
            for(int i=0;i<185;i++){
                var p=new Point(30+rng.NextDouble()*465,rng.NextDouble()*155);
                double t=i%7==0 ? 1 : .56;
                c.DrawEllipse(ColorOf(i%4==0?"#6355DEC8":"#4247A4D5"),null,p,t,t);
            }
            Stroke(c,"M 15,124 C 159,192 377,-82 480,55 C 496,78 460,120 405,155","#405697BC",.9);
            var sphere=new EllipseGeometry(new Point(X,Y),R,R);
            var ocean=new RadialGradientBrush(ColorOf("#FF102537").Color,ColorOf("#FF155063").Color);
            ocean.GradientOrigin=new Point(.51,.60);ocean.Center=ocean.GradientOrigin;ocean.RadiusX=.57;ocean.RadiusY=.57;
            c.DrawGeometry(ocean,new Pen(ColorOf("#6C7BECFD"),1),sphere);
            c.PushClip(sphere);
            var grid=new StreamGeometry();
            using(var w=grid.Open()) {
                for(int k=-90;k<=90;k+=15) for(int mode=0;mode<2;mode++)
                for(int v=-90;v<=90;v+=3){
                    Point p=mode==0?Project(k,v):Project(v,k);
                    if(v==-90) w.BeginFigure(p,false,false); else w.LineTo(p,true,false);
                }
            }
            c.DrawGeometry(null,new Pen(ColorOf("#3544CBD8"),.7),grid);
            double[][] land={
                new double[]{-8,36,-10,44,5,45,3,50,16,56,20,54,28,60,20,67,36,68,42,64,49,69,67,66,73,72,90,72,104,77,114,72,130,73,141,70,153,72,179,67,178,59,162,62,156,51,160,60,141,59,139,52,143,49,135,42,129,41,127,35,125,39,121,40,119,38,123,36,120,34,122,30,117,24,111,21,108,22,106,19,109,14,107,10,104,10,102,14,99,13,101,6,104,2,101,3,98,9,97,16,94,16,92,21,87,21,80,16,79,8,76,9,73,16,72,20,68,24,58,25,56,27,48,30,43,28,36,32,32,36,38,41,29,42,21,41,16,45,10,43,6,44,0,39},
                new double[]{-13,31,10,37,23,31,32,31,36,21,44,12,51,12,45,3,40,-5,35,-22,26,-34,18,-34,12,-20,9,1,-15,11,-18,20},
                new double[]{34,30,48,30,52,24,57,24,59,20,53,16,44,12,40,18},
                new double[]{139,34,141,42,139,39,135,35,130,34,131,31,134,34},
                new double[]{142,43,145,44,143,46,140,44},
                new double[]{120,22,122,25,121,22},new double[]{121,19,123,14,125,10,123,7,119,15},
                new double[]{108,2,117,7,119,1,114,-4,110,-3},new double[]{96,5,105,-4,103,-5,98,0},
                new double[]{110,-6,121,-8,112,-9},new double[]{131,-1,139,-2,152,-8,144,-10,137,-7},
                new double[]{113,-22,129,-13,136,-15,143,-11,153,-26,146,-38,130,-32,115,-34},
                new double[]{47,46,48,38,53,37,54,46},new double[]{29,45,32,43,40,42,36,46}
            };
            var dots=new StreamGeometry[4];
            for(int k=0;k<4;k++){
                dots[k]=new StreamGeometry();
                using(var w=dots[k].Open()){
                    for(double lat=-42;lat<78;lat+=1.48) {
                        double step=1.55/Math.Cos(lat*D);
                        for(double lon=-87;lon<=87;lon+=step){
                            double z=Math.Cos(lon*D)*Math.Cos(lat*D);
                            if(z<.19)continue;
                            var p=Project(lon,lat);
                            if(p.Y>159||p.Y< -3)continue;
                            int v=(int)(Math.Abs(lat*31+lon*73))%4;
                            if(k!=v)continue;
                            bool fill=false;
                            for(int i=0;i<land.Length;i++) if(Inside(land[i],lon+95,lat))fill=i<land.Length-2;
                            if(!fill)continue;
                            double r=(.84+.62*z)*(1-.04*k);
                            w.BeginFigure(new Point(p.X-r,p.Y),true,true);
                            w.ArcTo(new Point(p.X+r,p.Y),new Size(r,r),0,false,SweepDirection.Clockwise,false,false);
                            w.ArcTo(new Point(p.X-r,p.Y),new Size(r,r),0,false,SweepDirection.Clockwise,false,false);
                        }
                    }
                }
                c.DrawGeometry(ColorOf(new[]{"#AA58D2CB","#9E48BEBF","#B452D4C8","#9B57ACCB"}[k]),null,dots[k]);
            }
            c.Pop();
            Stroke(c,"M 47,149 Q 137,30 233,84 Q 313,-7 390,62 M 233,84 Q 320,42 348,143 Q 356,75 390,62 Q 455,23 504,93","#A260EFD4",1.05);
            Stroke(c,"M 76,53 C 214,232 478,103 492,10 M 110,116 Q 194,106 233,84","#7F7AC4FF",.9);
            Stroke(c,"M 136,157 Q 167,57 233,84 M 390,62 Q 456,56 482,151","#7CB4E8FE",.9);
            Node(c,233,84,3.6); Node(c,390,62,3.1); Node(c,348,143,2.4);Node(c,110,116,1.65);
            c.Pop();
        }
        var img=new DrawingImage(g);img.Freeze();return img;
    }
}
'@
  }
  return [GuardArt]::Create()
}

# ---------- XAML ----------
$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="IP-Guard" Width="946" Height="646" MinWidth="494" MinHeight="430"
        WindowStartupLocation="CenterScreen" Background="#0B1019"
        FontFamily="Segoe UI, Microsoft YaHei UI" FontSize="14" Foreground="#F1F6FC"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Ideal" TextOptions.TextRenderingMode="Grayscale">
  <Window.Resources>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="CornerRadius" Value="15"/>
      <Setter Property="Background" Value="#111A27"/>
      <Setter Property="BorderBrush" Value="#233143"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="19,15,19,10"/>
    </Style>
    <Style x:Key="Section" TargetType="TextBlock">
      <Setter Property="FontSize" Value="16"/>
      <Setter Property="Foreground" Value="#EEF5FC"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Fine" TargetType="TextBlock">
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="Foreground" Value="#9FAFC4"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="LineIcon" TargetType="Path">
      <Setter Property="StrokeThickness" Value="1.65"/>
      <Setter Property="StrokeStartLineCap" Value="Round"/>
      <Setter Property="StrokeEndLineCap" Value="Round"/>
      <Setter Property="StrokeLineJoin" Value="Round"/>
      <Setter Property="Stroke" Value="#95AAC3"/>
      <Setter Property="Stretch" Value="Uniform"/>
      <Setter Property="Width" Value="15"/>
      <Setter Property="Height" Value="15"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style TargetType="ToolTip">
      <Setter Property="Background" Value="#233247"/>
      <Setter Property="Foreground" Value="#F1F6FC"/>
      <Setter Property="BorderBrush" Value="#425771"/>
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="Padding" Value="10,7"/>
      <Setter Property="MaxWidth" Value="440"/>
    </Style>
    <Style x:Key="Ghost" TargetType="Button">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Foreground" Value="#BBCBDD"/>
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="12,9"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Frame" CornerRadius="8" Padding="{TemplateBinding Padding}"
                    BorderBrush="{TemplateBinding BorderBrush}" Background="{TemplateBinding Background}"
                    BorderThickness="{TemplateBinding BorderThickness}">
              <StackPanel Orientation="Horizontal" HorizontalAlignment="Center" VerticalAlignment="Center">
                <Path Style="{StaticResource LineIcon}" Data="{Binding Tag, RelativeSource={RelativeSource TemplatedParent}}"
                      Stroke="{TemplateBinding Foreground}" Margin="0,0,8,0"/>
                <ContentPresenter VerticalAlignment="Center" RecognizesAccessKey="True"/>
              </StackPanel>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="Frame" Property="Background" Value="#202E40"/>
                <Setter Property="Foreground" Value="#F4FAFF"/>
              </Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True">
                <Setter TargetName="Frame" Property="BorderBrush" Value="#74B9FF"/>
                <Setter TargetName="Frame" Property="BorderThickness" Value="1"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Frame" Property="Opacity" Value="0.65"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Frame" Property="Opacity" Value="0.49"/></Trigger>
              <MultiTrigger>
                <MultiTrigger.Conditions>
                  <Condition Property="IsMouseOver" Value="True"/>
                  <Condition Property="FontWeight" Value="SemiBold"/>
                </MultiTrigger.Conditions>
                <Setter TargetName="Frame" Property="Background" Value="#89F1DA"/>
                <Setter Property="Foreground" Value="#032C28"/>
              </MultiTrigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource Ghost}">
      <Setter Property="Background" Value="#62E7CF"/>
      <Setter Property="Padding" Value="18,10"/>
      <Setter Property="Foreground" Value="#062B2D"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
    <Style TargetType="ScrollBar">
      <Setter Property="Width" Value="9"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ScrollBar">
            <Grid Background="Transparent">
              <Track x:Name="PART_Track" IsDirectionReversed="True">
                <Track.DecreaseRepeatButton><RepeatButton Opacity="0" Command="ScrollBar.PageUpCommand"/></Track.DecreaseRepeatButton>
                <Track.Thumb><Thumb><Thumb.Template><ControlTemplate TargetType="Thumb">
                  <Border CornerRadius="3" Background="#33465E" Margin="2,0"/>
                </ControlTemplate></Thumb.Template></Thumb></Track.Thumb>
                <Track.IncreaseRepeatButton><RepeatButton Opacity="0" Command="ScrollBar.PageDownCommand"/></Track.IncreaseRepeatButton>
              </Track>
            </Grid>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>
  <Grid x:Name="Shell">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>
    <Grid Margin="25,18,25,17">
      <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
        <Viewbox Width="30" Height="34" Margin="0,0,11,0">
          <Canvas Width="32" Height="36">
            <Path Data="M16,1 L30,6 V16 Q29,28 16,35 Q3,28 2,16 V6 Z" Stroke="#63E7D3" StrokeThickness="2.8" StrokeLineJoin="Round" Fill="#10343B"/>
            <Path Data="M9,16 L14,21 L23,11" Stroke="#83F7DF" StrokeThickness="3.2" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/>
          </Canvas>
        </Viewbox>
        <TextBlock FontSize="22" Text="IP-Guard" FontWeight="Bold" VerticalAlignment="Center"/>
        <TextBlock x:Name="Version" Text="v2.2.0" Style="{StaticResource Fine}" Foreground="#8295AF" Margin="9,5,0,0"/>
      </StackPanel>
      <StackPanel HorizontalAlignment="Right" Orientation="Horizontal">
        <Button x:Name="BtnPrivate" Style="{StaticResource Ghost}" Content="显示 IP" Margin="0,0,10,0"
                ToolTip="在面板上显示或隐藏 IP 地址。打开日志时仍会显示原始记录。"/>
        <Button x:Name="BtnCheck" Style="{StaticResource Primary}" Content="立即检测"
                Tag="M20,11 A8,8 0 1 0 18,17 M20,5 V11 H14"
                ToolTip="运行一次独立检测，结果不会改变后台熔断或解封计数。"/>
      </StackPanel>
    </Grid>
    <ScrollViewer x:Name="Viewport" Grid.Row="1" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
      <StackPanel Margin="24,0,24,0">
        <Border x:Name="Hero" CornerRadius="17" BorderThickness="1" BorderBrush="#24414D" MinHeight="158">
          <Border.Background>
            <LinearGradientBrush StartPoint="0,0.35" EndPoint="1,0.65">
              <GradientStop Color="#102830" Offset="0"/>
              <GradientStop Color="#102330" Offset="0.43"/>
              <GradientStop Color="#101F34" Offset="1"/>
            </LinearGradientBrush>
          </Border.Background>
          <Grid ClipToBounds="True">
            <Grid x:Name="Art" IsHitTestVisible="False" ClipToBounds="True" Margin="1,1,1,1">
              <Image x:Name="Globe" HorizontalAlignment="Right" VerticalAlignment="Center" Width="500" Height="156" Stretch="Uniform"/>
            </Grid>
            <StackPanel Margin="25,22,18,22" VerticalAlignment="Center">
              <StackPanel Orientation="Horizontal">
                <Border x:Name="DotHalo" CornerRadius="10" Width="16" Height="16" Background="#204B48" VerticalAlignment="Center" Margin="0,0,8,0">
                  <Ellipse x:Name="StatusDot" Width="8" Height="8" Fill="#60E9D0"/>
                </Border>
                <TextBlock x:Name="LiveLabel" Foreground="#62E7CF" FontSize="13.5" FontWeight="SemiBold" Text="正在连接守护进程"/>
              </StackPanel>
              <TextBlock x:Name="StatusText" FontWeight="Bold" FontSize="30" Text="读取中" TextWrapping="Wrap" Margin="0,8,0,6"/>
              <TextBlock x:Name="StatusSub" Foreground="#B4C6D3" FontSize="14" TextWrapping="Wrap"/>
            </StackPanel>
          </Grid>
        </Border>
        <Border x:Name="Notice" Style="{StaticResource Card}" Margin="0,12,0,0" Padding="16,11" Background="#231E1C" BorderBrush="#53402E" Visibility="Collapsed">
          <StackPanel x:Name="ProblemRows"/>
        </Border>
        <Border x:Name="ManualCard" Style="{StaticResource Card}" Visibility="Collapsed" Margin="0,13,0,0" Padding="18,12,18,14">
          <StackPanel>
            <DockPanel Margin="0,0,0,9">
              <Button x:Name="BtnDismiss" Style="{StaticResource Ghost}" Content="收起结果" DockPanel.Dock="Right" Tag="M4 12 L12 4 L20 12" Padding="6,5"/>
              <TextBlock Style="{StaticResource Section}" Text="手动检测"/>
            </DockPanel>
            <TextBlock Text="仅显示本次结果，后台守护独立判定。" Style="{StaticResource Fine}" Margin="0,0,0,8"/>
            <StackPanel x:Name="ManualRows"/>
          </StackPanel>
        </Border>
        <Grid Margin="0,16,0,4" x:Name="Cards">
          <Grid.ColumnDefinitions><ColumnDefinition Width="1.12*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <Border x:Name="Probes" Style="{StaticResource Card}" Margin="0,0,8,0">
            <StackPanel>
              <Grid Height="31" Margin="0,0,0,7">
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="出口探针" Style="{StaticResource Section}"/>
                  <TextBlock x:Name="LocChip" Margin="10,1,0,0" FontSize="13.5" Foreground="#8DA4BB" FontWeight="SemiBold" VerticalAlignment="Center"/>
                </StackPanel>
                <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" ToolTip="仅说明 HTTP 探针如何发起请求。使用系统代理时，其他流量仍可能经 TUN 接管。">
                  <TextBlock x:Name="Route" Style="{StaticResource Fine}"/>
                  <Path Style="{StaticResource LineIcon}" Width="13" Height="13" Margin="6,1,0,0" Data="M12 2 A10 10 0 1 0 12 22 A10 10 0 1 0 12 2 M12 11 V17 M12 7 V7.5"/>
                </StackPanel>
              </Grid>
              <StackPanel x:Name="ProbeRows"/>
            </StackPanel>
          </Border>
          <Border x:Name="Checks" Grid.Column="1" Style="{StaticResource Card}" Margin="8,0,0,0">
            <StackPanel>
              <Grid Height="31" Margin="0,0,0,7">
                <TextBlock Text="网络与防火墙" Style="{StaticResource Section}"/>
                <TextBlock Text="最近一次采样" Style="{StaticResource Fine}" HorizontalAlignment="Right"/>
              </Grid>
              <StackPanel x:Name="LeakRows"/>
            </StackPanel>
          </Border>
        </Grid>
      </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="2" BorderBrush="#1C2939" BorderThickness="0,1,0,0" Margin="24,13,24,0" Padding="0,11,0,12">
      <Grid>
        <StackPanel x:Name="LastSample" Orientation="Horizontal" VerticalAlignment="Center">
          <Path Style="{StaticResource LineIcon}" Data="M12 2 A10 10 0 1 0 12 22 A10 10 0 1 0 12 2 M12 6 V12 L16 14"/>
          <TextBlock x:Name="AgeChip" Margin="8,0,0,0" Style="{StaticResource Fine}"/>
          <TextBlock x:Name="IntervalLabel" Margin="12,0,0,0" Style="{StaticResource Fine}"/>
        </StackPanel>
        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
          <Button x:Name="BtnUnblock" Style="{StaticResource Ghost}" Tag="M6 10 V7 A6 6 0 0 1 18 7 M4 10 H20 V22 H4 Z M12 15 V17" Content="解除封禁" Visibility="Collapsed" Foreground="#FFC581"/>
          <Button x:Name="BtnLog" Style="{StaticResource Ghost}" Tag="M4 2 H15 L20 7 V22 H4 Z M14 2 V8 H20 M8 12 H16 M8 16 H14" Content="打开日志" ToolTip="查看本机日志，可能包含未隐藏的 IP 地址。"/>
          <Button x:Name="BtnRestart" Style="{StaticResource Ghost}" Tag="M4 8 A9 9 0 1 1 4 16 M4 2 V8 H10" Content="重启守护" ToolTip="重启后台计划任务，需要管理员权限。"/>
          <Button x:Name="BtnClose" Style="{StaticResource Ghost}" Tag="M3 8 L12 17 L21 8" Content="收起" ToolTip="收起到系统托盘，后台继续运行。" Padding="12,9,4,9"/>
        </StackPanel>
      </Grid>
    </Border>
  </Grid>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader ([xml]$xaml)
$win = [System.Windows.Markup.XamlReader]::Load($reader)
foreach ($id in [regex]::Matches($xaml,'x:Name="(\w+)"')) {
  $n = $id.Groups[1].Value
  $element = $win.FindName($n)
  if($element){Set-Variable -Name ("E_" + $n) -Value $element -Scope Script}
}
$workArea=[System.Windows.SystemParameters]::WorkArea
$win.Width=[Math]::Min($win.Width, [Math]::Max($win.MinWidth,$workArea.Width-24))
$win.Height=[Math]::Min($win.Height, [Math]::Max($win.MinHeight,$workArea.Height-24))
try { $E_Globe.Source = New-Globe } catch { Dbg ('ART '+$_.Exception.Message) }
$script:MaskIP=$true
$script:NarrowMode=''
function Fit-Panel {
  $w=$E_Shell.ActualWidth
  if(!$w){$w=$win.Width-16}
  $stack=($w -lt 812)
  $short=($w -lt 660 -or ($w -lt 798 -and $E_BtnUnblock.IsEnabled))
  $mode="$stack|$short|$($w -lt 555)"
  if ($mode -eq $script:NarrowMode){return}
  $script:NarrowMode=$mode
  [Windows.Controls.Grid]::SetRow($E_Checks, [int]$stack)
  [Windows.Controls.Grid]::SetColumn($E_Checks, [int](!$stack))
  foreach($card in $E_Checks,$E_Probes){[Windows.Controls.Grid]::SetColumnSpan($card,1+[int]$stack)}
  $E_Probes.Margin=if($stack){'0'}else{'0,0,8,0'}
  $E_Checks.Margin=if($stack){'0,14,0,0'}else{'8,0,0,0'}
  $E_Art.Visibility=if($w -lt 555){'Collapsed'}else{'Visible'}
  $E_Art.Opacity=if($stack){.46}else{1}
  $E_LastSample.Visibility=if($short){'Collapsed'}else{'Visible'}
  $E_IntervalLabel.Visibility=if($stack -or $E_BtnUnblock.IsEnabled){'Collapsed'}else{'Visible'}
  $E_Version.Visibility=if($w -lt 555){'Collapsed'}else{'Visible'}
}
$E_Shell.Add_SizeChanged({Fit-Panel})
$E_IntervalLabel.Text="每 $Interval 秒检测"
$E_Globe.OpacityMask=[System.Windows.Media.LinearGradientBrush]::new([System.Windows.Media.Colors]::Transparent,[System.Windows.Media.Colors]::White,0.0)
$E_Globe.OpacityMask.GradientStops.Add([System.Windows.Media.GradientStop]::new([System.Windows.Media.Colors]::White,0.54))
$E_Globe.OpacityMask.GradientStops.Add([System.Windows.Media.GradientStop]::new([System.Windows.Media.Colors]::Transparent,0.08))
$script:EyeShow='M1 12 Q12 -4 23 12 Q12 28 1 12 M15.4 12 A3.4 3.4 0 1 1 8.6 12 A3.4 3.4 0 1 1 15.4 12'
$script:EyeHide='M3 3 L21 21 M10 5 Q17 4 23 12 L20 16 M16 18 Q8 22 1 12 L5 7 M9 10 Q8 16 14 15'
$E_BtnPrivate.Tag=$script:EyeShow
$E_BtnPrivate.Add_Click({
  $script:MaskIP=!$script:MaskIP
  $E_BtnPrivate.Content=if($script:MaskIP){'显示 IP'}else{'隐藏 IP'}
  $E_BtnPrivate.Tag=if($script:MaskIP){$script:EyeShow}else{$script:EyeHide}
  $script:LastSig=''
  Update-Panel
})
$win.Add_IsVisibleChanged({
  if(!$win.IsVisible -and !$script:MaskIP -and !$script:ReallyExit){
    $script:MaskIP=$true
    $E_BtnPrivate.Content='显示 IP';$E_BtnPrivate.Tag=$script:EyeShow
    $script:LastSig=''
    Update-Panel
  }
})
$E_BtnDismiss.Add_Click({
  if(!$script:Proc){$script:ManualLines=@();$script:ManualUntil=[datetime]::MinValue;Update-Panel}
})
function Format-PanelValue([string]$v) {
  if(!$script:MaskIP){return $v}
  $v=$v -replace '(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])','•••.•••.•••.•••'
  return ($v -replace '(?i)(?<![\da-f:])(?=[\da-f:]*::|(?:[\da-f]+:){3})(?:[\da-f]{0,4}:){2,7}[\da-f]{0,4}(?![\da-f:])','••••:••••')
}
function New-Label([string]$text,$ink,[double]$size=14,[bool]$bold=$false){
  $t=[Windows.Controls.TextBlock]::new()
  $t.Text=$text; $t.FontSize=$size; $t.Foreground=$ink
  $t.VerticalAlignment='Center';$t.TextTrimming='CharacterEllipsis'
  if($bold){$t.FontWeight='SemiBold'}
  return $t
}
# Small application marks are embedded for offline use. Decode once per panel.
$script:ProbeImages=@{}
function New-ProbeMark([string]$name){
  $mark=[Windows.Controls.Grid]::new()
  $mark.Width=19;$mark.Height=19
  $mark.HorizontalAlignment='Left';$mark.VerticalAlignment='Center'
  if($name -eq 'cn'){
    $disc=[Windows.Shapes.Ellipse]::new()
    $disc.Fill='#F3343B'
    $star=[Windows.Shapes.Path]::new()
    $star.Data=[Windows.Media.Geometry]::Parse('M6.8 3.95 L8.12 7.58 L11.98 7.72 L8.94 10.1 L10 13.81 L6.8 11.65 L3.6 13.81 L4.66 10.1 L1.62 7.72 L5.48 7.58 Z M10.24 5.05 L10.59 4.01 L9.76 3.3 L10.85 3.31 L11.26 2.3 L11.59 3.34 L12.68 3.42 L11.8 4.06 L12.05 5.12 L11.17 4.48 Z M12.85 7.25 L13.69 6.56 L13.36 5.52 L14.28 6.1 L15.17 5.47 L14.9 6.53 L15.78 7.18 L14.69 7.24 L14.34 8.28 L13.94 7.26 Z M12.79 10.61 L13.87 10.45 L14.12 9.39 L14.61 10.37 L15.7 10.28 L14.92 11.05 L15.34 12.05 L14.37 11.55 L13.54 12.26 L13.72 11.18 Z M10.3 13.06 L11.27 13.54 L12.09 12.81 L11.93 13.89 L12.88 14.45 L11.8 14.63 L11.57 15.7 L11.06 14.73 L9.97 14.84 L10.73 14.06 Z')
    $star.Fill='#FFDF49'
    [void]$mark.Children.Add($disc)
    [void]$mark.Children.Add($star)
    return $mark
  }
  if(!$script:ProbeImages.ContainsKey($name)){
    $data=if($name -eq 'claude'){
      # Claude desktop mark, transparent PNG.
      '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'
    }else{
      # Codex desktop mark, transparent PNG.
      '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'
    }
    $stream=[IO.MemoryStream]::new([Convert]::FromBase64String($data))
    try{
      $bitmap=[Windows.Media.Imaging.BitmapImage]::new()
      $bitmap.BeginInit()
      $bitmap.CacheOption='OnLoad'
      $bitmap.StreamSource=$stream
      $bitmap.EndInit()
      $bitmap.Freeze()
      $script:ProbeImages[$name]=$bitmap
    }finally{$stream.Dispose()}
  }
  $image=[Windows.Controls.Image]::new()
  $image.Source=$script:ProbeImages[$name]
  $image.Stretch='Uniform'
  [Windows.Media.RenderOptions]::SetBitmapScalingMode($image,'HighQuality')
  # Account for the transparent border around the Codex cloud.
  if($name -eq 'openai'){$image.Margin='-2'}
  [void]$mark.Children.Add($image)
  return $mark
}
function New-Glyph([string]$name){
  if($name -in @('claude','openai','cn')){return New-ProbeMark $name}
  # Line drawings share a 24 unit coordinate system.
  $glyphs=@{
    cloudflare=@('#FFB163','M5 18 H19 A4 4 0 0 0 19 10 A7 7 0 0 0 6 9 A4.5 4.5 0 0 0 5 18 M9 14 H18')
    globe=@('#81BAFF','M12 2 A10 10 0 1 0 12 22 A10 10 0 1 0 12 2 M2 12 H22 M12 2 Q3 12 12 22 Q21 12 12 2')
    dns=@('#81BAFF','M3 3 H21 V10 H3 Z M3 14 H21 V21 H3 Z M7 6.5 H8 M7 17.5 H8')
    stun=@('#AFACFF','M12 15 A3 3 0 1 1 12 9 A3 3 0 1 1 12 15 M7 7 Q2 12 7 17 M4 4 Q-3 12 4 20 M17 7 Q22 12 17 17 M20 4 Q27 12 20 20')
    fw=@('#6EE1C9','M12 2 L21 6 V12 Q20 19 12 22 Q4 19 3 12 V6 Z M8 12 L11 15 L16 9')
  }
  if(!$glyphs.ContainsKey($name)){$name='globe'}
  $p=[Windows.Shapes.Path]::new()
  $p.Data=[Windows.Media.Geometry]::Parse($glyphs[$name][1])
  $p.Stroke=$glyphs[$name][0]; $p.StrokeThickness=1.65;$p.StrokeLineJoin='Round'
  $p.StrokeStartLineCap='Round';$p.StrokeEndLineCap='Round'
  $p.Stretch='Uniform';$p.Width=19;$p.Height=19;$p.HorizontalAlignment='Left';$p.VerticalAlignment='Center'
  return $p
}
function Add-Element($grid,$child,$index){
  [Windows.Controls.Grid]::SetColumn($child,$index);[void]$grid.Children.Add($child)
}
function New-RuleRow([double]$height,[string[]]$widths){
  $b=[Windows.Controls.Border]::new()
  $b.BorderBrush='#223043';$b.BorderThickness='0,1,0,0';$b.MinHeight=$height
  $g=[Windows.Controls.Grid]::new()
  foreach($width in $widths){
    $c=[Windows.Controls.ColumnDefinition]::new()
    $c.Width=([System.Windows.GridLengthConverter]::new()).ConvertFromInvariantString($width)
    $g.ColumnDefinitions.Add($c)
  }
  $b.Child=$g
  return $b
}
function New-ProbeRow($p,[bool]$different,[int]$exitIndex){
  $b=New-RuleRow 50 @('31','1.08*','1.47*','40','23')
  $g=$b.Child
  $id=[string]$p.name
  $title=@{cloudflare='Cloudflare';claude='Claude';openai='OpenAI';cn='国内参考'}[$id]
  if(!$title){$title=$id}
  Add-Element $g (New-Glyph $id) 0
  Add-Element $g (New-Label $title $B_TEXT 14 $true) 1
  $ok=$p.ok -and $p.ip
  $tip=Get-ProbePath $p
  if($p.recovery){$tip+=' · 熔断复检'}
  $result=if(!$ok){'未取得出口'}else{Format-PanelValue $p.ip}
  if($ok -and $different -and $script:MaskIP -and $exitIndex -ge 0){
    $alias=if($exitIndex -lt 26){[string][char](65+$exitIndex)}else{[string]($exitIndex+1)}
    $result="出口 $alias"
  }
  $hint=if($different -and $ok){'检测到多个出口'}elseif($p.fallback){'备用域名'}else{''}
  if($hint){$tip+=' · '+$hint}
  $ink=if(!$ok -or $p.fallback){$B_ORANGE}elseif($different){$B_RED}else{$B_NAME}
  $value=New-Label $result $ink 13.5
  if($ok -and !($different -and $script:MaskIP)){$value.FontFamily='Cascadia Mono, Consolas';$value.FontSize=14}
  Add-Element $g $value 2
  $loc=if($ok -and $p.loc){[string]$p.loc}else{'—'}
  $t=New-Label $loc $B_MUTED 12.5 $true;$t.HorizontalAlignment='Center'
  Add-Element $g $t 3
  $state=[Windows.Shapes.Path]::new()
  $state.VerticalAlignment='Center';$state.HorizontalAlignment='Right';$state.Width=17;$state.Height=17
  $state.StrokeThickness=1.55;$state.StrokeLineJoin='Round';$state.StrokeStartLineCap='Round';$state.StrokeEndLineCap='Round'
  $state.Stretch='Uniform'
  $mark='M10 1 A9 9 0 1 1 10 19 A9 9 0 1 1 10 1 '
  if($ok -and !$different -and !$p.fallback){$mark+='M6 10 L9 13 L14 7';$state.Stroke=$B_GREEN}
  else{$mark+='M10 5 V11 M10 14 V14.4';$state.Stroke=$ink}
  $state.Data=[Windows.Media.Geometry]::Parse($mark)
  Add-Element $g $state 4
  $b.ToolTip=("$title  ·  $result  ·  $tip").Trim()
  [Windows.Automation.AutomationProperties]::SetName($b,$b.ToolTip)
  return $b
}
function New-PolicyRow($icon,$title,$detail,$data,$stamp){
  $b=New-RuleRow 66.67 @('32','*','Auto')
  $g=$b.Child
  Add-Element $g (New-Glyph $icon) 0
  $pair=[Windows.Controls.StackPanel]::new();$pair.VerticalAlignment='Center';$pair.Margin='0,0,8,0'
  [void]$pair.Children.Add((New-Label $title $B_TEXT 14 $true))
  $detail=Format-PanelValue $detail
  $desc=New-Label $detail $B_MUTED 12.5;$desc.Margin='0,3,0,0'
  [void]$pair.Children.Add($desc)
  Add-Element $g $pair 1
  $pill=[Windows.Controls.Border]::new();$pill.VerticalAlignment='Center';$pill.CornerRadius='7';$pill.Padding='10,4'
  $ink=$data[2]
  if($data[1] -eq '已阻断'){$ink=Br 141 191 255}
  $back=$ink.Clone();$back.Opacity=.105;$pill.Background=$back
  $pill.Child=New-Label $data[1] $ink 12.5 $true
  Add-Element $g $pill 2
  $description=if($icon -eq 'fw'){$data[0]+(Get-CheckStamp $stamp)}else{$data[0]}
  $b.ToolTip=Format-PanelValue ($title+' · '+$description)
  if($icon -eq 'stun'){$b.ToolTip+=[Environment]::NewLine+'此项只检测 Node 的 UDP 路径，不代表所有应用的 WebRTC 状态。'}
  [Windows.Automation.AutomationProperties]::SetName($b,$title+' '+$data[1]+' '+$detail)
  return $b
}

# ---------- actions ----------
$script:ManualLines = @()
$script:Proc = $null
$script:TmpJson = $null
$script:ManualStart = $null
$script:ManualUntil = [datetime]::MinValue
$script:ReallyExit = $false
$script:LastSig = ''
$script:TrayTone = ''
function Start-ManualCheck {
  if ($script:Proc) { return }
  $script:ManualStart = Get-Date
  $script:ManualLines = @('正在检测，请稍候…')
  $script:TmpJson = Join-Path ([IO.Path]::GetTempPath()) ('ipguard-check-' + [guid]::NewGuid().ToString('N') + '.json')
  $argsText = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -OnceJson "{1}"' -f $Guard, $script:TmpJson
  try {
    $script:Proc = Start-Process -FilePath $PowerShellExe -ArgumentList $argsText -WindowStyle Hidden -PassThru -ErrorAction Stop
    $E_BtnCheck.IsEnabled = $false
    $E_BtnCheck.Content = '检测中…'
    $MiCheck.Enabled = $false
  } catch {
    $script:ManualLines = @('! 无法启动检测，请检查脚本及其权限。')
    $script:ManualUntil = (Get-Date).AddMinutes(2)
    Dbg ('MANUAL ' + $_.Exception.Message)
  }
  Update-Panel
  $E_ManualCard.BringIntoView()
}
function Complete-ManualCheck {
  if (-not $script:Proc) { return }
  $expired = ((Get-Date) - $script:ManualStart).TotalSeconds -gt [math]::Max(120, $Interval * 2)
  if (-not $script:Proc.HasExited -and -not $expired) { return }
  try {
    if (-not $script:Proc.HasExited) {
      $script:Proc.Kill()
      [void]$script:Proc.WaitForExit(1000)
      throw '本次检测超时'
    }
    $code = $script:Proc.ExitCode
    $obj = Read-PanelJson $script:TmpJson
    $sample = Get-PanelDate $obj.ts
    if (-not $sample -or $sample -lt $script:ManualStart.AddSeconds(-3) -or $sample -gt (Get-Date).AddSeconds(5)) {
      throw ('没有本次有效结果，退出码 ' + $code)
    }
    $codes = @{ pass = 0; fail = 1; unknown = 2 }
    if (-not $codes.ContainsKey([string]$obj.verdict) -or $code -ne $codes[[string]$obj.verdict]) {
      throw ('返回状态不匹配，退出码 ' + $code)
    }
    $script:ManualLines = @(Format-Verdict $obj)
  } catch {
    $script:ManualLines = @('! ' + $_.Exception.Message)
  } finally {
    $script:Proc.Dispose()
    $script:Proc = $null
    Remove-Item -LiteralPath $script:TmpJson -Force -ErrorAction SilentlyContinue
    $script:TmpJson = $null
    $script:ManualUntil = (Get-Date).AddMinutes(2)
    $E_BtnCheck.IsEnabled = $true
    $E_BtnCheck.Content = '立即检测'
    $MiCheck.Enabled = $true
  }
  Update-Panel
}
function Invoke-PanelAdminAction([string]$file, [string]$action) {
  if ($script:AdminChild) { return }
  try {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw '未找到管理脚本' }
    $argsText = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" {1}' -f $file, $action
    $script:AdminChild = Start-Process -FilePath $PowerShellExe -Verb RunAs -ArgumentList $argsText -WindowStyle Hidden -PassThru -ErrorAction Stop
    $E_BtnRestart.IsEnabled = $false
  } catch {
    $TrayIcon.ShowBalloonTip(3500, 'IP-Guard', '操作未启动，请检查管理员授权和脚本路径。', [System.Windows.Forms.ToolTipIcon]::Warning)
    Dbg ('ACTION ' + $_.Exception.Message)
  }
}
function Confirm-PanelBlock {
  $msg='熔断会修改系统 hosts，并尝试关闭 Claude 和同名命令行进程。未保存的内容可能丢失。手动熔断后需要手动解除。'
  if($Cfg.panic.disconnectAdapters){$msg+=' 当前配置还启用了断开指定网卡。'}
  $choice=[System.Windows.MessageBox]::Show($msg+' 确认继续？','IP-Guard · 一键熔断','YesNo','Warning','No')
  return ($choice -eq [System.Windows.MessageBoxResult]::Yes)
}
function Invoke-PanelBlock {
  if($script:AdminChild){return}
  $now=Get-Snapshot
  if($now.blocked -or $now.enforcement -eq 'pending'){return}
  if(Confirm-PanelBlock){Invoke-PanelAdminAction $Guard '-Block'}
}
function Invoke-UnblockElevated {
  $confirm = [System.Windows.MessageBox]::Show('确认手动解除封禁？如果风险仍在，后台复查时可能再次熔断。', 'IP-Guard', 'YesNo', 'Warning', 'No')
  if ($confirm -eq [System.Windows.MessageBoxResult]::Yes) { Invoke-PanelAdminAction $Guard '-Unblock' }
}
function Invoke-RestartTask { Invoke-PanelAdminAction $Maintenance '-Restart' }
function Show-Panel {
  $win.Show()
  $win.WindowState = [System.Windows.WindowState]::Normal
  $win.Activate()
}

$E_BtnCheck.Add_Click({ Start-ManualCheck })
$E_BtnUnblock.Add_Click({ Invoke-UnblockElevated })
$E_BtnLog.Add_Click({ if (Test-Path -LiteralPath $LogFile) { Start-Process notepad.exe -ArgumentList ('"' + $LogFile + '"') } })
$E_BtnRestart.Add_Click({ Invoke-RestartTask })
$E_BtnClose.Add_Click({ $win.Hide(); $TrayIcon.ShowBalloonTip(2500, 'IP-Guard', '面板已收进托盘，双击图标可重新打开。', [System.Windows.Forms.ToolTipIcon]::None) })

# ---------- tray ----------
$TrayIcon = New-Object System.Windows.Forms.NotifyIcon
$TrayIcon.Icon = (New-DotIcon ([System.Drawing.Color]::FromArgb(148, 163, 184)))
$TrayIcon.Text = 'IP-Guard'
$TrayIcon.Visible = $true
$Menu = New-Object System.Windows.Forms.ContextMenuStrip
$MiOpen = $Menu.Items.Add('打开面板')
$MiCheck = $Menu.Items.Add('立即检测')
$Menu.Items.Add('-') | Out-Null
$MiBlock = $Menu.Items.Add('一键熔断…')
$MiBlock.Enabled = $false
$MiUnblock = $Menu.Items.Add('解除封禁')
$Menu.Items.Add('-') | Out-Null
$MiExit = $Menu.Items.Add('退出面板')
$TrayIcon.ContextMenuStrip = $Menu
$MiOpen.Add_Click({ Show-Panel })
$MiCheck.Add_Click({ Start-ManualCheck })
$MiBlock.Add_Click({ Invoke-PanelBlock })
$MiUnblock.Add_Click({ Invoke-UnblockElevated })
$MiExit.Add_Click({
  if ($script:Proc) {
    try { if (-not $script:Proc.HasExited) { $script:Proc.Kill(); [void]$script:Proc.WaitForExit(1000) } } catch { }
    $script:Proc.Dispose()
    Remove-Item -LiteralPath $script:TmpJson -Force -ErrorAction SilentlyContinue
  }
  $script:ReallyExit = $true
  $TrayIcon.Visible = $false
  $TrayIcon.Dispose()
  if ($script:LastHicon -ne [IntPtr]::Zero) { [void][DwmDark2]::DestroyIcon($script:LastHicon) }
  $win.Close()
  $script:App.Shutdown()
})
$TrayIcon.add_DoubleClick({ Show-Panel })

$win.Add_Closing({
  param($s, $e)
  if (-not $script:ReallyExit) { $e.Cancel = $true; $win.Hide() }
})
$win.Add_Loaded({
  try {
    $h = (New-Object System.Windows.Interop.WindowInteropHelper($win)).Handle
    $d = 1; [void][DwmDark2]::DwmSetWindowAttribute($h, 20, [ref]$d, 4)
    $r = 2; [void][DwmDark2]::DwmSetWindowAttribute($h, 33, [ref]$r, 4)
  } catch { }
  try {
    $logo=[Windows.Interop.Imaging]::CreateBitmapSourceFromHIcon($TrayIcon.Icon.Handle,[Windows.Int32Rect]::Empty,[Windows.Media.Imaging.BitmapSizeOptions]::FromEmptyOptions())
    $logo.Freeze()
    $win.Icon = $logo
  } catch { }
  if ($Tray) {
    $win.Hide()
    $TrayIcon.ShowBalloonTip(2500, 'IP-Guard', '守护面板已启动，双击托盘图标查看', [System.Windows.Forms.ToolTipIcon]::None)
  }
})

# ---------- render ----------
function Get-ProbePath($p) {
  $text = switch ($p.path) {
    'proxy' { '系统代理' }
    'system' { '系统路由' }
    default { '' }
  }
  if ($p.fallback) { $text = ($text + ' 备用域名').Trim() }
  return $text
}
function Get-CheckStamp($check) {
  $dt = Get-PanelDate $check.ts
  if ($dt) { return ('  ·  ' + $dt.ToString('HH:mm:ss')) }
  return ''
}
function Get-DnsRow($dns) {
  $stamp = Get-CheckStamp $dns
  if (($null -ne $dns -and $dns.enabled -eq $false) -or ($null -eq $dns -and $Cfg.dns.enabled -eq $false)) { return @('已关闭', '停用', $B_MUTED) }
  if ($dns.status -eq 'leak' -or $dns.bad) { return @(((@($dns.bad) -join ', ') + $stamp), '异常', $B_RED) }
  if ($dns.status -eq 'ok' -and $dns.servers) { return @(('解析器 ' + @($dns.servers).Count + ' 个' + $stamp), '通过', $B_GREEN) }
  return @(('未确认解析器出口' + $stamp), '未知', $B_ORANGE)
}
function Get-StunRow($rt) {
  $stamp = Get-CheckStamp $rt
  if (($null -ne $rt -and $rt.enabled -eq $false) -or ($null -eq $rt -and $Cfg.webrtc.enabled -eq $false)) { return @('已关闭', '停用', $B_MUTED) }
  if (Test-PanelStunBlock $rt) {
    $port = $(if ($Cfg.webrtc.stunPort) { [int]$Cfg.webrtc.stunPort } else { 19302 })
    return @(('Node UDP ' + $port + ' 命中 Clash 拒绝规则' + $stamp), '已阻断', $B_MUTED)
  }
  if ($rt.status -eq 'leak') { return @(('出口不同  ' + [string]$rt.ip + $stamp), '异常', $B_RED) }
  if ($rt.status -eq 'protected' -and $rt.ip -and $rt.note -notin @('stun-no-response','no-public-mapping')) {
    return @(('出口一致  ' + $rt.ip + $stamp), '通过', $B_GREEN)
  }
  $why = switch ($rt.note) {
    'stun-no-response' { '未收到响应' }
    'stun-timeout' { 'STUN 请求超时' }
    'stun-unavailable' { 'STUN 暂时不可用' }
    'stun-mismatch' { 'UDP 出口不同，等待复查' }
    'probe-error' { '探针运行失败' }
    'no-public-mapping' { '未取得公网映射' }
    'node-missing' { '未安装 Node.js' }
    'probe-missing' { '缺少检测脚本' }
    default { if ($rt.note) { [string]$rt.note } else { '尚未取得有效结果' } }
  }
  return @(($why + $stamp), '未知', $B_ORANGE)
}
function Get-FirewallRow($fw) {
  $text = ('Claude ' + [string]$fw.version + '  ' + [string]$fw.note).Trim()
  if (-not $fw.version -and -not $fw.note) { $text = '等待规则核验' }
  switch ($fw.status) {
    'ok' { return @($text, '已匹配', $B_GREEN) }
    'missing' { return @($text, '缺失', $B_ORANGE) }
    default { return @($text, '未知', $B_ORANGE) }
  }
}
function Get-PanelWarnings($warnings) {
  if (-not @($warnings -match '^CLAUDE_RETRY:').Count) { return $warnings }
  return ($warnings -notmatch '^(?:PROBE_FAIL:\s*claude\s*$|COVERAGE:)')
}
function Render {
  $s = Get-Snapshot
  $view = Get-PanelSummary $s
  $big = $view.title
  $sub = $view.sub
  $col = @{ ok = $B_GREEN; bad = $B_RED; warn = $B_ORANGE; off = $B_MUTED }[$view.tone]
  $probes = $s.probes
  $valid = @($probes | Where-Object { $_.ok }).Count
  $coverage = '出口 ' + $valid + '/' + $probes.Count
  $ageTxt = '待检测'
  $when = '未取得后台记录'
  if ($s.lastCheck) {
    $when = $s.lastCheck.ToString('HH:mm:ss')
    $ageTxt = '刚刚'
    if ($s.age -ge 3600) { $ageTxt = $s.lastCheck.ToString('MM-dd HH:mm') }
    elseif ($s.age -ge 60) { $ageTxt = [string][int][math]::Floor($s.age / 60) + ' 分钟前' }
    elseif ($s.age -ge 5) { $ageTxt = [string]([int][math]::Floor($s.age / 5) * 5) + ' 秒前' }
    elseif ($s.age -lt -5) { $ageTxt = '时间异常' }
  }
  if (-not $script:Proc -and (Get-Date) -ge $script:ManualUntil) { $script:ManualLines = @() }
  $dnsRow = Get-DnsRow $s.dns
  $stunRow = Get-StunRow $s.webrtc
  $fwRow = Get-FirewallRow $s.firewall
  $sig = (@($big,$sub,$view.tone,$coverage,$ageTxt,$when,$s.enforcementError,$s.blocked) + $dnsRow + $stunRow + $fwRow +
           @($probes | ForEach-Object { @($_.name,$_.ip,$_.loc,$_.ok,$_.path,$_.fallback) -join ' ' }) +
           @($s.problems) + @($s.warnings) + $script:ManualLines) -join '|'

  $sig += "|$script:MaskIP|$($s.firewallSync)|$($s.firewall.ts)|$($s.running)|$($s.manual)|$($s.reasons -join ' ')|$($probes.recovery -join ',')"
  if ($sig -eq $script:LastSig) { return }
  $E_StatusDot.Fill=$col
  $halo=$col.Clone();$halo.Opacity=.16;$E_DotHalo.Background=$halo
  $E_StatusText.Text=$big
  $E_StatusText.Foreground=if($view.tone -in 'bad','warn'){$col}else{$B_TEXT}
  $E_LiveLabel.Text=if(!$s.running){'守护心跳中断'}elseif($s.blocked){'保护已触发'}else{'守护运行中'}
  $E_LiveLabel.Foreground=$col
  $E_LocChip.Text="$valid / $($probes.Count)"
  $E_AgeChip.Text=if($s.lastCheck){"最近检测  $when"}else{'暂无检测记录'}
  $E_AgeChip.ToolTip=$ageTxt
  $paths=@($probes|ForEach-Object{$_.path}|Where-Object{$_}|Select-Object -Unique)
  $E_Route.Text=if($paths.Count -eq 1 -and $paths[0] -eq 'proxy'){'HTTP · 系统代理'}elseif($paths.Count -eq 1 -and $paths[0] -eq 'system'){'HTTP · 系统路由'}elseif($paths.Count -gt 1){'HTTP · 多种路径'}else{'HTTP · 待核实'}
  $exits=@($probes|Where-Object{$_.ok -and $_.ip}|ForEach-Object{$_.ip}|Select-Object -Unique)
  $locs=@($probes|Where-Object{$_.ok -and $_.loc}|ForEach-Object{$_.loc}|Select-Object -Unique)
  $different=$exits.Count -gt 1
  if($view.tone -eq 'warn' -and $sub -eq 'Claude 探针未取得有效出口' -and @($s.warnings -like 'PROBE_FAIL: claude').Count){$sub='等待下一轮复检，当前结果无法用于自动解封。'}
  if($view.tone -eq 'ok'){
    $sub=if($exits.Count -eq 1 -and $valid -gt 1){"$valid 个探针的出口 IP 一致"}else{'已完成本轮出口检测'}
    if($locs.Count -eq 1){
      $region=$locs[0]
      try{$region=([Globalization.RegionInfo]::new($locs[0])).DisplayName+'  '+$locs[0]}catch{}
      $sub+='    ·    '+$region
    }
  }elseif($s.blocked -and $s.manual -and $s.running -and $s.enforcement -eq 'blocked'){$sub='已手动封禁，确认网络恢复后可手动解除。'}
  if(!$s.running -or $s.waiting -or $s.stale){$E_Cards.Opacity=.68}else{$E_Cards.Opacity=1}
  $E_StatusSub.Text=$sub
  $E_BtnUnblock.IsEnabled=$s.blocked -or $s.enforcement -eq 'error'
  $E_BtnUnblock.Visibility=if($E_BtnUnblock.IsEnabled){'Visible'}else{'Collapsed'}
  $MiUnblock.Enabled=$E_BtnUnblock.IsEnabled
  $MiBlock.Enabled=!$s.blocked -and $s.enforcement -notin @('pending','error')
  Fit-Panel
  $E_ProbeRows.Children.Clear()
  foreach($p in $probes){[void]$E_ProbeRows.Children.Add((New-ProbeRow $p $different ([array]::IndexOf($exits,$p.ip))))}
  if(!$probes.Count){
    $placeholder=New-Label '等待后台返回出口地址' $B_MUTED
    $placeholder.HorizontalAlignment='Center';$placeholder.Height=154
    [void]$E_ProbeRows.Children.Add($placeholder)
  }
  $E_LeakRows.Children.Clear()
  $dnsDetail=if($dnsRow[1] -eq '通过'){[string]@($s.dns.servers).Count+' 个解析器'+(Get-CheckStamp $s.dns)}else{$dnsRow[0]}
  $stunDetail=if($stunRow[1] -eq '已阻断'){'Clash 拒绝 UDP '+[string]$Cfg.webrtc.stunPort}elseif($stunRow[1] -eq '通过'){'与 HTTP 出口一致'+(Get-CheckStamp $s.webrtc)}else{$stunRow[0]}
  $fwDetail=if($s.firewall.status -eq 'ok'){'Claude · IPv4 / IPv6 / UDP'}elseif($s.firewall.note){$s.firewall.note}else{$fwRow[0]}
  [void]$E_LeakRows.Children.Add((New-PolicyRow 'dns' 'DNS' $dnsDetail $dnsRow $s.dns))
  [void]$E_LeakRows.Children.Add((New-PolicyRow 'stun' 'STUN · UDP' $stunDetail $stunRow $s.webrtc))
  $fwTitle = if ($s.firewallSync) { '防火墙 · 自动补规则' } else { '防火墙' }
  $fwControl = New-PolicyRow 'fw' $fwTitle $fwDetail $fwRow $s.firewall
  if ($s.firewallSync) {
    $fwControl.ToolTip += [Environment]::NewLine + '安装时已选择自动补齐 IPv4 和 IPv6 规则。UDP 需单独配置，实际核验结果以右侧状态为准。'
  }
  [void]$E_LeakRows.Children.Add($fwControl)
  $E_ProblemRows.Children.Clear()
  $troubles=@($s.problems)
  if($s.enforcementError){$troubles+=$s.enforcementError}
  if($s.blocked -and !$troubles.Count -and $s.reasons){$troubles+=@($s.reasons)}
  $notes=@($troubles)+@(Get-PanelWarnings $s.warnings)
  $shown=@{}
  foreach($issue in $notes){
    if(!$issue){continue}
    $code=([string]$issue -split ':')[0]
    $desc=([string]$issue -replace '^[A-Z_]+:\s*','')
    $message=switch($code){
      'COVERAGE' {if(@($s.warnings -like 'PROBE_FAIL: claude').Count -and $desc -match 'claude\s*$'){''}else{'有效主探针不足，请等待下一轮复检。'}}
      'PROBE_FAIL' {if($desc -eq 'claude'){'Claude 主探针未返回结果，暂时无法核对出口。'}else{"$desc 探针未返回出口地址。"}}
      'STUN_UNKNOWN' {if($desc -eq 'stun-timeout'){'STUN 请求超时，尚未确认 UDP 出口或阻断状态。'}else{'STUN 结果待核实，请查看网络与防火墙。'}}
      'FALLBACK' {"$desc 使用了备用域名。"}
      'MANUAL' {'当前为手动封禁。'}
      default {$desc}
    }
    if(!$message -or $shown[$message]){continue}
    $shown[$message]=$true
    $ink=if($issue -in $troubles){$B_RED}else{$B_ORANGE}
    $note=New-Label (Format-PanelValue $message) $ink 13
    $note.TextWrapping='Wrap';$note.Margin='0,2,0,2'; $note.ToolTip=Format-PanelValue ([string]$issue)
    [void]$E_ProblemRows.Children.Add($note)
  }
  $E_Notice.Visibility=if($E_ProblemRows.Children.Count){'Visible'}else{'Collapsed'}
  $E_ManualCard.Visibility=if($script:ManualLines.Count){'Visible'}else{'Collapsed'}
  $E_BtnDismiss.Visibility=if($script:Proc){'Collapsed'}else{'Visible'}
  $E_ManualRows.Children.Clear()
  foreach($line in @($script:ManualLines)){
    $ink=if($line -match '超时|泄露|!'){$B_ORANGE}else{$B_NAME}
    $t=New-Label (Format-PanelValue ([string]$line)) $ink 13
    $t.FontFamily='Consolas, Microsoft YaHei UI';$t.Margin='0,1,0,2';$t.TextWrapping='Wrap'
    [void]$E_ManualRows.Children.Add($t)
  }

  if ($view.tone -ne $script:TrayTone) {
    $color = $col.Color
    $dotCol = [System.Drawing.Color]::FromArgb($color.R, $color.G, $color.B)
    $oldH = $script:LastHicon
    $TrayIcon.Icon = (New-DotIcon $dotCol)
    if ($oldH -and $oldH -ne [IntPtr]::Zero -and $oldH -ne $script:LastHicon) { [void][DwmDark2]::DestroyIcon($oldH) }
    $script:TrayTone = $view.tone
  }
  $TrayIcon.Text = 'IP-Guard · ' + $big + ' · ' + $coverage
  $script:LastSig = $sig
}
function Format-Verdict($v) {
  $h = (Get-PanelDate $v.ts).ToString('HH:mm:ss')
  $result = switch ($v.verdict) { 'pass' { '检测通过' } 'fail' { '! 检测异常' } default { '! 数据不足' } }
  $lines = @($h + '   ' + $result)
  foreach ($p in @($v.probes)) {
    $value = $(if ($p.ok) { ([string]$p.ip + ' ' + [string]$p.loc).Trim() } else { '! 未取得出口' })
    $lines += ('  ' + ([string]$p.name).PadRight(11) + ' ' + $value + '  ' + (Get-ProbePath $p))
  }
  $dns = Get-DnsRow $v.dns
  $stun = Get-StunRow $v.webrtc
  $lines += ('  DNS         ' + $dns[1] + '  ' + $dns[0])
  $lines += ('  STUN        ' + $stun[1] + '  ' + $stun[0])
  foreach ($pr in (@($v.problems) + @($v.warnings))) { if ($pr) { $lines += ('  ! ' + [string]$pr) } }
  return $lines
}
function Update-Panel {
  try { Render } catch {
    $MiBlock.Enabled = $false
    $E_ProbeRows.Children.Clear()
    $E_LeakRows.Children.Clear()
    $E_ProblemRows.Children.Clear()
    $E_ManualRows.Children.Clear()
    $E_LiveLabel.Text='读取异常'; $E_LiveLabel.Foreground=$B_RED
    $E_StatusText.Text = '面板更新失败'
    $E_StatusText.Foreground = $B_RED
    $E_StatusDot.Fill = $B_RED
    $E_StatusSub.Text = '无法核实当前状态，请检查守护日志。'
    $TrayIcon.Text = 'IP-Guard · 无法核实当前状态'
    $TrayIcon.Icon = [System.Drawing.SystemIcons]::Warning
    $script:TrayTone = ''
    $script:LastSig = ''
    Dbg ('RENDER ' + $_.Exception.Message + ' ' + $_.ScriptStackTrace)
  }
}
# ---------- timers ----------
$UiTimer = New-Object System.Windows.Threading.DispatcherTimer
$UiTimer.Interval = [TimeSpan]::FromMilliseconds(2000)
$UiTimer.add_Tick({
  Update-Panel
  try { if ($script:ShowEvt -and $script:ShowEvt.WaitOne(0)) { Show-Panel } } catch { }
})
$PollTimer = New-Object System.Windows.Threading.DispatcherTimer
$PollTimer.Interval = [TimeSpan]::FromMilliseconds(900)
$PollTimer.add_Tick({
  try {
    Complete-ManualCheck
    if ($script:AdminChild -and $script:AdminChild.HasExited) {
      $resultCode = $script:AdminChild.ExitCode
      $script:AdminChild.Dispose()
      $script:AdminChild = $null
      $E_BtnRestart.IsEnabled = $true
      if ($resultCode -ne 0) {
        $TrayIcon.ShowBalloonTip(4000, 'IP-Guard', ('操作失败，请检查日志。退出码 ' + $resultCode), [System.Windows.Forms.ToolTipIcon]::Warning)
      }
      Update-Panel
    }
  } catch { Dbg ('POLL ' + $_.Exception.Message) }
})
$UiTimer.Start()
$PollTimer.Start()

Update-Panel
$script:App = New-Object System.Windows.Application
$script:App.ShutdownMode = [System.Windows.ShutdownMode]::OnExplicitShutdown
[void]$script:App.Run($win)
