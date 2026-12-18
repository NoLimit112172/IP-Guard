#requires -Version 5.1
# 只载入面板的纯判定函数。所有状态均来自内存，不启动 WPF、任务或网络探针。
$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path -Parent $PSScriptRoot) 'dashboard.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$wanted = @('Invoke-PanelBlock', 'Format-PanelValue', 'Get-PanelDate', 'Get-Snapshot', 'Test-PanelStunBlock', 'Get-PanelWarnings', 'Get-PanelSummary', 'Get-DnsRow', 'Get-StunRow',
            'Get-CheckStamp', 'Get-FirewallRow', 'Get-ProbePath', 'Format-Verdict')
$functions = $ast.FindAll({
  param($n)
  $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $wanted
}, $true)
if ($functions.Count -ne $wanted.Count) { throw '面板函数缺失，请检查测试文件与面板版本。' }
foreach ($item in $functions) { . ([scriptblock]::Create($item.Extent.Text)) }

[void][xml]($ast.Find({param($n)
  $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value.StartsWith('<Window xmlns=')
}, $true).Value)
$HeartbeatFile = 'beat'
$StateFile = 'snapshot'
$FirewallFile = 'rules'
$InstallFile = 'installation'
$installRecord = $null
$Interval = 60
$Cfg = @{
  failClosed = @{ staleSec = 180 }; autoRecover = @{ enabled = $true; okChecks = 3 }
  webrtc = @{ enabled = $true }; dns = @{ enabled = $true }; killPollSec = 2
}
$B_RED = 'red'; $B_GREEN = 'green'; $B_ORANGE = 'amber'; $B_MUTED = 'grey'
$now = Get-Date
$stamp = $now.ToString('o')
$sample = $now.AddSeconds(-6).ToString('o')
$old = $now.AddMinutes(-10).ToString('o')
$beat = @{ ts = $stamp; pid = 99999; startedAt = $old }
$state = @{
  lastCheck = $sample; blocked = $false; enforcement = 'clear'; verdict = 'pass'; lastVerdictOk = $true
  probes = @(
    @{name='claude'; ip='192.0.2.1'; ok=$true; path='proxy'; fallback=$false}
    @{name='cloudflare'; ip='192.0.2.1'; ok=$true; path='proxy'; fallback=$false}
  )
  dns = @{enabled=$true; ts=$sample; status='ok'; servers=@('192.0.2.2'); bad=@()}
  webrtc = @{enabled=$true; ts=$sample; status='protected'; ip='192.0.2.1'; note='maps-to-tunnel-exit'}
  firewall = @{version='19.0.0.0'; status='ok'; note='fixture'}
}
function Read-PanelJson([string]$path) {
  switch ($path) {
    'beat' { return $beat }
    'snapshot' { return $state }
    'rules' { return $null }
    'installation' { return $installRecord }
    default { throw '禁止访问真实状态。' }
  }
}
$script:checks = 0
function Assert-Panel([string]$tone, [string]$title) {
  $view = Get-PanelSummary (Get-Snapshot)
  if ($view.tone -ne $tone -or $view.title -ne $title) {
    throw ('Expected {0} {1}, got {2} {3}' -f $tone,$title,$view.tone,$view.title)
  }
  $script:checks++
}
function Assert-Value($got, $want) {
  if ($got -ne $want) { throw ('Expected {0}, got {1}' -f $want,$got) }
  $script:checks++
}
Assert-Value (Get-Snapshot).firewallSync $false
$installRecord=@{ok=$true;firewallSync=$true}
Assert-Value (Get-Snapshot).firewallSync $true
$installRecord.ok=$false
Assert-Value (Get-Snapshot).firewallSync $false
$installRecord=@{ok=$true;firewallSync=$false}
Assert-Value (Get-Snapshot).firewallSync $false
# The privacy switch applies to probe rows, diagnostics and manual checks.
$script:MaskIP=$true
foreach ($address in '203.0.113.42','2001:db8::42','::ffff:192.0.2.1','2001:db8:1:2:3:4:5:6') {
  $text=Format-PanelValue ('出口 ['+$address+']')
  Assert-Value ($text.Contains($address)) $false
  Assert-Value ($text.Contains('••')) $true
}
Assert-Value (Format-PanelValue 'DNS 14:28:36') 'DNS 14:28:36'
$script:MaskIP=$false
Assert-Value (Format-PanelValue '203.0.113.42') '203.0.113.42'
# Simulate menu actions. No elevation, process management or system writes.
$script:Guard='mock-guard'
$script:dispatched=@()
function Invoke-PanelAdminAction($file,$action){$script:dispatched+=($file+' '+$action)}
function Confirm-PanelBlock {return $script:allowBlock}
$script:allowBlock=$false
Invoke-PanelBlock
Assert-Value $script:dispatched.Count 0
$script:allowBlock=$true
$script:AdminChild=$true
Invoke-PanelBlock
Assert-Value $script:dispatched.Count 0
$script:AdminChild=$null
$state.blocked=$true
Invoke-PanelBlock
Assert-Value $script:dispatched.Count 0
$state.blocked=$false
$state.enforcement='pending'
Invoke-PanelBlock
Assert-Value $script:dispatched.Count 0
$state.enforcement='clear'
Invoke-PanelBlock
Assert-Value $script:dispatched.Count 1
Assert-Value $script:dispatched[0] 'mock-guard -Block'
Assert-Panel 'ok' '本轮检测通过'
$state.probes[0].ok = $false
Assert-Panel 'warn' '数据不足'
$state.warnings = @('PROBE_FAIL: claude','COVERAGE: 主探针不足','PROBE_FAIL: openai','DNS_UNKNOWN: 解析器未核实','CLAUDE_RETRY: 等待复检')
$snapshot = Get-Snapshot
Assert-Panel 'warn' '数据不足'
Assert-Value (@(Get-PanelWarnings $snapshot.warnings) -join '|') 'PROBE_FAIL: openai|DNS_UNKNOWN: 解析器未核实|CLAUDE_RETRY: 等待复检'
Assert-Value $snapshot.warnings.Count 5
$state.warnings = @('PROBE_FAIL: claude','COVERAGE: 主探针不足')
Assert-Value (@(Get-PanelWarnings $state.warnings) -join '|') 'PROBE_FAIL: claude|COVERAGE: 主探针不足'
$state.warnings = @()
$state.probes[0].ok = $true; $state.probes[0].fallback = $true
Assert-Panel 'warn' '数据不足'
$state.probes[0].fallback = $false; $state.verdict = 'unknown'
Assert-Panel 'warn' '数据不足'
$state.verdict = 'fail'; $state.lastVerdictOk = $false
Assert-Panel 'bad' '检测异常'
$state.blocked = $true; $state.enforcement = 'pending'
Assert-Panel 'warn' '正在熔断'
$state.enforcement = 'blocked'
Assert-Panel 'bad' '已熔断'
$state.lastProblems = @('CLAUDE_UNREACHABLE: 连续两轮失败')
$state.okStreak = 1
Assert-Value (Get-Snapshot).problems[0] 'CLAUDE_UNREACHABLE: 连续两轮失败'
Assert-Value (Get-PanelSummary (Get-Snapshot)).sub '恢复检查已通过 1 / 3 轮'
$state.recoveryGoal = 2
Assert-Panel 'bad' '已熔断'
Assert-Value (Get-PanelSummary (Get-Snapshot)).sub '恢复检查已通过 1 / 2 轮'
$state.recoveryGoal = [long]3
$Cfg.autoRecover.okChecks = 2
Assert-Value (Get-PanelSummary (Get-Snapshot)).sub '恢复检查已通过 1 / 3 轮'
$state.recoveryGoal = 0
Assert-Value (Get-PanelSummary (Get-Snapshot)).sub '恢复检查已通过 1 / 2 轮'
$Cfg.autoRecover.okChecks = 3
$state.Remove('recoveryGoal')
$state.okStreak = 0
$state.lastProblems = @()
$state.enforcement = 'error'; $state.enforcementError = 'fixture'
Assert-Panel 'bad' '执行失败'
$state.blocked = $false; $state.verdict = 'pass'; $state.enforcement = 'clear'; $state.enforcementError = ''
Assert-Panel 'warn' '数据不足'
$state.lastVerdictOk = $true; $state.firewall.status = 'missing'
Assert-Panel 'warn' '防火墙规则缺失'
$state.firewall.status = 'unknown'
Assert-Panel 'warn' '防火墙待核实'
$state.firewall.status = 'ok'; $state.dns.servers = @()
Assert-Panel 'warn' '数据不足'
Assert-Value (Get-DnsRow $state.dns)[1] '未知'
$state.dns.servers = @('192.0.2.2')
foreach ($note in @('stun-no-response','no-public-mapping')) {
  $state.webrtc.note = $note
  Assert-Panel 'warn' '数据不足'
  Assert-Value (Get-StunRow $state.webrtc)[1] '未知'
}
$state.webrtc.note = 'maps-to-tunnel-exit'
$previousStun = $state.webrtc
$state.webrtc = @{enabled=$true; ts=$sample; status='blocked'; ip=''; note='clash-reject'; rejectVerified=$true; firewallVerified=$true}
Assert-Panel 'ok' '本轮检测通过'
Assert-Value (Get-PanelSummary (Get-Snapshot)).sub '守护运行中 · STUN 已阻断'
$row = Get-StunRow $state.webrtc
Assert-Value ($row[0].StartsWith('Node UDP 19302 命中 Clash 拒绝规则')) $true
Assert-Value $row[1] '已阻断'
Assert-Value $row[2] $B_MUTED
foreach ($key in @('rejectVerified','firewallVerified','ip','status','note','enabled')) {
  $saved = $state.webrtc[$key]
  $state.webrtc.Remove($key)
  Assert-Panel 'warn' '数据不足'
  Assert-Value (Get-StunRow $state.webrtc)[1] '未知'
  $state.webrtc[$key] = $saved
}
foreach ($key in @('rejectVerified','firewallVerified')) {
  foreach ($invalid in @($false, 'true', 1)) {
    $state.webrtc[$key] = $invalid
    Assert-Panel 'warn' '数据不足'
    Assert-Value (Get-StunRow $state.webrtc)[1] '未知'
  }
  $state.webrtc[$key] = $true
}
$state.webrtc.ip = '192.0.2.1'
Assert-Panel 'warn' '数据不足'
Assert-Value (Get-StunRow $state.webrtc)[1] '未知'
$state.webrtc.ip = ''
$state.webrtc.enabled = $false
Assert-Value (Get-StunRow $state.webrtc)[1] '停用'
Assert-Panel 'warn' '数据不足'
$state.webrtc.enabled = $true
$state.firewall.status = 'missing'
Assert-Panel 'warn' '防火墙规则缺失'
$state.firewall.status = 'ok'
$state.probes[0].ok = $false
Assert-Panel 'warn' '数据不足'
$state.probes[0].ok = $true
$state.blocked = $true; $state.enforcement = 'blocked'
Assert-Panel 'bad' '已熔断'
$state.blocked = $false; $state.enforcement = 'clear'
$state.webrtc = $previousStun
$state.warnings = @('diagnostic')
Assert-Panel 'warn' '检测有提示'
$state.warnings = @()
$manual = @{ts=$stamp; verdict='fail'; problems=@('fixture')}
Assert-Value ((Format-Verdict $manual)[0] -match '检测异常') $true
Assert-Panel 'ok' '本轮检测通过'
$state.lastCheck = $now.AddMinutes(-5).ToString('o')
Assert-Panel 'warn' '检测已过期'
$state.lastCheck = $sample; $beat.startedAt = $stamp; $beat.pid++
Assert-Panel 'warn' '正在启动'
$script:WaitingSince = $now.AddMinutes(-3)
Assert-Panel 'warn' '启动超时'
$beat.ts = $old
Assert-Panel 'off' '守护未运行'
$state.verdict = $null
Assert-Panel 'warn' '旧版状态 · 待重启更新'
$state = $null
Assert-Panel 'off' '守护未运行'
Write-Output ('Dashboard offline checks passed: ' + $script:checks)
