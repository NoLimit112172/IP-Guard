# IP-Guard network checks. Only a worker or a manual check calls these functions.
$script:Nl = [string][char]10
$script:GeoCache = @{}
$script:DohCache = @{}
$script:Proxy = ''
$script:Route = 'system'
$script:ProbeSerial=$false
function Get-SystemProxy {
  $k=Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
  if ($k.ProxyEnable -eq 1) {
    $p=([string]$k.ProxyServer).Trim()
    if($p -match '=') {
      if($p -notmatch '(?:^|;)\s*https=([^;]+)'){throw '无法识别 HTTPS 代理'}
      $p=$Matches[1].Trim()
    }
    if(!$p){throw '系统代理为空'}
    if($p -notmatch '://'){ $p='http://'+$p }
    $uri=[uri]$p
    if(!$uri.IsAbsoluteUri -or !$uri.Host -or $uri.UserInfo -or $uri.Scheme -notin @('http','https','socks5','socks5h')){throw '不支持该代理格式'}
    return $p
  }
  if($k.AutoConfigURL){throw 'PAC 代理未验证'}
  return ''
}

function Invoke-Curl([string]$url,[int]$timeoutSec=8,[string]$resolveHost='',[string]$resolveIp='',[string[]]$headers=@(),[bool]$follow=$true,[switch]$ClaudeRecovery) {
  # Keep the route fixed. -q disables curlrc. The guard never falls back behind the user's back.
  if($url -notmatch '^https://'){return ''}
  if($script:RoundDeadline) {
    $timeoutSec=[Math]::Min($timeoutSec,[int][Math]::Floor(($script:RoundDeadline-(Get-Date)).TotalSeconds))
    if($timeoutSec -le 0){return ''}
  }
  $a=@('-q','--silent','--fail','--proto','=https','--proto-redir','=https','--connect-timeout',$(if($url -ceq 'https://claude.ai/cdn-cgi/trace'){'9'}else{'7'}),'--max-time',[string]$timeoutSec,'--max-filesize','1048576')
  if($script:Route -eq 'proxy' -and !$script:Proxy){throw '缺少预期的系统代理'}
  if($ClaudeRecovery){
    if($url -cne 'https://claude.ai/cdn-cgi/trace' -or $script:Route -ne 'proxy' -or !$script:Proxy -or
       ([uri]$script:Proxy).Scheme -ne 'http' -or !([uri]$script:Proxy).IsLoopback){return ''}
    # Only the CONNECT destination changes. Keep the original URL, SNI and TLS validation.
    $a+=@('--connect-to','claude.ai:443:platform.claude.com:443')
  }elseif ($follow) {$a+=@('-L','--max-redirs','3')}
  if ($script:Proxy) {$a+=@('--proxy',$script:Proxy)}
  if ($resolveHost -and $resolveIp -and !$script:Proxy) {$a+=@('--resolve',($resolveHost+':443:'+$resolveIp))}
  foreach ($h in $headers) {$a+=@('-H',$h)}
  $a+=@('--url',$url)
  $prev=$ErrorActionPreference
  try {
    $ErrorActionPreference='Continue'
    $out=& (Join-Path $env:SystemRoot 'System32\curl.exe') @a 2>$null
    $script:LastCurlExit=[int]$LASTEXITCODE
    if ($LASTEXITCODE -eq 0){return ($out -join $script:Nl)}
  } finally {$ErrorActionPreference=$prev}
  return ''
}
function ConvertFrom-Trace([string]$txt) {
  $h = @{}
  if (-not $txt) { return $h }
  foreach ($line in ($txt -split $Script:Nl)) {
    $l = $line.Trim()
    if ($l -match '^([a-zA-Z_]+)=(.*)$') { $h[$Matches[1]] = $Matches[2].Trim() }
  }
  return $h
}

function Resolve-ViaDoh([string]$name,[switch]$AllRecords) {
  if (-not $name) { return '' }
  if ($Script:DohCache.ContainsKey($name)) {
    $e = $Script:DohCache[$name]
    if ($e.exp -gt (Get-Date)) { if($AllRecords){return $e.addresses};return $e.ip }
  }
  $ip = ''
  $url = 'https://cloudflare-dns.com/dns-query?name=' + $name + '&type=A'
  $addresses=@()
  $txt = Invoke-Curl $url 6 '' '' @('accept: application/dns-json') $false
  if ($txt) {
    try {
      $j = $txt | ConvertFrom-Json
      if($j.Status -ne 0 -or $j.TC){return ''}
      foreach ($a in @($j.Answer)) {
        if ($a -and $a.type -eq 1) {
          if(!(Test-IsPublicIp ([string]$a.data))){return ''}
          $addresses+=[string]$a.data
        }
      }
      $addresses=@($addresses | Sort-Object -Unique)
      if($addresses.Count){$ip=$addresses[0]}
    } catch { return '' }
  }
  $Script:DohCache[$name] = @{ ip = $ip; addresses=$addresses; exp = (Get-Date).AddMinutes(10) }
  if($AllRecords){return $addresses}
  return $ip
}

function Get-Geo([string]$ip) {
  if (-not $ip) { return @{ cc = ''; country = ''; isp = '' } }
  if ($Script:GeoCache.ContainsKey($ip)) { return $Script:GeoCache[$ip] }
  $g = @{ cc = ''; country = ''; isp = ''; src = '' }
  $txt = Invoke-Curl ('https://ip.net.coffee/api/geoip/' + $ip) 8
  if ($txt) {
    try {
      $j = $txt | ConvertFrom-Json
      $g.cc = ([string]$j.country_code).ToLower()
      $g.country = [string]$j.country
      $g.isp = [string]$j.isp
      $g.src = 'ip.net.coffee'
    } catch { }
  }
  if (-not $g.cc) {
    $txt2 = Invoke-Curl ('https://ipinfo.io/' + $ip + '/json') 8
    if ($txt2) {
      try {
        $j2 = $txt2 | ConvertFrom-Json
        $g.cc = ([string]$j2.country).ToLower()
        $g.country = [string]$j2.country
        $g.isp = [string]$j2.org
        $g.src = 'ipinfo'
      } catch { }
    }
  }
  if ($g.cc) { $Script:GeoCache[$ip] = $g }
  return $g
}

function Get-GeoBatch([string[]]$ips) {
  $uniq = @($ips | Where-Object { $_ } | Select-Object -Unique)
  $todo = @($uniq | Where-Object { -not $Script:GeoCache.ContainsKey($_) })
  if ($todo.Count -gt 0) {
    $endpoint='https://ip.net.coffee/api/geoip-batch?ips=' + ($todo -join ',')
    $script:LastCurlExit=$null
    $txt=Invoke-Curl $endpoint 10
    # Retry the very same lookup once on a transport failure only. Never
    # replace a real response or extend the existing round deadline.
    if(!$txt -and $script:LastCurlExit -in @(28,35,52,55,56) -and $script:RoundDeadline -and
        ($script:RoundDeadline-(Get-Date)).TotalSeconds -ge 9){
      Start-Sleep -Milliseconds 400
      $txt=Invoke-Curl $endpoint 8
    }
    if ($txt) {
      try {
        $j = $txt | ConvertFrom-Json
        foreach ($p in $j.PSObject.Properties) {
          $Script:GeoCache[$p.Name] = @{ cc = ([string]$p.Value.country_code).ToLower(); country = [string]$p.Value.country; isp = [string]$p.Value.isp; src = 'ip.net.coffee' }
        }
      } catch { }
    }
  }
  $map = @{}
  foreach ($ip in $uniq) { if ($Script:GeoCache.ContainsKey($ip)) { $map[$ip] = $Script:GeoCache[$ip] } }
  return $map
}


function Test-IsIPv6([string]$ip) {
  $parsed=$null
  return ([ipaddress]::TryParse($ip,[ref]$parsed) -and $parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6)
}
function Test-IsPublicIp([string]$ip) {
  $value=$null
  if($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or ![ipaddress]::TryParse($ip,[ref]$value) -or $value.ToString() -ne $ip){return $false}
  $o=$value.GetAddressBytes()
  if($o[0] -in @(0,10,127) -or $o[0] -ge 224){return $false}
  if($o[0] -eq 169 -and $o[1] -eq 254){return $false}
  if($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31){return $false}
  if($o[0] -eq 192 -and ($o[1] -eq 168 -or ($o[1] -eq 0 -and $o[2] -in @(0,2)))){return $false}
  if($o[0] -eq 100 -and $o[1] -ge 64 -and $o[1] -le 127){return $false}
  if($o[0] -eq 198 -and ($o[1] -in @(18,19) -or ($o[1] -eq 51 -and $o[2] -eq 100))){return $false}
  if($o[0] -eq 203 -and $o[1] -eq 0 -and $o[2] -eq 113){return $false}
  return $true
}
function Test-CountryAllowed([string]$cc) {
  $u = ([string]$cc).ToUpper()
  $list = @($Script:Cfg.allowedCountries)
  if ($list -contains '*') {
    # '*' = any Claude-supported region (official Supported Regions Policy).
    # Fail closed on unknown/empty country codes.
    if (-not $u) { return $false }
    return (@($Script:Cfg.claudeSupportedCountries) -contains $u)
  }
  return ($list -contains $u)
}
function Test-DnsLeak {
  $r = @{ ts = (Get-Date).ToString('o'); enabled = $true; servers = @(); bad = @(); note = ''; status='unknown'; geoMissing=0 }
  if (-not $Script:Cfg.dns.enabled) { $r.enabled = $false; return $r }
  $chars = 'abcdefghijklmnopqrstuvwxyz0123456789'
  $tok = -join ((1..20) | ForEach-Object { $chars[(Get-Random -Maximum 36)] })
  for ($k = 1; $k -le 2; $k++) {
    $null = Invoke-Curl ('https://' + $tok + '-' + $k + '.d.ip.net.coffee/pixel.gif?x=' + (Get-Random)) 3
  }
  if($script:RoundDeadline -and (Get-Date) -ge $script:RoundDeadline){$r.note='timeout';return $r}
  Start-Sleep -Milliseconds 1200
  $servers = @()
  for ($i = 0; $i -lt 3; $i++) {
    $txt = Invoke-Curl ('https://ip.net.coffee/api/dns/result/' + $tok) 6
    if ($txt) {
      try {
        $j = $txt | ConvertFrom-Json
        $servers = @($j.dns_servers | Where-Object { $_ })
      } catch { }
    }
    if ($servers.Count -gt 0) { break }
    if($script:RoundDeadline -and (Get-Date) -ge $script:RoundDeadline){break}
    Start-Sleep -Milliseconds 800
  }
  $r.servers = @($servers)
  if ($servers.Count -eq 0) { $r.note = 'no-resolver-observed'; return $r }
  $bad = @()
  $servers=@($servers | Where-Object { $x=$null; [ipaddress]::TryParse([string]$_,[ref]$x) } | Select-Object -Unique -First 30)
  if(!$servers.Count){$r.note='no-valid-resolver';return $r}
  $geos = Get-GeoBatch $servers
  foreach ($s in $servers) {
    $g = $null
    if ($geos.ContainsKey([string]$s)) { $g = $geos[[string]$s] }
    if (!$g -or !$g.cc){$r.geoMissing++;continue}
    if ($g -and $g.cc -and $Script:Cfg.dns.failOnCn -and $g.cc -eq 'cn') { $bad += ([string]$s + '(' + $g.isp + ')') }
  }
  $r.bad = $bad
  if($bad.Count){$r.status='leak'}
  elseif($r.geoMissing){$r.note='resolver-geo-incomplete'}
  else {$r.status='ok'}
  return $r
}

function Test-WebRtc([string[]]$expectIps) {
  $r=@{ts=(Get-Date).ToString('o'); enabled=[bool]$script:Cfg.webrtc.enabled; status='unknown'; ip=''; note=''; mismatchCount=0}
  if(!$r.enabled){return $r}
  $probe=Join-Path $script:Root 'probe-stun.mjs'
  $pending=Join-Path $script:Root 'probe-stun.next.mjs'
  if([IO.File]::Exists($pending)){
    if((Get-FileHash -LiteralPath $pending).Hash -ne '2A566542F72A1DCC85955CC762FFA3AC878297F3757003176976ADE576231548'){$r.note='probe-error';return $r}
    $probe=$pending
  }
  if(!(Test-Path -LiteralPath $probe)){ $r.note='probe-missing';return $r }
  if($script:RoundDeadline -and ($script:RoundDeadline-(Get-Date)).TotalSeconds -lt 5){$r.note='stun-timeout';return $r}
  $node=Join-Path $env:ProgramFiles 'nodejs\node.exe'
  if(!(Test-Path -LiteralPath $node)){$r.note='node-missing';return $r}
  try {
    $out=& $node $probe ([string]$script:Cfg.webrtc.stunServer) ([string]$script:Cfg.webrtc.stunPort) ([string]$script:Cfg.webrtc.timeoutMs) 2>$null | Out-String
    $j=$out | ConvertFrom-Json
    if($j.status -eq 'blocked' -and $j.rejectVerified -is [bool] -and $j.rejectVerified -and !$j.ok -and !$j.mapped -and
       $script:Cfg.webrtc.stunServer -eq 'stun.l.google.com' -and [int]$script:Cfg.webrtc.stunPort -eq 19302){
      # An observed probe denial alone cannot attest to the Desktop firewall.
      $fw=(& (Join-Path $script:Root 'firewall-audit.ps1') | Out-String | ConvertFrom-Json)
      if($fw.status -eq 'ok' -and $fw.udp -and $fw.ipv4 -and $fw.ipv6){
        $r.status='blocked';$r.note='clash-reject';$r.rejectVerified=$true;$r.firewallVerified=$true
        $r.ts=(Get-Date).ToString('o')
      }else{$r.note='firewall-unverified'}
      return $r
    }
    if(!$j -or $j.ok -ne $true){$r.note=if($j.timeout){'stun-timeout'}else{'stun-unavailable'};return $r}
  } catch {$r.note='probe-error';return $r}
  $ip=[string]$j.mapped.ip
  if(!(Test-IsPublicIp $ip)){ $r.note='no-public-mapping';return $r }
  $r.ip=$ip
  if(!@($expectIps).Count){$r.note='no-reference';return $r}
  if(@($expectIps) -contains $ip){$r.status='protected';$r.note='maps-to-tunnel-exit';return $r}
  $r.note='stun-mismatch'
  return $r
}

function Test-VerifiedReject($sample) {
  return ($sample.enabled -is [bool] -and $sample.enabled -and $sample.status -eq 'blocked' -and
          $sample.note -eq 'clash-reject' -and $sample.ip -is [string] -and $sample.ip.Length -eq 0 -and
          $sample.rejectVerified -is [bool] -and $sample.rejectVerified -and
          $sample.firewallVerified -is [bool] -and $sample.firewallVerified -and
          $script:Cfg.webrtc.stunServer -eq 'stun.l.google.com' -and [int]$script:Cfg.webrtc.stunPort -eq 19302)
}
function Test-SampleDue($sample,[int]$seconds) {
  if(!$sample -or !$sample.ts -or !$sample.enabled -or !$sample.status -or ($sample.status -eq 'unknown' -and ($sample.note -ne 'stun-mismatch' -or $script:Cfg.webrtc.blockOnMismatch))){return $true}
  try {$age=((Get-Date)-[datetime]::Parse([string]$sample.ts)).TotalSeconds; return ($age -lt 0 -or $age -ge $seconds)}catch{return $true}
}
function New-UnknownVerdict([string]$why) {
  return @{roundId=[guid]::NewGuid().ToString('N');ts=(Get-Date).ToString('o');ok=$false;verdict='unknown';probes=@();problems=@();warnings=@($why);dns=$null;webrtc=$null;criticalOk=$false;route='unknown'}
}

function Invoke-ExitProbe($p,$required,$blockedNow,$timeout) {
    $entry=@{name=[string]$p.name;ip='';loc='';ok=$false;url=[string]$p.url;path=$script:Route;fallback=$false;recovery=$false}
    $canRecover=($blockedNow -and $p.name -eq 'claude' -and $p.kind -eq 'trace' -and
      $p.url -ceq 'https://claude.ai/cdn-cgi/trace' -and $script:Route -eq 'proxy' -and
      $script:Proxy -and ([uri]$script:Proxy).Scheme -eq 'http' -and ([uri]$script:Proxy).IsLoopback)
    $claudeTrace=($p.name -eq 'claude' -and $p.kind -eq 'trace' -and $p.url -ceq 'https://claude.ai/cdn-cgi/trace')
    if($claudeTrace -and [int]$script:Cfg.failClosed.claudeTimeoutSec -gt 0){
      $timeout=[Math]::Max(2,[Math]::Min(12,[int]$script:Cfg.failClosed.claudeTimeoutSec))
    }
    $followFlag=($p.follow -ne $false -and !$claudeTrace)
    $entry.attempts=0;$entry.curlExit=$null
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $rh='';$dohIp=''
    if($blockedNow -and $p.resolve -and !$script:Proxy) {
      $rh=[string]$p.resolve
      $dohIp=Resolve-ViaDoh $rh
    }
    $urls=@([string]$p.url)
    if($p.name -in $required -or $canRecover){$urls+=[string]$p.url}
    $fb=[string]$script:Cfg.probeFallback.([string]$p.name)
    if($fb -and $p.name -notin $required){$urls+=$fb}
    $attempt=0
    foreach($url in $urls){
      $attempt++
      if($claudeTrace -and $attempt -gt 1 -and !$canRecover){Start-Sleep -Milliseconds 1100}
      $script:LastCurlExit=$null
      $entry.attempts=$attempt
      $entry.url=$url
      $entry.fallback=($url -ne $p.url)
      if($canRecover -and $attempt -eq 2){
        $original=@(Resolve-ViaDoh 'claude.ai' -AllRecords)
        $alternate=@(Resolve-ViaDoh 'platform.claude.com' -AllRecords)
        if(!$original.Count -or !$original[0] -or ($original -join ',') -cne ($alternate -join ',')){continue}
        $txt=Invoke-Curl $url $timeout '' '' @() $false -ClaudeRecovery
      }else{
        $txt=Invoke-Curl $url $timeout $rh $dohIp @() ($followFlag -and !$canRecover)
      }
      $entry.curlExit=$script:LastCurlExit
      if(!$txt){continue}
      if($p.kind -eq 'trace'){
        $h=ConvertFrom-Trace $txt
        if($claudeTrace -and $h['h'] -ne 'claude.ai'){continue}
        $ip=[string]$h['ip']
        if($h['loc'] -match '^[A-Za-z]{2}$'){$entry.loc=([string]$h['loc']).ToUpperInvariant()}
      }else{
        $ip=''
        if($txt -match '(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])'){$ip=$Matches[1]}
      }
      if((Test-IsPublicIp $ip) -or (Test-IsIPv6 $ip)){$entry.ip=$ip;$entry.ok=$true;$entry.recovery=($canRecover -and $attempt -eq 2);break}
    }

  $entry.elapsedMs=$timer.ElapsedMilliseconds
  return $entry
}
# Persist only non-passing evidence. A late auxiliary timeout cannot turn a
# known Claude miss into an empty round, or invalidate a confirmed leak.
function Save-CheckEvidence($sample){
  if(!$script:EvidenceFile){return}
  $copy=$sample.Clone()
  $copy.ok=$false;$copy.criticalOk=$false
  $copy.urgent=($copy.problems.Count -gt 0)
  if($copy.urgent){$copy.verdict='fail'}
  else{$copy.verdict='unknown';$copy.warnings+= 'PARTIAL_CHECK: 辅助检查未完成'}
  $script:SavedEvidence=$copy
  Write-GuardJson $script:EvidenceFile $copy
}
function Get-ExitConflicts($good){
  $ips=@($good | ForEach-Object {$_.ip} | Select-Object -Unique)
  if($ips.Count -gt 1){'IP_MISMATCH: 出口不一致 '+(($good | ForEach-Object {$_.name}) -join ', ')}
  if(@($ips | Where-Object {Test-IsIPv6 $_}).Count){'IPV6_EXIT: 观测到 IPv6 出口'}
}
function Invoke-ExitGroup($required,$blockedNow,$timeout,$round){
  $items=@($script:Cfg.probes | Where-Object {$_.enabled -ne $false})
  if($script:ProbeSerial){
    foreach($p in $items){Invoke-ExitProbe $p $required $blockedNow $timeout}
    return
  }
  # Only the fixed probe function is executed. Inputs are never inserted into source code.
  $pool=[runspacefactory]::CreateRunspacePool(1,4)
  $jobs=@()
  try{
    $pool.Open()
    foreach($p in $items){
      $ps=[powershell]::Create()
      $ps.RunspacePool=$pool
      $work={
        param($root,$cfg,$fixedProxy,$fixedRoute,$item,$need,$blocked,$sec,$deadline)
        $ErrorActionPreference='Stop'
        . (Join-Path $root 'checks.ps1')
        $script:Cfg=$cfg;$script:Proxy=$fixedProxy;$script:Route=$fixedRoute
        $script:RoundDeadline=$deadline
        Invoke-ExitProbe $item $need $blocked $sec
      }
      [void]$ps.AddScript($work.ToString()).AddArgument($script:Root).AddArgument($script:Cfg).AddArgument($script:Proxy).AddArgument($script:Route).AddArgument($p).AddArgument($required).AddArgument($blockedNow).AddArgument($timeout).AddArgument($script:RoundDeadline)
      $jobs+=@{pipeline=$ps;token=$ps.BeginInvoke()}
    }
    $pending=$jobs.Count
    $seen=@()
    while($pending -gt 0){
      foreach($job in $jobs){
        if($job.answer -or !$job.token.IsCompleted){continue}
        $entries=$job.pipeline.EndInvoke($job.token)
        if($job.pipeline.HadErrors -or $entries.Count -ne 1){throw '并行检测异常'}
        $job.answer=$entries[0];$pending--
        if($round -and $job.answer.ok -and $job.answer.path -eq $script:Route){
          $seen+=$job.answer
          $conflicts=@(Get-ExitConflicts $seen)
          if($conflicts.Count){
            $early=$round.Clone();$early.probes=$seen;$early.problems=$conflicts
            Save-CheckEvidence $early
            return $seen
          }
        }
      }
      if($pending){Start-Sleep -Milliseconds 80}
    }
    foreach($job in $jobs){$job.answer}
  }finally{
    foreach($job in $jobs){$job.pipeline.Dispose()}
    $pool.Dispose()
  }
}

function Invoke-FullCheck($prior,[switch]$Refresh) {
  $script:RoundDeadline=(Get-Date).AddSeconds([Math]::Max(8,([int]$script:Cfg.roundTimeoutSec - 4)))
  $script:SavedEvidence=$null
  $v=New-UnknownVerdict ''
  $v.warnings=@()
  # In this worker only, remove inherited curl proxy overrides and NO_PROXY bypasses.
  foreach($key in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY'){[Environment]::SetEnvironmentVariable($key,$null,'Process')}
  try {$script:Proxy=Get-SystemProxy}catch{return New-UnknownVerdict 'PROXY_UNKNOWN: 无法核对系统代理'}
  $script:Route=if($script:Proxy){'proxy'}else{'system'}
  $v.route=$script:Route
  $timeout=[Math]::Max(2,[Math]::Min(12,[int]$script:Cfg.requestTimeoutSec))
  $required=@($script:Cfg.requiredProbes | Where-Object {$_})
  if(!$required.Count){$required=@('claude')}
  $min=[Math]::Max(2,[int]$script:Cfg.minSuccessfulProbes)
  $blockedNow=[bool]$prior.blocked
  $mustRefresh=$Refresh -or $blockedNow -or $prior.criticalOk -ne $true -or $prior.route -ne $v.route
  $uncertain=$false
  foreach($entry in @(Invoke-ExitGroup $required $blockedNow $timeout $v)){
    if($entry.path -ne $script:Route){throw '探针路径与预期不符'}
    if(!$entry.ok){$v.warnings+=('PROBE_FAIL: '+$entry.name)}
    if($entry.fallback -and $entry.ok){$v.warnings+=('FALLBACK: '+$entry.name)}
    $v.probes+=$entry
  }
  $good=@($v.probes | Where-Object {$_.ok})
  $names=@($good | Where-Object {!$_.fallback} | ForEach-Object {$_.name} | Select-Object -Unique)
  $missing=@($required | Where-Object {$_ -notin $names})
  $ips=@($good | ForEach-Object {$_.ip} | Select-Object -Unique)
  if(!$good.Count){$v.problems+='TUNNEL_DOWN: 所有出口探测均失败'; $v.verdict='fail';return $v}
  if($missing.Count -or $names.Count -lt $min){
    $uncertain=$true
    $v.warnings+=('COVERAGE: 主探针不足，缺失必需项 '+($missing -join ','))
  }
  $v.problems+=@(Get-ExitConflicts $good)
  if($v.problems.Count){$v.verdict='fail';return $v}
  if('claude' -in $missing){Save-CheckEvidence $v}
  foreach($ip in $ips){
    $g=Get-Geo $ip
    if(!$g.cc -or $g.cc -notmatch '^[a-z]{2}$'){$uncertain=$true;$v.warnings+='GEO_UNKNOWN: 地区未核实';continue}
    if(!(Test-CountryAllowed $g.cc)){$v.problems+='GEO: 出口地区不在允许列表'}
    $diff=@($good | Where-Object {$_.ip -eq $ip -and $_.loc -and $_.loc -ne $g.cc})
    if($diff.Count){$uncertain=$true; $v.warnings+='GEO_CONFLICT: 地区数据源不一致'}
  }
  $v.criticalOk=(!$uncertain -and !$v.problems.Count)
  if($v.problems.Count){$v.verdict='fail';return $v}
  # After a second observed miss, the controller can block immediately.
  # Geo and HTTP conflicts above always take precedence.
  if(!$blockedNow -and 'claude' -in $missing -and $prior.failStreak -ge 1 -and $prior.route -eq $v.route){
    $previousAge=Get-AgeSeconds $prior.lastComplete
    if($previousAge -ge -5 -and $previousAge -le [int]$script:Cfg.failClosed.staleSec){return $v}
  }
  $oldIps=@($prior.probes | Where-Object {$_.ok} | ForEach-Object {$_.ip} | Select-Object -Unique)
  if($oldIps.Count -ne 1 -or $ips[0] -ne $oldIps[0]){$mustRefresh=$true}
  # DNS and STUN are independent once the reference exits are known.
  $udpJob=$null
  try{
    if(!$script:ProbeSerial -and $script:Cfg.webrtc.enabled -and $script:Cfg.dns.enabled -and $mustRefresh){
      $udpJob=[powershell]::Create()
      $work={
        param($root,$cfg,$refs,$deadline)
        $ErrorActionPreference='Stop'
        . (Join-Path $root 'checks.ps1')
        $script:Root=$root;$script:Cfg=$cfg;$script:RoundDeadline=$deadline
        Test-WebRtc $refs
      }
      [void]$udpJob.AddScript($work.ToString()).AddArgument($script:Root).AddArgument($script:Cfg).AddArgument($ips).AddArgument($script:RoundDeadline)
      $udpToken=$udpJob.BeginInvoke()
    }
    if($script:Cfg.dns.enabled){
      if($mustRefresh -or (Test-SampleDue $prior.dns $script:Cfg.dns.intervalSec)){$v.dns=Test-DnsLeak}else{$v.dns=$prior.dns}
      if($v.dns.status -eq 'leak'){$v.problems+='DNS_LEAK: 检测到规则禁止的解析器';Save-CheckEvidence $v}
      elseif($v.dns.status -ne 'ok'){$uncertain=$true;$v.warnings+='DNS_UNKNOWN: 解析器或归属未能核实'}
    }
    if($script:Cfg.webrtc.enabled -and !$v.problems.Count){
      if($mustRefresh -or (Test-SampleDue $prior.webrtc $script:Cfg.webrtc.intervalSec)){
        if($udpJob){
          $answer=$udpJob.EndInvoke($udpToken)
          if($udpJob.HadErrors -or $answer.Count -ne 1){throw 'UDP 检测异常'}
          $v.webrtc=$answer[0]
        }else{$v.webrtc=Test-WebRtc $ips}
        if($v.webrtc.note -eq 'stun-mismatch' -and $v.criticalOk){
          $v.webrtc.mismatchCount=1
          if(!$Refresh -and $prior.webrtc.note -eq 'stun-mismatch' -and $prior.webrtc.ip -eq $v.webrtc.ip -and $oldIps.Count -eq 1 -and $oldIps[0] -eq $ips[0]){
            $v.webrtc.mismatchCount+=[int]$prior.webrtc.mismatchCount
          }
          if($script:Cfg.webrtc.blockOnMismatch -and $v.webrtc.mismatchCount -ge [Math]::Max(1,[int]$script:Cfg.webrtc.confirmMismatch)){$v.webrtc.status='leak'}
        }
      }else{$v.webrtc=$prior.webrtc}
      if($v.webrtc.status -eq 'leak'){$v.problems+='WEBRTC_LEAK: Node UDP 映射与 HTTP 出口持续不一致'}
      elseif($v.webrtc.status -ne 'protected' -and !(Test-VerifiedReject $v.webrtc)){$uncertain=$true;$v.warnings+=('STUN_UNKNOWN: '+$v.webrtc.note)}
    }
  }finally{if($udpJob){$udpJob.Dispose()}}
  if($v.problems.Count){$v.verdict='fail'}
  elseif(!$uncertain){$v.verdict='pass';$v.ok=$true}
  return $v
}





