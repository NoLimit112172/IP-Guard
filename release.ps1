#Requires -Version 7.2
param([string]$DotNet='dotnet', [string]$NuGetConfig='')
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell on Windows' }
$root=$PSScriptRoot
$out=Join-Path $root 'artifacts'
$build=Join-Path $out ('build-'+[Guid]::NewGuid().ToString('N'))
$payload=Join-Path $build 'payload'
New-Item -ItemType Directory -Path $payload -Force|Out-Null
$props=@('-p:DebugType=none','-p:DebugSymbols=false','-p:PublishRepositoryUrl=false',
    '-p:IncludeSourceRevisionInInformationalVersion=false','-p:EnableSourceLink=false',
    '-p:EnableSourceControlManagerQueries=false',"-p:PathMap=$root=/_/src")
$restore=@()
if ($NuGetConfig){$restore=@('--configfile',(Resolve-Path $NuGetConfig).Path)}
function Invoke-DotNetBuild([string[]]$Arguments){
    & $DotNet @Arguments
    if ($LASTEXITCODE -ne 0){throw 'Build or test failed'}
}
function Publish-GuardProject([string]$Project,[string]$Destination,[string[]]$Extra=@()){
    $native=if ($Project -eq 'IPGuard.ServiceHost'){'false'}else{'true'}
    Invoke-DotNetBuild (@('publish',(Join-Path $root "app\$Project"),'-c','Release','-r','win-x64',
        '--self-contained','true','-v:q','-p:PublishSingleFile=true',"-p:IncludeNativeLibrariesForSelfExtract=$native",
        '-p:EnableCompressionInSingleFile=true','-o',$Destination)+$props+$restore+$Extra)
}
Invoke-DotNetBuild (@('build',(Join-Path $root 'app\IPGuard.sln'),'-c','Release','-v:q')+$props+$restore)
Invoke-DotNetBuild @('run','--no-build','-c','Release','--project',(Join-Path $root 'app\IPGuard.Tests'))
Publish-GuardProject 'IPGuard.App' $payload
Publish-GuardProject 'IPGuard.ServiceHost' $payload
$stun=Join-Path $root 'app\IPGuard.ServiceHost\probe-stun.mjs'
if ((Get-FileHash $stun).Hash -ne '2A566542F72A1DCC85955CC762FFA3AC878297F3757003176976ADE576231548'){throw 'STUN helper integrity check failed'}
Copy-Item -LiteralPath $stun -Destination $payload
$manifest=[ordered]@{}
foreach ($name in 'IP-Guard.exe','IPGuard.ServiceHost.exe','probe-stun.mjs'){
    $manifest[$name]=(Get-FileHash -LiteralPath (Join-Path $payload $name)).Hash
}
if ((Get-ChildItem $payload -Force).Count -ne $manifest.Count){throw 'Unexpected payload'}
[IO.File]::WriteAllText((Join-Path $payload 'manifest.json'),($manifest|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
Publish-GuardProject 'IPGuard.Setup' (Join-Path $build 'setup') @("-p:PayloadDirectory=$payload")
$name='IP-Guard-3.0.0-win-x64-Setup.exe'
$installer=Join-Path $out $name
Copy-Item -LiteralPath (Join-Path $build 'setup\IP-Guard-Setup.exe') -Destination $installer -Force
foreach($test in @(@('--verify-package',0),@('--invalid-command',11))){
    $p=Start-Process -FilePath $installer -ArgumentList $test[0] -WindowStyle Hidden -PassThru -Wait
    if ($p.ExitCode -ne $test[1]){throw "Package self-test failed ($($p.ExitCode))"}
}
$sha=(Get-FileHash $installer).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS.txt'),"$sha  $name"+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
Write-Output "Installer $installer"
Write-Output "Payload $payload"
Write-Output "SHA256 $sha"
