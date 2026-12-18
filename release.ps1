#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
$source = Join-Path $PSScriptRoot 'ip-guard'
$target = Join-Path $PSScriptRoot 'IP-Guard-2.2.0.zip'
$files = @(
    'check.cmd'
    'checks.ps1'
    'config.json'
    'dashboard.ps1'
    'firewall-audit.ps1'
    'firewall-sync.ps1'
    'firewall-task.ps1'
    'install-firewall.cmd'
    'tests/firewall-sync.test.ps1'
    'tests/firewall-task.test.ps1'
    'guard.ps1'
    'guard.vbs'
    'install.cmd'
    'install.ps1'
    'maintenance.ps1'
    'panel.vbs'
    'probe-stun.mjs'
    'README.md'
    'runtime.ps1'
    'status.cmd'
    'unblock.cmd'
    'uninstall.cmd'
    'uninstall.ps1'
    '启动面板.cmd'
    '快速开始-同学版.txt'
    '自检.cmd'
    '面板.cmd'
    'tests/dashboard.test.ps1'
    'tests/guard.test.ps1'
    'tests/stun.test.mjs'
    'docs/panel.png'
)

function Assert-ReleaseItem([string]$Path, [bool]$Directory) {
    $item = Get-Item -Force -LiteralPath $Path
    if ($item.PSIsContainer -ne $Directory -or $item.LinkType -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw '打包已停止，请检查文件类型、符号链接和目录联接。'
    }
}

Assert-ReleaseItem $PSScriptRoot $true
Assert-ReleaseItem $source $true
Assert-ReleaseItem (Join-Path $source 'tests') $true
Assert-ReleaseItem (Join-Path $source 'docs') $true
$buffer = [IO.MemoryStream]::new()
try {
    $zip = [IO.Compression.ZipArchive]::new($buffer, [IO.Compression.ZipArchiveMode]::Create, $true, [Text.Encoding]::UTF8)
    try {
        foreach ($name in $files) {
            $path = Join-Path $source $name
            Assert-ReleaseItem $path $false
            $data = [IO.File]::ReadAllBytes($path)
            if ($name -eq 'config.json') {
                $config = [Text.Encoding]::UTF8.GetString($data).TrimStart([char]0xFEFF).Replace("`r`n", "`n")
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($config))).Replace('-', '') }
                finally { $sha.Dispose() }
                if ($hash -ne '182301b7fd8c4aa66735d1a30ae858702e991b34c1ad82078a8146f953ef7f6e') { throw '请恢复仓库默认配置后再打包，避免分享个人设置。' }
            }
            $item = $zip.CreateEntry($name)
            # Normalize ZIP times so local file metadata is never published.
            $item.LastWriteTime = [DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero)
            $entry = $item.Open()
            try { $entry.Write($data, 0, $data.Length) } finally { $entry.Dispose() }
        }
    } finally { $zip.Dispose() }
    $outFile = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $buffer.WriteTo($outFile) } finally { $outFile.Dispose() }
} finally { $buffer.Dispose() }
Write-Host '已生成 IP-Guard-2.2.0.zip'
