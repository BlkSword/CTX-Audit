# CTX-Audit Console 一键启动脚本
#
#   .\scripts\start-console.ps1                # 启动（缺 node_modules/dist 时自动补齐）
#   .\scripts\start-console.ps1 -Port 4319     # 指定端口
#   .\scripts\start-console.ps1 -Build         # 强制重新构建前端
#   .\scripts\start-console.ps1 -Check         # 类型检查与测试，不启动（慢）
#
# 独立 Console 与 DSH 内嵌（/console）共用同一 API 实现与 workspace 注册表。

[CmdletBinding()]
param(
    [int]$Port = 4317,
    [string]$HostAddress = '127.0.0.1',
    [switch]$Build,
    [switch]$Check,
    [string]$AuditBin
)

$ErrorActionPreference = 'Stop'
$ConsoleRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $ConsoleRoot 'package.json'))) {
    $ConsoleRoot = Join-Path (Split-Path -Parent $PSScriptRoot) 'console'
}
$ConsoleDir = if (Test-Path (Join-Path $ConsoleRoot 'console\package.json')) {
    Join-Path $ConsoleRoot 'console'
} else {
    $ConsoleRoot
}

Write-Host "[ctx-console] workspace: $ConsoleDir"

if (-not (Test-Path (Join-Path $ConsoleDir 'node_modules'))) {
    Write-Host '[ctx-console] installing dependencies…'
    Push-Location $ConsoleDir
    try { npm install --no-audit --no-fund } finally { Pop-Location }
}

if ($Build -or -not (Test-Path (Join-Path $ConsoleDir 'dist\index.html'))) {
    Write-Host '[ctx-console] building SPA…'
    Push-Location $ConsoleDir
    try { npx vite build } finally { Pop-Location }
}

# Typecheck and tests are the slow half of this script (one to two minutes),
# and running them on every start makes checking the console feel expensive
# enough to skip. They run under -Check, which is the mode for verifying that
# a change is sound; a plain start only has to boot what is already built.
if ($Check) {
    Push-Location $ConsoleDir
    try {
        Write-Host '[ctx-console] typecheck…'
        # vue-tsc, not tsc: plain tsc does not read .vue files, so it would pass
        # without checking anything the console is actually made of.
        npx vue-tsc --noEmit
        if ($LASTEXITCODE -ne 0) { throw 'typecheck failed' }

        Write-Host '[ctx-console] tests…'
        # PowerShell does not expand the glob for a native command, and the test
        # runner treats a bare directory as a single (failing) test file, so the
        # list is built here.
        $testFiles = Get-ChildItem (Join-Path $ConsoleDir 'tests') -Filter '*.test.mjs' |
            ForEach-Object { $_.FullName }
        if ($testFiles.Count -gt 0) {
            node --test @testFiles
            if ($LASTEXITCODE -ne 0) { throw 'tests failed' }
        }
    } finally {
        Pop-Location
    }
    Write-Host '[ctx-console] check-only mode: not starting the server'
    exit 0
}

if ($AuditBin) { $env:CTX_AUDIT_BIN = $AuditBin }
$env:CTX_CONSOLE_PORT = "$Port"
$env:CTX_CONSOLE_HOST = $HostAddress

# The agent runtime the console drives. Defaults to the repo's ctxh launcher,
# but on Windows that launcher is a bash script and the bash on PATH is often
# WSL -- which starts a Linux distro instead of running the script. Use the
# .cmd shim, which finds Git Bash first.
if (-not $env:CTX_CONSOLE_AGENT_RUNNER) {
    $repoRoot = Split-Path -Parent $ConsoleDir
    $shim = Join-Path $repoRoot 'harness\bin\ctxh.cmd'
    $sh = Join-Path $repoRoot 'harness\bin\ctxh'
    if ($IsWindows -and (Test-Path $shim)) {
        $env:CTX_CONSOLE_AGENT_RUNNER = $shim
    } elseif (Test-Path $sh) {
        $env:CTX_CONSOLE_AGENT_RUNNER = $sh
    }
}
if (-not $env:CTX_CONSOLE_DSH_HOME) {
    $env:CTX_CONSOLE_DSH_HOME = Join-Path $HOME '.ctxh'
}

Write-Host "[ctx-console] starting on http://${HostAddress}:${Port}"
Push-Location $ConsoleDir
try { node server/index.mjs } finally { Pop-Location }
