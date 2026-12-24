[CmdletBinding()]
param(
    [Parameter()]
    [string]$TargetRoot = (Get-Location).Path,

    [Parameter()]
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$packageRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$sourceAgents = Join-Path $packageRoot 'AGENTS.md'
$sourceSkill = Join-Path $packageRoot 'skills\problem-solving'

if (-not (Test-Path -LiteralPath $sourceAgents -PathType Leaf)) {
    throw "分享包缺少 AGENTS.md：$sourceAgents"
}

if (-not (Test-Path -LiteralPath $sourceSkill -PathType Container)) {
    throw "分享包缺少 problem-solving Skill：$sourceSkill"
}

$resolvedTargetRoot = [IO.Path]::GetFullPath($TargetRoot)
$codexHome = if ([string]::IsNullOrWhiteSpace($env:CODEX_HOME)) {
    Join-Path $HOME '.codex'
} else {
    [IO.Path]::GetFullPath($env:CODEX_HOME)
}

$targetAgents = Join-Path $resolvedTargetRoot 'AGENTS.md'
$targetSkill = Join-Path $codexHome 'skills\problem-solving'

if ((Test-Path -LiteralPath $targetAgents) -and -not $Force) {
    throw "目标 AGENTS.md 已存在：$targetAgents。需要覆盖时请显式添加 -Force。"
}

if ((Test-Path -LiteralPath $targetSkill) -and -not $Force) {
    throw "目标 Skill 已存在：$targetSkill。需要覆盖时请显式添加 -Force。"
}

New-Item -ItemType Directory -Force -Path $resolvedTargetRoot | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $codexHome 'skills') | Out-Null

Copy-Item -LiteralPath $sourceAgents -Destination $targetAgents -Force:$Force
Copy-Item -LiteralPath $sourceSkill -Destination $targetSkill -Recurse -Force:$Force

Write-Output "已安装 AGENTS.md：$targetAgents"
Write-Output "已安装 problem-solving Skill：$targetSkill"
