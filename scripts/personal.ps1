# Windows browser editions. Run from PowerShell 7.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Prepare','PrepareInvestigations','PrepareDefense','PrepareWorkbench','RunWorkbench','PrepareReview','RunReview','Run','HistoryOnly','RunDefense','DefenseHistoryOnly')][string]$Action,
    [Parameter(Mandatory)][string]$ProfileRoot,
    [ValidateRange(1024,65535)][int]$Port=8787,
    [switch]$IncludeDefenseChecks
)
$ErrorActionPreference='Stop'
$repository = Split-Path -Parent $PSScriptRoot
$core = Join-Path $repository 'rebuild'
$python = Join-Path $core '.venv/Scripts/python.exe'
$binary = Join-Path $ProfileRoot 'omniforge.exe'

function Assert-PersonalCommand([string]$Operation) {
    if ($LASTEXITCODE -ne 0) { throw "$Operation failed with exit code $LASTEXITCODE." }
}

if (-not [IO.Path]::IsPathFullyQualified($ProfileRoot)) { throw 'Choose an absolute private profile path.' }
$preparing = $Action -in @('Prepare','PrepareInvestigations','PrepareDefense','PrepareReview','PrepareWorkbench')
if ($IncludeDefenseChecks -and $Action -notin @('PrepareDefense','PrepareReview','PrepareWorkbench')) {
    throw 'Optional local checks require a separate Defense preparation.'
}
if ($Action -in @('RunDefense','DefenseHistoryOnly')) {
    if (!$PSBoundParameters.ContainsKey('Port')) { $Port=8807 }
    if ($Port -in @(8787,8797)) { throw 'Choose a separate browser origin for Defense.' }
}
if ($Action -in @('PrepareWorkbench','RunWorkbench')) {
    if (!$PSBoundParameters.ContainsKey('Port')) { $Port=8827 }
    if ($Port -in @(8787,8788,8797,8798,8807,8808,8817,8818)) { throw 'Choose a separate Workbench port.' }
}
if ($Action -eq 'RunReview') {
    if (!$PSBoundParameters.ContainsKey('Port')) { $Port=8817 }
    if ($Port -in @(8787,8797,8807)) { throw 'Choose a separate browser origin for Review.' }
}
if ($preparing) {
    if (Test-Path -LiteralPath $ProfileRoot) { throw 'Prepare requires a new directory.' }
    Push-Location -LiteralPath (Join-Path $repository 'web')
    $oldExport=$env:NEXT_EXPORT
    $oldTelemetry=$env:NEXT_TELEMETRY_DISABLED
    try {
        $env:NEXT_EXPORT='1'
        $env:NEXT_TELEMETRY_DISABLED='1'
        npm.cmd ci --ignore-scripts --no-audit --no-fund
        Assert-PersonalCommand 'Install locked web dependencies'
        npm.cmd run build
        Assert-PersonalCommand 'Static export'
    } finally {
        $env:NEXT_EXPORT=$oldExport
        $env:NEXT_TELEMETRY_DISABLED=$oldTelemetry
        Pop-Location
    }

    Push-Location -LiteralPath $core
    try {
        # Supplies the already pinned certificate library. OIDC remains disabled.
        if ($Action -eq 'PrepareWorkbench') {
            uv sync --locked --python 3.11 --no-dev --extra e5-oidc --extra workbench
        } else {
            uv sync --locked --python 3.11 --no-dev --extra e5-oidc
        }
        Assert-PersonalCommand 'Install locked core dependencies'
        if ($IncludeDefenseChecks) {
            $base = & $python -I -B -c 'import sys; print(sys._base_executable)'
            Assert-PersonalCommand 'Resolve the core base interpreter'
            uv sync --project infra/defense-tooling --locked --no-dev --no-build --extra sigma --python $base
            Assert-PersonalCommand 'Install optional locked local checks'
        }
    } finally { Pop-Location }

    Push-Location -LiteralPath $repository
    try {
        if (!(Test-Path -LiteralPath 'web/out/cases/index.html')) { throw 'Cases export missing.' }
        # The Go embed directory is generated. Keep an existing build intact.
        $embed = Join-Path $repository 'server/webui/dist'
        $parent = Split-Path -Parent $embed
        if (!(Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
        if ((Get-Item -LiteralPath $parent).LinkType) { throw 'Unexpected linked embed directory.' }
        $new = [Guid]::NewGuid().ToString('N')
        $build = Join-Path ([IO.Path]::GetTempPath()) "omniforge-$new"
        New-Item -ItemType Directory -Path $build | Out-Null
        $previous = Join-Path $build 'prior-ui'
        if (Test-Path -LiteralPath $embed) {
            if ((Get-Item -LiteralPath $embed).LinkType) { throw 'Unexpected linked UI output.' }
            Move-Item -LiteralPath $embed -Destination $previous
        }
        try {
            Copy-Item -LiteralPath 'web/out' -Destination $embed -Recurse
            go build -tags embedui -o (Join-Path $build 'omniforge.exe') ./cmd/omniforge
            Assert-PersonalCommand 'Build Go entry'
        } finally {
            if (Test-Path -LiteralPath $embed) {
                Move-Item -LiteralPath $embed -Destination (Join-Path $build 'ui')
            }
            if (Test-Path -LiteralPath $previous) {
                Move-Item -LiteralPath $previous -Destination $embed
            }
        }
    } finally { Pop-Location }
}
Push-Location -LiteralPath $core
try {
    if ($preparing) {
        $setup = switch ($Action) {
            'PrepareInvestigations' { 'prepare-investigations' }
            'PrepareWorkbench' { 'prepare-workbench' }
            'PrepareReview' { 'prepare-review' }
            'PrepareDefense' { 'prepare-defense' }
            default { 'prepare' }
        }
        & $python -B -m infra.core.personal $setup $ProfileRoot --port $Port
        Assert-PersonalCommand 'Prepare the new profile'
        [IO.File]::Copy((Join-Path $build 'omniforge.exe'), $binary, $false)
        $start = if ($Action -eq 'PrepareWorkbench') { 'RunWorkbench' } elseif ($Action -eq 'PrepareReview') { 'RunReview' } elseif ($Action -eq 'PrepareDefense') { 'RunDefense' } else { 'Run' }
        $portHint = if ($Action -eq 'PrepareWorkbench') { " -Port $Port" } else { "" }
        Write-Host "Prepared. Start with -Action $start$portHint and the same -ProfileRoot. Omit preparation switches. Use setup-code.txt only at first setup."
    } else {
        $mode = switch ($Action) {
            'HistoryOnly' { 'history-only' }
            'DefenseHistoryOnly' { 'defense-history-only' }
            'RunWorkbench' { 'run-workbench' }
            'RunReview' { 'run-review' }
            'RunDefense' { 'run-defense' }
            default { 'run' }
        }
        & $python -B -m infra.core.personal $mode $ProfileRoot --port $Port
        Assert-PersonalCommand 'Personal session'
    }
} finally { Pop-Location }
