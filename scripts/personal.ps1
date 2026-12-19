# Windows browser editions. Run from PowerShell 7.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Prepare','PrepareInvestigations','Run','HistoryOnly')][string]$Action,
    [Parameter(Mandatory)][string]$ProfileRoot,
    [ValidateRange(1024,65535)][int]$Port=8787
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
$preparing = $Action -in @('Prepare','PrepareInvestigations')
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
        uv sync --locked --python 3.11 --no-dev --extra e5-oidc
        Assert-PersonalCommand 'Install locked core dependencies'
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
        $setup = if ($Action -eq 'PrepareInvestigations') { 'prepare-investigations' } else { 'prepare' }
        & $python -B -m infra.core.personal $setup $ProfileRoot
        Assert-PersonalCommand 'Prepare the new profile'
        [IO.File]::Copy((Join-Path $build 'omniforge.exe'), $binary, $false)
        Write-Host 'Prepared. Run the same command with -Action Run. Use setup-code.txt only at first setup.'
    } else {
        $mode = if ($Action -eq 'HistoryOnly') { 'history-only' } else { 'run' }
        & $python -B -m infra.core.personal $mode $ProfileRoot --port $Port
        Assert-PersonalCommand 'Personal session'
    }
} finally { Pop-Location }
