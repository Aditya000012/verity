<#
.SYNOPSIS
One-command clean build, isolated install, and sample evaluation for VERITY.

.DESCRIPTION
Creates a fresh isolated Python 3.14 virtual environment outside the repository,
installs VERITY cleanly from pyproject.toml, initializes a clean SQLite WAL
database, executes the bundled sample evaluation end-to-end from outside the
repository directory, exports JSON/CSV reports, verifies audit-log hash-chain
integrity, and exits nonzero on any failure.
#>
[CmdletBinding()]
param(
    [switch]$KeepArtifacts,
    [string]$Wheelhouse = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RunId = [Guid]::NewGuid().ToString("N").Substring(0, 10)
$WorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) "verity_sample_eval_$RunId"
$VenvDir = Join-Path $WorkRoot "venv"
$DbPath = Join-Path $WorkRoot "verity_sample.db"
$JsonReportPath = Join-Path $WorkRoot "sample_audit_report.json"
$CsvReportPath = Join-Path $WorkRoot "sample_findings.csv"

function Resolve-Python314 {
    $candidates = @()
    if (Get-Command py -ErrorAction SilentlyContinue) {
        $py314Path = & py -3.14 -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $py314Path) {
            $candidates += $py314Path.Trim()
        }
    }
    $repoVenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (Test-Path $repoVenvPy) {
        $candidates += $repoVenvPy
    }
    if (Get-Command python -ErrorAction SilentlyContinue) {
        $candidates += (Get-Command python).Source
    }
    foreach ($py in $candidates | Select-Object -Unique) {
        $ver = & $py -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
        if ($LASTEXITCODE -eq 0 -and $ver.Trim() -eq "3.14") {
            return $py
        }
    }
    throw "Python 3.14 is required (requires-python >=3.14,<3.15), but no Python 3.14 interpreter was found."
}

try {
    New-Item -ItemType Directory -Force -Path $WorkRoot | Out-Null
    $BasePython = Resolve-Python314
    Write-Host "[1/6] Creating isolated Python 3.14 venv at $VenvDir (base: $BasePython)"
    & $BasePython -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { throw "Failed to create clean virtual environment." }

    $VenvPython = Join-Path $VenvDir "Scripts\python.exe"
    $VerityExe = Join-Path $VenvDir "Scripts\verity.exe"

    Write-Host "[2/6] Building and installing VERITY from $RepoRoot"
    if ($Wheelhouse) {
        & $VenvPython -m pip install --no-index --find-links $Wheelhouse --no-build-isolation $RepoRoot --quiet
    } else {
        & $VenvPython -m pip install $RepoRoot --quiet
    }
    if ($LASTEXITCODE -ne 0) { throw "Package installation failed." }

    & $VenvPython -m pip check
    if ($LASTEXITCODE -ne 0) { throw "pip check failed." }

    Write-Host "[3/6] Initializing clean environment and running sample evaluation from non-repo CWD ($WorkRoot)"
    Push-Location $WorkRoot
    try {
        & $VerityExe --show-config --db $DbPath
        if ($LASTEXITCODE -ne 0) { throw "--show-config failed." }

        Write-Host "[4/6] Running bundled sample ingestion, policy audit, lifecycle persistence, and export"
        $sampleOutput = & $VerityExe --run-sample --db $DbPath --export-json $JsonReportPath --export-csv $CsvReportPath
        if ($LASTEXITCODE -ne 0) {
            $sampleOutput | ForEach-Object { Write-Host $_ }
            throw "--run-sample exited with code $LASTEXITCODE."
        }
        $sampleOutput | ForEach-Object { Write-Host $_ }

        Write-Host "[5/6] Independently verifying audit history and hash chain"
        $historyJson = & $VerityExe --history --db $DbPath --json | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or $historyJson.runs.Count -lt 1) {
            throw "Audit history verification failed."
        }
        $AuditId = $historyJson.runs[0].audit_id

        & $VerityExe --verify-log --db $DbPath
        if ($LASTEXITCODE -ne 0) { throw "--verify-log exited with code $LASTEXITCODE." }

        if (-not (Test-Path $JsonReportPath) -or -not (Test-Path $CsvReportPath)) {
            throw "Expected JSON/CSV sample export files were not created."
        }
    }
    finally {
        Pop-Location
    }

    $sw.Stop()
    Write-Host "[6/6] PASS: Audit $AuditId complete & verified cleanly in $($sw.Elapsed.TotalSeconds.ToString('F2'))s."
    exit 0
}
catch {
    $sw.Stop()
    Write-Error "VERITY one-command sample execution FAILED after $($sw.Elapsed.TotalSeconds.ToString('F2'))s: $_"
    exit 1
}
finally {
    if (-not $KeepArtifacts -and (Test-Path $WorkRoot)) {
        Remove-Item -Path $WorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
