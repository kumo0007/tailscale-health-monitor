#Requires -Version 5.1
<#
.SYNOPSIS
  Build the standalone THM Windows console agent (thm-agent.exe).

.DESCRIPTION
  Uses the project venv and packaging/thm-agent.spec.
  Does not embed secrets, private keys, or ca.pem.
  Does not run the built agent.

.EXAMPLE
  powershell -File scripts\build-agent-exe.ps1
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$py = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
  throw "Missing venv python at $py — create .venv and install requirements first."
}

Write-Host "Ensuring PyInstaller (build-only)..."
& $py -m pip install -r (Join-Path $Root "requirements-build.txt")
if ($LASTEXITCODE -ne 0) { throw "pip install requirements-build.txt failed" }

Write-Host "Building thm-agent.exe via PyInstaller..."
& $py -m PyInstaller --noconfirm --clean (Join-Path $Root "packaging\thm-agent.spec")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

$exe = Join-Path $Root "dist\thm-agent.exe"
if (-not (Test-Path $exe)) { throw "Expected output missing: $exe" }

$hash = (Get-FileHash -Path $exe -Algorithm SHA256).Hash
$item = Get-Item $exe
Write-Host "BUILD_OK"
Write-Host ("PATH={0}" -f $item.FullName)
Write-Host ("SIZE_BYTES={0}" -f $item.Length)
Write-Host ("SHA256={0}" -f $hash)
Write-Host "NOTE: Do not run the agent from this script; secrets stay external."
