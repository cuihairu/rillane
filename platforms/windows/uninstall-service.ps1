# uninstall-service.ps1 —— RILLANE Windows service uninstall (platform-packaging.md §3)
#
# Run in PowerShell as Administrator:
#   .\uninstall-service.ps1            # stop and delete the service (config kept)
#   .\uninstall-service.ps1 -RemoveConfig   # also remove C:\ProgramData\rillane

param(
    [switch]$RemoveConfig
)

$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run as Administrator (sc.exe requires elevation)"
}

sc.exe stop rillane | Out-Null
# 1060=service not installed, 1062=service not started: both are acceptable exit codes for an idempotent uninstall
sc.exe delete rillane | Out-Null
if ($LASTEXITCODE -notin 0, 1060, 1062) {
    throw "sc.exe delete failed (exit $LASTEXITCODE)"
}

if ($RemoveConfig) {
    Remove-Item -Recurse -Force "C:\ProgramData\rillane" -ErrorAction SilentlyContinue
    Write-Host "config removed."
} else {
    Write-Host "config kept at C:\ProgramData\rillane (use -RemoveConfig to clean)."
}
Write-Host "service 'rillane' removed."
