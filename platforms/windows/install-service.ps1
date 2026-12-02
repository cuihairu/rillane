# install-service.ps1 —— RILLANE Windows service install (sc.exe template level, platform-packaging.md §3)
#
# Run in PowerShell as Administrator:
#   .\install-service.ps1                                  # default install dir = the script's directory
#   .\install-service.ps1 -InstallDir C:\rillane -ConfigPath C:\ProgramData\rillane\rillane.yaml
#
# Known boundary (platform-packaging.md §3.3): rillaned does not implement the SCM
# control protocol yet (the windows-service crate integration is a later increment),
# so `sc.exe start rillane` is judged by SCM as error 1053 (the service did not respond
# to the start request in time) and is stopped. A workable alternative: WinSW/NSSM
# external wrappers (see README.txt / platforms/windows/README.md in this repo).

param(
    [string]$InstallDir = $PSScriptRoot,
    [string]$ConfigPath = "C:\ProgramData\rillane\rillane.yaml"
)

$ErrorActionPreference = "Stop"
$Rillaned = Join-Path $InstallDir "rillaned.exe"
if (-not (Test-Path $Rillaned)) { throw "rillaned.exe not found: $Rillaned" }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run as Administrator (sc.exe requires elevation)"
}

# Config placement: the package ships only the example; copied when the target config is
# absent (mirrors the Linux deb conffiles semantics)
New-Item -ItemType Directory -Force -Path (Split-Path $ConfigPath -Parent) | Out-Null
if (-not (Test-Path $ConfigPath)) {
    Copy-Item (Join-Path $InstallDir "rillane.yaml.example") $ConfigPath
    Write-Host "placed example config at $ConfigPath (edit admin_token before use)"
}

# Service creation + three-stage crash-recovery backoff (the systemd Restart=on-failure counterpart)
sc.exe create rillane binPath= "`"$Rillaned`"" start= auto DisplayName= "RILLANE Proxy" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed (exit $LASTEXITCODE)" }
sc.exe description rillane "RILLANE smart egress proxy daemon" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc.exe description failed (exit $LASTEXITCODE)" }
sc.exe failure rillane reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc.exe failure failed (exit $LASTEXITCODE)" }

# Config path injection: the service-level registry Environment value (sc.exe has no
# environment parameter face; rillaned has no --config flag and reads only RILLANE_CONFIG)
$svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\rillane"
New-ItemProperty -Path $svcKey -Name Environment -PropertyType MultiString `
    -Value @("RILLANE_CONFIG=$ConfigPath") -Force | Out-Null

Write-Warning "known boundary: rillaned does not implement the SCM control protocol yet; 'sc.exe start rillane' will fail with error 1053. Use a wrapper (WinSW/NSSM) or wait for the windows-service integration increment."
Write-Host "service 'rillane' created (not started)."
