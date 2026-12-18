<#
Registers the CyberShield native messaging host for Chrome, Edge and Brave.
Usage (from the CyberShield folder):
  powershell -ExecutionPolicy Bypass -File scripts\install_native_host.ps1 -ExtensionId <your 32-letter ID>
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ExtensionId
)

$ErrorActionPreference = "Stop"
$HostName = "com.cybershield.desktop"

if ($ExtensionId -notmatch '^[a-p]{32}$') {
    throw "The extension ID must be 32 letters from a to p. Copy it from chrome://extensions."
}

$root = Split-Path -Parent $PSScriptRoot
$extDir = Join-Path $root "extension"
$hostScript = Join-Path $root "src\core\native_host.py"
if (-not (Test-Path $hostScript)) { throw "Could not find $hostScript. Run this from the CyberShield project." }

$python = (Get-Command python -ErrorAction Stop).Source

# Launcher batch file that Chrome starts. It runs the host with the same Python
# that has the CyberShield dependencies installed.
$launcher = Join-Path $extDir "cybershield_host.bat"
Set-Content -Path $launcher -Encoding ASCII -Value @(
    "@echo off",
    "`"$python`" `"$hostScript`""
)

# Native messaging manifest. Only this extension ID may connect.
$manifestPath = Join-Path $extDir "$HostName.json"
@{
    name            = $HostName
    description     = "CyberShield desktop companion"
    path            = $launcher
    type            = "stdio"
    allowed_origins = @("chrome-extension://$ExtensionId/")
} | ConvertTo-Json -Depth 3 | Set-Content -Path $manifestPath -Encoding UTF8

# Register for each browser under the current user.
$browsers = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName",
    "HKCU:\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\$HostName"
)
foreach ($key in $browsers) {
    New-Item -Path $key -Force | Out-Null
    Set-Item -Path $key -Value $manifestPath
}

Write-Host "Native host registered." -ForegroundColor Green
Write-Host "Restart Chrome, Edge or Brave completely, then open the CyberShield popup."
