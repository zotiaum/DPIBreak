# install-windivert.ps1
# Downloads the official WinDivert package, copies the x64 DLL and driver
# next to dpibreak.exe and registers the kernel service.
#
# Run from an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File scripts\install-windivert.ps1

param(
    [string]$InstallDir = (Split-Path -Parent $PSScriptRoot),
    [string]$Version = "2.2.2",
    [string]$Url = "https://reqrypt.org/download/WinDivert-$Version-A.zip"
)

$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Yonetici olarak calistirin: powershell -ExecutionPolicy Bypass -File $PSCommandPath"
}

$work = Join-Path $env:TEMP "winDivert-$Version"
if (-not (Test-Path $work)) { New-Item -ItemType Directory -Force -Path $work | Out-Null }

$zip = Join-Path $work "WinDivert.zip"
Write-Host "Indiriliyor: $Url"
try {
    try {
        Invoke-WebRequest -Uri $Url -OutFile $zip -UseBasicParsing
    } catch {
        $alt = "https://github.com/basil00/WinDivert/releases/download/v$Version/WinDivert-$Version-A.zip"
        Write-Host "Ilk adres basarisiz, yedek deneniyor: $alt"
        Invoke-WebRequest -Uri $alt -OutFile $zip -UseBasicParsing
    }
} catch {
    Write-Warning "Indirme basarisiz ($($_.Exception.Message)). Antivirus karantinaya almis olabilir."
    Write-Host "Paketi elle indirip $zip olarak kaydedin ve betigi tekrar calistirin."
    throw
}

Write-Host "Paket aciliyor..."
Add-Type -AssemblyName System.IO.Compression.FileSystem
try {
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $work)
} catch {
    Write-Warning "Acma basarisiz: $($_.Exception.Message)"
    Write-Host "Antivirus WinDivert dosyalarini engelliyor olabilir; dosyalari elle acin."
    throw
}

$src = Join-Path $work "x64"
if (-not (Test-Path $src)) {
    $src = Get-ChildItem -Path $work -Recurse -Filter "WinDivert.dll" |
        Where-Object { $_.DirectoryName -like "*x64*" } |
        Select-Object -First 1 -ExpandProperty DirectoryName
}
if (-not $src) { throw "x64 klasoru bulunamadi" }

Copy-Item (Join-Path $src "WinDivert.dll") $InstallDir -Force
Copy-Item (Join-Path $src "sys\WinDivert64.sys") $InstallDir -Force
Write-Host "DLL ve surucu kopyalandi: $InstallDir"

$sys = Join-Path $InstallDir "WinDivert64.sys"

if (Get-Service -Name "WinDivert" -ErrorAction SilentlyContinue) {
    Write-Host "WinDivert servisi zaten kurulu."
} else {
    Write-Host "Servis kaydediliyor..."
    sc.exe create WinDivert type= kernel binPath= "`"$sys`"" depend= "WinDivertNetwork" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe create basarisiz (kod $LASTEXITCODE)" }
}

Write-Host "Servis baslatiliyor..."
sc.exe start WinDivert | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc.exe start basarisiz (kod $LASTEXITCODE)" }

Write-Host "Tamam. dpibreak.exe -mode system ile calistirin."
