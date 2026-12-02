# Post-install smoke check for OpenFrankenDriver v1 inside clean TestWin10 / TestWin11 VHD
param(
    [switch]$SkipServiceRestart,
    [switch]$KeepTelemetry
)

$ErrorActionPreference = "Stop"
$fail = $false

function Assert-Ok($cond, $msg) {
    if ($cond) { Write-Host "[PASS] $msg" -ForegroundColor Green }
    else { Write-Host "[FAIL] $msg" -ForegroundColor Red; $script:fail = $true }
}

# 1. Display adapter without Error 43 / 52
$gpus = @(Get-PnpDevice -Class Display -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like "PCI\VEN_10DE*" })
Assert-Ok ($gpus.Count -gt 0) "NVIDIA GPU present in PnP"
foreach ($g in $gpus) {
    Assert-Ok ($g.Status -eq "OK" -and $g.Problem -eq "CM_PROB_NONE") "GPU $($g.FriendlyName) healthy (Status=$($g.Status), Problem=$($g.Problem))"
}

# 2. Classic Win32 Control Panel files & shortcuts
$nvcplDir = "$env:ProgramW6432\NVIDIA Corporation\Control Panel Client"
$nvcplExe = "$nvcplDir\nvcplui.exe"
Assert-Ok (Test-Path $nvcplExe) "nvcplui.exe exists at Control Panel Client"
Assert-Ok (Test-Path "$nvcplDir\nvcpluir.dll") "nvcpluir.dll exists at Control Panel Client"
Assert-Ok (Test-Path "$nvcplDir\nvImage.dll") "nvImage.dll exists at Control Panel Client"
Assert-Ok (Test-Path "$env:PUBLIC\Desktop\NVIDIA Control Panel.lnk") "Desktop shortcut exists"
Assert-Ok (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\NVIDIA Corporation\NVIDIA Control Panel.lnk") "Start Menu shortcut exists"
$ctxCmd = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Classes\DesktopBackground\Shell\NvControlPanel\command" -ErrorAction SilentlyContinue)."(default)"
Assert-Ok ($ctxCmd -like "*nvcplui.exe*") "Desktop context menu NvControlPanel registered"

# 3. Survives NVDisplay.ContainerLocalSystem restart (nvxdapix suppression check)
if (-not $SkipServiceRestart) {
    $svc = Get-Service -Name "NVDisplay.ContainerLocalSystem" -ErrorAction SilentlyContinue
    if ($svc) {
        try {
            Restart-Service -Name "NVDisplay.ContainerLocalSystem" -Force -ErrorAction Stop
            Start-Sleep -Seconds 3
            $svcAfter = Get-Service -Name "NVDisplay.ContainerLocalSystem" -ErrorAction SilentlyContinue
            Assert-Ok ($svcAfter.Status -eq "Running") "NVDisplay.ContainerLocalSystem running after restart"
        } catch {
            Assert-Ok $false "NVDisplay.ContainerLocalSystem Restart-Service failed: $($_.Exception.Message)"
        }
        Assert-Ok (Test-Path $nvcplExe) "nvcplui.exe survived NVDisplay.ContainerLocalSystem restart"
    }
}

# 4. Registry protection & telemetry suppression
$startupBase = "HKLM:\SYSTEM\CurrentControlSet\Services\nvlddmkm\Parameters\Global\Startup"
Assert-Ok ((Get-ItemProperty -Path "$startupBase\RemoveControlPanelClient" -Name "(default)" -ErrorAction SilentlyContinue)."(default)" -eq 1) "Startup\\RemoveControlPanelClient == 1"
Assert-Ok ((Get-ItemProperty -Path "$startupBase\ShowStoreNvcplNotification" -Name "(default)" -ErrorAction SilentlyContinue)."(default)" -eq 1) "Startup\\ShowStoreNvcplNotification == 1"
Assert-Ok ((Get-ItemProperty -Path "$startupBase\ShowStoreNvcplUpgradeNotification" -Name "(default)" -ErrorAction SilentlyContinue)."(default)" -eq 1) "Startup\\ShowStoreNvcplUpgradeNotification == 1"
Assert-Ok ((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\nvlddmkm\Parameters\Global\NVTweak" -ErrorAction SilentlyContinue).EnableNvcplUIOnDCH -eq 1) "nvlddmkm\\...\\NVTweak\\EnableNvcplUIOnDCH == 1"
Assert-Ok ((Get-ItemProperty -Path "HKLM:\SOFTWARE\NVIDIA Corporation\Global\NVTweak" -ErrorAction SilentlyContinue).EnableNvcplUIOnDCH -eq 1) "SOFTWARE\\...\\NVTweak\\EnableNvcplUIOnDCH == 1"
$appPath = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\nvcplui.exe" -ErrorAction SilentlyContinue)."(default)"
Assert-Ok ($appPath -like "*nvcplui.exe*") "App Paths\\nvcplui.exe registered"
if (-not $KeepTelemetry) {
    Assert-Ok ((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NVDisplay.ContainerLocalSystem\Parameters\LocalSystem\_nvtopps" -ErrorAction SilentlyContinue).DisableLoad -eq 1) "_nvtopps DisableLoad == 1"
    Assert-Ok ((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NVDisplay.ContainerLocalSystem\Parameters\LocalSystem\NvTopps" -ErrorAction SilentlyContinue).DisableLoad -eq 1) "NvTopps DisableLoad == 1"
}

# 5. No conflicting Store NVCPL AppX / Provisioned package
$storeApps = Get-AppxPackage -AllUsers "*NVIDIACorp.NVIDIAControlPanel*" -ErrorAction SilentlyContinue
Assert-Ok (-not $storeApps) "No conflicting NVIDIACorp.NVIDIAControlPanel Store AppX present"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    $provApps = Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.PackageName -like "*NVIDIACorp.NVIDIAControlPanel*" }
    Assert-Ok (-not $provApps) "No conflicting NVIDIACorp.NVIDIAControlPanel provisioned AppX present"
} else {
    Write-Host "[WARN] Skipped Get-AppxProvisionedPackage -Online (run PowerShell as Administrator for full check)." -ForegroundColor Yellow
}

if ($fail) { exit 1 }
Write-Host "`nAll OpenFrankenDriver post-install checks PASSED." -ForegroundColor Cyan
