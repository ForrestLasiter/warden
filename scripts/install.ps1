# Warden installer for Windows.
#
#   irm https://raw.githubusercontent.com/ForrestLasiter/warden/main/scripts/install.ps1 | iex
#
# Prefer to read it first? Download, inspect, then run:
#   irm https://raw.githubusercontent.com/ForrestLasiter/warden/main/scripts/install.ps1 -OutFile install.ps1
#   notepad .\install.ps1
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
#
# Flags (when run as a downloaded file, e.g.  .\install.ps1 -NoShortcuts):
#   -InstallDir DIR    install here (default %LOCALAPPDATA%\Programs\Warden)
#   -Version TAG       install a specific release tag (default: latest)
#   -NoShortcuts       don't create Desktop/Start Menu launchers
#   -NoPath            don't add the install dir to your PATH
#   -AllowUnverified   proceed even if checksums can't be fetched (NOT advised)
#   -Rollback          switch back to the version that was installed before
#   -Uninstall         remove Warden, its shortcuts, and PATH entry (data is kept)
#                      (or: Settings > Apps > Installed apps > Warden > Uninstall)
# When piped through `irm | iex` use environment variables instead, e.g.
#   $env:WARDEN_NO_SHORTCUTS=1; irm <url> | iex
#
# Running it again upgrades in place (it is safe to re-run: idempotent).
#
# Safety: the download is checksum-verified against the release's SHA256SUMS
# BEFORE install. If verification can't be performed it FAILS CLOSED unless
# -AllowUnverified. The existing install is untouched until a new binary is
# verified; the previous binary is kept as 'warden.previous.exe' and is restored
# automatically if the new one won't start.

param(
    [string] $InstallDir,
    [string] $Version = 'latest',
    [switch] $NoShortcuts,
    [switch] $NoPath,
    [switch] $AllowUnverified,
    [switch] $Rollback,
    [switch] $Uninstall
)

$ErrorActionPreference = 'Stop'
$repo = 'ForrestLasiter/warden'
$asset = 'warden-windows-x64.exe'
# Small windowed program the shortcuts run: starts Warden with no console window.
$launcherAsset = 'warden-launcher-windows-x64.exe'

# One Windows build is published (x64). Windows on ARM runs it through the
# built-in x64 emulation; 32-bit Windows is not supported.
$arch = $env:PROCESSOR_ARCHITEW6432
if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
if ($arch -eq 'x86') {
    throw "Warden needs 64-bit Windows. See https://github.com/$repo#install-dev to run from source."
}
if ($arch -eq 'ARM64') {
    Write-Host "Windows on ARM detected: installing the x64 build (runs under Windows' built-in emulation)." -ForegroundColor Yellow
}

# Environment-variable fallbacks (for the `irm | iex` case, which can't take params).
if (-not $InstallDir -and $env:WARDEN_INSTALL_DIR) { $InstallDir = $env:WARDEN_INSTALL_DIR }
if ($env:WARDEN_VERSION)          { $Version = $env:WARDEN_VERSION }
if ($env:WARDEN_NO_SHORTCUTS)     { $NoShortcuts = $true }
if ($env:WARDEN_NO_PATH)          { $NoPath = $true }
if ($env:WARDEN_ALLOW_UNVERIFIED) { $AllowUnverified = $true }
if ($env:WARDEN_UNINSTALL)        { $Uninstall = $true }
if ($env:WARDEN_ROLLBACK)         { $Rollback = $true }

if (-not $InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\Warden' }
$exe = Join-Path $InstallDir 'warden.exe'
$previous = Join-Path $InstallDir 'warden.previous.exe'
$launcher = Join-Path $InstallDir 'warden-launcher.exe'
$uninstaller = Join-Path $InstallDir 'uninstall.ps1'
# Per-user "Installed apps" entry (no admin rights needed).
$appKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Warden'

function Get-WardenVersion([string] $Path) {
    # "Warden 0.5.0" -> "0.5.0"; empty string if the binary won't run.
    try {
        $out = & $Path version 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $out) { return '' }
        return (("$out" -split '\s+') | Where-Object { $_ })[-1]
    } catch {
        return ''
    }
}

# --- uninstall --------------------------------------------------------------
if ($Uninstall) {
    if (Test-Path $exe) { Remove-Item $exe -Force; Write-Host "Removed $exe" }
    if (Test-Path $previous) { Remove-Item $previous -Force }
    if (Test-Path $launcher) { Remove-Item $launcher -Force }
    foreach ($p in @((Join-Path ([Environment]::GetFolderPath('Programs')) 'Warden.lnk'),
                     (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Warden.lnk'))) {
        if (Test-Path $p) { Remove-Item $p -Force }
    }
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $newPath = (($userPath -split ';') | Where-Object { $_ -and $_ -ne $InstallDir }) -join ';'
    if ($newPath -ne $userPath) {
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        Write-Host "Removed $InstallDir from your PATH."
    }
    if (Test-Path $appKey) { Remove-Item $appKey -Recurse -Force }
    if (Test-Path $uninstaller) { Remove-Item $uninstaller -Force }
    if ((Test-Path $InstallDir) -and -not (Get-ChildItem -Force $InstallDir)) { Remove-Item $InstallDir -Force }
    Write-Host "Removed Warden shortcuts. Your ~/.warden data was left untouched."
    return
}

# --- rollback ---------------------------------------------------------------
if ($Rollback) {
    if (-not (Test-Path $previous)) {
        throw "No previous version to roll back to ($previous not found)."
    }
    if (Test-Path $exe) {
        # Swap, so rolling back twice returns to where you started.
        $swap = "$exe.swap"
        Move-Item -Force $exe $swap
        Move-Item -Force $previous $exe
        Move-Item -Force $swap $previous
    } else {
        Move-Item -Force $previous $exe
    }
    $rolledTo = Get-WardenVersion $exe
    if ($rolledTo -and (Test-Path $appKey)) { Set-ItemProperty -Path $appKey -Name DisplayVersion -Value $rolledTo }
    Write-Host "Rolled back. Warden is now version $rolledTo."
    return
}

if ($Version -eq 'latest') {
    $base = "https://github.com/$repo/releases/latest/download"
} else {
    $base = "https://github.com/$repo/releases/download/$Version"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ([System.Guid]::NewGuid().ToString('N') + '.exe')

Write-Host "Downloading $asset ($Version)..."
# The progress bar makes Windows PowerShell 5.1 downloads many times slower.
$ProgressPreference = 'SilentlyContinue'
Invoke-WebRequest -Uri "$base/$asset" -OutFile $tmp -UseBasicParsing

# --- verify (fail closed) ---------------------------------------------------
function Stop-Unverified([string] $msg) {
    if ($AllowUnverified) {
        Write-Warning "$msg (continuing because -AllowUnverified was given)."
    } else {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        throw "$msg`nRefusing to install unverified. Re-run with -AllowUnverified to override."
    }
}
$sums = $null
try {
    $content = (Invoke-WebRequest -Uri "$base/SHA256SUMS" -UseBasicParsing).Content
    # Windows PowerShell 5.1 returns a byte array (not text) when the server
    # says application/octet-stream - which GitHub does for release assets.
    $sums = if ($content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($content) } else { [string] $content }
} catch {
    Stop-Unverified "Could not download SHA256SUMS to verify the binary"
}
if ($sums) {
    $line = ($sums -split "`n" | Where-Object { $_ -match [regex]::Escape($asset) } | Select-Object -First 1)
    $expected = if ($line) { ($line -split '\s+')[0].ToLower() } else { $null }
    $actual = (Get-FileHash -Path $tmp -Algorithm SHA256).Hash.ToLower()
    if (-not $expected) {
        Stop-Unverified "SHA256SUMS does not list $asset"
    } elseif ($expected -ne $actual) {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        throw "Checksum MISMATCH for $asset (expected $expected, got $actual). The download may be corrupt or tampered with. Aborting."
    } else {
        Write-Host "Checksum verified."
    }
}

# --- install (existing install untouched until now) -------------------------
$oldVersion = ''
if (Test-Path $exe) {
    $oldVersion = Get-WardenVersion $exe
    # Keep the working binary so a bad upgrade can be undone (-Rollback).
    Copy-Item -Force $exe $previous
}
try {
    Move-Item -Force $tmp $exe
} catch {
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    throw "Could not replace $exe - is Warden still running? Close it (Quit Warden) and try again. ($($_.Exception.Message))"
}

# The new binary must at least start. If it doesn't, put the old one back.
$newVersion = Get-WardenVersion $exe
if (-not $newVersion) {
    if ($oldVersion -and (Test-Path $previous)) {
        Copy-Item -Force $previous $exe
        throw "The new Warden binary did not start; restored version $oldVersion."
    }
    Remove-Item $exe -Force -ErrorAction SilentlyContinue
    throw "The downloaded Warden binary did not start on this system; nothing was installed."
}

if (-not $oldVersion) {
    Write-Host "Installed Warden $newVersion to $exe"
} elseif ($oldVersion -eq $newVersion) {
    Write-Host "Warden $newVersion is already installed at $exe (reinstalled)."
} else {
    Write-Host "Upgraded Warden $oldVersion -> $newVersion at $exe"
    Write-Host "(To undo: run this installer again with -Rollback.)"
}

if (-not $NoPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not ($userPath -split ';' | Where-Object { $_ -eq $InstallDir })) {
        [Environment]::SetEnvironmentVariable('Path', "$userPath;$InstallDir", 'User')
        Write-Host "Added $InstallDir to your user PATH. Restart your terminal to pick it up."
    }
}

# --- launcher (what the shortcuts run) ---------------------------------------
# Optional: releases before 0.9.0 have none, and the shortcuts then run
# warden.exe directly. It is verified against the same SHA256SUMS.
$haveLauncher = $false
if (-not $NoShortcuts) {
    $expectedLauncher = $null
    if ($sums) {
        $lline = ($sums -split "`n" | Where-Object { $_ -match [regex]::Escape($launcherAsset) } | Select-Object -First 1)
        if ($lline) { $expectedLauncher = ($lline -split '\s+')[0].ToLower() }
    }
    if ($expectedLauncher) {
        $ltmp = Join-Path ([System.IO.Path]::GetTempPath()) ([System.Guid]::NewGuid().ToString('N') + '.exe')
        try {
            Invoke-WebRequest -Uri "$base/$launcherAsset" -OutFile $ltmp -UseBasicParsing
            $lactual = (Get-FileHash -Path $ltmp -Algorithm SHA256).Hash.ToLower()
            if ($lactual -ne $expectedLauncher) {
                Write-Warning "The launcher's checksum did not match; not installing it (shortcuts will run warden.exe directly)."
            } else {
                Move-Item -Force $ltmp $launcher
                $haveLauncher = $true
            }
        } catch {
            Write-Warning "Could not download the launcher ($($_.Exception.Message)); shortcuts will run warden.exe directly."
        } finally {
            Remove-Item $ltmp -Force -ErrorAction SilentlyContinue
        }
    } elseif (Test-Path $launcher) {
        # An older release with no launcher: don't leave a mismatched one behind.
        Remove-Item $launcher -Force -ErrorAction SilentlyContinue
    }
}

# --- register with Windows ("Settings > Apps > Installed apps") --------------
# A small uninstaller lives next to warden.exe, so the Uninstall button works
# even though this installer is usually run straight from the web.
$uninstallScript = @"
# Removes Warden (installed by install.ps1). Your data in ~/.warden is kept.
`$ErrorActionPreference = 'Stop'
`$dir = '$($InstallDir -replace "'", "''")'
`$exe = Join-Path `$dir 'warden.exe'
`$running = Get-Process -ErrorAction SilentlyContinue | Where-Object { `$_.Path -eq `$exe }
if (`$running) {
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show('Warden is still running. Close it (Quit Warden) and try again.', 'Uninstall Warden') | Out-Null
    exit 1
}
foreach (`$f in @('warden.exe', 'warden.previous.exe', 'warden-launcher.exe')) {
    `$p = Join-Path `$dir `$f
    if (Test-Path `$p) { Remove-Item `$p -Force }
}
foreach (`$p in @((Join-Path ([Environment]::GetFolderPath('Programs')) 'Warden.lnk'),
                 (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Warden.lnk'))) {
    if (Test-Path `$p) { Remove-Item `$p -Force }
}
`$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
`$newPath = ((`$userPath -split ';') | Where-Object { `$_ -and `$_ -ne `$dir }) -join ';'
if (`$newPath -ne `$userPath) { [Environment]::SetEnvironmentVariable('Path', `$newPath, 'User') }
`$key = '$appKey'
if (Test-Path `$key) { Remove-Item `$key -Recurse -Force }
Remove-Item -Force (Join-Path `$dir 'uninstall.ps1') -ErrorAction SilentlyContinue
if ((Test-Path `$dir) -and -not (Get-ChildItem -Force `$dir)) { Remove-Item `$dir -Force }
"@
try {
    Set-Content -Path $uninstaller -Value $uninstallScript -Encoding UTF8
    $uninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$uninstaller`""
    New-Item -Path $appKey -Force | Out-Null
    $props = @{
        DisplayName          = 'Warden'
        DisplayVersion       = $newVersion
        Publisher            = 'Warden open-source project'
        DisplayIcon          = "$exe,0"
        InstallLocation      = $InstallDir
        UninstallString      = $uninstallCmd
        QuietUninstallString = $uninstallCmd
        URLInfoAbout         = "https://github.com/$repo"
        HelpLink             = "https://github.com/$repo#readme"
        InstallDate          = (Get-Date -Format 'yyyyMMdd')
    }
    foreach ($name in $props.Keys) {
        New-ItemProperty -Path $appKey -Name $name -Value $props[$name] -PropertyType String -Force | Out-Null
    }
    $sizeKb = [int]((Get-Item $exe).Length / 1KB)
    New-ItemProperty -Path $appKey -Name EstimatedSize -Value $sizeKb -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $appKey -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $appKey -Name NoRepair -Value 1 -PropertyType DWord -Force | Out-Null
    Write-Host "Registered Warden in Settings > Apps > Installed apps."
} catch {
    Write-Warning "Could not register Warden with Windows: $($_.Exception.Message)"
}

if (-not $NoShortcuts) {
    function New-WardenShortcut([string] $LinkPath) {
        $shell = New-Object -ComObject WScript.Shell
        $sc = $shell.CreateShortcut($LinkPath)
        if ($haveLauncher) {
            $sc.TargetPath = $launcher   # no console window at all
            $sc.Arguments = ''
            $sc.WindowStyle = 1
        } else {
            $sc.TargetPath = $exe
            $sc.Arguments = 'gui'
            $sc.WindowStyle = 7          # start the console minimized; the app opens in its own window
        }
        $sc.WorkingDirectory = $InstallDir
        $sc.IconLocation = "$exe,0"
        $sc.Description = 'Scan for malware and check this computer''s protection'
        $sc.Save()
    }
    try {
        New-WardenShortcut (Join-Path ([Environment]::GetFolderPath('Programs')) 'Warden.lnk')
        New-WardenShortcut (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Warden.lnk')
        Write-Host "Created a 'Warden' icon on your Desktop and in the Start Menu."
    } catch {
        Write-Warning "Could not create shortcuts: $($_.Exception.Message)"
    }
}

Write-Host ""
if (-not $NoShortcuts) {
    Write-Host "Double-click the 'Warden' icon on your Desktop to open the dashboard,"
    Write-Host "or run 'warden --help' in a terminal for the command line."
} else {
    Write-Host "Run 'warden gui' to open the dashboard, or 'warden --help' for the command line."
}
