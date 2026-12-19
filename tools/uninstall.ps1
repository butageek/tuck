# Tuck uninstaller - removes what tools/install.ps1 created: tuck.exe and
# WebView2Loader.dll, the Start Menu shortcut, the optional user PATH entry,
# the .tuck file association and the right-click context-menu keys, then
# tells Explorer to refresh (SHChangeNotify). No admin needed.
#
# In PowerShell 7:
#   irm https://raw.githubusercontent.com/butageek/tuck/main/tools/uninstall.ps1 | iex
# Windows PowerShell 5.1 cannot iex a script with a param block - there,
# download it and run it as a file:
#   powershell -c "irm https://raw.githubusercontent.com/butageek/tuck/main/tools/uninstall.ps1 -OutFile $env:TEMP\tuck-uninstall.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\tuck-uninstall.ps1"
#
#   powershell -ExecutionPolicy Bypass -File tools\uninstall.ps1 -InstallDir D:\Apps\Tuck
#
# Safety: only a folder that holds tuck.exe has files removed from it. The
# Tuck registry keys and shortcut are removed either way (they are Tuck's
# own), but another app's .tuck association is left alone.
#Requires -Version 5.1
[CmdletBinding()]
param(
    # Where Tuck was installed. Default: %LOCALAPPDATA%\Tuck
    [string]$InstallDir = '',

    # Terminate a running Tuck at once instead of asking it to close first.
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

# Long-form paths: profiles with dots in the name can get an 8.3 short-form
# LOCALAPPDATA, which trips Remove-Item in Windows PowerShell 5.1.
$DefaultInstallDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Tuck'
$InstallDirSupplied = $InstallDir -ne ''
if (-not $InstallDirSupplied) {
    $InstallDir = $DefaultInstallDir
}
elseif (-not (Test-Path -LiteralPath $InstallDir)) {
    if (Test-Path -LiteralPath $DefaultInstallDir) { $InstallDir = $DefaultInstallDir }
}

# The ProgId install.ps1 (and the NSIS installer) register for .tuck.
$ProgId = 'Tuck Encrypted File'

function Write-Step([string]$msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Note([string]$msg) { Write-Host "    $msg" -ForegroundColor DarkGray }

function Get-TuckProcesses {
    try {
        return @(Get-Process -Name 'tuck' -ErrorAction SilentlyContinue)
    }
    catch { return @() }
}

# Graceful first (CloseMainWindow), force after a grace period. Same code
# as the installer's.
function Stop-Tuck {
    param([string]$ExePath)
    $procs = @(Get-TuckProcesses)
    if ($procs.Count -eq 0) { return }

    Write-Note "closing the running Tuck ($($procs.Count) process(es))"
    if (-not $Force) {
        foreach ($p in $procs) {
            try { $null = $p.CloseMainWindow() } catch { }
        }
        $deadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $deadline -and @(Get-TuckProcesses).Count -gt 0) {
            Start-Sleep -Milliseconds 250
        }
    }
    $left = @(Get-TuckProcesses)
    if ($left.Count -gt 0) {
        Write-Note 'still running: terminating'
        try { $left | Stop-Process -Force -ErrorAction SilentlyContinue } catch { }
    }
    Start-Sleep -Milliseconds 300 # let the OS release the file handle
}

# The user PATH, read raw and written back with its registry kind intact (the
# [Environment]::Get/SetEnvironmentVariable pair would freeze %VAR% entries).
# Follows pound's tools/install.ps1 (MIT, same author).
function Get-UserPath {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
    if (-not $key -or $key.GetValueNames() -notcontains 'Path') {
        if ($key) { $key.Close() }
        return [pscustomobject]@{ Value = ''; Kind = 'ExpandString' }
    }
    try {
        $raw = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($raw -is [array]) { $raw = $raw -join ';' } # a REG_MULTI_SZ PATH
        $kind = 'String'
        if ($key.GetValueKind('Path') -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) { $kind = 'ExpandString' }
        return [pscustomobject]@{ Value = [string]$raw; Kind = $kind }
    }
    finally { $key.Close() }
}

function Set-UserPath([string]$value, [string]$kind) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    if (-not $key) { throw 'cannot open HKCU\Environment for writing' }
    try {
        $vk = [Microsoft.Win32.RegistryValueKind]::String
        if ($kind -eq 'ExpandString') { $vk = [Microsoft.Win32.RegistryValueKind]::ExpandString }
        $key.SetValue('Path', $value, $vk)
    }
    finally { $key.Close() }
    try {
        if (-not ('Tuck.NativeMethods' -as [type])) {
            Add-Type -Namespace Tuck -Name NativeMethods -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
        }
        $result = [UIntPtr]::Zero
        [void][Tuck.NativeMethods]::SendMessageTimeout([IntPtr]0xFFFF, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
    }
    catch {
        Write-Warning "could not broadcast the PATH change; new terminals see it after the next sign-in ($_)."
    }
}

function Remove-PathEntry([string]$dir) {
    $trimmedDir = $dir.TrimEnd('\')
    $userPath = Get-UserPath
    $entries = @($userPath.Value -split ';')
    $isEntry = { param($e) [string]::Equals($e.TrimEnd('\'), $trimmedDir, [StringComparison]::OrdinalIgnoreCase) }
    if (@($entries | Where-Object { $_ -ne '' -and (& $isEntry $_) }).Count -gt 0) {
        Write-Step 'Removing the PATH entry'
        $kept = @($entries | Where-Object { $_ -ne '' -and -not (& $isEntry $_) })
        Set-UserPath ($kept -join ';') $userPath.Kind
    }
}

# SHCNE_ASSOCCHANGED (0x08000000): Explorer drops the associations and
# context-menu verbs at once.
function Notify-ShellChange {
    try {
        if (-not ('Tuck.ShellNotify' -as [type])) {
            Add-Type -Namespace Tuck -Name ShellNotify -MemberDefinition @'
[DllImport("shell32.dll")]
public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
'@
        }
        [Tuck.ShellNotify]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
    }
    catch {
        Write-Warning "could not notify Explorer of the shell changes; they disappear after the next sign-in ($_)."
    }
}

# Literal HKCU subkey delete via the .NET registry API. The PowerShell
# registry provider treats `*` in `-Path` as a wildcard (expanding over
# every Classes subkey!), but RegistryKey subkey names are always literal -
# `Software\Classes\*\shell\Tuck` must delete the key literally named `*`.
function Remove-RegSubKey([string]$SubKey) {
    $idx = $SubKey.LastIndexOf('\')
    if ($idx -lt 0) { return }
    $parent = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($SubKey.Substring(0, $idx), $true)
    if ($null -eq $parent) { return }
    try {
        $parent.DeleteSubKeyTree($SubKey.Substring($idx + 1), $false)
    }
    catch { Write-Warning "could not remove HKCU\${SubKey}: $_" }
    finally { $parent.Close() }
}

function Get-RegDefaultValue([string]$SubKey) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($SubKey)
    if ($null -eq $key) { return '' }
    try { return [string]$key.GetValue('') } finally { $key.Close() }
}

function Remove-ShellIntegration {
    Write-Step 'Removing the .tuck association and right-click menus'
    $classes = 'Software\Classes'

    Remove-RegSubKey "$classes\*\shell\Tuck"
    Remove-RegSubKey "$classes\Directory\shell\Tuck"
    Remove-RegSubKey "$classes\Directory\Background\shell\Tuck"
    Remove-RegSubKey "$classes\$ProgId"

    # The .tuck key itself goes only when it still points at Tuck's ProgId;
    # another app's association is left untouched (only our fallback verb
    # under it is removed).
    $tuckDefault = Get-RegDefaultValue "$classes\.tuck"
    if ($tuckDefault -eq $ProgId) {
        Remove-RegSubKey "$classes\.tuck"
    }
    else {
        Remove-RegSubKey "$classes\.tuck\shell\TuckDecrypt"
    }

    Notify-ShellChange
}

function Remove-StartMenuShortcut {
    Write-Step 'Removing the Start Menu shortcut'
    $shortcutPath = Join-Path ([Environment]::GetFolderPath('Programs')) 'Tuck.lnk'
    if (Test-Path -LiteralPath $shortcutPath) {
        try { Remove-Item -LiteralPath $shortcutPath -Force } catch { Write-Warning "could not remove the Start Menu shortcut: $_" }
    }
}

# The folder itself only once nothing else is in it: a custom -InstallDir
# may be shared, and a non-recursive Remove-Item on a full folder prompts.
function Remove-IfEmpty([string]$dir) {
    if (-not (Test-Path -LiteralPath $dir)) { return }
    if (@(Get-ChildItem -LiteralPath $dir -Force).Count -eq 0) {
        try { Remove-Item -LiteralPath $dir -Force } catch { Write-Warning "could not remove ${dir}: $_" }
    }
    else {
        Write-Note "left $dir in place (not empty)"
    }
}

function Remove-InstallFiles([string]$dir) {
    Write-Step "Removing $dir"
    foreach ($name in @('tuck.exe', 'tuck.exe.new', 'WebView2Loader.dll', 'update.log')) {
        $path = Join-Path $dir $name
        if (Test-Path -LiteralPath $path) {
            try { Remove-Item -LiteralPath $path -Force } catch { Write-Warning "could not remove ${path}: $_" }
        }
    }
    # Any other DLL the installer copied along (future-proofing).
    Get-ChildItem -LiteralPath $dir -Filter '*.dll' -File -ErrorAction SilentlyContinue | ForEach-Object {
        try { Remove-Item -LiteralPath $_.FullName -Force } catch { Write-Warning "could not remove $($_.FullName): $_" }
    }
    Remove-IfEmpty $dir
}

# --------------------------------------------------------------- main ------
$targetExe = Join-Path $InstallDir 'tuck.exe'
Stop-Tuck -ExePath $targetExe

if (-not (Test-Path -LiteralPath $targetExe)) {
    $hint = if ($InstallDirSupplied) { ' Pass the folder Tuck was installed to.' } else { ' Installed elsewhere? Pass -InstallDir <folder>.' }
    Write-Host "No Tuck in $InstallDir - no files to remove.$hint" -ForegroundColor Yellow
    Write-Warning 'Removing Tuck''s registry keys and shortcut anyway.'
}
else {
    Remove-InstallFiles $InstallDir
}

Remove-StartMenuShortcut
Remove-ShellIntegration
Remove-PathEntry $InstallDir

Write-Host 'Tuck uninstalled.' -ForegroundColor Green
Write-Host 'Note: if Tuck was your default app for .tuck files, Windows may keep'
Write-Host 'that choice in the protected UserChoice key; pick another default via'
Write-Host 'Settings > Apps > Default apps if double-clicking .tuck complains.'
