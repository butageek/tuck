# Tuck installer - per-user, no admin. The SAME script is the in-place
# upgrade: run it again over an existing install.
#
# Easiest install or upgrade, in PowerShell 7 (downloads the latest release
# from GitHub):
#   irm https://raw.githubusercontent.com/butageek/tuck/main/tools/install.ps1 | iex
# Windows PowerShell 5.1 cannot iex a script with a param block - there,
# download it and run it as a file:
#   powershell -c "irm https://raw.githubusercontent.com/butageek/tuck/main/tools/install.ps1 -OutFile $env:TEMP\tuck-install.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\tuck-install.ps1"
#
# More control:
#   powershell -ExecutionPolicy Bypass -File tools\install.ps1 -Version 0.1.0
#   powershell -ExecutionPolicy Bypass -File tools\install.ps1 -DownloadUrl https://github.com/butageek/tuck/releases/download/v0.1.0/tuck-0.1.0-win64.zip
#   powershell -ExecutionPolicy Bypass -File tools\install.ps1 -BinaryPath .\target\x86_64-pc-windows-gnu\release\tuck.exe
#   powershell -ExecutionPolicy Bypass -File tools\install.ps1 -ZipPath .\tuck-0.1.0-win64.zip -InstallDir D:\Apps\Tuck -AddToPath
#
# Where the build comes from, in order:
#   1. -BinaryPath           a tuck.exe built from source (WebView2Loader.dll
#                            beside it, when present, comes along)
#   2. -ZipPath              a local tuck-<version>-win64.zip
#   3. -DownloadUrl          a release zip asset (https only)
#   4. -Version              that release's zip (no API call)
#   5. the latest release of -Repo: its tuck-*-win64.zip asset
# A downloaded zip's SHA-256 is verified against the release's SHA256SUMS.txt
# (-SkipChecksum installs unverified); a local -BinaryPath/-ZipPath is
# installed as it is.
#
# What it does:
#   1. Stops a running Tuck (graceful close, then terminate after a grace
#      period; -Force skips the wait) and replaces tuck.exe in
#      %LOCALAPPDATA%\Tuck (copied beside it, then renamed over it)
#   2. Creates the Start Menu shortcut; -AddToPath also adds the install
#      dir to the user PATH
#   3. Registers the .tuck file association (double-click opens Tuck in
#      Decrypt mode) and the right-click context-menu verbs for files,
#      folders and folder backgrounds, then tells Explorer to refresh
#      (SHChangeNotify) so they appear immediately
#   4. Starts Tuck (-NoLaunch to skip)
#
# Follows taskbud's tools/install.ps1 (same author).
#Requires -Version 5.1
[CmdletBinding()]
param(
    # Release version to install (vX.Y.Z or X.Y.Z) instead of the latest.
    [string]$Version = '',

    # Direct URL to a tuck-<version>-win64.zip release asset.
    [string]$DownloadUrl = '',

    # Path to a built tuck.exe (from source), instead of a release.
    [string]$BinaryPath = '',

    # Path to a local tuck-<version>-win64.zip release archive.
    [string]$ZipPath = '',

    # Where to install. Default: %LOCALAPPDATA%\Tuck
    [string]$InstallDir = '',

    # GitHub repo (owner/name) to fetch releases from.
    [string]$Repo = 'butageek/tuck',

    # Terminate a running Tuck at once instead of asking it to close first.
    [switch]$Force,

    # Also add the install dir to the user PATH (lets you type `tuck`).
    [switch]$AddToPath,

    # Do not start Tuck afterwards.
    [switch]$NoLaunch,

    # Install a downloaded zip without verifying SHA256SUMS.txt.
    [switch]$SkipChecksum
)

$ErrorActionPreference = 'Stop'
# The progress bar makes Invoke-WebRequest crawl on Windows PowerShell 5.1.
$ProgressPreference = 'SilentlyContinue'

# Windows PowerShell 5.1 defaults may not include TLS 1.2 (GitHub requires it).
[Net.ServicePointManager]::SecurityProtocol = `
    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# Long-form paths: profiles with dots in the name can get an 8.3 short-form
# TEMP/LOCALAPPDATA, which trips Remove-Item in Windows PowerShell 5.1 - and
# we do not want a short path baked into the shortcut either. Get-Item, not
# Resolve-Path: under PowerShell 7 Resolve-Path hands the short form back.
$TempRoot = (Get-Item -LiteralPath $env:TEMP).FullName
if ($InstallDir -eq '') {
    $InstallDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Tuck'
}

# The ProgId the NSIS installer registers for .tuck (tauri.conf.json
# fileAssociations) - the PowerShell installer mirrors it so the two
# installers agree on one association.
$ProgId = 'Tuck Encrypted File'

function Write-Step([string]$msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Note([string]$msg) { Write-Host "    $msg" -ForegroundColor DarkGray }

# ------------------------------------------------------------ github -------
# GitHub wants a User-Agent on API calls. GITHUB_TOKEN (never logged) only
# lifts the anonymous rate limit, e.g. in CI - and is only ever sent to
# GitHub: a -DownloadUrl on another host must not see it.
function Test-GithubHost {
    [CmdletBinding()]
    param([string]$Url)
    $hostname = ''
    try { $hostname = ([Uri]$Url).Host } catch { return $false }
    return ($hostname -eq 'github.com' -or $hostname -eq 'api.github.com' -or $hostname.EndsWith('.github.com'))
}

function Get-GithubHeaders {
    [CmdletBinding()]
    param([string]$Url)
    $headers = @{ 'User-Agent' = 'tuck-installer' }
    if ($env:GITHUB_TOKEN -and (Test-GithubHost $Url)) {
        $headers['Authorization'] = "token $env:GITHUB_TOKEN"
    }
    return $headers
}

# The release to install: the zip's URL, its file name, the URL of its
# SHA256SUMS.txt and the version it spells (empty for -DownloadUrl).
function Resolve-Release {
    if ($DownloadUrl -ne '') {
        if ($DownloadUrl -notmatch '^https://') {
            throw "-DownloadUrl must be an https:// URL (got '$DownloadUrl')."
        }
        $name = (($DownloadUrl -split '\?')[0].TrimEnd('/') -split '/')[-1]
        if ($name -notmatch '^tuck-[\w.\-]+-win64\.zip$') {
            throw "-DownloadUrl must point at a tuck-<version>-win64.zip asset (got '$DownloadUrl')."
        }
        $sums = $DownloadUrl.Substring(0, $DownloadUrl.LastIndexOf('/') + 1) + 'SHA256SUMS.txt'
        return [pscustomobject]@{ ZipUrl = $DownloadUrl; Name = $name; SumsUrl = $sums; Version = '' }
    }
    if ($Version -ne '') {
        $v = $Version.Trim() -replace '^[vV]', ''
        if ($v -notmatch '^\d+\.\d+\.\d+$') {
            throw "-Version must be vX.Y.Z or X.Y.Z (got '$Version')."
        }
        $base = "https://github.com/$Repo/releases/download/v$v"
        return [pscustomobject]@{
            ZipUrl = "$base/tuck-$v-win64.zip"; Name = "tuck-$v-win64.zip"
            SumsUrl = "$base/SHA256SUMS.txt"; Version = $v
        }
    }
    Write-Step "Looking up the latest release of $Repo"
    $api = "https://api.github.com/repos/$Repo/releases/latest"
    $release = Invoke-RestMethod -Uri $api -Headers (Get-GithubHeaders $api)
    $asset = $release.assets |
        Where-Object { $_.name -match '^tuck-[\w.\-]+-win64\.zip$' } |
        Select-Object -First 1
    if (-not $asset) {
        throw "No tuck-*-win64.zip asset found on the latest release of $Repo ($($release.tag_name))."
    }
    $sums = $release.assets |
        Where-Object { $_.name -eq 'SHA256SUMS.txt' } |
        Select-Object -First 1
    return [pscustomobject]@{
        ZipUrl   = $asset.browser_download_url
        Name     = $asset.name
        SumsUrl  = $(if ($sums) { $sums.browser_download_url } else { '' })
        Version  = ($release.tag_name -replace '^[vV]', '')
    }
}

function Assert-Checksum {
    param([string]$ZipPath, [string]$AssetName, [string]$SumsUrl)
    if ($SkipChecksum) {
        Write-Note 'SHA-256 verification skipped (-SkipChecksum)'
        return
    }
    if ($SumsUrl -eq '') {
        throw "The release has no SHA256SUMS.txt to verify $AssetName against - pass -SkipChecksum to install it unverified."
    }
    Write-Note "verifying the SHA-256 of $AssetName"
    $content = (Invoke-WebRequest -Uri $SumsUrl -Headers (Get-GithubHeaders $SumsUrl) -UseBasicParsing).Content
    if ($content -is [byte[]]) { $content = [System.Text.Encoding]::UTF8.GetString($content) }
    # sha256sum format: `<hex>  <name>` (a `*` before the name in binary mode).
    $expected = ''
    foreach ($line in ($content -split "`r?`n")) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$' -and $Matches[2] -eq $AssetName) {
            $expected = $Matches[1].ToLowerInvariant()
            break
        }
    }
    if ($expected -eq '') {
        throw "No entry for '$AssetName' in SHA256SUMS.txt."
    }
    $actual = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for '$AssetName': expected $expected, got $actual."
    }
}

function Save-Zip {
    param([string]$Url)
    Write-Step "Downloading $Url"
    $path = Join-Path $TempRoot ('tuck-download-' + [guid]::NewGuid().ToString('N') + '.zip')
    Invoke-WebRequest -Uri $Url -OutFile $path -Headers (Get-GithubHeaders $Url) -UseBasicParsing
    return $path
}

# Extracts the zip into $Destination and returns the exe inside it. The
# caller names and registers the folder for cleanup BEFORE calling, so a
# failure in here never leaks it.
function Expand-Zip {
    param([string]$ZipPath, [string]$Destination)
    try {
        Expand-Archive -LiteralPath $ZipPath -DestinationPath $Destination -Force
    }
    catch {
        $kind = $_.Exception.GetType().Name
        throw "cannot extract the archive ($kind): $ZipPath is not a valid zip - $_"
    }
    $exe = Get-ChildItem -LiteralPath $Destination -Recurse -Filter 'tuck.exe' | Select-Object -First 1
    if (-not $exe) {
        throw 'tuck.exe not found inside the archive.'
    }
    return $exe.FullName
}

# ------------------------------------------------------------ process ------
function Get-TuckProcesses {
    try {
        return @(Get-Process -Name 'tuck' -ErrorAction SilentlyContinue)
    }
    catch { return @() }
}

# Graceful first (CloseMainWindow - Tuck has no tray and no unsaved state,
# closing the window exits the process), terminate after a grace period.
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

# --------------------------------------------------------------- PATH ------
# The user PATH, read raw and written back with its registry kind intact.
# [Environment]::GetEnvironmentVariable('Path','User') hands back the EXPANDED
# value and SetEnvironmentVariable writes REG_SZ: that pair silently downgrades
# a REG_EXPAND_SZ PATH and freezes every %VAR% entry in it (the setx pitfall).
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

function Test-UserPathHas([string]$dir) {
    $userPath = Get-UserPath
    foreach ($entry in ($userPath.Value -split ';')) {
        if ([string]::Equals($entry.TrimEnd('\'), $dir.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Add-InstallDirToUserPath([string]$dir) {
    $userPath = Get-UserPath
    if (Test-UserPathHas $dir) { return }
    Write-Step "Adding $dir to the user PATH"
    $trimmed = $userPath.Value.TrimEnd(';')
    $newPath = if ($trimmed) { "$trimmed;$dir" } else { $dir }
    Set-UserPath $newPath $userPath.Kind
}

# ---------------------------------------------------- shell integration ----
# SHCNE_ASSOCCHANGED (0x08000000): Explorer re-reads associations and
# context-menu verbs at once, no reboot or sign-out needed.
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
        Write-Warning "could not notify Explorer of the shell changes; they appear after the next sign-in ($_)."
    }
}

# Literal HKCU subkey writes via the .NET registry API. The PowerShell
# registry provider treats `*` in `-Path` as a wildcard (expanding over
# every Classes subkey!), but RegistryKey subkey names are always literal -
# `Software\Classes\*\shell\Tuck` must create a key literally named `*`.
function Set-RegValue {
    param([string]$SubKey, [string]$Name, [string]$Value)
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($SubKey)
    try {
        $valueName = if ($Name -eq '(default)') { '' } else { $Name }
        $key.SetValue($valueName, $Value, [Microsoft.Win32.RegistryValueKind]::String)
    }
    finally { $key.Close() }
}

function Register-TuckShell {
    param([string]$TargetExe)
    Write-Step 'Registering the .tuck association and right-click menus (HKCU)'

    $classes = 'Software\Classes'
    $quotedExe = "`"$TargetExe`""

    # .tuck file association: double-click opens Tuck (Decrypt mode).
    Set-RegValue -SubKey "$classes\.tuck" -Name '(default)' -Value $ProgId
    Set-RegValue -SubKey "$classes\$ProgId" -Name '(default)' -Value 'Tuck Encrypted File'
    Set-RegValue -SubKey "$classes\$ProgId\DefaultIcon" -Name '(default)' -Value "$TargetExe,0"
    Set-RegValue -SubKey "$classes\$ProgId\shell\open" -Name '(default)' -Value 'Open with Tuck'
    Set-RegValue -SubKey "$classes\$ProgId\shell\open\command" -Name '(default)' -Value "$quotedExe `"%1`""

    # .tuck ProgId decrypt verb.
    Set-RegValue -SubKey "$classes\$ProgId\shell\TuckDecrypt" -Name '(default)' -Value 'Decrypt with Tuck'
    Set-RegValue -SubKey "$classes\$ProgId\shell\TuckDecrypt" -Name 'Icon' -Value $TargetExe
    Set-RegValue -SubKey "$classes\$ProgId\shell\TuckDecrypt\command" -Name '(default)' -Value "$quotedExe `"%1`""

    # Extension-key fallback verb (harmless when the ProgId verb is active).
    Set-RegValue -SubKey "$classes\.tuck\shell\TuckDecrypt" -Name '(default)' -Value 'Decrypt with Tuck'
    Set-RegValue -SubKey "$classes\.tuck\shell\TuckDecrypt" -Name 'Icon' -Value $TargetExe
    Set-RegValue -SubKey "$classes\.tuck\shell\TuckDecrypt\command" -Name '(default)' -Value "$quotedExe `"%1`""

    # Files (literal `*` subkey - see Set-RegValue).
    Set-RegValue -SubKey "$classes\*\shell\Tuck" -Name '(default)' -Value 'Tuck'
    Set-RegValue -SubKey "$classes\*\shell\Tuck" -Name 'Icon' -Value $TargetExe
    Set-RegValue -SubKey "$classes\*\shell\Tuck\command" -Name '(default)' -Value "$quotedExe `"%1`""

    # Folders.
    Set-RegValue -SubKey "$classes\Directory\shell\Tuck" -Name '(default)' -Value 'Tuck'
    Set-RegValue -SubKey "$classes\Directory\shell\Tuck" -Name 'Icon' -Value $TargetExe
    Set-RegValue -SubKey "$classes\Directory\shell\Tuck\command" -Name '(default)' -Value "$quotedExe `"%1`""

    # Folder background (%V is the folder being viewed).
    Set-RegValue -SubKey "$classes\Directory\Background\shell\Tuck" -Name '(default)' -Value 'Tuck'
    Set-RegValue -SubKey "$classes\Directory\Background\shell\Tuck" -Name 'Icon' -Value $TargetExe
    Set-RegValue -SubKey "$classes\Directory\Background\shell\Tuck\command" -Name '(default)' -Value "$quotedExe `"%V`""

    Notify-ShellChange
}

# ------------------------------------------------------------ install ------
$tempDirs = @()
$releaseVersion = ''
$isUpgrade = $false
$targetExe = ''
try {
    if ($BinaryPath -ne '') {
        if (-not (Test-Path -LiteralPath $BinaryPath)) {
            throw "-BinaryPath not found: '$BinaryPath'."
        }
        $exe = (Get-Item -LiteralPath $BinaryPath).FullName
        $binDir = Split-Path -Parent $exe
        Write-Step "Using binary: $exe"
    }
    elseif ($ZipPath -ne '') {
        if (-not (Test-Path -LiteralPath $ZipPath)) {
            throw "-ZipPath not found: '$ZipPath'."
        }
        $extractDir = Join-Path $TempRoot ('tuck-install-' + [guid]::NewGuid().ToString('N'))
        $tempDirs += $extractDir
        $exe = Expand-Zip -ZipPath (Get-Item -LiteralPath $ZipPath).FullName -Destination $extractDir
        $binDir = Split-Path -Parent $exe
        Write-Step "Using archive: $ZipPath"
    }
    else {
        $release = Resolve-Release
        $releaseVersion = $release.Version
        $zip = Save-Zip -Url $release.ZipUrl
        $tempDirs += $zip
        Assert-Checksum -ZipPath $zip -AssetName $release.Name -SumsUrl $release.SumsUrl
        $extractDir = Join-Path $TempRoot ('tuck-install-' + [guid]::NewGuid().ToString('N'))
        $tempDirs += $extractDir
        $exe = Expand-Zip -ZipPath $zip -Destination $extractDir
        $binDir = Split-Path -Parent $exe
    }

    $isUpgrade = Test-Path -LiteralPath (Join-Path $InstallDir 'tuck.exe')
    if ($isUpgrade) { Write-Step "Upgrading $InstallDir" }
    else { Write-Step "Installing to $InstallDir" }
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $InstallDir = (Get-Item -LiteralPath $InstallDir).FullName
    $targetExe = Join-Path $InstallDir 'tuck.exe'

    Stop-Tuck -ExePath $targetExe

    # Copy beside the target, then rename over it: a half-written exe never
    # sits at tuck.exe, whatever happens during the copy.
    $staged = "$targetExe.new"
    try {
        Copy-Item -LiteralPath $exe -Destination $staged -Force
        Move-Item -LiteralPath $staged -Destination $targetExe -Force
    }
    catch {
        try { Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue } catch { }
        throw
    }
    # The mingw (windows-gnu) build imports WebView2Loader.dll dynamically;
    # the MSVC build links it statically. Ship it when the build has one.
    $loader = Join-Path $binDir 'WebView2Loader.dll'
    if (Test-Path -LiteralPath $loader) {
        Copy-Item -LiteralPath $loader -Destination (Join-Path $InstallDir 'WebView2Loader.dll') -Force
    }

    # Start Menu shortcut: puts Tuck in Windows Search / the app list.
    Write-Step 'Creating the Start Menu shortcut'
    $shortcutPath = Join-Path ([Environment]::GetFolderPath('Programs')) 'Tuck.lnk'
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $targetExe
    $shortcut.WorkingDirectory = $InstallDir
    $shortcut.IconLocation = "$targetExe,0"
    $shortcut.Description = 'Tuck - file and folder encryption'
    $shortcut.Save()

    if ($AddToPath) { Add-InstallDirToUserPath $InstallDir }

    Register-TuckShell -TargetExe $targetExe
}
finally {
    foreach ($dir in $tempDirs) {
        if ($dir -and (Test-Path -LiteralPath $dir)) {
            try { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
}

# ------------------------------------------------------------ launch -------
if (-not $NoLaunch) {
    Write-Step 'Starting Tuck'
    Start-Sleep -Milliseconds 300
    Start-Process -FilePath $targetExe | Out-Null
}

Write-Host ''
if ($isUpgrade) { Write-Host 'Tuck upgraded.' -ForegroundColor Green }
else { Write-Host 'Tuck installed.' -ForegroundColor Green }
if ($releaseVersion) { Write-Host "Version: $releaseVersion" }
Write-Host 'Double-click any .tuck file, or right-click a file or folder > Tuck.'
if ($NoLaunch) { Write-Host "Start it from the Start menu or: `"$targetExe`"" }
