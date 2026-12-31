# Builds Project Sentinel from its source code and starts its installer.
# Missing tools are installed with Windows Package Manager after one question.
# People start this with "Install Project Sentinel.cmd".
param(
  [switch]$Yes,       # Do not ask before installing missing tools
  [switch]$CheckOnly, # Show which tools are missing and stop
  [switch]$BuildOnly  # Do not start the finished installer
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$toolchain = 'stable-x86_64-pc-windows-gnu'
$minimumNode = [version]'22.12'

function Write-Step($text) { Write-Host "`n  $text" -ForegroundColor Cyan }

# Programs installed a moment ago are only in the saved PATH, not in the one of this window.
function Update-SearchPath {
  $all = @($env:Path, [Environment]::GetEnvironmentVariable('Path', 'Machine'), [Environment]::GetEnvironmentVariable('Path', 'User'), "$env:USERPROFILE\.cargo\bin", "$env:ProgramFiles\nodejs") -join ';'
  $env:Path = ($all -split ';' | Where-Object { $_ } | Select-Object -Unique) -join ';'
}

function Test-Node {
  foreach ($node in @(Get-Command node.exe -All -ErrorAction SilentlyContinue)) {
    $folder = Split-Path $node.Source
    $found = "$(& $node.Source --version)".TrimStart('v') -replace '-.*'
    if ($found -and [version]$found -ge $minimumNode -and (Test-Path "$folder\npm.cmd")) {
      $env:Path = "$folder;$env:Path"
      return $true
    }
  }
  return $false
}

function Test-Rust {
  if (-not (Get-Command rustup.exe -ErrorAction SilentlyContinue)) { return $false }
  return [bool](& rustup.exe toolchain list | Where-Object { $_ -like "$toolchain*" })
}

function Test-Compiler {
  $folders = @(Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_*\mingw64\bin" -Filter gcc.exe -ErrorAction SilentlyContinue | ForEach-Object { $_.DirectoryName })
  $folders += @(Get-Command gcc.exe -All -ErrorAction SilentlyContinue | ForEach-Object { Split-Path $_.Source })
  foreach ($folder in $folders) {
    if ((Test-Path "$folder\windres.exe") -and "$(& "$folder\gcc.exe" -dumpmachine)" -eq 'x86_64-w64-mingw32') {
      $env:Path = "$folder;$env:Path"
      return $true
    }
  }
  return $false
}

function Install-Package($id, $extra) {
  & winget.exe install --id $id --exact --source winget --silent --accept-package-agreements --accept-source-agreements --disable-interactivity @extra | Out-Host
  Update-SearchPath
}

function Install-Rust {
  if (-not (Get-Command rustup.exe -ErrorAction SilentlyContinue)) { Install-Package 'Rustlang.Rustup' @('--custom', '--default-toolchain none') }
  if (Get-Command rustup.exe -ErrorAction SilentlyContinue) { & rustup.exe toolchain install $toolchain --profile minimal --no-self-update | Out-Host }
}

# The GNU resource compiler fails when the build folder has spaces or special characters in its path.
function Get-BuildFolder {
  foreach ($folder in "$root\target", "$env:LOCALAPPDATA\ProjectSentinelBuild") {
    if ($folder -match '^[A-Za-z0-9:\\._~-]+$') { return $folder }
  }
  # Every user can write to ProgramData, so this folder is closed to the others.
  $user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $folder = "$env:ProgramData\ProjectSentinelBuild-$user"
  New-Item -ItemType Directory -Path $folder -Force | Out-Null
  & "$env:SystemRoot\System32\icacls.exe" $folder /inheritance:r /grant:r "*${user}:(OI)(CI)F" | Out-Null
  if ($LASTEXITCODE -or (Get-Acl $folder).GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $user, 'S-1-5-32-544') { throw "The folder $folder cannot be used for the build." }
  return $folder
}

# Shows the time instead of the long output of the tools, which goes to setup.log.
function Invoke-Build($activity, $arguments, $failure) {
  $log = Join-Path $root 'setup.log'
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $run = Start-Process -FilePath $env:ComSpec -ArgumentList "/d /c npm.cmd $arguments > setup.log 2>&1" -WorkingDirectory $root -NoNewWindow -PassThru
  $null = $run.Handle # Without this, Windows PowerShell does not keep the exit code
  while (-not $run.WaitForExit(1000)) { Write-Progress -Activity $activity -Status ('{0:m\:ss} minutes so far. Please leave this window open.' -f $clock.Elapsed) }
  Write-Progress -Activity $activity -Completed
  if ($run.ExitCode) {
    Get-Content $log -Tail 40 -Encoding UTF8 | Out-Host
    throw "$failure The full messages are in $log"
  }
  Write-Host ('    {0}: done after {1:m\:ss} minutes' -f $activity, $clock.Elapsed)
}

$tools = @(
  @{ Name = 'Node.js'; Use = 'builds the windows and charts'; Test = { Test-Node }; Install = { Install-Package 'OpenJS.NodeJS.LTS' @() } }
  @{ Name = 'Rust'; Use = 'builds the program'; Test = { Test-Rust }; Install = { Install-Rust } }
  @{ Name = 'WinLibs GCC'; Use = 'helps Rust to make a Windows program'; Test = { Test-Compiler }; Install = { Install-Package 'BrechtSanders.WinLibs.POSIX.UCRT' @() } }
)

try {
  Write-Host "`n  Project Sentinel Setup" -ForegroundColor White
  if (-not [Environment]::Is64BitOperatingSystem) { throw 'Project Sentinel needs a 64-bit version of Windows.' }
  Update-SearchPath

  Write-Step 'Step 1 of 3: Checking the tools'
  $missing = @()
  foreach ($tool in $tools) {
    if (& $tool.Test) { Write-Host "    [ready]    $($tool.Name)" -ForegroundColor Green }
    else { Write-Host "    [missing]  $($tool.Name), $($tool.Use)" -ForegroundColor Yellow; $missing += $tool }
  }
  if ($CheckOnly) { exit $missing.Count }

  if ($missing) {
    if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) {
      throw 'Windows Package Manager is missing. Install "App Installer" from the Microsoft Store, then start this setup again.'
    }
    if (-not $Yes) {
      Write-Host "`n  Setup can download and install the missing tools for you. They are free."
      Write-Host '  Windows may ask for permission. By continuing you accept their licenses.'
      Write-Host '  You can remove them later in Windows Settings, under Installed apps.'
      if ((Read-Host "`n  Install them now? Type Y for yes or N for no") -notmatch '^\s*y(es)?\s*$') {
        Write-Host "`n  Nothing was installed."
        exit 1
      }
    }
    foreach ($tool in $missing) {
      Write-Step "Installing $($tool.Name)"
      & $tool.Install
      if (-not (& $tool.Test)) { throw "$($tool.Name) could not be installed. Restart the computer and start this setup again." }
    }
  }

  Write-Step 'Step 2 of 3: Building Project Sentinel. This can take several minutes.'
  Set-Location $root
  # Only for this window. The default toolchain of the computer stays as it is.
  $env:RUSTUP_TOOLCHAIN = $toolchain
  $target = Get-BuildFolder
  $env:CARGO_TARGET_DIR = $target
  Invoke-Build 'Downloading the parts' 'ci --no-audit --no-fund' 'The parts of the program could not be downloaded. Check the internet connection and start this setup again.'
  Invoke-Build 'Building the program' 'run tauri build' 'The program could not be built.'

  $version = (Get-Content package.json -Raw | ConvertFrom-Json).version
  $built = Join-Path $target "release\bundle\nsis\Project Sentinel_${version}_x64-setup.exe"
  $installer = Join-Path $root 'Project-Sentinel-Setup.exe'
  Copy-Item -LiteralPath $built -Destination $installer -Force
  # A build folder outside the project would stay behind unnoticed and is several hundred megabytes in size.
  if ($target -ne "$root\target") { Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue }

  Write-Step 'Step 3 of 3: Installing'
  if ($BuildOnly) { Write-Host "    The installer is ready: $installer"; exit 0 }
  Write-Host '    Follow the steps in the window that opens.'
  $run = Start-Process -FilePath $installer -Wait -PassThru
  if ($run.ExitCode) { throw 'The installation was not completed. Start Project-Sentinel-Setup.exe in this folder to try again.' }
  Write-Host "`n  Done. Open Project Sentinel from the Start menu." -ForegroundColor Green
  exit 0
} catch {
  Write-Host "`n  Setup stopped: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}
