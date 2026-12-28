# LingoPack verified installer for Windows (x64).
# Downloads a release archive and published SHA-256, verifies before extracting,
# installs under %LOCALAPPDATA%\Programs\LingoPack and adds it to the user PATH.
[CmdletBinding()]
param(
    [string]$Version = "v0.1.10",
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\LingoPack",
    [string]$Repo = "LingoQL/lingopack"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Show-Banner {
    Write-Host @'
  _     _                 ____             _    
 | |   (_)_ __   __ _  __|  _ \ __ _  ___| | __
 | |   | | '_ \ / _` |/ _ \ |_) / _` |/ __| |/ /
 | |___| | | | | (_| | (_) |  __/ (_| | (__|   <
 |_____|_|_| |_|\__, |\___/|_|   \__,_|\___|_|\_\
                |___/   Build anything. Anywhere.
'@
}

if ($Version -eq 'latest' -or $Version -eq '@latest') { $Version = 'latest' }
if ($Version -ne 'latest' -and $Version -notmatch '^v[0-9][0-9A-Za-z._-]*
if ($Repo -notmatch '^[0-9A-Za-z._-]+/[0-9A-Za-z._-]+$') {
    throw "Invalid repository '$Repo' (expected owner/name)"
}
if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [System.Runtime.InteropServices.Architecture]::X64) {
    throw "No Windows ARM64 asset is published in this release. Use an x64 Windows machine/emulation, build from source (cargo build --release), or open an issue requesting an arm64 build."
}

if ($Version -eq 'latest') {
    Write-Host "Resolving latest release of $Repo..."
    try {
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'lingopack-installer'; 'Accept' = 'application/vnd.github+json' } -UseBasicParsing
    } catch {
        throw "Failed to resolve latest release for $Repo: $($_.Exception.Message)"
    }
    $Version = [string]$release.tag_name
    if ($Version -notmatch '^v[0-9][0-9A-Za-z._-]*
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("lingopack-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    $zipPath = Join-Path $tmp $asset
    $sumPath = Join-Path $tmp "SHA256SUMS.txt"
    Write-Host "Downloading $asset from $Repo $Version..."
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $zipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile $sumPath

    $expected = $null
    foreach ($line in Get-Content -LiteralPath $sumPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $asset) { $expected = $Matches[1].ToLowerInvariant(); break }
        }
    }
    if (-not $expected) { throw "No valid published SHA-256 entry for $asset; refusing to install an unverified download." }
    $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 verification FAILED for $asset (expected $expected, got $actual). Nothing was extracted or installed."
    }
    Write-Host "Verified SHA-256: $actual"

    $extract = Join-Path $tmp "extract"
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extract -Force
    $binary = Join-Path $extract "lingopack.exe"
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "Release archive does not contain lingopack.exe" }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $target = Join-Path $InstallDir "lingopack.exe"
    Copy-Item -LiteralPath $binary -Destination $target -Force
    Unblock-File -LiteralPath $target -ErrorAction SilentlyContinue

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $userPath) { $userPath = "" }
    $entries = $userPath.Split(';') | Where-Object { $_ -ne "" }
    if ($entries -notcontains $InstallDir) {
        $newPath = (($entries + $InstallDir) -join ';')
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH (open a new terminal to pick it up)."
    }
    Show-Banner
    Write-Host "Installed LingoPack $Version to $target"
    & $target version
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
) {
    throw "Invalid version tag '$Version' (expected e.g. v0.1.9, latest, or @latest)"
}
if ($Repo -notmatch '^[0-9A-Za-z._-]+/[0-9A-Za-z._-]+$') {
    throw "Invalid repository '$Repo' (expected owner/name)"
}
if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [System.Runtime.InteropServices.Architecture]::X64) {
    throw "No Windows ARM64 asset is published in this release. Use an x64 Windows machine/emulation, build from source (cargo build --release), or open an issue requesting an arm64 build."
}

$asset = "lingopack-$Version-x86_64-pc-windows-msvc.zip"
$base = "https://github.com/$Repo/releases/download/$Version"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("lingopack-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    $zipPath = Join-Path $tmp $asset
    $sumPath = Join-Path $tmp "SHA256SUMS.txt"
    Write-Host "Downloading $asset from $Repo $Version..."
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $zipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile $sumPath

    $expected = $null
    foreach ($line in Get-Content -LiteralPath $sumPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $asset) { $expected = $Matches[1].ToLowerInvariant(); break }
        }
    }
    if (-not $expected) { throw "No valid published SHA-256 entry for $asset; refusing to install an unverified download." }
    $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 verification FAILED for $asset (expected $expected, got $actual). Nothing was extracted or installed."
    }
    Write-Host "Verified SHA-256: $actual"

    $extract = Join-Path $tmp "extract"
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extract -Force
    $binary = Join-Path $extract "lingopack.exe"
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "Release archive does not contain lingopack.exe" }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $target = Join-Path $InstallDir "lingopack.exe"
    Copy-Item -LiteralPath $binary -Destination $target -Force
    Unblock-File -LiteralPath $target -ErrorAction SilentlyContinue

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $userPath) { $userPath = "" }
    $entries = $userPath.Split(';') | Where-Object { $_ -ne "" }
    if ($entries -notcontains $InstallDir) {
        $newPath = (($entries + $InstallDir) -join ';')
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH (open a new terminal to pick it up)."
    }
    Show-Banner
    Write-Host "Installed LingoPack $Version to $target"
    & $target version
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
) {
        throw "Could not resolve a valid latest release tag for $Repo (got '$Version')"
    }
    Write-Host "Latest release is $Version"
}

$asset = "lingopack-$Version-x86_64-pc-windows-msvc.zip"
$base = "https://github.com/$Repo/releases/download/$Version"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("lingopack-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    $zipPath = Join-Path $tmp $asset
    $sumPath = Join-Path $tmp "SHA256SUMS.txt"
    Write-Host "Downloading $asset from $Repo $Version..."
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $zipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile $sumPath

    $expected = $null
    foreach ($line in Get-Content -LiteralPath $sumPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $asset) { $expected = $Matches[1].ToLowerInvariant(); break }
        }
    }
    if (-not $expected) { throw "No valid published SHA-256 entry for $asset; refusing to install an unverified download." }
    $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 verification FAILED for $asset (expected $expected, got $actual). Nothing was extracted or installed."
    }
    Write-Host "Verified SHA-256: $actual"

    $extract = Join-Path $tmp "extract"
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extract -Force
    $binary = Join-Path $extract "lingopack.exe"
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "Release archive does not contain lingopack.exe" }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $target = Join-Path $InstallDir "lingopack.exe"
    Copy-Item -LiteralPath $binary -Destination $target -Force
    Unblock-File -LiteralPath $target -ErrorAction SilentlyContinue

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $userPath) { $userPath = "" }
    $entries = $userPath.Split(';') | Where-Object { $_ -ne "" }
    if ($entries -notcontains $InstallDir) {
        $newPath = (($entries + $InstallDir) -join ';')
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH (open a new terminal to pick it up)."
    }
    Show-Banner
    Write-Host "Installed LingoPack $Version to $target"
    & $target version
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
) {
    throw "Invalid version tag '$Version' (expected e.g. v0.1.9, latest, or @latest)"
}
if ($Repo -notmatch '^[0-9A-Za-z._-]+/[0-9A-Za-z._-]+$') {
    throw "Invalid repository '$Repo' (expected owner/name)"
}
if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [System.Runtime.InteropServices.Architecture]::X64) {
    throw "No Windows ARM64 asset is published in this release. Use an x64 Windows machine/emulation, build from source (cargo build --release), or open an issue requesting an arm64 build."
}

$asset = "lingopack-$Version-x86_64-pc-windows-msvc.zip"
$base = "https://github.com/$Repo/releases/download/$Version"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("lingopack-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    $zipPath = Join-Path $tmp $asset
    $sumPath = Join-Path $tmp "SHA256SUMS.txt"
    Write-Host "Downloading $asset from $Repo $Version..."
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $zipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile $sumPath

    $expected = $null
    foreach ($line in Get-Content -LiteralPath $sumPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $asset) { $expected = $Matches[1].ToLowerInvariant(); break }
        }
    }
    if (-not $expected) { throw "No valid published SHA-256 entry for $asset; refusing to install an unverified download." }
    $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 verification FAILED for $asset (expected $expected, got $actual). Nothing was extracted or installed."
    }
    Write-Host "Verified SHA-256: $actual"

    $extract = Join-Path $tmp "extract"
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extract -Force
    $binary = Join-Path $extract "lingopack.exe"
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "Release archive does not contain lingopack.exe" }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $target = Join-Path $InstallDir "lingopack.exe"
    Copy-Item -LiteralPath $binary -Destination $target -Force
    Unblock-File -LiteralPath $target -ErrorAction SilentlyContinue

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $userPath) { $userPath = "" }
    $entries = $userPath.Split(';') | Where-Object { $_ -ne "" }
    if ($entries -notcontains $InstallDir) {
        $newPath = (($entries + $InstallDir) -join ';')
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH (open a new terminal to pick it up)."
    }
    Show-Banner
    Write-Host "Installed LingoPack $Version to $target"
    & $target version
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
