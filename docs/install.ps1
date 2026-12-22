# HelixMCP Official Windows Installer
# Usage: irm https://harnamkhalsa.github.io/HelixMCP/install.ps1 | iex

$ErrorActionPreference = 'Stop'

# Enforce TLS 1.2+ for GitHub Releases downloads
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13
} catch {
    # Tls13 may not exist on older .NET builds; Tls12 is already enabled
}

$ReleaseBase = "https://github.com/harnamkhalsa/HelixMCP/releases/latest/download"
$AssetName   = "helix-mcp-windows-amd64.exe"
$AssetUrl    = "$ReleaseBase/$AssetName"
$SumsUrl     = "$ReleaseBase/SHA256SUMS.txt"

$InstallDir  = Join-Path $env:LOCALAPPDATA "HelixMCP"
$InstallExe  = Join-Path $InstallDir "helix-mcp.exe"
$TempDir     = Join-Path ([IO.Path]::GetTempPath()) ("helixmcp-install-" + [Guid]::NewGuid().ToString("N"))

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Green
}

function Write-Info {
    param([string]$Message)
    Write-Host "    $Message" -ForegroundColor Gray
}

New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    $TempExe  = Join-Path $TempDir $AssetName
    $TempSums = Join-Path $TempDir "SHA256SUMS.txt"

    Write-Step "Downloading $AssetName and SHA256SUMS.txt..."
    Invoke-WebRequest -Uri $AssetUrl -OutFile $TempExe -UseBasicParsing
    Invoke-WebRequest -Uri $SumsUrl  -OutFile $TempSums -UseBasicParsing

    Write-Step "Verifying SHA-256 cryptographic checksum..."
    $ExpectedHash = $null
    foreach ($Line in (Get-Content -Path $TempSums)) {
        if ($Line -match '^\s*([0-9a-fA-F]{64})\s+[*./]*(.+?)\s*$') {
            $FileName = $Matches[2].Trim()
            if ($FileName -eq $AssetName) {
                $ExpectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }

    if (-not $ExpectedHash) {
        throw "Could not find checksum entry for $AssetName in SHA256SUMS.txt. Aborting."
    }

    $ActualHash = (Get-FileHash -Path $TempExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 checksum mismatch for $AssetName! Expected: $ExpectedHash, Actual: $ActualHash"
    }
    Write-Info "Checksum verified: $ActualHash"

    Write-Step "Installing to $InstallExe..."
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    # Stop any running instance from the target path before replacing
    Get-Process -Name "helix-mcp" -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -eq $InstallExe
    } | Stop-Process -Force -ErrorAction SilentlyContinue

    Copy-Item -Path $TempExe -Destination $InstallExe -Force
    Unblock-File -Path $InstallExe -ErrorAction SilentlyContinue

    Write-Step "Adding $InstallDir to User PATH..."
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $PathEntries = $UserPath -split ';' | Where-Object { $_ -and $_.Trim() -ne "" }
    $AlreadyInPath = $false
    foreach ($Entry in $PathEntries) {
        if ($Entry.Trim().TrimEnd('\') -ieq $InstallDir.TrimEnd('\')) {
            $AlreadyInPath = $true
            break
        }
    }
    if (-not $AlreadyInPath) {
        $NewUserPath = if ($UserPath.Trim() -eq "") { $InstallDir } else { "$($UserPath.TrimEnd(';'));$InstallDir" }
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        Write-Info "Added $InstallDir to User PATH."
    } else {
        Write-Info "Already in User PATH."
    }
    if (($env:Path -split ';') -notcontains $InstallDir) {
        $env:Path = "$env:Path;$InstallDir"
    }

    Write-Step "Creating Start Menu and Desktop shortcuts..."
    $WshShell = New-Object -ComObject WScript.Shell
    $ShortcutLocations = @(
        (Join-Path ([Environment]::GetFolderPath("Programs")) "HelixMCP.lnk"),
        (Join-Path ([Environment]::GetFolderPath("Desktop"))  "HelixMCP.lnk")
    )

    foreach ($ShortcutPath in $ShortcutLocations) {
        $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
        $Shortcut.TargetPath       = $InstallExe
        $Shortcut.WorkingDirectory = $InstallDir
        $Shortcut.IconLocation     = "$InstallExe,0"
        $Shortcut.Description      = "HelixMCP Pure-Go Local MCP Bridge"
        $Shortcut.Save()
    }

    Write-Step "Launching HelixMCP (opens http://127.0.0.1:39400/ automatically)..."
    Start-Process -FilePath $InstallExe -WorkingDirectory $InstallDir

    Write-Step "HelixMCP installed successfully!"
    Write-Info "Executable: $InstallExe"
    Write-Info "Dashboard:  http://127.0.0.1:39400/"
}
finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
