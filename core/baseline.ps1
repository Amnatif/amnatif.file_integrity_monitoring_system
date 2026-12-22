# Responsible For:
# - Creating Baselines
# - Saving Baselines
# - Loading Baselines
# - Updating Baselines
# - Verifying Files Against Baseline

# Load Configuration

function Get-FIMConfiguration {

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $configPath = Join-Path $projectRoot "config\config.json"

    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        throw "Configuration file not found: $configPath"
    }

    return (Get-Content $configPath -Raw |ConvertFrom-Json)
}

function Resolve-FIMProjectPath {

    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $cleanPath = $Path -replace '^[.][\\/]', ''
    return [System.IO.Path]::GetFullPath(
        (Join-Path $projectRoot $cleanPath)
    )
}

function Get-FIMBaselineStoragePath {

    $config = Get-FIMConfiguration
    $baselinePath =
        Resolve-FIMProjectPath -Path $config.Baseline.BaselineFile

    if ($config.Baseline.EncryptionEnabled -eq $true) {
        return $baselinePath + ".enc"
    }

    return $baselinePath
}

function Protect-FIMBaselineData {

    param(
        [Parameter(Mandatory)]
        [byte[]]$Data
    )

    Add-Type -AssemblyName System.Security -ErrorAction Stop

    return [System.Security.Cryptography.ProtectedData]::Protect(
        $Data,
        $null,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    )
}

function Unprotect-FIMBaselineData {

    param(
        [Parameter(Mandatory)]
        [byte[]]$Data
    )

    Add-Type -AssemblyName System.Security -ErrorAction Stop

    return [System.Security.Cryptography.ProtectedData]::Unprotect(
        $Data,
        $null,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    )
}

function Save-FIMBaselineVersion {

    param(
        [Parameter(Mandatory)]
        [string]$SourcePath
    )

    $config = Get-FIMConfiguration
    if ($config.Baseline.EnableVersioning -ne $true) {
        return $null
    }

    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
        return $null
    }

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $versionDirectory = Join-Path $projectRoot "database\versions"

    if (-not (Test-Path -LiteralPath $versionDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $versionDirectory -Force |
            Out-Null
    }

    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss_fff"
    $extension = if ($SourcePath -like "*.enc") {
        ".json.enc"
    }
    else {
        ".json"
    }
    $versionPath = Join-Path $versionDirectory (
        "baseline_$timestamp$extension"
    )

    Copy-Item `
        -LiteralPath $SourcePath `
        -Destination $versionPath `
        -Force

    return $versionPath
}

function Get-FIMBaselineVersions {

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $versionDirectory = Join-Path $projectRoot "database\versions"

    if (-not (Test-Path -LiteralPath $versionDirectory -PathType Container)) {
        return @()
    }

    return @(
        Get-ChildItem `
            -LiteralPath $versionDirectory `
            -File |
        Sort-Object LastWriteTimeUtc -Descending
    )
}

function Restore-FIMBaselineVersion {

    param(
        [Parameter(Mandatory)]
        [string]$VersionPath
    )

    if (-not (Test-Path -LiteralPath $VersionPath -PathType Leaf)) {
        throw "Baseline version not found: $VersionPath"
    }

    $storagePath = Get-FIMBaselineStoragePath
    $directory = Split-Path -Parent $storagePath

    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }

    Copy-Item `
        -LiteralPath $VersionPath `
        -Destination $storagePath `
        -Force

    Write-Host "Baseline version restored." -ForegroundColor Green
}

function Show-FIMBaselineVersions {

    $versions = @(Get-FIMBaselineVersions)

    if ($versions.Count -eq 0) {
        Write-Host "No baseline versions found." -ForegroundColor Yellow
        return
    }

    $versions |
        Select-Object Name, Length, LastWriteTimeUtc |
        Format-Table -AutoSize
}

# create baseline
function New-Baseline {

    try {
        $config = Get-FIMConfiguration
        $baselineRecords = @()

        foreach ($directory in $config.Monitoring.MonitoredPaths) {
            $directory = Resolve-FIMProjectPath -Path $directory
            Write-Host ""
            Write-Host "Scanning $directory..." -ForegroundColor Cyan
            $results = Get-IntegrityCollection -DirectoryPath $directory -Config $config
            $baselineRecords += $results
        }

        return $baselineRecords
    }
    catch {
        Write-Warning $_.Exception.Message
        return $null
    }
}

# save baseline
function Save-Baseline {
    param(
        [Parameter(Mandatory)]
        [array]$BaselineData
    )

    try {
        $config = Get-FIMConfiguration
        $baselinePath = Get-FIMBaselineStoragePath
        $directory = Split-Path -Parent $baselinePath

        if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
            New-Item -ItemType Directory -Path $directory -Force |
                Out-Null
        }

        $versionPath = Save-FIMBaselineVersion -SourcePath $baselinePath
        $json = $BaselineData | ConvertTo-Json -Depth 10
        $temporaryPath = Join-Path $directory (
            "baseline." + [guid]::NewGuid().ToString("N") + ".tmp"
        )

        try {
            if ($config.Baseline.EncryptionEnabled -eq $true) {
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
                $protectedBytes = Protect-FIMBaselineData -Data $bytes
                [System.IO.File]::WriteAllBytes(
                    $temporaryPath,
                    $protectedBytes
                )
            }
            else {
                Set-Content `
                    -LiteralPath $temporaryPath `
                    -Value $json `
                    -Encoding UTF8 `
                    -ErrorAction Stop
            }

            Move-Item `
                -LiteralPath $temporaryPath `
                -Destination $baselinePath `
                -Force `
                -ErrorAction Stop
        }
        finally {
            if (Test-Path -LiteralPath $temporaryPath) {
                Remove-Item -LiteralPath $temporaryPath -Force
            }
        }

        Write-FIMDatabaseBaselineHistory `
            -Action "SAVED" `
            -FilePath $baselinePath

        if ($null -ne $versionPath) {
            Write-Host "Previous baseline version saved." -ForegroundColor Cyan
        }

        Write-Host ""
        Write-Host "Baseline saved successfully." -ForegroundColor Green
    }
    catch {
        Write-Warning $_.Exception.Message
    }
}

# create and save baseline 
function Initialize-Baseline {

    $baseline = New-Baseline

    if ($null -ne $baseline) {
        Save-Baseline -BaselineData $baseline
    }
}

# import baseline 

function Import-Baseline {

    try {
        $config = Get-FIMConfiguration
        $baselinePath = Get-FIMBaselineStoragePath

        if (-not (Test-Path -LiteralPath $baselinePath -PathType Leaf)) {
            Write-Warning "Baseline file does not exist."
            return $null
        }

        if ($config.Baseline.EncryptionEnabled -eq $true) {
            $protectedBytes =
                [System.IO.File]::ReadAllBytes($baselinePath)
            $jsonBytes = Unprotect-FIMBaselineData -Data $protectedBytes
            $json = [System.Text.Encoding]::UTF8.GetString($jsonBytes)
        }
        else {
            $json = Get-Content `
                -LiteralPath $baselinePath `
                -Raw `
                -ErrorAction Stop
        }

        return ($json | ConvertFrom-Json -ErrorAction Stop)
    }
    catch {
        Write-Warning $_.Exception.Message
        return $null
    }
}

# update existing baseline 
function Update-Baseline {
    Write-Host ""
    Write-Host "Generating updated baseline..." -ForegroundColor Yellow
    Initialize-Baseline
}

function Get-BaselineRecord {

    param(
        [Parameter(Mandatory)]
        [object]$Baseline,
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    return $Baseline |Where-Object {
        $_.Path -eq $FilePath
    }
}

function Compare-FileAgainstBaseline {

    param(
        [Parameter(Mandatory)]
        [object]$Baseline,
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $baselineRecord = Get-BaselineRecord -Baseline $Baseline -FilePath $FilePath

    if ($null -eq $baselineRecord) {
        return [PSCustomObject]@{
            Path = $FilePath
            Status = "NEW_FILE"
            ChangesDetected = @()
        }
    }

    $currentIntegrity =
        Get-FileIntegrityData $FilePath

    return Test-HashIntegrity -Baseline $baselineRecord -Current $currentIntegrity
}

function Get-BaselineStatistics {

    param(
        [Parameter(Mandatory)]
        [object]$Baseline
    )

    $fileCount = ($Baseline | Measure-Object).Count

    $totalSize = ($Baseline | Measure-Object -Property SizeBytes -Sum).Sum

    return [PSCustomObject]@{

        TotalFiles = $fileCount
        TotalSizeMB =
        [Math]::Round(
            ($totalSize / 1MB),
            2
        )

        GeneratedAt = Get-Date
    }
}

function Test-BaselineExists {
    $baselinePath = Get-FIMBaselineStoragePath
    return (Test-Path -LiteralPath $baselinePath)
}

function Remove-Baseline {

    $baselinePath = Get-FIMBaselineStoragePath

    if (Test-Path -LiteralPath $baselinePath -PathType Leaf) {
        Remove-Item -LiteralPath $baselinePath -Force
        Write-Host "Baseline removed." -ForegroundColor Yellow
    }
}

function Show-BaselineSummary {

    $baseline =
        Import-Baseline

    if ($null -eq $baseline) {
        return
    }

    $stats =
        Get-BaselineStatistics -Baseline $baseline
    Write-Host ""
    Write-Host "====== BASELINE SUMMARY ======" -ForegroundColor Cyan
    Write-Host "Files Monitored : $($stats.TotalFiles)"
    Write-Host "Total Size (MB) : $($stats.TotalSizeMB)"
    Write-Host "Generated       : $($stats.GeneratedAt)"
    Write-Host ""
}

Write-Host "Baseline Module Loaded Successfully" -ForegroundColor Green