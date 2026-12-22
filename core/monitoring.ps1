# Responsible For:
# - Real-Time Monitoring
# - File Creation Detection
# - File Deletion Detection
# - File Modification Detection
# - File Rename Detection

# Global Watchers
$Global:FIMWatcher = @()

# Load Configuration
function Get-MonitoringConfiguration {

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $configPath = Join-Path $projectRoot "config\config.json"

    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        throw "Configuration file not found: $configPath"
    }

    return (Get-Content $configPath -Raw |ConvertFrom-Json)
}

function Test-FIMMonitorableFile {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $config = Get-MonitoringConfiguration

    if (
        -not (
            Test-ExtensionMonitoring `
                -FilePath $FilePath `
                -AllowedExtensions $config.Monitoring.Extensions
        )
    ) {
        return $false
    }

    return -not (
        Test-WhitelistedFile `
            -FilePath $FilePath `
            -Config $config
    )
}

function Resolve-FIMMonitoringPath {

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

# Handle Created File
function Invoke-FileCreatedHandler {

    param(
        [string]$FilePath
    )

    if (-not (Test-Path -LiteralPath $FilePath)) {
        return
    }

    if (-not (Test-FIMMonitorableFile -FilePath $FilePath)) {
        return
    }

    New-InformationAlert -AlertType "FILE_CREATED" -FilePath $FilePath -Message "New file detected: $FilePath"
    Write-FIMDatabaseMonitoringEvent -EventType "FILE_CREATED" -FilePath $FilePath
}

# Handle Deleted File
function Invoke-FileDeletedHandler {

    param(
        [string]$FilePath
    )

    if (-not (Test-FIMMonitorableFile -FilePath $FilePath)) {
        return
    }

    New-WarningAlert -AlertType "FILE_DELETED" -FilePath $FilePath -Message "File deleted: $FilePath"
    Write-FIMDatabaseMonitoringEvent -EventType "FILE_DELETED" -FilePath $FilePath
}

# Handle Modified File
function Invoke-FileModifiedHandler {

    param(
        [string]$FilePath
    )

    if (-not (Test-Path -LiteralPath $FilePath)) {
        return
    }

    if (-not (Test-FIMMonitorableFile -FilePath $FilePath)) {
        return
    }

    New-WarningAlert -AlertType "FILE_MODIFIED" -FilePath $FilePath -Message "File modified: $FilePath"
    Write-FIMDatabaseMonitoringEvent -EventType "FILE_MODIFIED" -FilePath $FilePath
    Test-FileIntegrity -FilePath $FilePath
    Test-PermissionIntegrity -FilePath $FilePath
}

# Handle Renamed File
function Invoke-FileRenamedHandler {

    param(
        [string]$OldPath,
        [string]$NewPath
    )

    if (-not (Test-FIMMonitorableFile -FilePath $NewPath)) {
        return
    }

    New-WarningAlert -AlertType "FILE_RENAMED" -FilePath $NewPath -Message "File renamed from '$OldPath' to '$NewPath'"
    Write-FIMDatabaseMonitoringEvent -EventType "FILE_RENAMED" -FilePath $NewPath
}

# Start Monitoring
function Start-RealtimeMonitoring {

    $config = Get-MonitoringConfiguration

    if (@($Global:FIMWatcher).Count -gt 0) {
        Write-Host "Monitoring already running." -ForegroundColor Yellow
        return
    }

    $resolvedPaths = @()

    foreach ($monitorPath in @($config.Monitoring.MonitoredPaths)) {
        $resolvedPath = Resolve-FIMMonitoringPath -Path $monitorPath

        if (-not (Test-Path -LiteralPath $resolvedPath -PathType Container)) {
            throw "Monitoring path does not exist: $monitorPath"
        }

        $resolvedPaths += $resolvedPath
    }

    if ($resolvedPaths.Count -eq 0) {
        throw "No monitored paths are configured."
    }

    foreach ($monitorPath in $resolvedPaths) {
        $watcher = New-Object System.IO.FileSystemWatcher
        $watcher.Path = $monitorPath
        $watcher.IncludeSubdirectories =
            $config.Monitoring.IncludeSubdirectories

        $watcher.NotifyFilter =
            [System.IO.NotifyFilters]::FileName -bor
            [System.IO.NotifyFilters]::DirectoryName -bor
            [System.IO.NotifyFilters]::LastWrite -bor
            [System.IO.NotifyFilters]::CreationTime -bor
            [System.IO.NotifyFilters]::Security

        $watcherId = [guid]::NewGuid().ToString("N")

        Register-ObjectEvent `
            -InputObject $watcher `
            -EventName Created `
            -SourceIdentifier "FIM_CREATED_$watcherId" `
            -Action {
                $path = $Event.SourceEventArgs.FullPath
                Invoke-FileCreatedHandler -FilePath $path
            } | Out-Null

        Register-ObjectEvent `
            -InputObject $watcher `
            -EventName Deleted `
            -SourceIdentifier "FIM_DELETED_$watcherId" `
            -Action {
                $path = $Event.SourceEventArgs.FullPath
                Invoke-FileDeletedHandler -FilePath $path
            } | Out-Null

        Register-ObjectEvent `
            -InputObject $watcher `
            -EventName Changed `
            -SourceIdentifier "FIM_CHANGED_$watcherId" `
            -Action {
                $path = $Event.SourceEventArgs.FullPath
                Invoke-FileModifiedHandler -FilePath $path
            } | Out-Null

        Register-ObjectEvent `
            -InputObject $watcher `
            -EventName Renamed `
            -SourceIdentifier "FIM_RENAMED_$watcherId" `
            -Action {
                $oldPath = $Event.SourceEventArgs.OldFullPath
                $newPath = $Event.SourceEventArgs.FullPath
                Invoke-FileRenamedHandler -OldPath $oldPath -NewPath $newPath
            } | Out-Null

        $watcher.EnableRaisingEvents = $true
        $Global:FIMWatcher += $watcher
    }

    Write-Host ""
    Write-Host "Real-time monitoring started." -ForegroundColor Green
    Write-Host "Press CTRL + C to stop." -ForegroundColor Cyan
}

# Stop Monitoring
function Stop-RealtimeMonitoring {

    if (@($Global:FIMWatcher).Count -eq 0) {
        Write-Host "Monitoring is not running." -ForegroundColor Yellow
        return
    }

    Get-EventSubscriber |
        Where-Object {
            $_.SourceIdentifier -like "FIM_*"
        } |
        ForEach-Object {
            Unregister-Event -SubscriptionId $_.SubscriptionId
        }

    foreach ($watcher in @($Global:FIMWatcher)) {
        $watcher.Dispose()
    }
    $Global:FIMWatcher = @()

    Write-Host "Monitoring stopped." -ForegroundColor Yellow
}

# Monitoring Status
function Get-MonitoringStatus {

    return [PSCustomObject]@{
        MonitoringEnabled =
            (@($Global:FIMWatcher).Count -gt 0)
        Timestamp =
            Get-Date
    }
}

# Module Loaded Message
Write-Host "Monitoring Module Loaded Successfully" -ForegroundColor Green

# Load baseline into hash table for quick lookup
function Import-BaselineDictionary {
    $baseline = Import-Baseline

    if ($null -eq $baseline) {
        return $null
    }

    $dictionary = @{}

    foreach ($record in $baseline) {
        $dictionary[$record.Path] = $record
    }

    return $dictionary
}

# Verify single file integrity against baseline
function Test-FileIntegrity {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $baselineDictionary =
        Import-BaselineDictionary

    if ($null -eq $baselineDictionary) {
        return
    }
    if (-not $baselineDictionary.ContainsKey($FilePath)) {
        New-InformationAlert -AlertType "NEW_FILE" -FilePath $FilePath -Message "File not found in baseline."
        return
    }

    $baselineRecord =
        $baselineDictionary[$FilePath]

    $currentRecord =
        Get-FileIntegrityData $FilePath

    if ($null -eq $currentRecord) {
        return
    }

    $result = Test-HashIntegrity -Baseline $baselineRecord -Current $currentRecord

    if (-not $result.IntegrityValid) {
        New-WarningAlert -AlertType "INTEGRITY_CHANGED" -FilePath $FilePath -Message ($result.ChangesDetected -join ", ")
    }
}

# Verify entire baseline 
function Test-Baseline {

    $baselineDictionary =
        Import-BaselineDictionary

    if ($null -eq $baselineDictionary) {
        return
    }

    foreach ($path in $baselineDictionary.Keys) {
        if (-not (Test-Path $path)) {
            New-CriticalAlert -AlertType "BASELINE_FILE_MISSING" -FilePath $path -Message "Baseline file missing."
            continue
        }

        Test-FileIntegrity -FilePath $path
    }
}

# Verify ACL changes for a specific file against baseline
function Test-PermissionIntegrity {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $baselineDictionary =
        Import-BaselineDictionary

    if ($null -eq $baselineDictionary) {
    return
}
    if (-not $baselineDictionary.ContainsKey($FilePath)) {
        return
    }

    $baselinePermissions =
        $baselineDictionary[$FilePath].Permissions
    $currentPermissions =
        (Get-Acl $FilePath).Sddl

    if ($baselinePermissions -ne $currentPermissions) {
        New-CriticalAlert -AlertType "PERMISSION_CHANGED" -FilePath $FilePath -Message "File permissions modified."
    }
}

# Add scheduled verification task to run every 5 minutes
function Start-ScheduledVerification {
    Write-Host ""
    Write-Host "Scheduled Integrity Verification Started." -ForegroundColor Green

    while ($true) {
        Test-Baseline
        Start-Sleep -Seconds 300
    }
}