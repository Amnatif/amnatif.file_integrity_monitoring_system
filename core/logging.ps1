# RESPONSIBILITIES:
# - Audit Logging
# - Security Event Tracking
# - Event Severity Classification
# - Log Management

# PROJECT ROOT DIRECTORY
$script:ProjectRoot = Split-Path -Parent $PSScriptRoot

# GET LOGGING CONFIGURATION
function Get-LoggingConfiguration {

    $configPath = Join-Path $script:ProjectRoot "config\config.json"

    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        throw "Configuration file not found: $configPath"

    }

    try {
        $config = Get-Content -LiteralPath $configPath -Raw -ErrorAction Stop |
            ConvertFrom-Json -ErrorAction Stop

        if ($null -eq $config.Logging) {
            throw "Logging configuration is missing."
        }
        return $config
    }
    catch {
        throw "Failed to load logging configuration: $($_.Exception.Message)"
    }
}

# RESOLVE LOG FILE PATH
function Resolve-LoggingPath {

    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }

    $cleanPath = $Path -replace '^[.][\\/]', ''
    $fullPath = Join-Path $script:ProjectRoot $cleanPath

    return [System.IO.Path]::GetFullPath($fullPath)

}

# INITIALIZE LOGGING
function Initialize-Logging {

    $config = Get-LoggingConfiguration

    if ([string]::IsNullOrWhiteSpace($config.Logging.AuditLogFile)) {
        throw "AuditLogFile is missing from configuration."
    }

    $auditPath = Resolve-LoggingPath -Path $config.Logging.AuditLogFile
    $auditDirectory = Split-Path -Parent $auditPath

    if (-not (Test-Path -LiteralPath $auditDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $auditDirectory -Force -ErrorAction Stop | Out-Null
    }

    if (-not (Test-Path -LiteralPath $auditPath -PathType Leaf)) {
        New-Item -ItemType File -Path $auditPath -ErrorAction Stop | Out-Null
    }
}

# CREATE SECURITY EVENT OBJECT
function New-FIMEvent {

    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Information", "Warning", "Critical")]
        [string]$Severity,

        [Parameter(Mandatory = $true)]
        [string]$EventType,

        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $logEvent = [PSCustomObject]@{
        Timestamp    = (Get-Date).ToUniversalTime().ToString("o")
        ComputerName = $env:COMPUTERNAME
        Severity     = $Severity
        EventType    = $EventType
        FilePath     = $FilePath
        Message      = $Message
    }

    return $logEvent
}

# WRITE AUDIT LOG
function Write-AuditLog {

    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [PSObject]$LogEvent
    )

    Initialize-Logging
    
    $config = Get-LoggingConfiguration

    if ($config.Logging.EnableAuditLogs -eq $false) {
        return
    }

    $auditPath = Resolve-LoggingPath -Path $config.Logging.AuditLogFile

    # Prevent multiline inputs from creating fake log entries.
    $safeComputer = [string]$LogEvent.ComputerName -replace '[\r\n]+', ' '
    $safeSeverity = [string]$LogEvent.Severity -replace '[\r\n]+', ' '
    $safeEventType = [string]$LogEvent.EventType -replace '[\r\n]+', ' '
    $safeFilePath = [string]$LogEvent.FilePath -replace '[\r\n]+', ' '
    $safeMessage = [string]$LogEvent.Message -replace '[\r\n]+', ' '

    $entry = @"
[$($LogEvent.Timestamp)]
Computer  : $safeComputer
Severity  : $safeSeverity
EventType : $safeEventType
FilePath  : $safeFilePath
Message   : $safeMessage

"@
    Add-Content -LiteralPath $auditPath -Value $entry -Encoding UTF8 -ErrorAction Stop
}

# MASTER LOGGING FUNCTION
function Write-FIMLog {

    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [PSObject]$LogEvent
    )

    # Write existing audit log
    try {
        Write-AuditLog -LogEvent $LogEvent
    }
    catch {
        throw "Audit logging failed: $($_.Exception.Message)"
    }

    # Write dashboard JSON event
    try {
        Write-DashboardEvent -LogEvent $LogEvent
    }
    catch {
        Write-Warning (
            "Dashboard logging failed: " +
            $_.Exception.Message
        )
    }

    try {
        Write-FIMDatabaseAlert -LogEvent $LogEvent
    }
    catch {
        Write-Warning (
            "Database logging failed: " +
            $_.Exception.Message
        )
    }
}

# INFORMATION EVENT
function Write-InfoEvent {
    param(

        [Parameter(Mandatory = $true)]
        [string]$EventType,

        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $logEvent = New-FIMEvent -Severity "Information" -EventType $EventType -FilePath $FilePath -Message $Message

    Write-FIMLog -LogEvent $logEvent
}


# WARNING EVENT
function Write-WarningEvent {

    param(

        [Parameter(Mandatory = $true)]
        [string]$EventType,

        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [string]$Message

    )

    $logEvent = New-FIMEvent -Severity "Warning" -EventType $EventType -FilePath $FilePath -Message $Message

    Write-FIMLog -LogEvent $logEvent

}


# CRITICAL EVENT
function Write-CriticalEvent {

    param(

        [Parameter(Mandatory = $true)]
        [string]$EventType,

        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [string]$Message

    )

    $logEvent = New-FIMEvent -Severity "Critical" -EventType $EventType -FilePath $FilePath -Message $Message
    Write-FIMLog -LogEvent $logEvent
}

# RETRIEVE AUDIT LOGS
function Get-AuditLogs {

    $config = Get-LoggingConfiguration
    $auditPath = Resolve-LoggingPath -Path $config.Logging.AuditLogFile

    if (-not (Test-Path -LiteralPath $auditPath)) {
        return
    }

    Get-Content -LiteralPath $auditPath -ErrorAction Stop
}

# CLEAR AUDIT LOGS
function Clear-FIMLogs {

    $config = Get-LoggingConfiguration
    $auditPath = Resolve-LoggingPath -Path $config.Logging.AuditLogFile

    if (Test-Path -LiteralPath $auditPath) {
        Clear-Content -LiteralPath $auditPath -ErrorAction Stop
        Write-Host "Audit logs cleared successfully." -ForegroundColor Yellow
    }
    else {
        Write-Host "No audit logs found." -ForegroundColor Yellow
    }
}

# WRITE DASHBOARD EVENT
function Write-DashboardEvent {

    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [PSObject]$LogEvent
    )

    # Project root directory
    $projectRoot = Split-Path -Parent $PSScriptRoot

    # Dashboard event log directory
    $logDirectory = Join-Path $projectRoot "logs"
    
    # JSON Lines log file
    $logFile = Join-Path $logDirectory "events.jsonl"

    # Ensure the directory exists
    if (-not (Test-Path -LiteralPath $logDirectory)) {
        New-Item -ItemType Directory -Path $logDirectory -Force -ErrorAction Stop | Out-Null
    }

    # Convert existing event into dashboard format
    $dashboardEvent = [ordered]@{
        timestamp  = $LogEvent.Timestamp
        event_type = $LogEvent.EventType
        file_path  = $LogEvent.FilePath
        severity   = $LogEvent.Severity
        message    = $LogEvent.Message
    }

    # Convert to JSON
    $jsonEvent = $dashboardEvent |
        ConvertTo-Json -Compress -Depth 5

    # Append event to JSON Lines log
    Add-Content -LiteralPath $logFile -Value $jsonEvent -Encoding UTF8 -ErrorAction Stop
}

# INITIALIZE LOGGING MODULE
Initialize-Logging

Write-Host "Logging Module Loaded Successfully" `
    -ForegroundColor Green