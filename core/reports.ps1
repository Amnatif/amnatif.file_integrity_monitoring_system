# Responsible For:
# - Security Reports
# - Incident Reports
# - CSV Export
# - Historical Reporting

function Get-ReportsConfiguration {

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $configPath = Join-Path $projectRoot "config\config.json"

    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        throw "Configuration file not found: $configPath"
    }

    return (
        Get-Content $configPath -Raw |
        ConvertFrom-Json
    )
}

# Initialize Reports Folder
function Initialize-Reports {

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $reportFolder = Join-Path $projectRoot "reports"

    if (-not (Test-Path -LiteralPath $reportFolder -PathType Container)) {
        New-Item -ItemType Directory -Path $reportFolder -Force -ErrorAction Stop | Out-Null
    }
}

# Read Audit Log
function Get-ReportData {

    $config = Get-ReportsConfiguration

    $auditPath = Resolve-LoggingPath -Path $config.Logging.AuditLogFile

    if (-not (Test-Path -LiteralPath $auditPath -PathType Leaf)) {
        Write-Warning "Audit log not found."
        return @()
    }

    return Get-Content -LiteralPath $auditPath -ErrorAction Stop
}

# PARSE AUDIT LOG INTO SECURITY EVENTS
function Get-FIMParsedEvents {

    $lines = @(Get-ReportData)
    $events = New-Object System.Collections.Generic.List[object]
    $currentEvent = $null

    foreach ($line in $lines) {
        $trimmed = ([string]$line).Trim()

        # Detect the beginning of an event.
        if ($trimmed -match '^\[(.+?)\]$') {
            if ($null -ne $currentEvent) {
                if (
                    -not [string]::IsNullOrWhiteSpace($currentEvent.Severity) -and
                    -not [string]::IsNullOrWhiteSpace($currentEvent.EventType)
                ) {
                    $events.Add([PSCustomObject]$currentEvent)
                }
            }

            $currentEvent = [ordered]@{
                Timestamp = $matches[1]
                Severity = ""
                EventType = ""
                FilePath = ""
                Message = ""
            }
            continue
        }

        if ($null -eq $currentEvent) {
            continue
        }

        # Extract severity.
        if ($trimmed -match '^Severity\s*:\s*(.*)$') {
            $currentEvent.Severity = $matches[1].Trim()
            continue
        }

        # Extract event type.
        if ($trimmed -match '^EventType\s*:\s*(.*)$') {
            $currentEvent.EventType = $matches[1].Trim()
            continue
        }

        # Extract file path.
        if ($trimmed -match '^FilePath\s*:\s*(.*)$') {
            $currentEvent.FilePath = $matches[1].Trim()
            continue
        }

        # Extract message.
        if ($trimmed -match '^Message\s*:\s*(.*)$') {
            $currentEvent.Message = $matches[1].Trim()
            continue
        }

        # Preserve multiline messages.
        if (
            -not [string]::IsNullOrWhiteSpace($trimmed) -and
            -not [string]::IsNullOrWhiteSpace($currentEvent.Message)
        ) {
            $currentEvent.Message += [Environment]::NewLine + $line
        }
    }

    # Include the final event.
    if ($null -ne $currentEvent) {
        if (
            -not [string]::IsNullOrWhiteSpace($currentEvent.Severity) -and
            -not [string]::IsNullOrWhiteSpace($currentEvent.EventType)
        ) {
            $events.Add([PSCustomObject]$currentEvent)
        }
    }
    return $events.ToArray()
}

# Summary Statistics
# ==========================================
# IMPROVED SECURITY STATISTICS
# ==========================================

function Get-FIMStatistics {

    $events = @(Get-FIMParsedEvents)

    $criticalCount = @(
        $events | Where-Object {
            $_.Severity -eq "Critical"
        }
    ).Count

    $warningCount = @(
        $events | Where-Object {
            $_.Severity -eq "Warning"
        }
    ).Count

    $informationCount = @(
        $events | Where-Object {
            $_.Severity -eq "Information"
        }
    ).Count

    return [PSCustomObject]@{
        TotalEvents = $events.Count
        CriticalAlerts = $criticalCount
        WarningAlerts = $warningCount
        InformationAlerts = $informationCount
        GeneratedAt = Get-Date
    }
}

# Console Report
function Show-SecurityReport {

    $stats = Get-FIMStatistics

    Write-Host ""
    Write-Host "===== SECURITY REPORT =====" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Critical Alerts    : $($stats.CriticalAlerts)"
    Write-Host "Warning Alerts     : $($stats.WarningAlerts)"
    Write-Host "Information Alerts : $($stats.InformationAlerts)"
    Write-Host ""
    Write-Host "Generated At       : $($stats.GeneratedAt)"
}

# CSV Report
# EXPORT SECURITY SUMMARY TO CSV
function Export-CSVReport {

    try {
        Initialize-Reports
        $statistics = Get-FIMStatistics
        $timestamp = Get-Date -Format "yyyyMMdd_HHmmss_fff"
        $projectRoot = Split-Path -Parent $PSScriptRoot
        $file = Join-Path $projectRoot "reports\SecurityReport_$timestamp.csv"
        $statistics |
            Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8 -ErrorAction Stop

        Write-Host "Security summary CSV exported successfully." -ForegroundColor Green
        Write-Host "Report location: $file" -ForegroundColor Cyan
        return $file
    }
    catch {
        Write-Warning "CSV export failed: $($_.Exception.Message)"
        return $null
    }
}

# ==========================================
# EXPORT DETAILED SECURITY EVENTS TO CSV
# ==========================================

function Export-DetailedCSVReport {

    try {

        Initialize-Reports
        $events = @(Get-FIMParsedEvents)

        if ($events.Count -eq 0) {
            Write-Warning "No security events available for export."
            return $null
        }

        $timestamp = Get-Date -Format "yyyyMMdd_HHmmss_fff"
        $projectRoot = Split-Path -Parent $PSScriptRoot
        $file = Join-Path $projectRoot "reports\DetailedSecurityReport_$timestamp.csv"
        $safeEvents = foreach ($securityEvent in $events) {

            $record = [ordered]@{}

            foreach ($property in @(
                "Timestamp",
                "Severity",
                "EventType",
                "FilePath",
                "Message"
            )) {

                $value = [string]$securityEvent.$property
                # Prevent spreadsheet formula execution.
                if ($value -match '^\s*[=+@-]') {

                    $value = "'" + $value
                }
                $record[$property] = $value
            }
            [PSCustomObject]$record
        }

        $safeEvents |
            Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8 -ErrorAction Stop

        Write-Host "Detailed CSV report exported successfully." -ForegroundColor Green
        Write-Host "Report location: $file" -ForegroundColor Cyan
        Write-Host "Events exported: $($events.Count)" -ForegroundColor Green
        return $file
    }
    catch {
        Write-Warning "Detailed CSV export failed: $($_.Exception.Message)"
        return $null
    }
}

# HTML Report
function Export-HTMLReport {

    Initialize-Reports

    $statistics =
        Get-FIMStatistics
    $projectRoot = Split-Path -Parent $PSScriptRoot
    $file = Join-Path $projectRoot "reports\SecurityReport.html"
    $statistics |
    ConvertTo-Html -Title "FIM Security Report" |
    Set-Content $file
    Write-Host "HTML report exported." -ForegroundColor Green
}

# Incident Report
function Export-IncidentReport {

    Initialize-Reports

    $timestamp =
        Get-Date -Format "yyyyMMdd_HHmmss"
    $projectRoot = Split-Path -Parent $PSScriptRoot
    $file = Join-Path $projectRoot "reports\Incident_$timestamp.txt"
    $logs =
        Get-ReportData
    $logs |
    Set-Content $file
    Write-Host "Incident report exported." -ForegroundColor Green
}

# Report Health
function Get-ReportHealth {

    $projectRoot = Split-Path -Parent $PSScriptRoot

    return [PSCustomObject]@{
        ReportsFolderExists =
            (Test-Path -LiteralPath (Join-Path $projectRoot "reports"))
        AuditLogExists =
            (Test-Path -LiteralPath (Join-Path $projectRoot "logs\audit.log"))
        CheckedAt =
            Get-Date
    }
}

# Module Loaded
Write-Host "Reports Module Loaded Successfully" -ForegroundColor Green