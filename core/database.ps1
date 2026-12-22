# Runtime SQLite integration

$script:FIMDatabaseRoot = Split-Path -Parent $PSScriptRoot

function Get-FIMDatabaseConfiguration {

    $configPath = Join-Path $script:FIMDatabaseRoot "config\config.json"

    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        throw "Configuration file not found: $configPath"
    }

    return (
        Get-Content -LiteralPath $configPath -Raw -ErrorAction Stop |
        ConvertFrom-Json -ErrorAction Stop
    )
}

function Get-FIMDatabasePath {

    $config = Get-FIMDatabaseConfiguration
    $databasePath = [string]$config.Database.DatabaseFile

    if ([string]::IsNullOrWhiteSpace($databasePath)) {
        $databasePath = ".\database\fim.db"
    }

    if ([System.IO.Path]::IsPathRooted($databasePath)) {
        return [System.IO.Path]::GetFullPath($databasePath)
    }

    $cleanPath = $databasePath -replace '^[.][\\/]', ''
    return [System.IO.Path]::GetFullPath(
        (Join-Path $script:FIMDatabaseRoot $cleanPath)
    )
}

function Test-FIMDatabaseEnabled {
    $config = Get-FIMDatabaseConfiguration
    return ($config.Database.Enabled -eq $true)
}

function Get-FIMPythonCommand {

    $py = Get-Command "py" -ErrorAction SilentlyContinue
    if ($null -ne $py) {
        return [PSCustomObject]@{
            Executable = $py.Source
            PrefixArguments = @("-3")
        }
    }

    foreach ($name in @("python", "python3")) {
        $python = Get-Command $name -ErrorAction SilentlyContinue
        if ($null -ne $python) {
            return [PSCustomObject]@{
                Executable = $python.Source
                PrefixArguments = @()
            }
        }
    }

    throw "Python 3 is required for SQLite database integration."
}

function Get-FIMPythonExecutable {

    $python = Get-FIMPythonCommand

    if ($python.PrefixArguments.Count -eq 0) {
        return $python.Executable
    }

    $output = & $python.Executable `
        @($python.PrefixArguments) `
        "-c" `
        "import sys; print(sys.executable)" `
        2>&1

    if ($LASTEXITCODE -ne 0) {
        throw "Unable to resolve Python executable: $($output -join "`n")"
    }

    return ([string]($output | Select-Object -First 1)).Trim()
}

function Invoke-FIMDatabaseBridge {

    param(
        [Parameter(Mandatory)]
        [ValidateSet(
            "initialize",
            "insert-alert",
            "insert-monitoring-event",
            "insert-security-check",
            "insert-baseline-history",
            "statistics"
        )]
        [string]$Operation,

        [object]$Payload = @{}
    )

    if (-not (Test-FIMDatabaseEnabled)) {
        return $null
    }

    $python = Get-FIMPythonCommand
    $bridgePath = Join-Path $script:FIMDatabaseRoot "database\sqlite_bridge.py"
    $databasePath = Get-FIMDatabasePath
    $payloadJson = $Payload | ConvertTo-Json -Compress -Depth 10

    $arguments = @($python.PrefixArguments)
    $arguments += @(
        $bridgePath,
        $Operation,
        $databasePath
    )

    $output = $payloadJson |
        & $python.Executable @arguments 2>&1

    if ($LASTEXITCODE -ne 0) {
        throw "SQLite bridge failed: $($output -join "`n")"
    }

    return (
        ($output -join "`n") |
        ConvertFrom-Json -ErrorAction Stop
    )
}

function Initialize-FIMDatabase {
    $null = Invoke-FIMDatabaseBridge -Operation "initialize"
}

function Write-FIMDatabaseAlert {

    param(
        [Parameter(Mandatory)]
        [object]$LogEvent
    )

    $payload = @{
        Timestamp = [string]$LogEvent.Timestamp
        Severity = [string]$LogEvent.Severity
        EventType = [string]$LogEvent.EventType
        FilePath = [string]$LogEvent.FilePath
        Message = [string]$LogEvent.Message
    }

    $null = Invoke-FIMDatabaseBridge `
        -Operation "insert-alert" `
        -Payload $payload
}

function Write-FIMDatabaseMonitoringEvent {

    param(
        [Parameter(Mandatory)]
        [string]$EventType,

        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $payload = @{
        Timestamp = (Get-Date).ToUniversalTime().ToString("o")
        EventType = $EventType
        FilePath = $FilePath
    }

    $null = Invoke-FIMDatabaseBridge `
        -Operation "insert-monitoring-event" `
        -Payload $payload
}

function Write-FIMDatabaseSecurityCheck {

    param(
        [Parameter(Mandatory)]
        [string]$CheckName,

        [Parameter(Mandatory)]
        [string]$Status
    )

    $payload = @{
        Timestamp = (Get-Date).ToUniversalTime().ToString("o")
        CheckName = $CheckName
        Status = $Status
    }

    $null = Invoke-FIMDatabaseBridge `
        -Operation "insert-security-check" `
        -Payload $payload
}

function Write-FIMDatabaseBaselineHistory {

    param(
        [Parameter(Mandatory)]
        [string]$Action,

        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $payload = @{
        Timestamp = (Get-Date).ToUniversalTime().ToString("o")
        Action = $Action
        FilePath = $FilePath
    }

    $null = Invoke-FIMDatabaseBridge `
        -Operation "insert-baseline-history" `
        -Payload $payload
}

function Get-FIMDatabaseStatistics {
    return Invoke-FIMDatabaseBridge -Operation "statistics"
}

Initialize-FIMDatabase
