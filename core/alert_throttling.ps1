# THROTTLING CONFIGURATION
$script:FIMThrottleSettings = @{
    Enabled = $true
    IntervalSeconds = 60
    AlwaysNotifyCritical = $true
}

$script:FIMAlertHistory = @{}

# CONFIGURE ALERT THROTTLING
function Set-FIMAlertThrottle {

    param(
        [ValidateRange(1, 86400)]
        [int]$IntervalSeconds = 60,

        [bool]$Enabled = $true,

        [bool]$AlwaysNotifyCritical = $true,

        [switch]$Quiet
    )

    $script:FIMThrottleSettings.Enabled = $Enabled
    $script:FIMThrottleSettings.IntervalSeconds = $IntervalSeconds
    $script:FIMThrottleSettings.AlwaysNotifyCritical = $AlwaysNotifyCritical
    if (-not $Quiet) {
        Write-Host "Alert throttling configured successfully." -ForegroundColor Green
    }
}

# CHECK ALERT THROTTLING
function Test-FIMAlertThrottle {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath,

        [Parameter(Mandatory)]
        [string]$EventType,

        [ValidateSet(
            "Information",
            "Warning",
            "Critical"
        )]
        [string]$Severity = "Information"
    )

    $now = [DateTime]::UtcNow
    $key = (
        $FilePath.ToLowerInvariant() +
        "|" +
        $EventType.ToUpperInvariant() +
        "|" +
        $Severity.ToUpperInvariant()
    )

    if (-not $script:FIMThrottleSettings.Enabled) {
        return [PSCustomObject]@{
            AllowNotification = $true
            Reason = "Throttling disabled"
            SuppressedCount = 0
        }
    }

    if (
        $Severity -eq "Critical" -and
        $script:FIMThrottleSettings.AlwaysNotifyCritical
    ) {
        return [PSCustomObject]@{
            AllowNotification = $true
            Reason = "Critical notification bypass"
            SuppressedCount = 0
        }
    }

    if (-not $script:FIMAlertHistory.ContainsKey($key)) {
        $script:FIMAlertHistory[$key] = @{
            LastSentUtc = $now
            SuppressedCount = 0
        }
        return [PSCustomObject]@{
            AllowNotification = $true
            Reason = "First notification"
            SuppressedCount = 0
        }
    }

    $history = $script:FIMAlertHistory[$key]
    $elapsed = ($now - $history.LastSentUtc).TotalSeconds

    if ($elapsed -ge $script:FIMThrottleSettings.IntervalSeconds) {
        $suppressed = $history.SuppressedCount
        $history.LastSentUtc = $now
        $history.SuppressedCount = 0
        return [PSCustomObject]@{
            AllowNotification = $true
            Reason = "Throttle interval expired"
            SuppressedCount = $suppressed
        }
    }

    $history.SuppressedCount++
    return [PSCustomObject]@{
        AllowNotification = $false
        Reason = "Duplicate notification throttled"
        SuppressedCount = $history.SuppressedCount
    }
}

# RESET ALERT HISTORY
function Clear-FIMAlertThrottleHistory {
    $script:FIMAlertHistory.Clear()
    Write-Host "Alert throttle history cleared." -ForegroundColor Green
}

# FUNCTION 4: DISPLAY THROTTLE SETTINGS
function Show-FIMAlertThrottleSettings {

    Write-Host ""
    Write-Host "FILE INTEGRITY MONITORING ALERT THROTTLING" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Enabled: $($script:FIMThrottleSettings.Enabled)"
    Write-Host "Interval: $($script:FIMThrottleSettings.IntervalSeconds) seconds"
    Write-Host "Critical bypass: $($script:FIMThrottleSettings.AlwaysNotifyCritical)"
    Write-Host "Tracked alert groups: $($script:FIMAlertHistory.Count)"
}