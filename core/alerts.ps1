# Responsible For:
# - Alert Generation
# - Alert Severity Classification
# - Alert Throttling
# - Console Notifications
# - Future Email Notifications

# Load Configuration
function Get-AlertConfiguration {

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

# Alert Severity Enum
enum AlertSeverity {
    Information
    Warning
    Critical
}

# Create Alert Object
function New-FIMAlert {

    param(
        [Parameter(Mandatory)]
        [string]$Severity,

        [Parameter(Mandatory)]
        [string]$AlertType,

        [Parameter(Mandatory)]
        [string]$FilePath,

        [Parameter(Mandatory)]
        [string]$Message
    )

    return [PSCustomObject]@{
        Timestamp = Get-Date
        ComputerName = $env:COMPUTERNAME
        Severity = $Severity
        AlertType = $AlertType
        FilePath = $FilePath
        Message = $Message
    }
}

# Console Display
function Show-FIMAlert {

    param(
        [Parameter(Mandatory)]
        [object]$Alert
    )

    switch ($Alert.Severity) {
        "Information" {
            Write-Host "[INFO] $($Alert.Message)" -ForegroundColor Cyan
            break
        }
        "Warning" {
            Write-Host "[WARNING] $($Alert.Message)" -ForegroundColor Yellow
            break
        }
        "Critical" {
            Write-Host "[CRITICAL] $($Alert.Message)" -ForegroundColor Red
            break
        }
    }
}

# EMAIL NOTIFICATION FUNCTION
function Send-EmailAlert {

    param(
        [Parameter(Mandatory)]
        [object]$Alert
    )

    $smtpClient = $null
    $mailMessage = $null

    try {

        # LOAD CONFIGURATION
        $config = Get-AlertConfiguration

        if (-not $config.Alerts.EnableEmailNotifications) {
            Write-Verbose "Email notifications are disabled."
            return $false
        }

        $emailSettings = $config.Alerts.Email

        if ($null -eq $emailSettings) {
            throw "Email configuration is missing."
        }

        # VALIDATE SMTP SETTINGS
        $smtpServer = [string]$emailSettings.SmtpServer
        $smtpPort = [int]$emailSettings.SmtpPort
        $fromAddress = [string]$emailSettings.FromAddress
        $toAddress = [string]$emailSettings.ToAddress

        if ([string]::IsNullOrWhiteSpace($smtpServer)) {
            throw "SMTP server is not configured."
        }

        if ($smtpPort -lt 1 -or $smtpPort -gt 65535) {
            throw "Invalid SMTP port."
        }

        if ([string]::IsNullOrWhiteSpace($fromAddress)) {
            throw "Sender email address is missing."
        }

        if ([string]::IsNullOrWhiteSpace($toAddress)) {
            throw "Recipient email address is missing."
        }

        if ($emailSettings.UseSSL -ne $true) {
            throw "TLS must be enabled for authenticated SMTP."
        }

        # LOAD SECURE CREDENTIALS
        $credentialPath = Join-Path $env:APPDATA "FIMSecurity\smtp-credential.xml"

        if (-not (Test-Path -LiteralPath $credentialPath -PathType Leaf)) {
            throw "SMTP credentials were not found."
        }

        $credential = Import-Clixml -LiteralPath $credentialPath -ErrorAction Stop

        if ($credential -isnot [System.Management.Automation.PSCredential]) {
            throw "Invalid SMTP credential file."
        }

        # CREATE EMAIL MESSAGE
        $subject = "[FIM][$($Alert.Severity)] $($Alert.AlertType)"
        $body = @"
FILE INTEGRITY MONITORING SYSTEM
SECURITY ALERT
Timestamp: $($Alert.Timestamp)
Computer: $($Alert.ComputerName)
Severity: $($Alert.Severity)
Event Type: $($Alert.AlertType)
File Path: $($Alert.FilePath)
Message:
$($Alert.Message)
This is an automated security notification.
"@
        $mailMessage = New-Object System.Net.Mail.MailMessage
        $mailMessage.From = New-Object System.Net.Mail.MailAddress($fromAddress)
        $mailMessage.To.Add($toAddress)
        $mailMessage.Subject = $subject
        $mailMessage.Body = $body
        $mailMessage.IsBodyHtml = $false
        $smtpClient = New-Object System.Net.Mail.SmtpClient($smtpServer, $smtpPort)
        $smtpClient.EnableSsl = $true
        $smtpClient.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::Network
        $smtpClient.UseDefaultCredentials = $false
        $smtpClient.Credentials = $credential.GetNetworkCredential()
        $smtpClient.Timeout = 30000
        $smtpClient.Send($mailMessage)

        Write-Host "Email notification sent successfully." -ForegroundColor Green
        return $true
    }
    catch {
        Write-Warning "Email notification failed: $($_.Exception.Message)"
        $innerException = $_.Exception.InnerException
        while ($null -ne $innerException) {
            Write-Warning "Detailed error: $($innerException.Message)"
            $innerException = $innerException.InnerException
    }

    return $false
    }   

    finally {

        if ($null -ne $mailMessage) {
            $mailMessage.Dispose()
        }

        if ($null -ne $smtpClient) {
            $smtpClient.Dispose()
        }
    }
}

# MASTER ALERT FUNCTION
function Send-FIMAlert {

    param(
        [Parameter(Mandatory)]
        [object]$Alert
    )

    # RECORD SECURITY EVENT
    switch ($Alert.Severity) {
        "Information" {
            Write-InfoEvent -EventType $Alert.AlertType -FilePath $Alert.FilePath -Message $Alert.Message
        }

        "Warning" {
            Write-WarningEvent -EventType $Alert.AlertType -FilePath $Alert.FilePath -Message $Alert.Message
        }

        "Critical" {
            Write-CriticalEvent -EventType $Alert.AlertType -FilePath $Alert.FilePath -Message $Alert.Message
        }
    }

    $config = Get-AlertConfiguration

    if ($config.Alerts.EnableAlerts -eq $false) {
        return
    }

    # CHECK ALERT THROTTLING
    $decision = Test-FIMAlertThrottle -FilePath $Alert.FilePath -EventType $Alert.AlertType -Severity $Alert.Severity

    # PROCESS ALLOWED NOTIFICATIONS
    if ($decision.AllowNotification) {
        Show-FIMAlert -Alert $Alert

        if ($decision.SuppressedCount -gt 0) {
            Write-Host "Previous notifications suppressed: $($decision.SuppressedCount)" -ForegroundColor Yellow
        }
        $sendEmail = $config.Alerts.EnableEmailNotifications -eq $true
        if (
            $sendEmail -and
            (
                $config.Alerts.EnableCriticalEmailOnly -ne $true -or
                $Alert.Severity -eq "Critical"
            )
        ) {
            $null = Send-EmailAlert -Alert $Alert
        }
    }
    else {
        Write-Host "Duplicate notification suppressed." -ForegroundColor DarkYellow
    }
}

# Information Alert
function New-InformationAlert {

    param(
        [string]$AlertType,
        [string]$FilePath,
        [string]$Message
    )

    $alert = New-FIMAlert -Severity "Information" -AlertType $AlertType -FilePath $FilePath -Message $Message
    Send-FIMAlert -Alert $alert
}

# Warning Alert
function New-WarningAlert {

    param(
        [string]$AlertType,
        [string]$FilePath,
        [string]$Message
    )

    $alert = New-FIMAlert -Severity "Warning" -AlertType $AlertType -FilePath $FilePath -Message $Message
    Send-FIMAlert -Alert $alert
}

# Critical Alert
function New-CriticalAlert {

    param(
        [string]$AlertType,
        [string]$FilePath,
        [string]$Message
    )

    $alert = New-FIMAlert -Severity "Critical" -AlertType $AlertType -FilePath $FilePath -Message $Message
    Send-FIMAlert -Alert $alert
}

# Alert Statistics
function Get-AlertStatistics {

    return [PSCustomObject]@{

        CachedAlertEntries =
            $script:FIMAlertHistory.Count

        GeneratedAt =
            Get-Date
    }
}

# Reset Throttle Cache
function Clear-AlertCache {

    Clear-FIMAlertThrottleHistory
}

# Initialize throttling from configuration
$alertConfig = Get-AlertConfiguration
$throttleMinutes = [int]$alertConfig.Alerts.ThrottleMinutes

if ($throttleMinutes -lt 1) {
    throw "Alerts.ThrottleMinutes must be a positive integer."
}

Set-FIMAlertThrottle `
    -IntervalSeconds ($throttleMinutes * 60) `
    -Enabled $true `
    -AlwaysNotifyCritical $true `
    -Quiet

# Module Loaded Message
Write-Host "Alerts Module Loaded Successfully" -ForegroundColor Green