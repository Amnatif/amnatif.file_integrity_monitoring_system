function Get-DashboardData {

    $baselineExists =
        Test-BaselineExists
    $securityHealth =
        Get-SecurityHealth
    $statistics =
        Get-FIMStatistics
    $monitorStatus =
        Get-MonitoringStatus

    return [PSCustomObject]@{
        BaselineExists =
            $baselineExists
        MonitoringEnabled =
            $monitorStatus.MonitoringEnabled
        CriticalAlerts =
            $statistics.CriticalAlerts
        WarningAlerts =
            $statistics.WarningAlerts
        InformationAlerts =
            $statistics.InformationAlerts
        ConfigurationIntegrity =
            $securityHealth.ConfigurationIntegrity
        BaselineIntegrity =
            $securityHealth.BaselineIntegrity
        CertificatePresent =
            $securityHealth.CertificatePresent
        GeneratedAt =
            Get-Date
    }
}

function Show-Dashboard {

    $data =
        Get-DashboardData

    Clear-Host

    Write-Host ""
    Write-Host "==========================================" -ForegroundColor Cyan
    Write-Host "      FILE INTEGRITY MONITOR DASHBOARD" -ForegroundColor Cyan
    Write-Host "==========================================" -ForegroundColor Cyan
    Write-Host ""

    if (
        $data.ConfigurationIntegrity -and
        $data.BaselineIntegrity -and
        $data.CertificatePresent
    ) {
        Write-Host "System Status      : HEALTHY" -ForegroundColor Green
    }
    else {

        Write-Host "System Status      : ATTENTION REQUIRED" -ForegroundColor Red
    }

    Write-Host ""
    Write-Host "Baseline Exists    : $($data.BaselineExists)"
    Write-Host "Monitoring Active  : $($data.MonitoringEnabled)"
    Write-Host ""
    Write-Host "Critical Alerts    : $($data.CriticalAlerts)"
    Write-Host "Warning Alerts     : $($data.WarningAlerts)"
    Write-Host "Information Alerts : $($data.InformationAlerts)"
    Write-Host ""
    Write-Host "Config Integrity   : $($data.ConfigurationIntegrity)"
    Write-Host "Baseline Integrity : $($data.BaselineIntegrity)"
    Write-Host "Certificate Found  : $($data.CertificatePresent)"
    Write-Host ""
    Write-Host "Last Refreshed     : $($data.GeneratedAt)"
    Write-Host ""
    Write-Host "==========================================" -ForegroundColor Cyan
}

function Start-LiveDashboard {
    while ($true) {
        Show-Dashboard
        Start-Sleep -Seconds 5
    }
}

$Global:FIMWebDashboardProcess = $null

function Start-WebDashboard {

    param(
        [switch]$NoBrowser
    )

        if (
            $null -ne $Global:FIMWebDashboardProcess -and
            -not $Global:FIMWebDashboardProcess.HasExited
        ) {
            Write-Host "Web dashboard is already running." -ForegroundColor Yellow
            return
        }

        $projectRoot = Split-Path -Parent $PSScriptRoot
        $appPath = Join-Path $projectRoot "web_dashboard\app.py"
        $pythonExecutable = Get-FIMPythonExecutable

        $Global:FIMWebDashboardProcess = Start-Process `
            -FilePath $pythonExecutable `
            -ArgumentList "`"$appPath`"" `
            -WorkingDirectory (Join-Path $projectRoot "web_dashboard") `
            -WindowStyle Minimized `
            -PassThru

        $config = Get-FIMDatabaseConfiguration
        $url = "http://$($config.Dashboard.Host):$($config.Dashboard.Port)/"

        for ($attempt = 0; $attempt -lt 20; $attempt++) {
            Start-Sleep -Milliseconds 250
            try {
                $response = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 1
                if ($response.StatusCode -eq 200) {
                    if ($Global:FIMWebDashboardProcess.HasExited) {
                        throw "Web dashboard process exited before becoming ready."
                    }

                    if (-not $NoBrowser) {
                        Start-Process $url
                    }
                    Write-Host "Web dashboard started at $url" -ForegroundColor Green
                    return
                }
            }
            catch {
                continue
            }
        }

        throw "Web dashboard did not become ready at $url"
}

function Stop-WebDashboard {

        if (
            $null -eq $Global:FIMWebDashboardProcess -or
            $Global:FIMWebDashboardProcess.HasExited
        ) {
            Write-Host "Web dashboard is not running." -ForegroundColor Yellow
            return
        }

        Stop-Process -Id $Global:FIMWebDashboardProcess.Id -Force
        $Global:FIMWebDashboardProcess = $null
        Write-Host "Web dashboard stopped." -ForegroundColor Yellow
}