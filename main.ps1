# Responsible For:
# - Loading Modules
# - Displaying Menu
# - Calling Functions

# Entry Point
Set-StrictMode -Version Latest

# Load Core Modules
. (Join-Path $PSScriptRoot "core\alert_throttling.ps1")
. (Join-Path $PSScriptRoot "core\alerts.ps1")
. (Join-Path $PSScriptRoot "core\baseline.ps1")
. (Join-Path $PSScriptRoot "core\database.ps1")
. (Join-Path $PSScriptRoot "core\hashing.ps1")
. (Join-Path $PSScriptRoot "core\logging.ps1")
. (Join-Path $PSScriptRoot "core\monitoring.ps1")
. (Join-Path $PSScriptRoot "core\reports.ps1")
. (Join-Path $PSScriptRoot "core\scheduler.ps1")
. (Join-Path $PSScriptRoot "core\security.ps1")
. (Join-Path $PSScriptRoot "core\tamper_detection.ps1")
. (Join-Path $PSScriptRoot "core\whitelisting.ps1")
. (Join-Path $PSScriptRoot "dashboard\dashboard.ps1")

# Instead of Pause
function Wait-ForUser {
    Write-Host ""
    Read-Host "Press ENTER to continue"
}

# Banner
function Show-Banner {

    Clear-Host
    Write-Host ""
    Write-Host "==========================================" -ForegroundColor Cyan
    Write-Host " FILE INTEGRITY MONITORING SYSTEM (FIM)" -ForegroundColor Cyan
    Write-Host "==========================================" -ForegroundColor Cyan
    Write-Host ""
}

# Menu
function Show-MainMenu {

    Write-Host "1. Create New Baseline"
    Write-Host "2. View Baseline Summary"
    Write-Host "3. Verify Baseline"
    Write-Host "4. Start Real-Time Monitoring"
    Write-Host "5. View Monitoring Status"
    Write-Host "6. View Audit Logs"
    Write-Host "7. Clear Audit Logs"
    Write-Host "8. Stop Monitoring"
    Write-Host "9. View Dashboard"
    Write-Host "10. Start Live Dashboard"
    Write-Host "11. Install Scheduled Verification"
    Write-Host "12. Remove Scheduled Verification"
    Write-Host "13. Start Web Dashboard"
    Write-Host "14. Stop Web Dashboard"
    Write-Host "15. Exit"
    Write-Host ""

    return Read-Host "Select an option"
}

# Main Loop
$exitApplication = $false

while (-not $exitApplication) {

    Show-Banner
    $selection = Show-MainMenu

    switch ($selection) {
        "1" {
            Write-Host ""
            Write-Host "Creating baseline..." -ForegroundColor Green
            Initialize-Baseline
            Wait-ForUser
        }

        "2" {
            Show-BaselineSummary
            Wait-ForUser
        }

        "3" {
            Write-Host ""
            Write-Host "Running baseline verification..." -ForegroundColor Yellow
            Test-Baseline
            Write-Host ""
            Write-Host "Verification completed." -ForegroundColor Green
            Wait-ForUser
        }

        "4" {
            Start-RealtimeMonitoring
            Write-Host ""
            Write-Host "Monitoring is now active." -ForegroundColor Green
            Wait-ForUser
        }

        "5" {
            Get-MonitoringStatus
            Wait-ForUser
        }

        "6" {
            $logs = Get-AuditLogs
            Write-Host ""
            if ($logs.Count -eq 0) {

                Write-Host "No audit logs found." -ForegroundColor Yellow
            }
            else {
                $logs | ForEach-Object {
                    Write-Host $_
                }
            }
            Wait-ForUser
        }

        "7" {
            Clear-FIMLogs
            Write-Host ""
            Write-Host "Logs cleared." -ForegroundColor Yellow
            Wait-ForUser   
        }

        "8" {
            Stop-RealtimeMonitoring
            Wait-ForUser
        }

        "9" {
            Show-Dashboard
            Wait-ForUser
        }

        "10" {
            Start-LiveDashboard
        }

        "11" {
            Register-FIMScheduledTask
            Wait-ForUser
        }

        "12" {
            Unregister-FIMScheduledTask
            Wait-ForUser
        }

        "13" {
            Start-WebDashboard
            Wait-ForUser
        }

        "14" {
            Stop-WebDashboard
            Wait-ForUser
        }

        "15" {
            Write-Host ""
            Write-Host "Exiting FIM..." -ForegroundColor Cyan
            $exitApplication = $true
        }

        default {
            Write-Host ""
            Write-Host "Invalid selection." -ForegroundColor Red
            Wait-ForUser
        }
    }
}