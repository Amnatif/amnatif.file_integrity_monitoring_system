function Start-FIMScheduledVerification {

    param(
        [ValidateRange(1, 86400)]
        [int]$IntervalSeconds = 300
    )

    while ($true) {
        Test-Baseline
        Start-Sleep -Seconds $IntervalSeconds
    }
}

function Get-FIMScheduledTask {

        $taskName = "FIM Scheduled Verification"

        try {
            return Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
        }
        catch {
            return $null
        }
}

function Register-FIMScheduledTask {

        $taskName = "FIM Scheduled Verification"
        $scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) "scheduled_verification.ps1"
        $powershellPath = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"

        if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
            throw "Scheduled verification script not found: $scriptPath"
        }

        $action = New-ScheduledTaskAction `
            -Execute $powershellPath `
            -Argument "-NoProfile -WindowStyle Hidden -File `"$scriptPath`""

        $trigger = New-ScheduledTaskTrigger `
            -Once `
            -At (Get-Date).AddMinutes(1) `
            -RepetitionInterval (New-TimeSpan -Minutes 5) `
            -RepetitionDuration (New-TimeSpan -Days 365)

        $settings = New-ScheduledTaskSettingsSet `
            -StartWhenAvailable `
            -MultipleInstances IgnoreNew

        Register-ScheduledTask `
            -TaskName $taskName `
            -Action $action `
            -Trigger $trigger `
            -Settings $settings `
            -Description "Runs FIM baseline verification every five minutes." `
            -Force | Out-Null

        Write-Host "Scheduled verification task registered." -ForegroundColor Green
}

function Unregister-FIMScheduledTask {

        $taskName = "FIM Scheduled Verification"

        if ($null -eq (Get-FIMScheduledTask)) {
            Write-Host "Scheduled verification task is not registered." -ForegroundColor Yellow
            return
        }

        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        Write-Host "Scheduled verification task removed." -ForegroundColor Yellow
}