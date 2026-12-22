Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$script:Passed = 0
$script:Failed = 0

function Assert-True {
    param(
        [Parameter(Mandatory)]
        [bool]$Condition,

        [Parameter(Mandatory)]
        [string]$Name
    )

    if (-not $Condition) {
        throw "Assertion failed: $Name"
    }

    $script:Passed++
    Write-Host "PASS: $Name" -ForegroundColor Green
}

function Assert-Equal {
    param(
        [Parameter(Mandatory)]
        [object]$Actual,

        [Parameter(Mandatory)]
        [object]$Expected,

        [Parameter(Mandatory)]
        [string]$Name
    )

    if ($Actual -ne $Expected) {
        throw "Assertion failed: $Name (expected '$Expected', got '$Actual')"
    }

    $script:Passed++
    Write-Host "PASS: $Name" -ForegroundColor Green
}

function Invoke-TestBlock {
    param(
        [Parameter(Mandatory)]
        [string]$Name,

        [Parameter(Mandatory)]
        [scriptblock]$Test
    )

    try {
        & $Test
    }
    catch {
        $script:Failed++
        Write-Host "FAIL: $Name - $($_.Exception.Message)" -ForegroundColor Red
    }
}

. (Join-Path $root "core\alert_throttling.ps1")
. (Join-Path $root "core\alerts.ps1")
. (Join-Path $root "core\baseline.ps1")
. (Join-Path $root "core\database.ps1")
. (Join-Path $root "core\hashing.ps1")
. (Join-Path $root "core\logging.ps1")
. (Join-Path $root "core\monitoring.ps1")
. (Join-Path $root "core\reports.ps1")
. (Join-Path $root "core\scheduler.ps1")
. (Join-Path $root "core\security.ps1")
. (Join-Path $root "core\tamper_detection.ps1")
. (Join-Path $root "core\whitelisting.ps1")
. (Join-Path $root "dashboard\dashboard.ps1")

Write-Host "`nUNIT / WHITE-BOX TESTS" -ForegroundColor Cyan

Invoke-TestBlock "Hash integrity detects changes" {
    $baseline = [PSCustomObject]@{
        SHA256 = "A"
        SHA512 = "B"
        Permissions = "C"
    }
    $current = [PSCustomObject]@{
        Path = "C:\test.txt"
        SHA256 = "X"
        SHA512 = "Y"
        Permissions = "Z"
    }
    $result = Test-HashIntegrity -Baseline $baseline -Current $current
    Assert-True -Condition (-not $result.IntegrityValid) -Name "Hash integrity returns invalid"
    Assert-Equal -Actual $result.ChangesDetected.Count -Expected 3 -Name "Hash integrity reports all changes"
}

Invoke-TestBlock "Extension filtering" {
    Assert-True -Condition (Test-ExtensionMonitoring -FilePath "C:\test.txt" -AllowedExtensions @(".txt")) -Name "Allowed extension accepted"
    Assert-True -Condition (-not (Test-ExtensionMonitoring -FilePath "C:\test.exe" -AllowedExtensions @(".txt"))) -Name "Disallowed extension rejected"
}

Invoke-TestBlock "Event object creation" {
    $event = New-FIMEvent -Severity "Warning" -EventType "TEST" -FilePath "C:\test.txt" -Message "test"
    Assert-Equal -Actual $event.Severity -Expected "Warning" -Name "Event severity is preserved"
    Assert-Equal -Actual $event.EventType -Expected "TEST" -Name "Event type is preserved"
    Assert-True -Condition ($event.Timestamp -match 'Z$') -Name "Event timestamp is UTC"
}

Invoke-TestBlock "Baseline statistics" {
    $baseline = @(
        [PSCustomObject]@{ SizeBytes = 1024 },
        [PSCustomObject]@{ SizeBytes = 2048 }
    )
    $stats = Get-BaselineStatistics -Baseline $baseline
    Assert-Equal -Actual $stats.TotalFiles -Expected 2 -Name "Baseline file count"
    Assert-Equal -Actual $stats.TotalSizeMB -Expected 0 -Name "Baseline size calculation"
}

Write-Host "`nGREY-BOX / INTERNAL-STATE TESTS" -ForegroundColor Cyan

Invoke-TestBlock "Alert throttling state" {
    Clear-FIMAlertThrottleHistory
    Set-FIMAlertThrottle -IntervalSeconds 60 -Enabled $true -AlwaysNotifyCritical $true -Quiet

    $first = Test-FIMAlertThrottle -FilePath "C:\test.txt" -EventType "TEST" -Severity "Warning"
    $duplicate = Test-FIMAlertThrottle -FilePath "C:\test.txt" -EventType "TEST" -Severity "Warning"
    $critical = Test-FIMAlertThrottle -FilePath "C:\test.txt" -EventType "TEST" -Severity "Critical"

    Assert-True -Condition $first.AllowNotification -Name "First alert allowed"
    Assert-True -Condition (-not $duplicate.AllowNotification) -Name "Duplicate alert suppressed"
    Assert-True -Condition $critical.AllowNotification -Name "Critical alert bypasses throttle"
    Assert-Equal -Actual $script:FIMAlertHistory.Count -Expected 1 -Name "Throttle history tracks alert groups"
}

Invoke-TestBlock "Tamper protection state" {
    $tempRoot = Join-Path $env:TEMP ("fim-tamper-" + [guid]::NewGuid().ToString("N"))
    $script:FIMProtectionDirectory = $tempRoot
    $script:FIMSealPath = Join-Path $tempRoot "config-seal.json"

    try {
        Initialize-FIMConfigProtection
        $results = @(Test-FIMConfigIntegrity)
        Assert-Equal -Actual $results.Count -Expected 2 -Name "Tamper protection verifies both files"
        Assert-True -Condition (@($results | Where-Object Status -ne "OK").Count -eq 0) -Name "Tamper protection reports OK"
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force
        }
    }
}

Invoke-TestBlock "Monitoring state" {
    Assert-Equal -Actual (@($Global:FIMWatcher).Count) -Expected 0 -Name "Monitoring starts stopped"
    Start-RealtimeMonitoring
    Assert-True -Condition ((Get-MonitoringStatus).MonitoringEnabled) -Name "Monitoring becomes enabled"
    Stop-RealtimeMonitoring
    Assert-True -Condition (-not (Get-MonitoringStatus).MonitoringEnabled) -Name "Monitoring becomes stopped"
}

Write-Host "`nINTEGRATION TESTS" -ForegroundColor Cyan

Invoke-TestBlock "Baseline verification chain" {
    Test-Baseline
    Assert-True -Condition ((Import-Baseline).Count -gt 0) -Name "Baseline imports records"
    Assert-True -Condition ((Get-BaselineStatistics -Baseline (Import-Baseline)).TotalFiles -gt 0) -Name "Baseline statistics calculate"
}

Invoke-TestBlock "Security health chain" {
    $health = Get-SecurityHealth
    Assert-True -Condition $health.ConfigurationIntegrity -Name "Configuration integrity passes"
    Assert-True -Condition $health.BaselineIntegrity -Name "Baseline integrity passes"
    Assert-True -Condition $health.CertificatePresent -Name "Certificate validation passes"
}

Invoke-TestBlock "Report parsing chain" {
    $events = @(Get-FIMParsedEvents)
    $stats = Get-FIMStatistics
    Assert-True -Condition ($events.Count -gt 0) -Name "Audit log parses events"
    Assert-Equal -Actual $stats.TotalEvents -Expected $events.Count -Name "Report statistics match parsed events"
}

Invoke-TestBlock "Dashboard data chain" {
    $data = Get-DashboardData
    Assert-True -Condition $data.BaselineExists -Name "Dashboard sees baseline"
    Assert-True -Condition $data.ConfigurationIntegrity -Name "Dashboard sees configuration health"
    Assert-True -Condition $data.CertificatePresent -Name "Dashboard sees certificate health"
}

Invoke-TestBlock "Whitelist current entry" {
    $entries = @(Get-FIMWhitelist)
    Assert-True -Condition ($entries.Count -gt 0) -Name "Whitelist contains entries"
    Assert-True -Condition (Test-FIMWhitelisted -FilePath $entries[0].Path) -Name "Whitelist entry hash verifies"
}

Invoke-TestBlock "Runtime database integration" {
    $before = Get-FIMDatabaseStatistics
    Write-FIMDatabaseSecurityCheck `
        -CheckName "TEST_CHECK" `
        -Status "OK"
    $after = Get-FIMDatabaseStatistics

    Assert-True -Condition ($after.SecurityChecks -gt $before.SecurityChecks) -Name "Database security-check write"
}

Invoke-TestBlock "Baseline versioning" {
    $before = @(Get-FIMBaselineVersions).Count
    Save-Baseline -BaselineData (Import-Baseline)
    $after = @(Get-FIMBaselineVersions).Count

    Assert-True -Condition ($after -gt $before) -Name "Baseline version is created"
}

Invoke-TestBlock "Baseline DPAPI encryption" {
    $plainBytes = [System.Text.Encoding]::UTF8.GetBytes("FIM baseline test")
    $protectedBytes = Protect-FIMBaselineData -Data $plainBytes
    $plainAgain = Unprotect-FIMBaselineData -Data $protectedBytes

    Assert-True -Condition (
        [System.Text.Encoding]::UTF8.GetString($plainAgain) -eq
        "FIM baseline test"
    ) -Name "Baseline data round-trips through DPAPI"
}

Invoke-TestBlock "Baseline encryption save and import" {
    $configPath = Join-Path $root "config\config.json"
    $originalConfig = [System.IO.File]::ReadAllText($configPath)
    $encryptedPath = Join-Path $root "database\Baseline.json.enc"

    try {
        $baseline = Import-Baseline
        $config = $originalConfig | ConvertFrom-Json
        $config.Baseline.EncryptionEnabled = $true
        [System.IO.File]::WriteAllText(
            $configPath,
            ($config | ConvertTo-Json -Depth 10)
        )

        Save-Baseline -BaselineData $baseline
        $imported = Import-Baseline

        Assert-True -Condition (Test-Path -LiteralPath $encryptedPath) -Name "Encrypted baseline file exists"
        Assert-Equal -Actual $imported.Count -Expected $baseline.Count -Name "Encrypted baseline round-trips"
    }
    finally {
        [System.IO.File]::WriteAllText($configPath, $originalConfig)
        Remove-Item -LiteralPath $encryptedPath -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "`nBLACK-BOX / SYSTEM TESTS" -ForegroundColor Cyan

Invoke-TestBlock "Main menu exits cleanly" {
    $mainPath = Join-Path $root "main.ps1"
    $powershellPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $command = 'echo 15| "' + $powershellPath + '" -NoProfile -File "' + $mainPath + '"'
    $output = & $env:ComSpec /d /c $command
    $exitCode = $LASTEXITCODE

    Assert-Equal -Actual $exitCode -Expected 0 -Name "Main menu exits with code zero"
    Assert-True -Condition (($output -join "`n") -match "Exiting FIM") -Name "Main menu reaches exit path"
}

Invoke-TestBlock "Web dashboard process lifecycle" {
    Start-WebDashboard -NoBrowser
    Assert-True -Condition (-not $Global:FIMWebDashboardProcess.HasExited) -Name "Web dashboard process is running"
    Stop-WebDashboard
    Assert-True -Condition ($null -eq $Global:FIMWebDashboardProcess) -Name "Web dashboard process is stopped"
}

Write-Host "`nTEST SUMMARY" -ForegroundColor Cyan
Write-Host "Passed: $script:Passed"
Write-Host "Failed: $script:Failed"

if ($script:Failed -gt 0) {
    exit 1
}
