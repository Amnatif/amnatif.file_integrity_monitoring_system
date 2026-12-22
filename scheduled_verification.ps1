Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$root = $PSScriptRoot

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

Test-Baseline
