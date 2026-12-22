# Responsible For:
# - Baseline Protection
# - Baseline Signature Verification
# - Configuration Integrity Checks
# - Baseline Backup Creation
# - Security Health Validation


# Configuration
function Get-SecurityConfiguration {

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $configPath = Join-Path $projectRoot "config\config.json"
    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        throw "Configuration file not found: $configPath"
    }

    return (Get-Content $configPath -Raw | ConvertFrom-Json)
}

function Resolve-FIMSecurityPath {

    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $cleanPath = $Path -replace '^[.][\\/]', ''
    return [System.IO.Path]::GetFullPath(
        (Join-Path $projectRoot $cleanPath)
    )
}

# Create Baseline Backup
function Backup-Baseline {

    $baselineFile = Get-FIMBaselineStoragePath

    if (-not (Test-Path $baselineFile)) {
        Write-Warning "Baseline file not found."
        return
    }

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $backupDirectory = Join-Path $projectRoot "backups"

    if (-not (Test-Path -LiteralPath $backupDirectory)) {
        New-Item -ItemType Directory -Path $backupDirectory -Force | Out-Null
    }

    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $backupFile =
        Join-Path $backupDirectory "baseline_$timestamp.json"

    Copy-Item $baselineFile $backupFile
    Write-Host "Baseline backup created." -ForegroundColor Green
}

# Calculate Configuration Hash
function Get-ConfigurationHash {

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $configPath = Join-Path $projectRoot "config\config.json"
    return (
        Get-FileHash -LiteralPath $configPath -Algorithm SHA256
    ).Hash
}

# Save Trusted Configuration Hash
function Set-TrustedConfigurationHash {

    $hash = Get-ConfigurationHash

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $hashPath = Join-Path $projectRoot "config\ConfigHash.txt"
    Set-Content -LiteralPath $hashPath -Value $hash -Encoding UTF8
    Write-Host "Trusted configuration hash created." -ForegroundColor Green
}

# Verify Configuration Integrity
function Test-ConfigurationIntegrity {

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $hashFile = Join-Path $projectRoot "config\ConfigHash.txt"

    if (-not (Test-Path $hashFile)) {
        Write-Warning "Trusted configuration hash missing."
        return $false
    }

    $trustedHash =
        (Get-Content -LiteralPath $hashFile -Raw).Trim()

    $currentHash =
        Get-ConfigurationHash

    if ($trustedHash -ne $currentHash) {
        New-CriticalAlert -AlertType "CONFIG_TAMPERING" -FilePath ".\config\config.json" -Message "Configuration file modified."
        return $false
    }

    return $true
}

# Verify Baseline Integrity
function Test-BaselineIntegrity {

    $baseline = Get-FIMBaselineStoragePath

    if (-not (Test-Path $baseline)) {
        New-CriticalAlert -AlertType "BASELINE_MISSING" -FilePath $baseline -Message "Baseline file missing."
        return $false
    }

    return $true
}

# Certificate Validation
function Test-CertificatePresence {

    $config = Get-SecurityConfiguration

    $certificate =
        Resolve-FIMSecurityPath -Path $config.Certificates.CertificatePath
    $publicCertificate =
        Resolve-FIMSecurityPath -Path $config.Certificates.PublicCertificatePath

    if (
        -not (Test-Path -LiteralPath $certificate -PathType Leaf) -or
        -not (Test-Path -LiteralPath $publicCertificate -PathType Leaf)
    ) {
        New-CriticalAlert -AlertType "CERTIFICATE_MISSING" -FilePath $certificate -Message "Certificate file missing."
        return $false
    }

    try {
        $emptyPassword = New-Object System.Security.SecureString
        $null = Get-PfxData -FilePath $certificate -Password $emptyPassword -ErrorAction Stop
        $null = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
            $publicCertificate
        )
        return $true
    }
    catch {
        New-CriticalAlert -AlertType "CERTIFICATE_INVALID" -FilePath $certificate -Message "Certificate file is invalid."
        return $false
    }
}

# Create Self Signed Certificate
function New-FIMCertificate {

    $certificate = New-SelfSignedCertificate -Subject "CN=FIM Baseline Signing" -CertStoreLocation "Cert:\CurrentUser\My"

    Write-Host ""
    Write-Host "Certificate created." -ForegroundColor Green

    return $certificate
}

# Export Certificate
function Export-FIMCertificate {

    param(
        [Parameter(Mandatory)]
        $Certificate
    )

    $projectRoot = Split-Path -Parent $PSScriptRoot
    $certificateDirectory = Join-Path $projectRoot "certificates"

    if (-not (Test-Path -LiteralPath $certificateDirectory)) {
        New-Item -ItemType Directory -Path $certificateDirectory -Force | Out-Null
    }

    Export-Certificate `
        -Cert $Certificate `
        -FilePath (Join-Path $certificateDirectory "baseline.cer") |
        Out-Null
    Write-Host "Certificate exported." -ForegroundColor Green
}

# Security Health Check
function Get-SecurityHealth {

    $configIntact =
        Test-ConfigurationIntegrity
    $baselineIntact =
        Test-BaselineIntegrity
    $certificatePresent =
        Test-CertificatePresence

    Write-FIMDatabaseSecurityCheck `
        -CheckName "ConfigurationIntegrity" `
        -Status $(if ($configIntact) { "OK" } else { "FAILED" })
    Write-FIMDatabaseSecurityCheck `
        -CheckName "BaselineIntegrity" `
        -Status $(if ($baselineIntact) { "OK" } else { "FAILED" })
    Write-FIMDatabaseSecurityCheck `
        -CheckName "CertificatePresence" `
        -Status $(if ($certificatePresent) { "OK" } else { "FAILED" })

    return [PSCustomObject]@{
        ConfigurationIntegrity =
            $configIntact
        BaselineIntegrity =
            $baselineIntact
        CertificatePresent =
            $certificatePresent
        CheckedAt =
            Get-Date
    }
}

# Full Security Validation
function Invoke-SecurityCheck {

    Write-Host ""
    Write-Host "Running security checks..." -ForegroundColor Cyan

    $health =
        Get-SecurityHealth
    $health
}

# Module Loaded Message
Write-Host "Security Module Loaded Successfully" -ForegroundColor Green