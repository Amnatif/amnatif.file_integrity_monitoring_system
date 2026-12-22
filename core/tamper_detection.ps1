Add-Type -AssemblyName System.Security -ErrorAction Stop

# PATH CONFIGURATION
$script:FIMProjectRoot = Split-Path -Parent $PSScriptRoot
$script:FIMProtectedFiles = @(
    (Join-Path $script:FIMProjectRoot "Config\config.json"),
    (Join-Path $script:FIMProjectRoot "Config\whitelist.json")
)
$script:FIMProtectionDirectory = Join-Path $env:LOCALAPPDATA "FIMSecurity"
$script:FIMSealPath = Join-Path $script:FIMProtectionDirectory "config-seal.json"

# GET CONFIGURATION HASH
function Get-FIMConfigHash {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "Protected configuration file not found: $FilePath"
    }

    $hash = Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop
    return $hash.Hash
}

# PROTECT HASH VALUE
function Protect-FIMHash {

    param(
        [Parameter(Mandatory)]
        [string]$Hash
    )

    try {
        if ($Hash -notmatch '^[a-fA-F0-9]{64}$') {
            throw "Invalid SHA256 hash."
        }

        [byte[]]$bytes = [System.Text.Encoding]::UTF8.GetBytes($Hash)
        [byte[]]$protectedBytes = [System.Security.Cryptography.ProtectedData]::Protect(
            $bytes,
            $null,
            [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        )

        if ($null -eq $protectedBytes -or $protectedBytes.Length -eq 0) {
            throw "DPAPI returned empty protected data."
        }

        return [Convert]::ToBase64String($protectedBytes)
    }
    catch {
        throw "Unable to protect configuration hash: $($_.Exception.Message)"
    }
}

# UNPROTECT HASH VALUE
function Unprotect-FIMHash {

    param(
        [Parameter(Mandatory)]
        [string]$ProtectedHash
    )

    $bytes = [Convert]::FromBase64String($ProtectedHash)
    $originalBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
        $bytes,
        $null,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    )

    return [System.Text.Encoding]::UTF8.GetString($originalBytes)
}

# INITIALIZE TRUSTED CONFIGURATION
function Initialize-FIMConfigProtection {

    param(
        [switch]$Force
    )

    if ((Test-Path -LiteralPath $script:FIMSealPath) -and -not $Force) {
        throw "A configuration seal already exists. Use Force only after reviewing and approving the configuration."
    }

    foreach ($file in $script:FIMProtectedFiles) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "Required configuration file is missing: $file"
        }
    }

    if (-not (Test-Path -LiteralPath $script:FIMProtectionDirectory)) {
        New-Item -Path $script:FIMProtectionDirectory -ItemType Directory -Force | Out-Null
    }

    $records = @()

    foreach ($file in $script:FIMProtectedFiles) {
        $hash = Get-FIMConfigHash -FilePath $file
        try {
            $protectedHash = Protect-FIMHash -Hash $hash
            if ([string]::IsNullOrWhiteSpace($protectedHash)) {
                throw "Configuration hash protection returned no data."
            }
        }
        catch {
            throw "Configuration protection initialization failed for ${file}: $($_.Exception.Message)"
        }
        
        $records += [PSCustomObject]@{
            Path = [System.IO.Path]::GetFullPath($file)
            ProtectedHash = $protectedHash
        }
    }

    $seal = @{
        Version = 1
        CreatedUtc = [DateTime]::UtcNow.ToString("o")
        Files = @($records)
    }

    $json = ConvertTo-Json -InputObject $seal -Depth 10

    $temporaryPath = Join-Path $script:FIMProtectionDirectory (
        "config-seal." + [guid]::NewGuid().ToString("N") + ".tmp"
    )

    try {
        Set-Content -LiteralPath $temporaryPath -Value $json -Encoding UTF8 -ErrorAction Stop
        $null = Get-Content -LiteralPath $temporaryPath -Raw -ErrorAction Stop |
            ConvertFrom-Json -ErrorAction Stop
        Move-Item -LiteralPath $temporaryPath -Destination $script:FIMSealPath -Force -ErrorAction Stop
        Write-Host "Configuration protection initialized successfully." -ForegroundColor Green
    }
    finally {
        if (Test-Path -LiteralPath $temporaryPath) {
            Remove-Item -LiteralPath $temporaryPath -Force
        }
    }
}

# VERIFY CONFIGURATION INTEGRITY
function Test-FIMConfigIntegrity {

    $results = @()

    if (-not (Test-Path -LiteralPath $script:FIMSealPath -PathType Leaf)) {
        throw "Configuration protection has not been initialized."
    }

    try {
        $seal = Get-Content -LiteralPath $script:FIMSealPath -Raw -ErrorAction Stop |
            ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $seal.Files) {
            throw "Configuration seal contains no file records."
        }
    }
    catch {
        throw "Unable to read configuration seal: $($_.Exception.Message)"
    }

    foreach ($file in $script:FIMProtectedFiles) {
        $fullPath = [System.IO.Path]::GetFullPath($file)
        $matchingRecords = @(
            $seal.Files | Where-Object {
                $_.Path -eq $fullPath
            }
        )

        $status = "UNKNOWN"

        if ($matchingRecords.Count -ne 1) {
            $status = "UNSEALED"
        }
        elseif (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            $status = "MISSING"
        }
        else {
            try {
                $expectedHash = Unprotect-FIMHash -ProtectedHash $matchingRecords[0].ProtectedHash

                if ($expectedHash -notmatch '^[a-fA-F0-9]{64}$') {
                    throw "Invalid protected hash."
                }

                $currentHash = Get-FIMConfigHash -FilePath $fullPath

                if ($currentHash -eq $expectedHash) {
                    $status = "OK"
                }
                else {
                    $status = "CHANGED"
                }
            }
            catch {
                $status = "ERROR"
            }
        }

        $results += [PSCustomObject]@{
            Path = $fullPath
            Status = $status
            CheckedAtUtc = [DateTime]::UtcNow
        }
    }
    return $results
}

# FUNCTION 6: DISPLAY CONFIGURATION STATUS
function Show-FIMConfigIntegrity {

    try {
        $results = @(Test-FIMConfigIntegrity)

        Write-Host ""
        Write-Host "CONFIGURATION INTEGRITY REPORT" -ForegroundColor Cyan
        Write-Host ""

        foreach ($result in $results) {
            if ($result.Status -eq "OK") {
                Write-Host "$($result.Path): OK" -ForegroundColor Green
            }
            else {
                Write-Host "$($result.Path): $($result.Status)" -ForegroundColor Red
            }
        }
    }
    catch {
        Write-Warning $_.Exception.Message
    }
}