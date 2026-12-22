# WHITELIST FILE LOCATION
$script:FIMWhitelistPath = Join-Path (Split-Path -Parent $PSScriptRoot) "Config\whitelist.json"

# NORMALIZE FILE PATH
function ConvertTo-FIMFullPath {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    if (-not [System.IO.Path]::IsPathRooted($FilePath)) {
        throw "An absolute file path is required."
    }

    return [System.IO.Path]::GetFullPath($FilePath)
}


# READ WHITELIST
function Get-FIMWhitelist {

    if (-not (Test-Path -LiteralPath $script:FIMWhitelistPath)) {
        return @()
    }

    try {
        $content = Get-Content -LiteralPath $script:FIMWhitelistPath -Raw -ErrorAction Stop
        $data = $content | ConvertFrom-Json -ErrorAction Stop

        if ($null -eq $data) {
            throw "Whitelist JSON is empty or invalid."
        }

        if (-not $data.PSObject.Properties['Entries']) {
            throw "Whitelist must contain an Entries property."
        }

        if ($data.Entries -isnot [array]) {
            throw "Whitelist Entries must be an array."
        }

        $entries = @($data.Entries)

        foreach ($entry in $entries) {
            if ([string]::IsNullOrWhiteSpace($entry.Path)) {
                throw "Whitelist entry has no file path."
            }
            if ($entry.SHA256 -notmatch '^[a-fA-F0-9]{64}$') {
                throw "Whitelist entry contains an invalid SHA256 hash."
            }
            if ($entry.Enabled -isnot [bool]) {
                throw "Whitelist entry must have a Boolean Enabled value."
            }
            ConvertTo-FIMFullPath -FilePath $entry.Path | Out-Null
        }
        return $entries
    }
    catch {
        throw "Unable to load whitelist: $($_.Exception.Message)"
    }
}

# SAVE WHITELIST
function Save-FIMWhitelist {

    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [array]$Entries
    )

    $directory = Split-Path -Parent $script:FIMWhitelistPath

    if (-not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }

    $data = @{
        Version = 1
        Entries = @($Entries)
    }

    $json = ConvertTo-Json -InputObject $data -Depth 10
    $temporaryPath = Join-Path $directory (
        "whitelist." + [guid]::NewGuid().ToString("N") + ".tmp"
    )

    try {
        Set-Content -LiteralPath $temporaryPath -Value $json -Encoding UTF8 -ErrorAction Stop
        $null = Get-Content -LiteralPath $temporaryPath -Raw |
            ConvertFrom-Json -ErrorAction Stop
        Move-Item -LiteralPath $temporaryPath -Destination $script:FIMWhitelistPath -Force -ErrorAction Stop
        Write-Host "Whitelist saved successfully." -ForegroundColor Green

    }
    finally {
        if (Test-Path -LiteralPath $temporaryPath) {
            Remove-Item -LiteralPath $temporaryPath -Force
        }
    }
}


# ADD FILE TO WHITELIST
function Add-FIMWhitelistEntry {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath,
        [string]$Reason = "Approved by administrator"
    )

    $fullPath = ConvertTo-FIMFullPath -FilePath $FilePath

    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "Cannot whitelist a file that does not exist."
    }

    $file = Get-Item -LiteralPath $fullPath -ErrorAction Stop

    if (($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Reparse points cannot be added to the whitelist."
    }

    $hash = Get-FileHash -LiteralPath $fullPath -Algorithm SHA256 -ErrorAction Stop
    $entries = @(Get-FIMWhitelist)

    $entries = @(
        $entries | Where-Object {
            $_.Path -ine $fullPath
        }
    )

    $entry = [PSCustomObject]@{
        Path = $fullPath
        SHA256 = $hash.Hash
        Reason = $Reason
        Enabled = $true
        AddedAt = (Get-Date).ToUniversalTime().ToString("o")
    }

    $entries += $entry

    Save-FIMWhitelist -Entries $entries
    Write-Host "File added to whitelist successfully." -ForegroundColor Green

    return $entry
}

# REMOVE FILE FROM WHITELIST
function Remove-FIMWhitelistEntry {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $fullPath = ConvertTo-FIMFullPath -FilePath $FilePath
    $entries = @(Get-FIMWhitelist)
    $remaining = @(
        $entries | Where-Object {
            $_.Path -ine $fullPath
        }
    )

    if ($remaining.Count -eq $entries.Count) {
        Write-Warning "File was not found in the whitelist."
        return $false
    }

    Save-FIMWhitelist -Entries $remaining
    Write-Host "File removed from whitelist successfully." -ForegroundColor Yellow
    return $true
}


# FUNCTION 6: VERIFY WHITELISTED FILE
function Test-FIMWhitelisted {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    try {
        $fullPath = ConvertTo-FIMFullPath -FilePath $FilePath

        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            return $false
        }

        $file = Get-Item -LiteralPath $fullPath -ErrorAction Stop

        if (($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $false
        }

        $entries = @(Get-FIMWhitelist)

        $whitelistMatches = @(
            $entries | Where-Object {
                $_.Enabled -eq $true -and
                $_.Path -ieq $fullPath
            }
        )

        if ($whitelistMatches.Count -ne 1) {
            return $false
        }

        $currentHash = Get-FileHash -LiteralPath $fullPath -Algorithm SHA256 -ErrorAction Stop

        if ($currentHash.Hash -ieq $whitelistMatches[0].SHA256) {
            return $true
        }

        return $false
    }
    catch {
        Write-Warning "Whitelist verification failed: $($_.Exception.Message)"
        return $false
    }
}

# FUNCTION 7: DISPLAY WHITELIST
function Show-FIMWhitelist {

    try {
        $entries = @(Get-FIMWhitelist)

        if ($entries.Count -eq 0) {
            Write-Host "The whitelist is currently empty." -ForegroundColor Yellow
            return
        }

        Write-Host ""
        Write-Host "FILE INTEGRITY MONITORING WHITELIST" -ForegroundColor Cyan
        Write-Host ""

        $entries |
            Select-Object Path, Reason, Enabled, AddedAt |
            Format-Table -AutoSize
    }
    catch {
        Write-Warning $_.Exception.Message
    }
}