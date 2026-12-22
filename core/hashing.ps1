function Get-SHA256Hash {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    try {
        if (-not (Test-Path $FilePath)) {
            throw "File not found: $FilePath"
        }
        return Get-FileHash -Path $FilePath -Algorithm SHA256

    }
    catch {
        Write-Warning $_.Exception.Message
        return $null
    }
}

function Get-SHA512Hash {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    try {
        if (-not (Test-Path $FilePath)) {
            throw "File not found: $FilePath"
        }
        return Get-FileHash -Path $FilePath -Algorithm SHA512
    }
    catch {

        Write-Warning $_.Exception.Message
        return $null
    }
}

function Get-FileIntegrityData {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    try {
        if (-not (Test-Path $FilePath)) {
            throw "File not found: $FilePath"
        }

        $file = Get-Item $FilePath
        $sha256 = Get-SHA256Hash $FilePath
        $sha512 = Get-SHA512Hash $FilePath
        $acl = Get-Acl $FilePath

        return [PSCustomObject]@{
            Path = $file.FullName
            Name = $file.Name
            Extension = $file.Extension
            SizeBytes = $file.Length
            CreatedDate = $file.CreationTimeUtc
            LastModified = $file.LastWriteTimeUtc
            SHA256 = $sha256.Hash
            SHA512 = $sha512.Hash
            Permissions = $acl.Sddl
            CollectedAt = (Get-Date).ToUniversalTime()
        }
    }

    catch {
        Write-Warning $_.Exception.Message
        return $null
    }
}

function Test-HashIntegrity {

    param(
        [Parameter(Mandatory)]
        [psobject]$Baseline,
        [Parameter(Mandatory)]
        [psobject]$Current
    )

    $changes = @()

    if ($Baseline.SHA256 -ne $Current.SHA256) {
        $changes += "SHA256_CHANGED"
    }
    if ($Baseline.SHA512 -ne $Current.SHA512) {
        $changes += "SHA512_CHANGED"
    }
    if ($Baseline.Permissions -ne $Current.Permissions) {
        $changes += "PERMISSIONS_CHANGED"
    }

    return [PSCustomObject]@{
        Path = $Current.Path
        IntegrityValid = ($changes.Count -eq 0)
        ChangesDetected = $changes
        CheckedAt = Get-Date
    }
}

function Test-ExtensionMonitoring {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath,
        [Parameter(Mandatory)]
        [string[]]$AllowedExtensions
    )

    $extension = [System.IO.Path]::GetExtension($FilePath)

    return ($extension -in $AllowedExtensions)
}

function Test-WhitelistedFile {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath,
        [Parameter(Mandatory)]
        [object]$Config
    )

    if ($Config.Whitelist.Enabled -eq $false) {
        return $false
    }

    $extension = [System.IO.Path]::GetExtension($FilePath)

    if ($Config.Whitelist.IgnoredExtensions -contains $extension) {
        return $true
    }

    $fullPath = [System.IO.Path]::GetFullPath($FilePath)
    $projectRoot = Split-Path -Parent $PSScriptRoot

    foreach ($ignoredFile in @($Config.Whitelist.IgnoredFiles)) {
        if ([string]::IsNullOrWhiteSpace([string]$ignoredFile)) {
            continue
        }

        $ignoredPath = [string]$ignoredFile
        if (-not [System.IO.Path]::IsPathRooted($ignoredPath)) {
            $ignoredPath = Join-Path $projectRoot (
                $ignoredPath -replace '^[.][\\/]', ''
            )
        }

        if (
            $fullPath -ieq
            [System.IO.Path]::GetFullPath($ignoredPath)
        ) {
            return $true
        }
    }

    foreach ($ignoredDirectory in @($Config.Whitelist.IgnoredDirectories)) {
        if ([string]::IsNullOrWhiteSpace([string]$ignoredDirectory)) {
            continue
        }

        $ignoredPath = [string]$ignoredDirectory
        if (-not [System.IO.Path]::IsPathRooted($ignoredPath)) {
            $ignoredPath = Join-Path $projectRoot (
                $ignoredPath -replace '^[.][\\/]', ''
            )
        }

        $ignoredFullPath = [System.IO.Path]::GetFullPath($ignoredPath)
        $directoryPrefix = $ignoredFullPath.TrimEnd(
            [System.IO.Path]::DirectorySeparatorChar,
            [System.IO.Path]::AltDirectorySeparatorChar
        ) + [System.IO.Path]::DirectorySeparatorChar

        if (
            $fullPath -ieq $ignoredFullPath -or
            $fullPath.StartsWith(
                $directoryPrefix,
                [System.StringComparison]::OrdinalIgnoreCase
            )
        ) {
            return $true
        }
    }

    return $false
}

function Get-IntegrityCollection {

    param(

        [Parameter(Mandatory)]
        [string]$DirectoryPath,

        [Parameter(Mandatory)]
        [object]$Config
    )

    $results = @()

    if (-not (Test-Path $DirectoryPath)) {

        Write-Warning "Directory not found: $DirectoryPath"
        return $results
    }

    $files = Get-ChildItem -Path $DirectoryPath -File -Recurse

    foreach ($file in $files) {

        if (-not (Test-ExtensionMonitoring -FilePath $file.FullName -AllowedExtensions $Config.Monitoring.Extensions)) {
            continue
        }

        if (Test-WhitelistedFile -FilePath $file.FullName -Config $Config) {
            continue
        }

        $integrityData = Get-FileIntegrityData $file.FullName

        if ($null -ne $integrityData) {
            $results += $integrityData
        }
    }

    return $results
}

function Get-FileMetadata {

    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    try {
        $file = Get-Item $FilePath
        return [PSCustomObject]@{
            Name = $file.Name
            FullPath = $file.FullName
            Extension = $file.Extension
            SizeKB = [Math]::Round(
                ($file.Length / 1KB),
                2
            )
            CreationTime = $file.CreationTime
            LastWriteTime = $file.LastWriteTime
            LastAccessTime = $file.LastAccessTime
        }
    }
    catch {
        Write-Warning $_.Exception.Message
        return $null
    }
}

Write-Host "Hashing Module Loaded Successfully" -ForegroundColor Green
