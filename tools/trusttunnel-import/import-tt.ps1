#!/usr/bin/env pwsh
#requires -Version 7.0
<#
.SYNOPSIS
    Import TrustTunnel client profiles (.toml or tt://? link files) into the Windows TrustTunnel client.
.DESCRIPTION
    Scans -Path (defaults to current working directory '.') for TrustTunnel configurations:
    - When *.toml files are present, delegates TLV v2 encoding and launch to import_toml_to_tt.py.
    - When only link files (*.txt, *.uri, *.link) containing tt://?... URIs are present, validates
      Base64url + TLV structure and dispatches each link via Start-Process.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$Path = '.',

    [Parameter()]
    [switch]$Auto,

    [Parameter()]
    [ValidateRange(0.0, 3600.0)]
    [double]$Delay = 2.0,

    [Parameter()]
    [switch]$PrintOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-PythonLauncher {
    foreach ($candidate in @('python', 'python3', 'py')) {
        $cmd = Get-Command -Name $candidate -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($null -ne $cmd) {
            return $cmd.Source
        }
    }
    throw 'Python 3.11+ was not found in PATH. Install Python 3.11+ to import .toml profiles.'
}

function Read-QuicVarInt {
    param(
        [byte[]]$Bytes,
        [int]$Offset
    )
    $remaining = $Bytes.Length - $Offset
    if ($remaining -le 0) {
        throw 'Unexpected end of payload while reading QUIC varint.'
    }
    $first = [int]$Bytes[$Offset]
    $size = 1 -shl ($first -shr 6)
    if ($remaining -lt $size) {
        throw "Truncated QUIC varint (need $size bytes, have $remaining)."
    }
    switch ($size) {
        1 { return @{ Value = [uint64]($first -band 0x3F); Length = 1 } }
        2 {
            $v = (([uint64]$Bytes[$Offset] -band 0x3F) -shl 8) -bor [uint64]$Bytes[$Offset + 1]
            return @{ Value = $v; Length = 2 }
        }
        4 {
            $v = (([uint64]$Bytes[$Offset] -band 0x3F) -shl 24) -bor
                 ([uint64]$Bytes[$Offset + 1] -shl 16) -bor
                 ([uint64]$Bytes[$Offset + 2] -shl 8) -bor
                 [uint64]$Bytes[$Offset + 3]
            return @{ Value = $v; Length = 4 }
        }
        default {
            [uint64]$v = [uint64]($Bytes[$Offset] -band 0x3F)
            for ($i = 1; $i -lt 8; $i++) {
                $v = ($v -shl 8) -bor [uint64]$Bytes[$Offset + $i]
            }
            return @{ Value = $v; Length = 8 }
        }
    }
}

function Test-TrustTunnelDeepLink {
    param([Parameter(Mandatory)][string]$Uri)

    $trimmed = $Uri.Trim()
    if (-not $trimmed.StartsWith('tt://?', [System.StringComparison]::Ordinal)) {
        throw 'Link must start with tt://?'
    }
    $payload = $trimmed.Substring(6)
    if ([string]::IsNullOrEmpty($payload)) {
        throw 'Empty Base64url payload after tt://?'
    }
    if ($payload.Contains('=')) {
        throw 'Base64url payload must omit "=" padding.'
    }
    if ($payload -notmatch '^[A-Za-z0-9_-]+$') {
        throw 'Base64url payload contains invalid characters.'
    }
    $rem = $payload.Length % 4
    if ($rem -eq 1) {
        throw 'Truncated tt://? link (invalid 6-bit Base64url remainder).'
    }

    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    $lastVal = $alphabet.IndexOf($payload[$payload.Length - 1])
    if (($rem -eq 2 -and (($lastVal -band 0x0F) -ne 0)) -or ($rem -eq 3 -and (($lastVal -band 0x03) -ne 0))) {
        throw 'Corrupted or truncated tt://? link (non-zero unused trailing bits).'
    }

    $stdB64 = $payload.Replace('-', '+').Replace('_', '/') + ('=' * ((4 - $rem) % 4))
    $raw = [System.Convert]::FromBase64String($stdB64)
    if ($raw.Length -eq 0) {
        throw 'Decoded TLV payload is empty.'
    }

    $tags = [System.Collections.Generic.List[string]]::new()
    $profileName = ''
    $hostname = ''
    $pos = 0
    while ($pos -lt $raw.Length) {
        $tagRes = Read-QuicVarInt -Bytes $raw -Offset $pos
        $pos += $tagRes.Length
        $lenRes = Read-QuicVarInt -Bytes $raw -Offset $pos
        $pos += $lenRes.Length
        $valLen = [int]$lenRes.Value
        if ($valLen -gt ($raw.Length - $pos)) {
            throw ("Truncated TLV value for tag 0x{0:X2}." -f $tagRes.Value)
        }
        $tagHex = '0x{0:X2}' -f $tagRes.Value
        if (-not $tags.Contains($tagHex)) {
            $tags.Add($tagHex)
        }
        if ($tagRes.Value -eq 0) {
            $verRes = Read-QuicVarInt -Bytes $raw -Offset $pos
            if ($verRes.Length -ne $valLen -or $verRes.Value -gt 2) {
                throw "Unsupported TrustTunnel deep-link version: $($verRes.Value)"
            }
        } elseif ($tagRes.Value -eq 1) {
            $hostname = [System.Text.Encoding]::UTF8.GetString($raw, $pos, $valLen)
        } elseif ($tagRes.Value -eq 12) {
            $profileName = [System.Text.Encoding]::UTF8.GetString($raw, $pos, $valLen)
        }
        $pos += $valLen
    }

    return [PSCustomObject]@{
        Uri   = $trimmed
        Label = if ($profileName) { $profileName } elseif ($hostname) { $hostname } else { 'TrustTunnel Profile' }
        Tags  = ($tags -join ', ')
    }
}

if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
    Write-Error "Directory not found: $Path"
    exit 1
}

$targetDir = (Resolve-Path -LiteralPath $Path).Path
$tomlFiles = @(Get-ChildItem -LiteralPath $targetDir -Filter '*.toml' -File | Sort-Object -Property Name)

if ($tomlFiles.Count -gt 0) {
    $pyScript = Join-Path -Path $PSScriptRoot -ChildPath 'import_toml_to_tt.py'
    if (-not (Test-Path -LiteralPath $pyScript -PathType Leaf)) {
        Write-Error "Companion script not found: $pyScript"
        exit 1
    }
    $pythonExe = Resolve-PythonLauncher
    $delayInvariant = $Delay.ToString([System.Globalization.CultureInfo]::InvariantCulture)
    $pyArgs = [System.Collections.Generic.List[string]]::new()
    if ([System.IO.Path]::GetFileNameWithoutExtension($pythonExe) -ieq 'py') {
        $pyArgs.Add('-3')
    }
    $pyArgs.AddRange([string[]]@($pyScript, '--dir', $targetDir, '--delay', $delayInvariant))
    if ($Auto) {
        $pyArgs.Add('--auto')
    }
    if ($PrintOnly) {
        $pyArgs.Add('--print-only')
    }
    & $pythonExe @pyArgs
    exit $LASTEXITCODE
}

$linkFiles = @(
    Get-ChildItem -LiteralPath $targetDir -File |
        Where-Object { $_.Extension -in @('.txt', '.uri', '.link') } |
        Sort-Object -Property Name
)

$validatedLinks = [System.Collections.Generic.List[PSCustomObject]]::new()
foreach ($file in $linkFiles) {
    $lineNumber = 0
    foreach ($rawLine in [System.IO.File]::ReadLines($file.FullName, [System.Text.Encoding]::UTF8)) {
        $lineNumber++
        $line = $rawLine.Trim()
        if ([string]::IsNullOrEmpty($line) -or $line.StartsWith('#')) {
            continue
        }
        if ($line.StartsWith('tt://?', [System.StringComparison]::Ordinal)) {
            try {
                $parsed = Test-TrustTunnelDeepLink -Uri $line
                $validatedLinks.Add([PSCustomObject]@{
                    Source = "$($file.Name):$lineNumber"
                    Label  = $parsed.Label
                    Tags   = $parsed.Tags
                    Uri    = $parsed.Uri
                })
            } catch {
                Write-Error "Invalid tt://? link in $($file.Name):$lineNumber - $($_.Exception.Message)"
                exit 1
            }
        }
    }
}

if ($validatedLinks.Count -eq 0) {
    Write-Error "No *.toml profiles or tt://? links (*.txt, *.uri, *.link) found in '$targetDir'."
    exit 1
}

$total = $validatedLinks.Count
for ($i = 0; $i -lt $total; $i++) {
    $item = $validatedLinks[$i]
    $idx = $i + 1
    if ($PrintOnly) {
        Write-Output "# [$idx/$total] $($item.Label) ($($item.Source)) | tags: $($item.Tags)"
        Write-Output $item.Uri
        continue
    }

    Write-Host "[$idx/$total] $($item.Label) ($($item.Source)) | tags: $($item.Tags)"
    if (-not $Auto) {
        [void](Read-Host 'Press Enter to open profile in TrustTunnel (Ctrl+C to abort)')
    }
    Start-Process -FilePath $item.Uri
    if ($Auto -and $idx -lt $total -and $Delay -gt 0) {
        Start-Sleep -Seconds $Delay
    }
}
