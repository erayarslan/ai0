# ai0.ps1 — Zero-binary, end-to-end encrypted Windows PowerShell runner for ai0.
# Wire-compatible byte-for-byte with ai0.sh and skills/ai0/scripts/ai0-agent.sh.
#
# Usage:
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1))) <SID> <KEY> [-Auto] [-Relay URL]
#   $env:AI0_SID="<SID>"; $env:AI0_KEY="<KEY>"; .\ai0.ps1 [-Auto] [-Relay URL]

param(
    [Parameter(Position = 0)] [string]$Sid = $env:AI0_SID,
    [Parameter(Position = 1)] [string]$Key = $env:AI0_KEY,
    [switch]$Auto,
    [string]$Relay = $(if ($env:AI0_RELAY) { $env:AI0_RELAY } else { "https://ppng.io" }),
    [int]$PollTimeoutSec = 55,
    [int]$MaxIdleSec = 1800
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:AI0_AUTO -eq "1") { $Auto = $true }
$Relay = $Relay.TrimEnd('/')

if ([string]::IsNullOrWhiteSpace($Sid) -or [string]::IsNullOrWhiteSpace($Key)) {
    Write-Error "Usage: ai0.ps1 <SID> <KEY> [-Auto] [-Relay https://ppng.io]"
    exit 2
}

if (-not ($Relay.StartsWith("https://") -or $Relay.StartsWith("http://127.0.0.1") -or $Relay.StartsWith("http://localhost"))) {
    Write-Error "[ai0] relay must use https:// (got $Relay)"
    exit 1
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.Net.Http

function Convert-BytesToHex([byte[]]$Bytes) {
    return ([System.BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}

function Convert-HexToBytes([string]$Hex) {
    $len = $Hex.Length / 2
    $bytes = New-Object byte[] $len
    for ($i = 0; $i -lt $len; $i++) {
        $bytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
    }
    return $bytes
}

function Get-Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        return Convert-BytesToHex ($sha.ComputeHash($bytes))
    } finally {
        $sha.Dispose()
    }
}

function Get-HmacSha256Hex([string]$MacKeyAscii, [string]$Message) {
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (,[System.Text.Encoding]::UTF8.GetBytes($MacKeyAscii))
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Message)
        return Convert-BytesToHex ($hmac.ComputeHash($bytes))
    } finally {
        $hmac.Dispose()
    }
}

function Get-ChannelId([string]$Direction, [int]$Seq) {
    return (Get-Sha256Hex "ai0-ch:${Sid}:${Direction}:${Seq}").Substring(0, 24)
}

$EncKeyHex = Get-Sha256Hex "ai0-enc:${Key}"
$EncKeyBytes = Convert-HexToBytes $EncKeyHex
$MacKeyAscii = Get-Sha256Hex "ai0-mac:${Key}"

function Protect-Ai0Message([string]$Direction, [int]$Seq, [string]$Plaintext) {
    $iv = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($iv) } finally { $rng.Dispose() }
    $ivHex = Convert-BytesToHex $iv

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $EncKeyBytes
        $aes.IV = $iv
        $enc = $aes.CreateEncryptor()
        try {
            $ptBytes = [System.Text.Encoding]::UTF8.GetBytes($Plaintext)
            $ctBytes = $enc.TransformFinalBlock($ptBytes, 0, $ptBytes.Length)
        } finally {
            $enc.Dispose()
        }
    } finally {
        $aes.Dispose()
    }

    $ctB64 = [Convert]::ToBase64String($ctBytes)
    $signed = "v1:${Direction}:${Seq}:${ivHex}:${ctB64}"
    $mac = Get-HmacSha256Hex $MacKeyAscii $signed
    return "${signed}:${mac}"
}

function Unprotect-Ai0Message([string]$ExpectedDir, [int]$ExpectedSeq, [string]$Envelope) {
    $clean = ($Envelope -replace '[\r\n]', '')
    $parts = $clean.Split(':')
    if ($parts.Length -ne 6) { return $null }
    if ($parts[0] -ne "v1" -or $parts[1] -ne $ExpectedDir -or $parts[2] -ne "$ExpectedSeq") { return $null }
    if ($parts[3] -notmatch '^[0-9a-f]{32}$') { return $null }

    $signed = "$($parts[0]):$($parts[1]):$($parts[2]):$($parts[3]):$($parts[4])"
    $calcMac = Get-HmacSha256Hex $MacKeyAscii $signed
    if ($calcMac -cne $parts[5]) { return $null }

    try {
        $iv = Convert-HexToBytes $parts[3]
        $ctBytes = [Convert]::FromBase64String($parts[4])
        $aes = [System.Security.Cryptography.Aes]::Create()
        try {
            $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
            $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
            $aes.Key = $EncKeyBytes
            $aes.IV = $iv
            $dec = $aes.CreateDecryptor()
            try {
                $ptBytes = $dec.TransformFinalBlock($ctBytes, 0, $ctBytes.Length)
                return [System.Text.Encoding]::UTF8.GetString($ptBytes)
            } finally {
                $dec.Dispose()
            }
        } finally {
            $aes.Dispose()
        }
    } catch {
        return $null
    }
}

function Send-Relay([string]$Channel, [string]$Body, [int]$TimeoutSec = 45) {
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    try {
        $content = New-Object System.Net.Http.StringContent($Body, [System.Text.Encoding]::UTF8, "text/plain")
        $resp = $client.PostAsync("${Relay}/${Channel}", $content).GetAwaiter().GetResult()
        return $resp.IsSuccessStatusCode
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Receive-Relay([string]$Channel, [int]$TimeoutSec = 55) {
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    try {
        $resp = $client.GetAsync("${Relay}/${Channel}").GetAwaiter().GetResult()
        if (-not $resp.IsSuccessStatusCode) { return $null }
        $txt = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ([string]::IsNullOrEmpty($txt)) { return $null }
        return $txt
    } catch {
        return $null
    } finally {
        $client.Dispose()
    }
}

$Ai0Cwd = (Get-Location).Path
$Ai0Host = $env:COMPUTERNAME
$Ai0User = $env:USERNAME
$Ai0Arch = $env:PROCESSOR_ARCHITECTURE
$ModeLabel = if ($Auto) { "AUTO (no confirmation prompt)" } else { "APPROVAL (prompt per command)" }

Write-Host "============================================================"
Write-Host " ai0 — E2EE agent interface active (Windows PowerShell)"
Write-Host " Host  : ${Ai0User}@${Ai0Host} (Windows/${Ai0Arch})"
Write-Host " CWD   : ${Ai0Cwd}"
Write-Host " Relay : ${Relay}"
Write-Host " Mode  : ${ModeLabel}"
Write-Host " Press Ctrl+C at any time to disconnect."
Write-Host "============================================================"

# Step 1: Hello handshake (seq 0)
$helloPlain = @(
    "OS=Windows",
    "ARCH=${Ai0Arch}",
    "HOST=${Ai0Host}",
    "USER=${Ai0User}",
    "CWD=${Ai0Cwd}",
    "SHELL=powershell",
    "MODE=$(if ($Auto) { 'auto' } else { 'approval' })"
) -join "`n"
$helloPlain += "`n"

$helloEnv = Protect-Ai0Message "hello" 0 $helloPlain
$helloCh = Get-ChannelId "hello" 0
Write-Host "[ai0] Waiting for agent handshake..."
$connected = $false
for ($try = 1; $try -le 10; $try++) {
    if (Send-Relay $helloCh $helloEnv 45) {
        $connected = $true
        break
    }
    Write-Host "[ai0] Handshake retry (${try}/10)..."
}
if (-not $connected) {
    Write-Error "[ai0] timed out waiting for agent handshake"
    exit 1
}

Write-Host "[ai0] Connected! Waiting for commands..."

# Step 2: Command loop
$seq = 1
$lastActivity = Get-Date

while ($true) {
    if (((Get-Date) - $lastActivity).TotalSeconds -ge $MaxIdleSec) {
        Write-Host "[ai0] Idle timeout reached (${MaxIdleSec}s). Disconnecting."
        exit 0
    }

    $cmdCh = Get-ChannelId "cmd" $seq
    $cmdEnv = Receive-Relay $cmdCh $PollTimeoutSec
    if ($null -eq $cmdEnv) { continue }

    $cmd = Unprotect-Ai0Message "cmd" $seq $cmdEnv
    if ($null -eq $cmd) {
        Write-Warning "[ai0] rejected tampered or invalid payload on seq #${seq}"
        continue
    }

    $lastActivity = Get-Date
    $cmdTrim = $cmd.TrimEnd("`r", "`n")
    if ($cmdTrim -eq "__AI0_CLOSE__") {
        Write-Host "[ai0] Session closed cleanly by agent."
        exit 0
    }

    Write-Host ""
    Write-Host "[ai0 #${seq}] (${Ai0Cwd}) PS> ${cmdTrim}"

    $runIt = $true
    if (-not $Auto) {
        $ans = Read-Host "[ai0] Run command? [y]es / [N]o / [a]lways / [q]uit"
        switch -Regex ($ans) {
            '^(y|yes)$' { $runIt = $true }
            '^(a|always)$' { $Auto = $true; $runIt = $true }
            '^(q|quit)$' {
                $byeEnv = Protect-Ai0Message "out" $seq "EXIT=130`nCWD=${Ai0Cwd}`n---`n[ai0] session terminated by user`n"
                Send-Relay (Get-ChannelId "out" $seq) $byeEnv 10 | Out-Null
                Write-Host "[ai0] Disconnected by user."
                exit 0
            }
            default { $runIt = $false }
        }
    }

    $rc = 0
    $outText = ""
    if ($runIt) {
        $prevLoc = (Get-Location).Path
        try {
            Set-Location -LiteralPath $Ai0Cwd
            $global:LASTEXITCODE = 0
            $output = Invoke-Expression $cmdTrim 2>&1 | Out-String
            if ($null -ne $output) { $outText = $output }
            if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
                $rc = [int]$LASTEXITCODE
            } elseif (-not $?) {
                $rc = 1
            }
            $Ai0Cwd = (Get-Location).Path
        } catch {
            $outText = ($_ | Out-String)
            $rc = 1
        } finally {
            Set-Location -LiteralPath $prevLoc
        }
        if ($outText.Length -gt 0) { Write-Host $outText -NoNewline }
    } else {
        Write-Host "[ai0] Command rejected."
        $outText = "[ai0] command rejected by target user`n"
        $rc = 126
    }

    $payload = "EXIT=${rc}`nCWD=${Ai0Cwd}`n---`n${outText}"
    $outEnv = Protect-Ai0Message "out" $seq $payload
    $outCh = Get-ChannelId "out" $seq
    $sent = $false
    for ($st = 1; $st -le 6; $st++) {
        if (Send-Relay $outCh $outEnv 45) { $sent = $true; break }
    }
    if (-not $sent) {
        Write-Warning "[ai0] failed to deliver result for seq #${seq}"
    }
    $seq++
}
