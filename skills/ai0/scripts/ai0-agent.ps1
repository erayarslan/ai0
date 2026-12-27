# ai0-agent.ps1 - Zero-dependency native Windows PowerShell agent controller for ai0 E2EE sessions.
# Wire-compatible byte-for-byte with ai0.sh, ai0.ps1, and skills/ai0/scripts/ai0-agent.sh.
# Requires only built-in Windows PowerShell 5.1+ / PowerShell 7 (.NET) - no sh, curl, or openssl needed.
#
# Subcommands:
#   init  [--relay URL] [--fallback URL] [--repo OWNER/REPO] [--ref REF]
#   wait  <state_file> [timeout_sec]
#   exec  <state_file> <command> [timeout_sec]
#   push  <state_file> <local_file> <remote_path> [timeout_sec]
#   pull  <state_file> <remote_path> <local_file> [timeout_sec]
#   close <state_file>

param(
    [Parameter(Position = 0)] [string]$Subcommand = "",
    [Parameter(ValueFromRemainingArguments = $true)] [string[]]$Rest = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.Net.Http

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try { [Console]::OutputEncoding = $Utf8NoBom } catch {}
$script:Ai0Relay = "https://ppng.io"
$script:Ai0Fallback = ""
$script:Ai0Sid = ""
$script:Ai0Key = ""
$script:Ai0Seq = 1
$script:EncKeyBytes = $null
$script:MacKeyAscii = ""

function Convert-BytesToHex([byte[]]$Bytes) {
    return ([System.BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}

function Convert-HexToBytes([string]$Hex) {
    $len = [int]($Hex.Length / 2)
    $bytes = New-Object byte[] $len
    for ($i = 0; $i -lt $len; $i++) {
        $bytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
    }
    return ,$bytes
}

function Get-RandomHex([int]$NumBytes) {
    $buf = New-Object byte[] $NumBytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buf) } finally { $rng.Dispose() }
    return Convert-BytesToHex $buf
}

function Get-Sha256HexBytes([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return Convert-BytesToHex ($sha.ComputeHash($Bytes)) } finally { $sha.Dispose() }
}

function Get-Sha256Hex([string]$Text) {
    return Get-Sha256HexBytes ($Utf8NoBom.GetBytes($Text))
}

function Get-HmacSha256Hex([string]$MacKey, [string]$Message) {
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (,$Utf8NoBom.GetBytes($MacKey))
    try {
        return Convert-BytesToHex ($hmac.ComputeHash($Utf8NoBom.GetBytes($Message)))
    } finally {
        $hmac.Dispose()
    }
}

function Test-RelayUrl([string]$U) {
    return $U.StartsWith("https://") -or $U.StartsWith("ntfy://") -or $U.StartsWith("http://127.0.0.1") -or $U.StartsWith("http://localhost") -or $U.StartsWith("ntfy+http://127.0.0.1") -or $U.StartsWith("ntfy+http://localhost")
}

function Test-IsNtfyRelay([string]$U) {
    return $U.StartsWith("ntfy://") -or $U.StartsWith("ntfy+http://") -or $U -eq "https://ntfy.sh" -or $U.StartsWith("https://ntfy.sh/")
}

function Get-RelayHttpBase([string]$U) {
    if ($U.StartsWith("ntfy://")) { return "https://" + $U.Substring(7) }
    if ($U.StartsWith("ntfy+http://")) { return "http://" + $U.Substring(12) }
    return $U
}

function Get-ChannelId([string]$Direction, [int]$Seq) {
    return (Get-Sha256Hex "ai0-ch:$($script:Ai0Sid):${Direction}:${Seq}").Substring(0, 24)
}

function Update-DerivedKeys() {
    $encHex = Get-Sha256Hex "ai0-enc:$($script:Ai0Key)"
    $script:EncKeyBytes = Convert-HexToBytes $encHex
    $script:MacKeyAscii = Get-Sha256Hex "ai0-mac:$($script:Ai0Key)"
}

function Protect-Ai0Bytes([string]$Direction, [int]$Seq, [byte[]]$PlainBytes) {
    $iv = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($iv) } finally { $rng.Dispose() }
    $ivHex = Convert-BytesToHex $iv

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $script:EncKeyBytes
        $aes.IV = $iv
        $enc = $aes.CreateEncryptor()
        try {
            $ctBytes = $enc.TransformFinalBlock($PlainBytes, 0, $PlainBytes.Length)
        } finally {
            $enc.Dispose()
        }
    } finally {
        $aes.Dispose()
    }

    $ctB64 = [Convert]::ToBase64String($ctBytes)
    $signed = "v1:${Direction}:${Seq}:${ivHex}:${ctB64}"
    $mac = Get-HmacSha256Hex $script:MacKeyAscii $signed
    return "${signed}:${mac}"
}

function Protect-Ai0Message([string]$Direction, [int]$Seq, [string]$Plaintext) {
    return Protect-Ai0Bytes $Direction $Seq ($Utf8NoBom.GetBytes($Plaintext))
}

function Unprotect-Ai0Bytes([string]$ExpectedDir, [int]$ExpectedSeq, [string]$Envelope) {
    $clean = ($Envelope -replace '[\r\n]', '')
    $parts = $clean.Split(':')
    if ($parts.Length -ne 6) { return $null }
    if ($parts[0] -ne "v1" -or $parts[1] -ne $ExpectedDir -or $parts[2] -ne "$ExpectedSeq") { return $null }
    if ($parts[3] -cnotmatch '^[0-9a-f]{32}$') { return $null }

    $signed = "$($parts[0]):$($parts[1]):$($parts[2]):$($parts[3]):$($parts[4])"
    $calcMac = Get-HmacSha256Hex $script:MacKeyAscii $signed
    if ($calcMac -cne $parts[5]) { return $null }

    try {
        $iv = Convert-HexToBytes $parts[3]
        $ctBytes = [Convert]::FromBase64String($parts[4])
        $aes = [System.Security.Cryptography.Aes]::Create()
        try {
            $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
            $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
            $aes.Key = $script:EncKeyBytes
            $aes.IV = $iv
            $dec = $aes.CreateDecryptor()
            try {
                return ,($dec.TransformFinalBlock($ctBytes, 0, $ctBytes.Length))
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

function Unprotect-Ai0Message([string]$ExpectedDir, [int]$ExpectedSeq, [string]$Envelope) {
    $bytes = Unprotect-Ai0Bytes $ExpectedDir $ExpectedSeq $Envelope
    if ($null -eq $bytes) { return $null }
    return $Utf8NoBom.GetString($bytes)
}

function Send-Relay([string]$Channel, [string]$Body, [int]$TimeoutSec = 60, [string]$RelayUrl = "") {
    if ([string]::IsNullOrEmpty($RelayUrl)) { $RelayUrl = $script:Ai0Relay }
    $t0 = Get-Date
    $base = Get-RelayHttpBase $RelayUrl
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    $ok = $false
    try {
        $content = New-Object System.Net.Http.StringContent($Body, $Utf8NoBom, "text/plain")
        $resp = $client.PostAsync("${base}/${Channel}", $content).GetAwaiter().GetResult()
        $ok = $resp.IsSuccessStatusCode
    } catch {
        $ok = $false
    } finally {
        $client.Dispose()
    }
    if (-not $ok -and (((Get-Date) - $t0).TotalSeconds -lt 2)) {
        Start-Sleep -Seconds 2
    }
    return $ok
}

function Receive-NtfyRelay([string]$Channel, [int]$TimeoutSec = 60, [string]$RelayUrl = "", [System.Threading.CancellationToken]$CancelToken = [System.Threading.CancellationToken]::None) {
    if ([string]::IsNullOrEmpty($RelayUrl)) { $RelayUrl = $script:Ai0Relay }
    $t0 = Get-Date
    $deadline = $t0.AddSeconds($TimeoutSec)
    $base = Get-RelayHttpBase $RelayUrl
    $timeoutCts = New-Object System.Threading.CancellationTokenSource([TimeSpan]::FromSeconds($TimeoutSec))
    $linkedCts = [System.Threading.CancellationTokenSource]::CreateLinkedTokenSource($timeoutCts.Token, $CancelToken)
    $ct = $linkedCts.Token
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    $resp = $null
    $stream = $null
    $reader = $null
    $txt = $null
    try {
        $resp = $client.GetAsync("${base}/${Channel}/json?since=all", [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $ct).GetAwaiter().GetResult()
        if ($resp.IsSuccessStatusCode) {
            $stream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
            $reader = New-Object System.IO.StreamReader($stream, $Utf8NoBom)
            $lineTask = $reader.ReadLineAsync()
            while (-not $ct.IsCancellationRequested) {
                $remMs = [int](($deadline - (Get-Date)).TotalMilliseconds)
                if ($remMs -le 0) { break }
                $waitMs = [Math]::Min(200, $remMs)
                if ($lineTask.Wait($waitMs, $ct)) {
                    $line = $lineTask.Result
                    if ($null -eq $line) { break }
                    if ($line -cmatch '"event"\s*:\s*"message"') {
                        $obj = $line | ConvertFrom-Json
                        if ($obj.PSObject.Properties.Match("attachment").Count -gt 0 -and $null -ne $obj.attachment -and $obj.attachment.PSObject.Properties.Match("url").Count -gt 0 -and $obj.attachment.url) {
                            $attUrl = [string]$obj.attachment.url
                            if ($attUrl.StartsWith("${base}/")) {
                                $dlClient = New-Object System.Net.Http.HttpClient
                                $dlClient.Timeout = [TimeSpan]::FromSeconds([Math]::Max(5, $TimeoutSec))
                                try {
                                    $dlResp = $dlClient.GetAsync($attUrl, $ct).GetAwaiter().GetResult()
                                    if ($dlResp.IsSuccessStatusCode) {
                                        $dlTask = $dlResp.Content.ReadAsStringAsync()
                                        $dlTask.Wait($ct)
                                        $txt = $dlTask.Result
                                    }
                                } finally {
                                    $dlClient.Dispose()
                                }
                            }
                        } elseif ($obj.PSObject.Properties.Match("message").Count -gt 0 -and -not [string]::IsNullOrEmpty([string]$obj.message)) {
                            $txt = [string]$obj.message
                        }
                        break
                    }
                    $lineTask = $reader.ReadLineAsync()
                }
            }
        }
    } catch {
        $txt = $null
    } finally {
        try { $client.CancelPendingRequests() } catch {}
        if ($null -ne $resp) { try { $resp.Dispose() } catch {} }
        if ($null -ne $stream) { try { $stream.Dispose() } catch {} }
        if ($null -ne $reader) { try { $reader.Dispose() } catch {} }
        try { $client.Dispose() } catch {}
        $linkedCts.Dispose()
        $timeoutCts.Dispose()
    }
    if ([string]::IsNullOrEmpty($txt)) {
        $txt = $null
        if ((-not $CancelToken.IsCancellationRequested) -and (((Get-Date) - $t0).TotalSeconds -lt 2)) {
            $null = $CancelToken.WaitHandle.WaitOne(2000)
        }
    }
    return $txt
}

function Receive-Relay([string]$Channel, [int]$TimeoutSec = 60, [string]$RelayUrl = "", [System.Threading.CancellationToken]$CancelToken = [System.Threading.CancellationToken]::None) {
    if ([string]::IsNullOrEmpty($RelayUrl)) { $RelayUrl = $script:Ai0Relay }
    if (Test-IsNtfyRelay $RelayUrl) {
        return Receive-NtfyRelay $Channel $TimeoutSec $RelayUrl $CancelToken
    }
    $t0 = Get-Date
    $base = Get-RelayHttpBase $RelayUrl
    $timeoutCts = New-Object System.Threading.CancellationTokenSource([TimeSpan]::FromSeconds($TimeoutSec))
    $linkedCts = [System.Threading.CancellationTokenSource]::CreateLinkedTokenSource($timeoutCts.Token, $CancelToken)
    $ct = $linkedCts.Token
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    $resp = $null
    $txt = $null
    try {
        $resp = $client.GetAsync("${base}/${Channel}", $ct).GetAwaiter().GetResult()
        if ($resp.IsSuccessStatusCode) {
            $bodyTask = $resp.Content.ReadAsStringAsync()
            $bodyTask.Wait($ct)
            $body = $bodyTask.Result
            if (-not [string]::IsNullOrEmpty($body)) { $txt = $body }
        }
    } catch {
        $txt = $null
    } finally {
        try { $client.CancelPendingRequests() } catch {}
        if ($null -ne $resp) { try { $resp.Dispose() } catch {} }
        try { $client.Dispose() } catch {}
        $linkedCts.Dispose()
        $timeoutCts.Dispose()
    }
    if ($null -eq $txt -and (-not $CancelToken.IsCancellationRequested) -and (((Get-Date) - $t0).TotalSeconds -lt 2)) {
        $null = $CancelToken.WaitHandle.WaitOne(2000)
    }
    return $txt
}

function Load-State([string]$StateFile) {
    if (-not (Test-Path -LiteralPath $StateFile)) {
        [Console]::Error.WriteLine("[ai0-agent] error: state file not found: $StateFile")
        exit 1
    }
    $script:Ai0Fallback = ""
    $lines = [System.IO.File]::ReadAllLines($StateFile, $Utf8NoBom)
    foreach ($ln in $lines) {
        if ($ln -cmatch "^(AI0_[A-Z]+)='(.*)'$") {
            $k = $Matches[1]
            $v = $Matches[2]
            switch -CaseSensitive ($k) {
                "AI0_RELAY"    { $script:Ai0Relay = $v }
                "AI0_FALLBACK" { $script:Ai0Fallback = $v }
                "AI0_SID"      { $script:Ai0Sid = $v }
                "AI0_KEY"      { $script:Ai0Key = $v }
                "AI0_SEQ"      { $script:Ai0Seq = [int]$v }
            }
        }
    }
    Update-DerivedKeys
}

function Save-State([string]$StateFile) {
    $tmp = "${StateFile}.tmp.${PID}"
    $body = @(
        "AI0_RELAY='$($script:Ai0Relay)'",
        "AI0_FALLBACK='$($script:Ai0Fallback)'",
        "AI0_SID='$($script:Ai0Sid)'",
        "AI0_KEY='$($script:Ai0Key)'",
        "AI0_SEQ='$($script:Ai0Seq)'"
    ) -join "`n"
    [System.IO.File]::WriteAllText($tmp, ($body + "`n"), $Utf8NoBom)
    try {
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, "FullControl", "Allow")
        $acl.AddAccessRule($rule)
        [System.IO.File]::SetAccessControl($tmp, $acl)
    } catch {}
    if (Test-Path -LiteralPath $StateFile) {
        Remove-Item -Force -LiteralPath $StateFile -ErrorAction SilentlyContinue
    }
    Move-Item -Force -LiteralPath $tmp -Destination $StateFile
}

function Deliver-CmdAndAdvance([string]$StateFile, [string]$Plaintext) {
    $seq = $script:Ai0Seq
    $env = Protect-Ai0Message "cmd" $seq $Plaintext
    $ch = Get-ChannelId "cmd" $seq
    $deadline = (Get-Date).AddSeconds(60)
    $sent = $false
    while ((Get-Date) -lt $deadline) {
        if (Send-Relay $ch $env 30) { $sent = $true; break }
    }
    if (-not $sent) {
        [Console]::Error.WriteLine("[ai0-agent] error: failed to deliver seq #${seq} (target offline?)")
        exit 1
    }
    $script:Ai0Seq = $seq + 1
    Save-State $StateFile
    return $seq
}

function Parse-FrameBytes([byte[]]$RawBytes) {
    $sep = $Utf8NoBom.GetBytes("`n---`n")
    $sepIdx = -1
    for ($i = 0; $i -le ($RawBytes.Length - $sep.Length); $i++) {
        $matched = $true
        for ($j = 0; $j -lt $sep.Length; $j++) {
            if ($RawBytes[$i + $j] -ne $sep[$j]) { $matched = $false; break }
        }
        if ($matched) { $sepIdx = $i; break }
    }
    if ($sepIdx -lt 0) {
        # Also allow trailer right at end (`n---) with empty body
        $alt = $Utf8NoBom.GetBytes("`n---")
        if ($RawBytes.Length -ge $alt.Length) {
            $pos = $RawBytes.Length - $alt.Length
            $matched = $true
            for ($j = 0; $j -lt $alt.Length; $j++) {
                if ($RawBytes[$pos + $j] -ne $alt[$j]) { $matched = $false; break }
            }
            if ($matched) {
                $hdrStr = $Utf8NoBom.GetString($RawBytes, 0, $pos)
                return @{ Headers = (Parse-HeaderMap $hdrStr); Body = (New-Object byte[] 0) }
            }
        }
        return $null
    }
    $hdrStr = $Utf8NoBom.GetString($RawBytes, 0, $sepIdx)
    $bodyStart = $sepIdx + $sep.Length
    $bodyLen = $RawBytes.Length - $bodyStart
    $bodyBytes = New-Object byte[] $bodyLen
    if ($bodyLen -gt 0) {
        [Array]::Copy($RawBytes, $bodyStart, $bodyBytes, 0, $bodyLen)
    }
    return @{ Headers = (Parse-HeaderMap $hdrStr); Body = $bodyBytes }
}

function Parse-HeaderMap([string]$HdrText) {
    $map = @{}
    foreach ($ln in ($HdrText -split "`r?`n")) {
        $eq = $ln.IndexOf('=')
        if ($eq -gt 0) {
            $map[$ln.Substring(0, $eq)] = $ln.Substring($eq + 1)
        }
    }
    return $map
}

function Receive-OutFrame([int]$Seq, [int]$ChunkIdx, [datetime]$Deadline) {
    $dir = "out-${Seq}"
    $ch = Get-ChannelId $dir $ChunkIdx
    while ($true) {
        $rem = [int][Math]::Ceiling(($Deadline - (Get-Date)).TotalSeconds)
        if ($rem -le 0) { return $null }
        $step = [Math]::Min(55, $rem)
        $env = Receive-Relay $ch $step
        if ($null -eq $env) { continue }
        $raw = Unprotect-Ai0Bytes $dir $ChunkIdx $env
        if ($null -eq $raw) {
            [Console]::Error.WriteLine("[ai0-agent] warning: rejected tampered frame #${ChunkIdx} on seq #${Seq}")
            continue
        }
        $parsed = Parse-FrameBytes $raw
        if ($null -eq $parsed) {
            [Console]::Error.WriteLine("[ai0-agent] warning: malformed frame #${ChunkIdx} (missing separator)")
            continue
        }
        return $parsed
    }
}

function Invoke-Init([string[]]$CmdArgs) {
    $relay = if ($env:AI0_RELAY) { $env:AI0_RELAY } else { "https://ppng.io" }
    $fallback = if ($null -ne $env:AI0_FALLBACK) { $env:AI0_FALLBACK } else { "__DEFAULT__" }
    $relayCustom = $false
    $repo = if ($env:AI0_REPO) { $env:AI0_REPO } else { "erayarslan/ai0" }
    $ref = if ($env:AI0_REF) { $env:AI0_REF } else { "main" }

    for ($i = 0; $i -lt $CmdArgs.Length; $i++) {
        $a = $CmdArgs[$i]
        switch -CaseSensitive ($a.ToLowerInvariant()) {
            { $_ -in @("--relay", "-relay") } {
                if (($i + 1) -ge $CmdArgs.Length) { [Console]::Error.WriteLine("[ai0-agent] error: missing value for $a"); exit 2 }
                $relay = $CmdArgs[++$i]; $relayCustom = $true
            }
            { $_ -in @("--fallback", "-fallback") } {
                if (($i + 1) -ge $CmdArgs.Length) { [Console]::Error.WriteLine("[ai0-agent] error: missing value for $a"); exit 2 }
                $fallback = $CmdArgs[++$i]
                if ($fallback.ToLowerInvariant() -eq "none") { $fallback = "" }
            }
            { $_ -in @("--no-fallback", "-nofallback") } {
                $fallback = ""
            }
            { $_ -in @("--repo", "-repo") } {
                if (($i + 1) -ge $CmdArgs.Length) { [Console]::Error.WriteLine("[ai0-agent] error: missing value for $a"); exit 2 }
                $repo = $CmdArgs[++$i]
            }
            { $_ -in @("--ref", "-ref") } {
                if (($i + 1) -ge $CmdArgs.Length) { [Console]::Error.WriteLine("[ai0-agent] error: missing value for $a"); exit 2 }
                $ref = $CmdArgs[++$i]
            }
            default {
                [Console]::Error.WriteLine("[ai0-agent] unknown option: $a")
                exit 2
            }
        }
    }

    $relay = $relay.TrimEnd('/')
    if (-not (Test-RelayUrl $relay)) {
        [Console]::Error.WriteLine("[ai0-agent] error: relay URL must use https:// or ntfy:// (or localhost http:// for testing): $relay")
        exit 2
    }
    if ($fallback -eq "__DEFAULT__") {
        if ((-not $relayCustom) -and ($relay -eq "https://ppng.io")) {
            $fallback = "https://ntfy.sh"
        } else {
            $fallback = ""
        }
    }
    $fallback = $fallback.TrimEnd('/')
    if ((-not [string]::IsNullOrEmpty($fallback)) -and (-not (Test-RelayUrl $fallback))) {
        [Console]::Error.WriteLine("[ai0-agent] error: fallback relay URL must use https:// or ntfy:// (or localhost http:// for testing): $fallback")
        exit 2
    }

    if ((-not $relayCustom) -and ($relay -eq "https://ppng.io") -and (-not [string]::IsNullOrEmpty($fallback))) {
        $hc = New-Object System.Net.Http.HttpClient
        $hc.Timeout = [TimeSpan]::FromSeconds(4)
        $hcOk = $false
        try {
            $r = $hc.GetAsync("https://ppng.io/version").GetAwaiter().GetResult()
            $hcOk = $r.IsSuccessStatusCode
        } catch {
            $hcOk = $false
        } finally {
            $hc.Dispose()
        }
        if (-not $hcOk) {
            [Console]::Error.WriteLine("[ai0-agent] notice: primary relay https://ppng.io unreachable; using fallback ${fallback}")
            $relay = $fallback
            $fallback = ""
        }
    }

    $script:Ai0Relay = $relay
    $script:Ai0Fallback = $fallback
    $script:Ai0Sid = Get-RandomHex 16
    $script:Ai0Key = Get-RandomHex 32
    $script:Ai0Seq = 1

    $short = $script:Ai0Sid.Substring(0, 8)
    $stateFile = Join-Path ([System.IO.Path]::GetTempPath()) "ai0-session-${short}.env"
    Save-State $stateFile

    $shCmd = "curl -fsSL https://raw.githubusercontent.com/${repo}/${ref}/ai0.sh | sh"
    $psCmd = "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/${repo}/${ref}/ai0.ps1)))"
    $shFlags = ""
    $psFlags = ""
    if ($relay -ne "https://ppng.io") {
        $shFlags += " --relay ${relay}"
        $psFlags += " -Relay ${relay}"
    }
    if ((-not [string]::IsNullOrEmpty($fallback)) -and ($fallback -ne "https://ntfy.sh")) {
        $shFlags += " --fallback ${fallback}"
        $psFlags += " -Fallback ${fallback}"
    } elseif ([string]::IsNullOrEmpty($fallback) -and ($relay -eq "https://ppng.io")) {
        $shFlags += " --no-fallback"
        $psFlags += " -NoFallback"
    }
    if ($shFlags) {
        $shCmd += " -s --${shFlags}"
        $psCmd += $psFlags
    }

    $token = "$($script:Ai0Sid):$($script:Ai0Key)"
    $initOut = @(
        "STATE_FILE=${stateFile}",
        "RELAY=${relay}",
        "FALLBACK=${fallback}",
        "SID=$($script:Ai0Sid)",
        "TOKEN=${token}",
        "",
        "# Target PC command (Linux / macOS - prompts for hidden token, zero shell history / ps leak):",
        $shCmd,
        "",
        "# Target PC command (Windows PowerShell - prompts for hidden token, zero history / argv leak):",
        $psCmd,
        "",
        "# Session token (paste at the hidden prompt):",
        $token
    ) -join "`n"
    [Console]::Out.Write($initOut + "`n")
    [Console]::Out.Flush()
}

function Invoke-Wait([string[]]$CmdArgs) {
    if ($CmdArgs.Length -lt 1) {
        [Console]::Error.WriteLine("usage: ai0-agent.ps1 wait <state_file> [timeout_sec]")
        exit 2
    }
    $stateFile = $CmdArgs[0]
    $budget = if ($CmdArgs.Length -ge 2) { [int]$CmdArgs[1] } else { 300 }
    Load-State $stateFile

    $helloCh = Get-ChannelId "hello" 0
    $deadline = (Get-Date).AddSeconds($budget)

    # Race primary and fallback relays concurrently when fallback is active
    if ((-not [string]::IsNullOrEmpty($script:Ai0Fallback)) -and ($script:Ai0Fallback -ne $script:Ai0Relay)) {
        $workerBlock = {
            param($RelayUrl, $Channel, $TimeoutSec, $EncKeyBytes, $MacKeyAscii, $CancelToken)
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Add-Type -AssemblyName System.Net.Http
            $utf8 = New-Object System.Text.UTF8Encoding($false)

            function Is-Ntfy([string]$U) {
                return $U.StartsWith("ntfy://") -or $U.StartsWith("ntfy+http://") -or $U -eq "https://ntfy.sh" -or $U.StartsWith("https://ntfy.sh/")
            }
            function Http-Base([string]$U) {
                if ($U.StartsWith("ntfy://")) { return "https://" + $U.Substring(7) }
                if ($U.StartsWith("ntfy+http://")) { return "http://" + $U.Substring(12) }
                return $U
            }
            function Hex-ToBytes([string]$Hex) {
                $len = [int]($Hex.Length / 2)
                $b = New-Object byte[] $len
                for ($i = 0; $i -lt $len; $i++) { $b[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16) }
                return ,$b
            }
            function Open-Hello([string]$Env, [byte[]]$KeyBytes, [string]$MacKey) {
                $clean = ($Env -replace '[\r\n]', '')
                $parts = $clean.Split(':')
                if ($parts.Length -ne 6 -or $parts[0] -cne "v1" -or $parts[1] -cne "hello" -or $parts[2] -cne "0" -or $parts[3] -cnotmatch '^[0-9a-f]{32}$') { return $null }
                $signed = "$($parts[0]):$($parts[1]):$($parts[2]):$($parts[3]):$($parts[4])"
                $hmac = New-Object System.Security.Cryptography.HMACSHA256 (,$utf8.GetBytes($MacKey))
                try {
                    $calc = ([System.BitConverter]::ToString($hmac.ComputeHash($utf8.GetBytes($signed))) -replace '-', '').ToLowerInvariant()
                } finally { $hmac.Dispose() }
                if ($calc -cne $parts[5]) { return $null }
                try {
                    $aes = [System.Security.Cryptography.Aes]::Create()
                    try {
                        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
                        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
                        $aes.Key = $KeyBytes
                        $aes.IV = (Hex-ToBytes $parts[3])
                        $dec = $aes.CreateDecryptor()
                        try {
                            $ct = [Convert]::FromBase64String($parts[4])
                            return $utf8.GetString($dec.TransformFinalBlock($ct, 0, $ct.Length))
                        } finally { $dec.Dispose() }
                    } finally { $aes.Dispose() }
                } catch { return $null }
            }

            $base = Http-Base $RelayUrl
            $isNtfy = Is-Ntfy $RelayUrl
            $endAt = (Get-Date).AddSeconds($TimeoutSec)
            while ((-not $CancelToken.IsCancellationRequested) -and ((Get-Date) -lt $endAt)) {
                $rem = [int][Math]::Ceiling(($endAt - (Get-Date)).TotalSeconds)
                if ($rem -le 0) { break }
                $step = [Math]::Min(55, $rem)
                $t0 = Get-Date
                $stepEnd = $t0.AddSeconds($step)
                $txt = $null
                $stepCts = New-Object System.Threading.CancellationTokenSource([TimeSpan]::FromSeconds($step))
                $linkedCts = [System.Threading.CancellationTokenSource]::CreateLinkedTokenSource($stepCts.Token, $CancelToken)
                $ct = $linkedCts.Token
                $client = New-Object System.Net.Http.HttpClient
                $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
                $resp = $null
                $stream = $null
                $reader = $null
                try {
                    if ($isNtfy) {
                        $resp = $client.GetAsync("${base}/${Channel}/json?since=all", [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $ct).GetAwaiter().GetResult()
                        if ($resp.IsSuccessStatusCode) {
                            $stream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                            $reader = New-Object System.IO.StreamReader($stream, $utf8)
                            $lineTask = $reader.ReadLineAsync()
                            while (-not $ct.IsCancellationRequested) {
                                $remMs = [int](($stepEnd - (Get-Date)).TotalMilliseconds)
                                if ($remMs -le 0) { break }
                                $waitMs = [Math]::Min(150, $remMs)
                                if ($lineTask.Wait($waitMs, $ct)) {
                                    $ln = $lineTask.Result
                                    if ($null -eq $ln) { break }
                                    if ($ln -cmatch '"event"\s*:\s*"message"') {
                                        $obj = $ln | ConvertFrom-Json
                                        if ($obj.PSObject.Properties.Match("attachment").Count -gt 0 -and $null -ne $obj.attachment -and $obj.attachment.PSObject.Properties.Match("url").Count -gt 0 -and $obj.attachment.url) {
                                            $u = [string]$obj.attachment.url
                                            if ($u.StartsWith("${base}/")) {
                                                $dl = New-Object System.Net.Http.HttpClient
                                                $dl.Timeout = [TimeSpan]::FromSeconds([Math]::Max(5, $step))
                                                try {
                                                    $dr = $dl.GetAsync($u, $ct).GetAwaiter().GetResult()
                                                    if ($dr.IsSuccessStatusCode) {
                                                        $dt = $dr.Content.ReadAsStringAsync()
                                                        $dt.Wait($ct)
                                                        $txt = $dt.Result
                                                    }
                                                } finally { $dl.Dispose() }
                                            }
                                        } elseif ($obj.PSObject.Properties.Match("message").Count -gt 0) {
                                            $txt = [string]$obj.message
                                        }
                                        break
                                    }
                                    $lineTask = $reader.ReadLineAsync()
                                }
                            }
                        }
                    } else {
                        $resp = $client.GetAsync("${base}/${Channel}", $ct).GetAwaiter().GetResult()
                        if ($resp.IsSuccessStatusCode) {
                            $bt = $resp.Content.ReadAsStringAsync()
                            $bt.Wait($ct)
                            $txt = $bt.Result
                        }
                    }
                } catch {
                    $txt = $null
                } finally {
                    try { $client.CancelPendingRequests() } catch {}
                    if ($null -ne $resp) { try { $resp.Dispose() } catch {} }
                    if ($null -ne $stream) { try { $stream.Dispose() } catch {} }
                    if ($null -ne $reader) { try { $reader.Dispose() } catch {} }
                    try { $client.Dispose() } catch {}
                    $linkedCts.Dispose()
                    $stepCts.Dispose()
                }

                if (-not [string]::IsNullOrEmpty($txt)) {
                    $pt = Open-Hello $txt $EncKeyBytes $MacKeyAscii
                    if ($null -ne $pt) {
                        return @{ Relay = $RelayUrl; Plaintext = $pt }
                    }
                }
                if ((-not $CancelToken.IsCancellationRequested) -and (((Get-Date) - $t0).TotalSeconds -lt 2)) {
                    $null = $CancelToken.WaitHandle.WaitOne(2000)
                }
            }
            return $null
        }

        $cts = New-Object System.Threading.CancellationTokenSource
        $ps1 = [powershell]::Create()
        $ps2 = [powershell]::Create()
        $null = $ps1.AddScript($workerBlock).AddArgument($script:Ai0Relay).AddArgument($helloCh).AddArgument($budget).AddArgument($script:EncKeyBytes).AddArgument($script:MacKeyAscii).AddArgument($cts.Token)
        $null = $ps2.AddScript($workerBlock).AddArgument($script:Ai0Fallback).AddArgument($helloCh).AddArgument($budget).AddArgument($script:EncKeyBytes).AddArgument($script:MacKeyAscii).AddArgument($cts.Token)
        $ar1 = $ps1.BeginInvoke()
        $ar2 = $ps2.BeginInvoke()

        $winner = $null
        $done1 = $false
        $done2 = $false
        try {
            while ((Get-Date) -lt $deadline) {
                if ((-not $done1) -and $ar1.IsCompleted) {
                    $done1 = $true
                    try {
                        $res = $ps1.EndInvoke($ar1)
                        if ($res -and $res.Count -gt 0 -and $null -ne $res[0]) { $winner = $res[0]; break }
                    } catch {}
                }
                if ((-not $done2) -and $ar2.IsCompleted) {
                    $done2 = $true
                    try {
                        $res = $ps2.EndInvoke($ar2)
                        if ($res -and $res.Count -gt 0 -and $null -ne $res[0]) { $winner = $res[0]; break }
                    } catch {}
                }
                if ($done1 -and $done2) { break }
                Start-Sleep -Milliseconds 100
            }
        } finally {
            $cts.Cancel()
            try { if (-not $done1) { $null = $ps1.BeginStop($null, $null) } } catch {}
            try { if (-not $done2) { $null = $ps2.BeginStop($null, $null) } } catch {}
            $unwindEnd = (Get-Date).AddSeconds(2)
            while (((-not $ar1.IsCompleted) -or (-not $ar2.IsCompleted)) -and ((Get-Date) -lt $unwindEnd)) {
                Start-Sleep -Milliseconds 30
            }
            try { $ps1.Dispose() } catch {}
            try { $ps2.Dispose() } catch {}
            $cts.Dispose()
        }

        if ($null -ne $winner) {
            if ($winner.Relay -ne $script:Ai0Relay) {
                $script:Ai0Relay = $winner.Relay
                $script:Ai0Fallback = ""
                Save-State $stateFile
                [Console]::Error.WriteLine("[ai0-agent] notice: target connected via fallback relay $($script:Ai0Relay)")
            }
            [Console]::Out.Write("CONNECTED=1`n")
            [Console]::Out.Write($winner.Plaintext)
            [Console]::Out.Flush()
            return
        }
        [Console]::Error.WriteLine("[ai0-agent] error: timed out waiting for target PC handshake")
        exit 1
    }

    while ($true) {
        $rem = [int][Math]::Ceiling(($deadline - (Get-Date)).TotalSeconds)
        if ($rem -le 0) {
            [Console]::Error.WriteLine("[ai0-agent] error: timed out waiting for target PC handshake")
            exit 1
        }
        $step = [Math]::Min(55, $rem)
        $env = Receive-Relay $helloCh $step
        if ($null -ne $env) {
            $pt = Unprotect-Ai0Message "hello" 0 $env
            if ($null -ne $pt) {
                [Console]::Out.Write("CONNECTED=1`n")
                [Console]::Out.Write($pt)
                [Console]::Out.Flush()
                return
            } else {
                [Console]::Error.WriteLine("[ai0-agent] warning: ignored invalid handshake packet")
            }
        }
    }
}

function Invoke-Exec([string[]]$CmdArgs) {
    if ($CmdArgs.Length -lt 2) {
        [Console]::Error.WriteLine("usage: ai0-agent.ps1 exec <state_file> <command> [timeout_sec]")
        exit 2
    }
    $stateFile = $CmdArgs[0]
    $command = $CmdArgs[1]
    $cmdTimeout = if ($CmdArgs.Length -ge 3) { [int]$CmdArgs[2] } else { 60 }
    Load-State $stateFile

    $cmdPt = "ACTION=EXEC`nTIMEOUT=${cmdTimeout}`n---`n${command}"
    $seq = Deliver-CmdAndAdvance $stateFile $cmdPt

    $cidx = 0
    $deadline = (Get-Date).AddSeconds($cmdTimeout + 120)
    $done = $false
    $exitCode = "1"
    $timedOut = "0"
    $cwd = ""
    $anyBytes = $false
    $endsNl = $true

    while (-not $done) {
        $frame = Receive-OutFrame $seq $cidx $deadline
        if ($null -eq $frame) {
            [Console]::Error.WriteLine("[ai0-agent] error: timed out waiting for output frame #${cidx} of seq #${seq}")
            exit 1
        }
        $hdr = $frame.Headers
        $body = $frame.Body
        if ($body.Length -gt 0) {
            $txt = $Utf8NoBom.GetString($body)
            [Console]::Out.Write($txt)
            [Console]::Out.Flush()
            $anyBytes = $true
            $endsNl = ($body[$body.Length - 1] -eq 10)
        }
        $ftype = if ($hdr.ContainsKey("TYPE")) { $hdr["TYPE"] } else { "" }
        if ($ftype -eq "END") {
            if ($hdr.ContainsKey("EXIT")) { $exitCode = $hdr["EXIT"] }
            if ($hdr.ContainsKey("TIMED_OUT")) { $timedOut = $hdr["TIMED_OUT"] }
            if ($hdr.ContainsKey("CWD")) { $cwd = $hdr["CWD"] }
            $done = $true
        } elseif ($ftype -eq "CHUNK") {
            $cidx++
            $deadline = (Get-Date).AddSeconds($cmdTimeout + 60)
        } else {
            [Console]::Error.WriteLine("[ai0-agent] warning: unknown frame TYPE='${ftype}'")
            $cidx++
        }
    }

    if ($anyBytes -and (-not $endsNl)) {
        [Console]::Out.Write("`n")
    }
    [Console]::Out.Write("---`nEXIT=${exitCode}`nTIMED_OUT=${timedOut}`nCWD=${cwd}`nCHUNKS=$($cidx + 1)`n")
    [Console]::Out.Flush()
}

function Resolve-LocalPath([string]$PathArg) {
    $homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
    if ($PathArg -eq "~") { return $homeDir }
    if ($PathArg.StartsWith("~/") -or $PathArg.StartsWith("~\")) {
        return [System.IO.Path]::GetFullPath((Join-Path $homeDir $PathArg.Substring(2)))
    }
    return [System.IO.Path]::GetFullPath($PathArg)
}

function Invoke-Push([string[]]$CmdArgs) {
    if ($CmdArgs.Length -lt 3) {
        [Console]::Error.WriteLine("usage: ai0-agent.ps1 push <state_file> <local_file> <remote_path> [timeout_sec]")
        exit 2
    }
    $stateFile = $CmdArgs[0]
    $localFile = Resolve-LocalPath $CmdArgs[1]
    $remotePath = $CmdArgs[2]
    $timeout = if ($CmdArgs.Length -ge 4) { [int]$CmdArgs[3] } else { 120 }
    if (-not (Test-Path -LiteralPath $localFile -PathType Leaf)) {
        [Console]::Error.WriteLine("[ai0-agent] error: local file not readable: $localFile")
        exit 1
    }
    Load-State $stateFile

    $rawBytes = [System.IO.File]::ReadAllBytes($localFile)
    $sha = Get-Sha256HexBytes $rawBytes
    $cmdPt = "ACTION=PUSH`nPATH=${remotePath}`nBYTES=$($rawBytes.Length)`nSHA256=${sha}`nTIMEOUT=${timeout}`n---`n"
    $seq = Deliver-CmdAndAdvance $stateFile $cmdPt

    $frame = Receive-OutFrame $seq 0 ((Get-Date).AddSeconds($timeout + 120))
    if ($null -eq $frame) {
        [Console]::Error.WriteLine("[ai0-agent] error: timed out waiting for READY on push #${seq}")
        exit 1
    }
    $ftype = if ($frame.Headers.ContainsKey("TYPE")) { $frame.Headers["TYPE"] } else { "" }
    if ($ftype -eq "END") {
        $rc = if ($frame.Headers.ContainsKey("EXIT")) { $frame.Headers["EXIT"] } else { "1" }
        $cwd = if ($frame.Headers.ContainsKey("CWD")) { $frame.Headers["CWD"] } else { "" }
        if ($frame.Body.Length -gt 0) {
            [Console]::Out.Write($Utf8NoBom.GetString($frame.Body))
            if ($frame.Body[$frame.Body.Length - 1] -ne 10) { [Console]::Out.Write("`n") }
        }
        [Console]::Out.Write("---`nEXIT=${rc}`nCWD=${cwd}`n")
        [Console]::Out.Flush()
        return
    }
    if ($ftype -ne "READY") {
        [Console]::Error.WriteLine("[ai0-agent] error: unexpected frame TYPE='${ftype}' during push")
        exit 1
    }

    $fdir = "file-push-${seq}"
    $fch = Get-ChannelId $fdir 0
    $fenv = Protect-Ai0Bytes $fdir 0 $rawBytes
    $sent = $false
    for ($st = 1; $st -le 6; $st++) {
        if (Send-Relay $fch $fenv $timeout) { $sent = $true; break }
    }
    if (-not $sent) {
        [Console]::Error.WriteLine("[ai0-agent] error: failed to upload encrypted file for seq #${seq}")
        exit 1
    }

    $conf = Receive-OutFrame $seq 1 ((Get-Date).AddSeconds(60))
    if ($null -eq $conf) {
        [Console]::Error.WriteLine("[ai0-agent] error: timed out waiting for push confirmation on seq #${seq}")
        exit 1
    }
    $rc = if ($conf.Headers.ContainsKey("EXIT")) { $conf.Headers["EXIT"] } else { "1" }
    $cwd = if ($conf.Headers.ContainsKey("CWD")) { $conf.Headers["CWD"] } else { "" }
    if ($conf.Body.Length -gt 0) {
        [Console]::Out.Write($Utf8NoBom.GetString($conf.Body))
        if ($conf.Body[$conf.Body.Length - 1] -ne 10) { [Console]::Out.Write("`n") }
    }
    [Console]::Out.Write("---`nEXIT=${rc}`nCWD=${cwd}`n")
    [Console]::Out.Flush()
}

function Invoke-Pull([string[]]$CmdArgs) {
    if ($CmdArgs.Length -lt 3) {
        [Console]::Error.WriteLine("usage: ai0-agent.ps1 pull <state_file> <remote_path> <local_file> [timeout_sec]")
        exit 2
    }
    $stateFile = $CmdArgs[0]
    $remotePath = $CmdArgs[1]
    $localFile = $CmdArgs[2]
    $timeout = if ($CmdArgs.Length -ge 4) { [int]$CmdArgs[3] } else { 120 }
    Load-State $stateFile

    $cmdPt = "ACTION=PULL`nPATH=${remotePath}`nTIMEOUT=${timeout}`n---`n"
    $seq = Deliver-CmdAndAdvance $stateFile $cmdPt

    $frame = Receive-OutFrame $seq 0 ((Get-Date).AddSeconds($timeout + 120))
    if ($null -eq $frame) {
        [Console]::Error.WriteLine("[ai0-agent] error: timed out waiting for pull response on seq #${seq}")
        exit 1
    }
    $ftype = if ($frame.Headers.ContainsKey("TYPE")) { $frame.Headers["TYPE"] } else { "" }
    if ($ftype -eq "END") {
        $rc = if ($frame.Headers.ContainsKey("EXIT")) { $frame.Headers["EXIT"] } else { "1" }
        $cwd = if ($frame.Headers.ContainsKey("CWD")) { $frame.Headers["CWD"] } else { "" }
        if ($frame.Body.Length -gt 0) {
            [Console]::Out.Write($Utf8NoBom.GetString($frame.Body))
            if ($frame.Body[$frame.Body.Length - 1] -ne 10) { [Console]::Out.Write("`n") }
        }
        [Console]::Out.Write("---`nEXIT=${rc}`nCWD=${cwd}`n")
        [Console]::Out.Flush()
        return
    }
    if ($ftype -ne "FILE") {
        [Console]::Error.WriteLine("[ai0-agent] error: unexpected frame TYPE='${ftype}' during pull")
        exit 1
    }

    $expSha = if ($frame.Headers.ContainsKey("SHA256")) { $frame.Headers["SHA256"] } else { "" }
    $cwd = if ($frame.Headers.ContainsKey("CWD")) { $frame.Headers["CWD"] } else { "" }

    $fdir = "file-pull-${seq}"
    $fch = Get-ChannelId $fdir 0
    $fbytes = $null
    for ($pt = 1; $pt -le 4; $pt++) {
        $fenv = Receive-Relay $fch $timeout
        if ($null -ne $fenv) {
            $fbytes = Unprotect-Ai0Bytes $fdir 0 $fenv
            if ($null -ne $fbytes) { break }
        }
    }
    if ($null -eq $fbytes) {
        [Console]::Error.WriteLine("[ai0-agent] error: failed to receive or decrypt pulled file on seq #${seq}")
        exit 1
    }

    $gotSha = Get-Sha256HexBytes $fbytes
    if ((-not [string]::IsNullOrEmpty($expSha)) -and ($gotSha -cne $expSha)) {
        [Console]::Error.WriteLine("[ai0-agent] error: sha256 mismatch: expected=${expSha} got=${gotSha}")
        exit 1
    }

    $fullLocal = Resolve-LocalPath $localFile
    $parent = Split-Path -Parent $fullLocal
    if ($parent -and (-not (Test-Path -LiteralPath $parent))) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [System.IO.File]::WriteAllBytes($fullLocal, $fbytes)
    [Console]::Out.Write("PULLED=${localFile}`nBYTES=$($fbytes.Length)`nSHA256=${gotSha}`n---`nEXIT=0`nCWD=${cwd}`n")
    [Console]::Out.Flush()
}

function Invoke-Close([string[]]$CmdArgs) {
    if ($CmdArgs.Length -lt 1) {
        [Console]::Error.WriteLine("usage: ai0-agent.ps1 close <state_file>")
        exit 2
    }
    $stateFile = $CmdArgs[0]
    Load-State $stateFile

    $cmdPt = "ACTION=EXEC`nTIMEOUT=5`n---`n__AI0_CLOSE__"
    $cmdEnv = Protect-Ai0Message "cmd" $script:Ai0Seq $cmdPt
    $ch = Get-ChannelId "cmd" $script:Ai0Seq

    $closed = $false
    $deadline = (Get-Date).AddSeconds(35)
    while ((Get-Date) -lt $deadline) {
        $rem = [int][Math]::Ceiling(($deadline - (Get-Date)).TotalSeconds)
        if ($rem -le 0) { break }
        $step = [Math]::Min(15, $rem)
        if (Send-Relay $ch $cmdEnv $step) { $closed = $true; break }
    }
    Remove-Item -Force -LiteralPath $stateFile -ErrorAction SilentlyContinue
    if ($closed) {
        [Console]::Out.Write("CLOSED=1`n")
    } else {
        [Console]::Error.WriteLine("[ai0-agent] warning: target did not acknowledge close within 35s (already exited or offline)")
        [Console]::Out.Write("CLOSED=0`n")
    }
    [Console]::Out.Flush()
}

switch -CaseSensitive ($Subcommand.ToLowerInvariant()) {
    "init"  { Invoke-Init $Rest }
    "wait"  { Invoke-Wait $Rest }
    "exec"  { Invoke-Exec $Rest }
    "push"  { Invoke-Push $Rest }
    "pull"  { Invoke-Pull $Rest }
    "close" { Invoke-Close $Rest }
    default {
        [Console]::Error.WriteLine("Usage: ai0-agent.ps1 <init|wait|exec|push|pull|close> ...")
        exit 2
    }
}
