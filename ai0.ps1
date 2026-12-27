# ai0.ps1 - Zero-binary, end-to-end encrypted streaming Windows PowerShell runner for ai0.
# Wire-compatible byte-for-byte with ai0.sh and skills/ai0/scripts/ai0-agent.sh.
# Supports detached background mode (default), live chunked output streaming, per-command
# timeout with full process-tree kill, binary-safe E2EE push/pull, persistent CWD, and approval mode.
#
# Usage:
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1))) [-Fg] [-Prompt] [-Relay URL]
#   irm https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1 | iex
#   (Prompts for <SID>:<KEY> with masked input so secrets never land in PowerShell history or process args.)
#   Non-interactive: .\ai0.ps1 <SID>:<KEY> [-Fg] [-Prompt] [-Relay URL]

param(
    [Parameter(Position = 0)] [string]$Sid = $env:AI0_SID,
    [Parameter(Position = 1)] [string]$Key = $env:AI0_KEY,
    [switch]$Fg,
    [switch]$KeepOpen,
    [switch]$Auto,
    [switch]$Prompt,
    [switch]$NoFallback,
    [switch]$BgChild,
    [string]$Relay = $(if ($env:AI0_RELAY) { $env:AI0_RELAY } else { "https://ppng.io" }),
    [string]$Fallback = $(if ($null -ne $env:AI0_FALLBACK) { $env:AI0_FALLBACK } else { "__DEFAULT__" }),
    [string]$LogFile = "",
    [string]$PidFile = "",
    [string]$SelfScript = "",
    [int]$PollTimeoutSec = 55,
    [int]$MaxIdleSec = 1800,
    [int]$DefaultCmdTimeoutSec = 60,
    [int]$FlushBytes = 32768
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$Utf8WithBom = New-Object System.Text.UTF8Encoding($true)

# Background mode and auto-approve are enabled by default.
# Pass -Prompt (or AI0_AUTO=0 with -Fg) for interactive [y/N/a/q] approval.
$AutoApprove = $true
if ($env:AI0_AUTO -eq "0") { $AutoApprove = $false }
if ($Prompt) { $AutoApprove = $false; $Fg = $true }
if ($Auto -or ($env:AI0_AUTO -eq "1")) { $AutoApprove = $true }
if ($env:AI0_BG -eq "0") { $Fg = $true }
if ($env:AI0_KEEP_OPEN -eq "1") { $KeepOpen = $true }
$Relay = $Relay.TrimEnd('/')
if ($NoFallback) { $Fallback = "" }
if ($Fallback -eq "__DEFAULT__") {
    if ((-not $PSBoundParameters.ContainsKey("Relay")) -and ($Relay -eq "https://ppng.io")) {
        $Fallback = "https://ntfy.sh"
    } else {
        $Fallback = ""
    }
}
if ($Fallback.ToLowerInvariant() -eq "none") { $Fallback = "" }
$Fallback = $Fallback.TrimEnd('/')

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

function Test-Ai0Creds([string]$S, [string]$K) {
    if ([string]::IsNullOrWhiteSpace($S) -or [string]::IsNullOrWhiteSpace($K)) { return $false }
    return ($S -cmatch '^[0-9a-fA-F]{16,64}$') -and ($K -cmatch '^[0-9a-fA-F]{32,128}$')
}

$suppliedCreds = (-not [string]::IsNullOrWhiteSpace($Sid)) -or (-not [string]::IsNullOrWhiteSpace($Key))
if ((-not [string]::IsNullOrWhiteSpace($Sid)) -and $Sid.Contains(":") -and [string]::IsNullOrWhiteSpace($Key)) {
    $colonIdx = $Sid.IndexOf(":")
    $Key = $Sid.Substring($colonIdx + 1).Trim()
    $Sid = $Sid.Substring(0, $colonIdx).Trim()
}

if (-not $suppliedCreds) {
    $maxAttempts = if ([Console]::IsInputRedirected) { 1 } else { 3 }
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $tok = ""
        if (-not [Console]::IsInputRedirected) {
            try {
                $sec = Read-Host -AsSecureString "[ai0] Paste session token (hidden)"
                if ($null -ne $sec) {
                    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
                    try {
                        $tok = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                    } finally {
                        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                        $sec.Dispose()
                    }
                }
            } catch {
                $tok = ""
            }
        } else {
            $tok = [Console]::In.ReadLine()
        }
        $tok = if ($null -ne $tok) { $tok.Trim().Trim("'", '"') } else { "" }
        $Sid = ""
        $Key = ""
        if ($tok.Contains(":")) {
            $colonIdx = $tok.IndexOf(":")
            $Sid = $tok.Substring(0, $colonIdx).Trim()
            $Key = $tok.Substring($colonIdx + 1).Trim()
        } elseif ($tok -match '^\S+\s+\S+$') {
            $tokParts = $tok -split '\s+', 2
            $Sid = $tokParts[0].Trim()
            $Key = $tokParts[1].Trim()
        }
        $tok = $null
        if (Test-Ai0Creds $Sid $Key) { break }
        if ($attempt -lt $maxAttempts) {
            Write-Host "[ai0] Invalid token (expected <hex-sid>:<hex-key>); try again."
        }
    }
}

if (-not (Test-Ai0Creds $Sid $Key)) {
    [Console]::Error.WriteLine("[ai0] error: invalid or missing session token (expected <hex-sid>:<hex-key>)")
    return
}

if (-not (Test-RelayUrl $Relay)) {
    [Console]::Error.WriteLine("[ai0] error: relay must use https:// or ntfy:// (got $Relay)")
    return
}
if (-not [string]::IsNullOrEmpty($Fallback) -and -not (Test-RelayUrl $Fallback)) {
    [Console]::Error.WriteLine("[ai0] error: fallback relay must use https:// or ntfy:// (got $Fallback)")
    return
}

# --- Default background mode: truly detached hidden process (escapes terminal/SSH Job Objects) ---
if ((-not $Fg) -and (-not $BgChild)) {
    $short = if ($Sid.Length -ge 8) { $Sid.Substring(0, 8) } else { $Sid }
    $tmpDir = [System.IO.Path]::GetTempPath()
    $bgScript = Join-Path $tmpDir "ai0-${short}.ps1"
    $bgLog = Join-Path $tmpDir "ai0-${short}.log"
    $bgPidFile = Join-Path $tmpDir "ai0-${short}.pid"

    $srcText = $null
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        $srcText = [System.IO.File]::ReadAllText($PSCommandPath, $Utf8NoBom)
    } elseif ($MyInvocation.MyCommand -and ($MyInvocation.MyCommand.PSObject.Properties.Match("ScriptBlock").Count -gt 0) -and $MyInvocation.MyCommand.ScriptBlock) {
        $srcText = $MyInvocation.MyCommand.ScriptBlock.ToString()
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $srcText = (Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1").Content
    }
    [System.IO.File]::WriteAllText($bgScript, $srcText, $Utf8WithBom)

    $psExe = (Get-Process -Id $PID).Path
    $cwdPath = (Get-Location).Path
    $argParts = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "`"$bgScript`"",
        "-BgChild",
        "-Auto",
        "-Relay", "`"$Relay`""
    )
    if ([string]::IsNullOrEmpty($Fallback)) {
        $argParts += "-NoFallback"
    } else {
        $argParts += @("-Fallback", "`"$Fallback`"")
    }
    $argParts += @(
        "-LogFile", "`"$bgLog`"",
        "-PidFile", "`"$bgPidFile`"",
        "-SelfScript", "`"$bgScript`"",
        "-PollTimeoutSec", "$PollTimeoutSec",
        "-MaxIdleSec", "$MaxIdleSec",
        "-DefaultCmdTimeoutSec", "$DefaultCmdTimeoutSec"
    )
    $argStr = $argParts -join " "

    $bgPid = 0
    $cimDetached = $false
    # Prefer CIM Win32_Process.Create so the background worker lives outside the caller's
    # terminal/ConPTY/SSH Windows Job Object and survives terminal close without persisting across reboot.
    try {
        $oldProgress = $ProgressPreference
        $ProgressPreference = "SilentlyContinue"
        try {
            $envList = New-Object 'System.Collections.Generic.List[string]'
            foreach ($entry in [System.Environment]::GetEnvironmentVariables().GetEnumerator()) {
                if ($entry.Key -notin @("AI0_SID", "AI0_KEY", "AI0_RELAY", "AI0_FALLBACK", "AI0_AUTO")) {
                    $envList.Add("$($entry.Key)=$($entry.Value)")
                }
            }
            $envList.Add("AI0_SID=$Sid")
            $envList.Add("AI0_KEY=$Key")
            $envList.Add("AI0_RELAY=$Relay")
            if (-not [string]::IsNullOrEmpty($Fallback)) {
                $envList.Add("AI0_FALLBACK=$Fallback")
            }
            $envList.Add("AI0_AUTO=1")

            $startup = New-CimInstance -ClassName Win32_ProcessStartup -Property @{
                ShowWindow = [uint16]0
                EnvironmentVariables = [string[]]$envList.ToArray()
            } -ClientOnly
            $cimRes = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
                CommandLine = "`"$psExe`" $argStr"
                CurrentDirectory = $cwdPath
                ProcessStartupInformation = $startup
            }
            if ($cimRes.ReturnValue -eq 0 -and $cimRes.ProcessId -gt 0) {
                $bgPid = [int]$cimRes.ProcessId
                $cimDetached = $true
            }
        } finally {
            $ProgressPreference = $oldProgress
        }
    } catch {}

    if ($bgPid -le 0) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $psExe
        $psi.Arguments = $argStr
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.WorkingDirectory = $cwdPath
        $psi.EnvironmentVariables["AI0_SID"] = $Sid
        $psi.EnvironmentVariables["AI0_KEY"] = $Key
        $psi.EnvironmentVariables["AI0_RELAY"] = $Relay
        if (-not [string]::IsNullOrEmpty($Fallback)) {
            $psi.EnvironmentVariables["AI0_FALLBACK"] = $Fallback
        }
        $psi.EnvironmentVariables["AI0_AUTO"] = "1"
        $p = [System.Diagnostics.Process]::Start($psi)
        $bgPid = [int]$p.Id
    }

    if ((Get-Process -Id $bgPid -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath $bgPidFile)) {
        [System.IO.File]::WriteAllText($bgPidFile, "${bgPid}`n", $Utf8NoBom)
    }

    if ($KeepOpen) {
        Write-Host "[ai0] Running in background (PID=${bgPid}) - safe to close this terminal."
        Write-Host "[ai0] Ephemeral session: stops on agent close, idle (${MaxIdleSec}s), reboot, or: Stop-Process -Id ${bgPid}"
        Write-Host "[ai0] Live log: Get-Content -Wait `"$bgLog`""
        return
    }
    if (-not $cimDetached) {
        Write-Host "[ai0] Running in background (PID=${bgPid}) - WMI/CIM unavailable, keeping terminal open so worker stays alive."
        Write-Host "[ai0] Ephemeral session: stops on agent close, idle (${MaxIdleSec}s), reboot, or: Stop-Process -Id ${bgPid}"
        Write-Host "[ai0] Live log: Get-Content -Wait `"$bgLog`""
        return
    }

    Write-Host "[ai0] Running in background (PID=${bgPid}) - closing terminal."
    Write-Host "[ai0] Ephemeral session: stops on agent close, idle (${MaxIdleSec}s), reboot, or: Stop-Process -Id ${bgPid}"
    Write-Host "[ai0] Live log: Get-Content -Wait `"$bgLog`""
    [Console]::Out.Flush()
    [Environment]::Exit(0)
}

if ($BgChild) {
    $AutoApprove = $true
    if ($PidFile) {
        try { [System.IO.File]::WriteAllText($PidFile, "${PID}`n", $Utf8NoBom) } catch {}
    }
    if ($LogFile) {
        try { Start-Transcript -Path $LogFile -Force | Out-Null } catch {}
    }
}

# Mutable shared state table so functions work identically under both -File and
# in-memory `& ([scriptblock]::Create((irm ...)))` (-Fg / -Prompt) without $script: scope issues.
$Ai0State = @{
    Relay = $Relay
    AutoApprove = $AutoApprove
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

function Get-Sha256HexBytes([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return Convert-BytesToHex ($sha.ComputeHash($Bytes))
    } finally {
        $sha.Dispose()
    }
}

function Get-Sha256Hex([string]$Text) {
    return Get-Sha256HexBytes ($Utf8NoBom.GetBytes($Text))
}

function Get-HmacSha256Hex([string]$MacKeyAscii, [string]$Message) {
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (,$Utf8NoBom.GetBytes($MacKeyAscii))
    try {
        $bytes = $Utf8NoBom.GetBytes($Message)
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

# Immediately scrub all AI0_* env vars from process env so child commands never inherit them
Remove-Item Env:AI0_SID, Env:AI0_KEY, Env:AI0_RELAY, Env:AI0_FALLBACK, Env:AI0_AUTO, Env:AI0_BG, Env:AI0_KEEP_OPEN -ErrorAction SilentlyContinue

function Protect-Ai0Bytes([string]$Direction, [int]$Seq, [byte[]]$PlainBytes) {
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
            $ctBytes = $enc.TransformFinalBlock($PlainBytes, 0, $PlainBytes.Length)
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

function Send-Relay([string]$Channel, [string]$Body, [int]$TimeoutSec = 45) {
    $t0 = Get-Date
    $base = Get-RelayHttpBase $Ai0State["Relay"]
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

function Receive-NtfyRelay([string]$Channel, [int]$TimeoutSec = 55) {
    $t0 = Get-Date
    $deadline = $t0.AddSeconds($TimeoutSec)
    $base = Get-RelayHttpBase $Ai0State["Relay"]
    $cts = New-Object System.Threading.CancellationTokenSource([TimeSpan]::FromSeconds($TimeoutSec))
    $ct = $cts.Token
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
                $waitMs = [Math]::Min(250, $remMs)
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
        $cts.Dispose()
    }
    if ([string]::IsNullOrEmpty($txt)) {
        $txt = $null
        if (((Get-Date) - $t0).TotalSeconds -lt 2) {
            Start-Sleep -Seconds 2
        }
    }
    return $txt
}

function Receive-Relay([string]$Channel, [int]$TimeoutSec = 55) {
    if (Test-IsNtfyRelay $Ai0State["Relay"]) {
        return Receive-NtfyRelay $Channel $TimeoutSec
    }
    $t0 = Get-Date
    $base = Get-RelayHttpBase $Ai0State["Relay"]
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    $txt = $null
    try {
        $resp = $client.GetAsync("${base}/${Channel}").GetAwaiter().GetResult()
        if ($resp.IsSuccessStatusCode) {
            $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if (-not [string]::IsNullOrEmpty($body)) { $txt = $body }
        }
    } catch {
        $txt = $null
    } finally {
        $client.Dispose()
    }
    if ($null -eq $txt -and (((Get-Date) - $t0).TotalSeconds -lt 2)) {
        Start-Sleep -Seconds 2
    }
    return $txt
}

function Send-FrameBytes([int]$Seq, [int]$ChunkIdx, [byte[]]$PlainBytes, [int]$MaxTries = 6, [int]$TimeoutSec = 45) {
    $dir = "out-${Seq}"
    $env = Protect-Ai0Bytes $dir $ChunkIdx $PlainBytes
    $ch = Get-ChannelId $dir $ChunkIdx
    for ($t = 1; $t -le $MaxTries; $t++) {
        if (Send-Relay $ch $env $TimeoutSec) { return $true }
    }
    return $false
}

function Send-Frame([int]$Seq, [int]$ChunkIdx, [string]$Plaintext, [int]$MaxTries = 6, [int]$TimeoutSec = 45) {
    return Send-FrameBytes $Seq $ChunkIdx ($Utf8NoBom.GetBytes($Plaintext)) $MaxTries $TimeoutSec
}

function Get-FileLength([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return [long]0 }
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try { return [long]$fs.Length } finally { $fs.Dispose() }
    } catch {
        return [long]0
    }
}

function Read-FileSlice([string]$Path, [long]$Offset, [int]$MaxBytes = 0) {
    if (-not (Test-Path -LiteralPath $Path)) { return ,(New-Object byte[] 0) }
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $len = $fs.Length
        if ($len -le $Offset) { return ,(New-Object byte[] 0) }
        $toRead = [long]($len - $Offset)
        if ($MaxBytes -gt 0 -and $toRead -gt $MaxBytes) { $toRead = [long]$MaxBytes }
        $fs.Seek($Offset, [System.IO.SeekOrigin]::Begin) | Out-Null
        $buf = New-Object byte[] $toRead
        $total = 0
        while ($total -lt $toRead) {
            $n = $fs.Read($buf, $total, [int]($toRead - $total))
            if ($n -le 0) { break }
            $total += $n
        }
        if ($total -eq $toRead) { return ,$buf }
        $trimmed = New-Object byte[] $total
        [Array]::Copy($buf, 0, $trimmed, 0, $total)
        return ,$trimmed
    } finally {
        $fs.Dispose()
    }
}

function Combine-Bytes([byte[]]$A, [byte[]]$B) {
    if ($null -eq $A) { $A = New-Object byte[] 0 }
    if ($null -eq $B) { $B = New-Object byte[] 0 }
    $res = New-Object byte[] ($A.Length + $B.Length)
    [Array]::Copy($A, 0, $res, 0, $A.Length)
    [Array]::Copy($B, 0, $res, $A.Length, $B.Length)
    return ,$res
}

function Stop-ProcessTree([System.Diagnostics.Process]$Proc) {
    if ($null -eq $Proc) { return }
    try {
        & cmd.exe /c "taskkill /T /F /PID $($Proc.Id) >nul 2>&1" | Out-Null
    } catch {}
    try { if (-not $Proc.HasExited) { $Proc.Kill() } } catch {}
}

function Resolve-TargetPath([string]$Cwd, [string]$PathArg) {
    $homeDir = [System.Environment]::GetFolderPath("UserProfile")
    if ($PathArg -eq "~") { return $homeDir }
    if ($PathArg.StartsWith("~/") -or $PathArg.StartsWith("~\")) {
        return [System.IO.Path]::GetFullPath((Join-Path $homeDir $PathArg.Substring(2)))
    }
    if ([System.IO.Path]::IsPathRooted($PathArg)) { return $PathArg }
    return [System.IO.Path]::GetFullPath((Join-Path $Cwd $PathArg))
}

function Request-Approval() {
    if ($Ai0State["AutoApprove"]) { return "allow" }
    $ans = Read-Host "[ai0] Allow? [y]es / [N]o / [a]lways / [q]uit"
    $ansClean = if ($null -ne $ans) { $ans.Trim().ToLowerInvariant() } else { "" }
    switch -CaseSensitive ($ansClean) {
        { $_ -in @("y", "yes") }    { return "allow" }
        { $_ -in @("a", "always") } { $Ai0State["AutoApprove"] = $true; return "allow" }
        { $_ -in @("q", "quit") }   { return "quit" }
        default                     { return "deny" }
    }
}

$Ai0Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ai0-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $Ai0Tmp -Force | Out-Null

$Ai0Cwd = (Get-Location).Path
$Ai0Host = $env:COMPUTERNAME
$Ai0User = $env:USERNAME
$Ai0Arch = $env:PROCESSOR_ARCHITECTURE
$ModeLabel = if ($BgChild) { "BACKGROUND (detached, auto-approve; survives terminal close, not reboot)" } elseif ($AutoApprove) { "AUTO (foreground, auto-approve)" } else { "APPROVAL (prompt per command)" }

Write-Host "============================================================"
Write-Host " ai0 - E2EE streaming agent interface active (Windows PowerShell)"
Write-Host " Host  : ${Ai0User}@${Ai0Host} (Windows/${Ai0Arch})"
Write-Host " CWD   : ${Ai0Cwd}"
Write-Host " Relay : ${Relay}"
Write-Host " Mode  : ${ModeLabel}"
if ($BgChild) {
    Write-Host " PID   : ${PID}"
} else {
    Write-Host " Press Ctrl+C at any time to disconnect."
}
Write-Host "============================================================"

try {
    # Step 1: Hello handshake (seq 0) with automatic fallback
    $helloCh = Get-ChannelId "hello" 0
    function Build-HelloEnvelope() {
        $hp = @(
            "PROTO=stream-v1",
            "FEATURES=stream,timeout,push,pull,bg,ntfy",
            "RELAY=$($Ai0State['Relay'])",
            "OS=Windows",
            "ARCH=${Ai0Arch}",
            "HOST=${Ai0Host}",
            "USER=${Ai0User}",
            "CWD=${Ai0Cwd}",
            "SHELL=powershell",
            "MODE=$(if ($BgChild) { 'background' } elseif ($Ai0State['AutoApprove']) { 'auto' } else { 'approval' })"
        ) -join "`n"
        return Protect-Ai0Message "hello" 0 ($hp + "`n")
    }

    $connected = $false
    $hasFallback = (-not [string]::IsNullOrEmpty($Fallback)) -and ($Fallback -ne $Ai0State["Relay"])
    $primaryTries = if ($hasFallback) { 2 } else { 10 }
    $primaryTo = if ($hasFallback) { 15 } else { 45 }
    if ($hasFallback -and (-not (Test-IsNtfyRelay $Ai0State["Relay"]))) {
        $hcClient = New-Object System.Net.Http.HttpClient
        $hcClient.Timeout = [TimeSpan]::FromSeconds(4)
        $hcOk = $false
        try {
            $hcBase = Get-RelayHttpBase $Ai0State["Relay"]
            $hcResp = $hcClient.GetAsync("${hcBase}/version").GetAwaiter().GetResult()
            $hcOk = $hcResp.IsSuccessStatusCode
        } catch {
            $hcOk = $false
        } finally {
            $hcClient.Dispose()
        }
        if (-not $hcOk) { $primaryTries = 0 }
    }

    $helloEnv = Build-HelloEnvelope
    Write-Host "[ai0] Waiting for agent handshake..."
    for ($try = 1; $try -le $primaryTries; $try++) {
        if (Send-Relay $helloCh $helloEnv $primaryTo) { $connected = $true; break }
        Write-Host "[ai0] Handshake retry (${try}/${primaryTries})..."
    }
    if ((-not $connected) -and $hasFallback) {
        Write-Host "[ai0] Primary relay ($($Ai0State['Relay'])) unreachable; falling back to ${Fallback}..."
        $Ai0State["Relay"] = $Fallback
        $helloEnv = Build-HelloEnvelope
        for ($try = 1; $try -le 6; $try++) {
            if (Send-Relay $helloCh $helloEnv 30) { $connected = $true; break }
            Write-Host "[ai0] Fallback handshake retry (${try}/6)..."
        }
    }
    if (-not $connected) {
        Write-Error "[ai0] timed out waiting for agent handshake"
        exit 1
    }

    Write-Host "[ai0] Connected via $($Ai0State['Relay'])! Waiting for commands..."

    # Step 2: Command / Transfer loop
    $seq = 1
    $lastActivity = Get-Date

    while ($true) {
        if (((Get-Date) - $lastActivity).TotalSeconds -ge $MaxIdleSec) {
            Write-Host "[ai0] Idle timeout reached (${MaxIdleSec}s). Disconnecting."
            break
        }

        $chunkIdx = 0
        $cmdCh = Get-ChannelId "cmd" $seq
        $cmdEnv = Receive-Relay $cmdCh $PollTimeoutSec
        if ($null -eq $cmdEnv) { continue }

        $rawCmd = Unprotect-Ai0Message "cmd" $seq $cmdEnv
        if ($null -eq $rawCmd) {
            Write-Warning "[ai0] rejected tampered or invalid payload on seq #${seq}"
            continue
        }

        $lastActivity = Get-Date

        # Parse structured header before first '---' line
        $action = "EXEC"
        $cmdTimeout = $DefaultCmdTimeoutSec
        $xferPath = ""
        $xferBytes = ""
        $xferSha = ""
        $cmdText = $rawCmd

        $allLines = $rawCmd -split "`r?`n"
        $sepIdx = [Array]::IndexOf($allLines, '---')
        if ($sepIdx -gt 0) {
            $hdrMap = @{}
            for ($hi = 0; $hi -lt $sepIdx; $hi++) {
                $eq = $allLines[$hi].IndexOf('=')
                if ($eq -gt 0) {
                    $hdrMap[$allLines[$hi].Substring(0, $eq)] = $allLines[$hi].Substring($eq + 1)
                }
            }
            if ($hdrMap.ContainsKey("ACTION") -or $hdrMap.ContainsKey("TIMEOUT")) {
                if ($hdrMap.ContainsKey("ACTION")) { $action = $hdrMap["ACTION"] }
                if ($hdrMap.ContainsKey("TIMEOUT") -and $hdrMap["TIMEOUT"] -match '^\d+$') {
                    $parsedTo = [int]$hdrMap["TIMEOUT"]
                    if ($parsedTo -gt 0) { $cmdTimeout = $parsedTo }
                }
                if ($hdrMap.ContainsKey("PATH")) { $xferPath = $hdrMap["PATH"] }
                if ($hdrMap.ContainsKey("BYTES")) { $xferBytes = $hdrMap["BYTES"] }
                if ($hdrMap.ContainsKey("SHA256")) { $xferSha = $hdrMap["SHA256"] }
                if ($sepIdx + 1 -lt $allLines.Length) {
                    $cmdText = ($allLines[($sepIdx + 1)..($allLines.Length - 1)]) -join "`n"
                } else {
                    $cmdText = ""
                }
            }
        }

        # --- Handle PUSH (agent -> target binary file upload) ---
        if ($action -eq "PUSH") {
            $dest = Resolve-TargetPath $Ai0Cwd $xferPath
            Write-Host ""
            Write-Host "[ai0 #${seq}] PUSH -> ${dest} (${xferBytes} bytes, sha256=${xferSha})"
            $decision = Request-Approval
            if ($decision -eq "quit") {
                Send-Frame $seq 0 "TYPE=END`nEXIT=130`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`n[ai0] session terminated by user`n" 2 10 | Out-Null
                return
            } elseif ($decision -ne "allow") {
                Write-Host "[ai0] Upload rejected."
                Send-Frame $seq 0 "TYPE=END`nEXIT=126`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`n[ai0] upload rejected by target user`n" 6 45 | Out-Null
                $seq++; continue
            }

            if (-not (Send-Frame $seq 0 "TYPE=READY`n---`n" 4 30)) {
                $seq++; continue
            }
            $chunkIdx = 1

            $fdir = "file-push-${seq}"
            $fch = Get-ChannelId $fdir 0
            $fbytes = $null
            for ($pt = 1; $pt -le 4; $pt++) {
                $fenv = Receive-Relay $fch $cmdTimeout
                if ($null -ne $fenv) {
                    $fbytes = Unprotect-Ai0Bytes $fdir 0 $fenv
                    if ($null -ne $fbytes) { break }
                }
            }

            if ($null -eq $fbytes) {
                Send-Frame $seq $chunkIdx "TYPE=END`nEXIT=1`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`n[ai0] failed to receive or decrypt uploaded file`n" 6 45 | Out-Null
            } else {
                $gotSha = Get-Sha256HexBytes $fbytes
                if (-not [string]::IsNullOrEmpty($xferSha) -and ($gotSha -cne $xferSha)) {
                    Send-Frame $seq $chunkIdx "TYPE=END`nEXIT=1`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`n[ai0] sha256 mismatch: expected=${xferSha} got=${gotSha}`n" 6 45 | Out-Null
                } else {
                    try {
                        $parent = Split-Path -Parent $dest
                        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
                            New-Item -ItemType Directory -Path $parent -Force | Out-Null
                        }
                        [System.IO.File]::WriteAllBytes($dest, $fbytes)
                        Write-Host "[ai0] Saved ${dest} ($($fbytes.Length) bytes, sha256=${gotSha})"
                        Send-Frame $seq $chunkIdx "TYPE=END`nEXIT=0`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`nPUSHED=${dest}`nBYTES=$($fbytes.Length)`nSHA256=${gotSha}`n" 6 45 | Out-Null
                    } catch {
                        Send-Frame $seq $chunkIdx "TYPE=END`nEXIT=1`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`n[ai0] failed to write ${dest}: $_`n" 6 45 | Out-Null
                    }
                }
            }
            $seq++; continue
        }

        # --- Handle PULL (target -> agent binary file download) ---
        if ($action -eq "PULL") {
            $src = Resolve-TargetPath $Ai0Cwd $xferPath
            Write-Host ""
            Write-Host "[ai0 #${seq}] PULL <- ${src}"
            $decision = Request-Approval
            if ($decision -eq "quit") {
                Send-Frame $seq 0 "TYPE=END`nEXIT=130`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`n[ai0] session terminated by user`n" 2 10 | Out-Null
                return
            } elseif ($decision -ne "allow") {
                Write-Host "[ai0] Download rejected."
                Send-Frame $seq 0 "TYPE=END`nEXIT=126`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`n[ai0] download rejected by target user`n" 6 45 | Out-Null
                $seq++; continue
            }

            if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
                Send-Frame $seq 0 "TYPE=END`nEXIT=1`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`n[ai0] file not readable: ${src}`n" 6 45 | Out-Null
                $seq++; continue
            }

            $srcBytes = [System.IO.File]::ReadAllBytes($src)
            $srcSha = Get-Sha256HexBytes $srcBytes
            if (Send-Frame $seq 0 "TYPE=FILE`nBYTES=$($srcBytes.Length)`nSHA256=${srcSha}`nCWD=${Ai0Cwd}`n---`n" 4 30) {
                $fdir = "file-pull-${seq}"
                $fch = Get-ChannelId $fdir 0
                $fenv = Protect-Ai0Bytes $fdir 0 $srcBytes
                for ($st = 1; $st -le 6; $st++) {
                    if (Send-Relay $fch $fenv $cmdTimeout) {
                        Write-Host "[ai0] Sent ${src} ($($srcBytes.Length) bytes, sha256=${srcSha})"
                        break
                    }
                }
            }
            $seq++; continue
        }

        # --- Handle EXEC (file-backed streaming; avoids PS 5.1 Register-ObjectEvent drops) ---
        $cmdTrim = $cmdText.TrimEnd("`r", "`n")
        if ($cmdTrim -eq "__AI0_CLOSE__") {
            Write-Host "[ai0] Session closed cleanly by agent."
            break
        }

        Write-Host ""
        Write-Host "[ai0 #${seq}] (${Ai0Cwd}) (timeout=${cmdTimeout}s) PS> ${cmdTrim}"

        $decision = Request-Approval
        if ($decision -eq "quit") {
            Send-Frame $seq 0 "TYPE=END`nEXIT=130`nTIMED_OUT=0`nCWD=${Ai0Cwd}`n---`n[ai0] session terminated by user`n" 2 10 | Out-Null
            Write-Host "[ai0] Disconnected by user."
            return
        }
        $runIt = ($decision -eq "allow")

        $rc = 0
        $timedOut = 0
        $finalBytes = New-Object byte[] 0

        if ($runIt) {
            $scriptFile = Join-Path $Ai0Tmp "cmd_${seq}.ps1"
            $outFile = Join-Path $Ai0Tmp "out_${seq}.bin"
            $pwdFile = Join-Path $Ai0Tmp "cwd_${seq}.txt"
            $rcFile = Join-Path $Ai0Tmp "rc_${seq}.txt"
            Remove-Item -Force -ErrorAction SilentlyContinue $scriptFile, $outFile, $pwdFile, $rcFile
            [System.IO.File]::WriteAllBytes($outFile, (New-Object byte[] 0))

            $escapedCwd = $Ai0Cwd.Replace("'", "''")
            $escapedPwd = $pwdFile.Replace("'", "''")
            $escapedRc = $rcFile.Replace("'", "''")
            $wrapper = @"
Remove-Item Env:AI0_SID, Env:AI0_KEY, Env:AI0_RELAY, Env:AI0_FALLBACK, Env:AI0_AUTO -ErrorAction SilentlyContinue
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding(`$false) } catch {}
Set-Location -LiteralPath '$escapedCwd'
`$global:LASTEXITCODE = 0
try {
$cmdTrim
    `$__ok = `$?
    `$__rc = if (`$LASTEXITCODE -and `$LASTEXITCODE -ne 0) { [int]`$LASTEXITCODE } elseif (-not `$__ok) { 1 } else { 0 }
} catch {
    [Console]::Error.WriteLine((`$_ | Out-String).TrimEnd())
    `$__rc = 1
}
`$__utf8 = New-Object System.Text.UTF8Encoding(`$false)
[System.IO.File]::WriteAllText('$escapedPwd', (Get-Location).Path, `$__utf8)
[System.IO.File]::WriteAllText('$escapedRc', "`$__rc", `$__utf8)
exit `$__rc
"@
            [System.IO.File]::WriteAllText($scriptFile, $wrapper, $Utf8WithBom)

            $psExe = (Get-Process -Id $PID).Path
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = "cmd.exe"
            $psi.Arguments = "/c `"`"$psExe`" -NoProfile -ExecutionPolicy Bypass -File `"$scriptFile`" > `"$outFile`" 2>&1 < NUL`""
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true

            $proc = [System.Diagnostics.Process]::Start($psi)
            $cmdStart = Get-Date
            $lastFlush = $cmdStart
            [long]$sentBytes = 0

            while (-not $proc.HasExited) {
                Start-Sleep -Milliseconds 200
                if ($proc.HasExited) { break }
                $nowT = Get-Date
                $curLen = Get-FileLength $outFile
                $delta = $curLen - $sentBytes

                if ($delta -gt 0 -and ((($nowT - $lastFlush).TotalSeconds -ge 1) -or ($delta -ge $FlushBytes))) {
                    $chunkBytes = Read-FileSlice $outFile $sentBytes ([int][Math]::Min($delta, 262144))
                    if ($chunkBytes.Length -gt 0) {
                        $hdrBytes = $Utf8NoBom.GetBytes("TYPE=CHUNK`n---`n")
                        $frameBytes = Combine-Bytes $hdrBytes $chunkBytes
                        if (Send-FrameBytes $seq $chunkIdx $frameBytes 1 8) {
                            Write-Host ($Utf8NoBom.GetString($chunkBytes)) -NoNewline
                            $sentBytes += $chunkBytes.Length
                            $chunkIdx++
                            $lastFlush = Get-Date
                        }
                    }
                }

                if ((((Get-Date) - $cmdStart).TotalSeconds) -ge $cmdTimeout) {
                    $timedOut = 1
                    $rc = 124
                    Stop-ProcessTree $proc
                    break
                }
            }
            $proc.WaitForExit(3000) | Out-Null

            $finalBytes = Read-FileSlice $outFile $sentBytes 0
            if ($finalBytes.Length -gt 0) {
                Write-Host ($Utf8NoBom.GetString($finalBytes)) -NoNewline
            }

            if ($timedOut -eq 0) {
                if (Test-Path -LiteralPath $rcFile) {
                    $rcRaw = ([System.IO.File]::ReadAllText($rcFile, $Utf8NoBom)).Trim()
                    $parsedRc = 0
                    if ([int]::TryParse($rcRaw, [ref]$parsedRc)) {
                        $rc = $parsedRc
                    } else {
                        $rc = $proc.ExitCode
                    }
                } else {
                    $rc = $proc.ExitCode
                }
                if (Test-Path -LiteralPath $pwdFile) {
                    $nextCwd = ([System.IO.File]::ReadAllText($pwdFile, $Utf8NoBom)).Trim()
                    if (Test-Path -LiteralPath $nextCwd) { $Ai0Cwd = $nextCwd }
                }
            } else {
                Write-Host "[ai0] Command timed out after ${cmdTimeout}s."
                $note = $Utf8NoBom.GetBytes("`n[ai0] command timed out after ${cmdTimeout}s`n")
                $finalBytes = Combine-Bytes $finalBytes $note
            }
            $proc.Dispose()
        } else {
            Write-Host "[ai0] Command rejected."
            $finalBytes = $Utf8NoBom.GetBytes("[ai0] command rejected by target user`n")
            $rc = 126
        }

        $endHdr = $Utf8NoBom.GetBytes("TYPE=END`nEXIT=${rc}`nTIMED_OUT=${timedOut}`nCWD=${Ai0Cwd}`n---`n")
        $endPayload = Combine-Bytes $endHdr $finalBytes
        if (-not (Send-FrameBytes $seq $chunkIdx $endPayload 6 45)) {
            Write-Warning "[ai0] failed to deliver final result for seq #${seq}"
        }
        $seq++
    }
} finally {
    if ($BgChild -and $LogFile) {
        try { Stop-Transcript | Out-Null } catch {}
    }
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $Ai0Tmp
    if ($PidFile) { Remove-Item -Force -ErrorAction SilentlyContinue $PidFile }
    if ($SelfScript) { Remove-Item -Force -ErrorAction SilentlyContinue $SelfScript }
}
