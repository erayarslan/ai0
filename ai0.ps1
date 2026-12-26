# ai0.ps1 — Zero-binary, end-to-end encrypted streaming Windows PowerShell runner for ai0.
# Wire-compatible byte-for-byte with ai0.sh and skills/ai0/scripts/ai0-agent.sh.
# Supports live chunked output streaming, per-command timeout with full process-tree kill,
# binary-safe E2EE push/pull file transfer, persistent CWD, approval prompt, and Ctrl+C teardown.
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
    [int]$MaxIdleSec = 1800,
    [int]$DefaultCmdTimeoutSec = 60,
    [int]$FlushBytes = 32768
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

function Get-Sha256HexBytes([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return Convert-BytesToHex ($sha.ComputeHash($Bytes))
    } finally {
        $sha.Dispose()
    }
}

function Get-Sha256Hex([string]$Text) {
    return Get-Sha256HexBytes ([System.Text.Encoding]::UTF8.GetBytes($Text))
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
    return Protect-Ai0Bytes $Direction $Seq ([System.Text.Encoding]::UTF8.GetBytes($Plaintext))
}

function Unprotect-Ai0Bytes([string]$ExpectedDir, [int]$ExpectedSeq, [string]$Envelope) {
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
    return [System.Text.Encoding]::UTF8.GetString($bytes)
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

function Send-Frame([int]$Seq, [int]$ChunkIdx, [string]$Plaintext, [int]$MaxTries = 6, [int]$TimeoutSec = 45) {
    $dir = "out-${Seq}"
    $env = Protect-Ai0Message $dir $ChunkIdx $Plaintext
    $ch = Get-ChannelId $dir $ChunkIdx
    for ($t = 1; $t -le $MaxTries; $t++) {
        if (Send-Relay $ch $env $TimeoutSec) { return $true }
    }
    return $false
}

function Stop-ProcessTree([System.Diagnostics.Process]$Proc) {
    if ($null -eq $Proc) { return }
    try {
        # Kill entire Windows process tree (including grandchildren like ping.exe / python.exe)
        & cmd.exe /c "taskkill /T /F /PID $($Proc.Id) >nul 2>&1" | Out-Null
    } catch {}
    try { if (-not $Proc.HasExited) { $Proc.Kill() } } catch {}
}

function Resolve-TargetPath([string]$Cwd, [string]$PathArg) {
    if ([System.IO.Path]::IsPathRooted($PathArg)) { return $PathArg }
    return [System.IO.Path]::GetFullPath((Join-Path $Cwd $PathArg))
}

function Request-Approval() {
    if ($script:Auto) { return "allow" }
    $ans = Read-Host "[ai0] Allow? [y]es / [N]o / [a]lways / [q]uit"
    switch -Regex ($ans) {
        '^(y|yes)$' { return "allow" }
        '^(a|always)$' { $script:Auto = $true; return "allow" }
        '^(q|quit)$' { return "quit" }
        default { return "deny" }
    }
}

$Ai0Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ai0-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $Ai0Tmp -Force | Out-Null

$Ai0Cwd = (Get-Location).Path
$Ai0Host = $env:COMPUTERNAME
$Ai0User = $env:USERNAME
$Ai0Arch = $env:PROCESSOR_ARCHITECTURE
$ModeLabel = if ($Auto) { "AUTO (no confirmation prompt)" } else { "APPROVAL (prompt per command)" }

Write-Host "============================================================"
Write-Host " ai0 — E2EE streaming agent interface active (Windows PowerShell)"
Write-Host " Host  : ${Ai0User}@${Ai0Host} (Windows/${Ai0Arch})"
Write-Host " CWD   : ${Ai0Cwd}"
Write-Host " Relay : ${Relay}"
Write-Host " Mode  : ${ModeLabel}"
Write-Host " Press Ctrl+C at any time to disconnect."
Write-Host "============================================================"

try {
    # Step 1: Hello handshake (seq 0)
    $helloPlain = @(
        "PROTO=stream-v1",
        "FEATURES=stream,timeout,push,pull",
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
        if (Send-Relay $helloCh $helloEnv 45) { $connected = $true; break }
        Write-Host "[ai0] Handshake retry (${try}/10)..."
    }
    if (-not $connected) {
        Write-Error "[ai0] timed out waiting for agent handshake"
        exit 1
    }

    Write-Host "[ai0] Connected! Waiting for commands..."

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
                $fenv = Receive-Relay $fch 55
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
                    if (Send-Relay $fch $fenv 120) {
                        Write-Host "[ai0] Sent ${src} ($($srcBytes.Length) bytes, sha256=${srcSha})"
                        break
                    }
                }
            }
            $seq++; continue
        }

        # --- Handle EXEC ---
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
        $finalChunk = ""

        if ($runIt) {
            $scriptFile = Join-Path $Ai0Tmp "cmd_${seq}.ps1"
            $pwdFile = Join-Path $Ai0Tmp "cwd_${seq}.txt"
            $rcFile = Join-Path $Ai0Tmp "rc_${seq}.txt"
            Remove-Item -Force -ErrorAction SilentlyContinue $scriptFile, $pwdFile, $rcFile

            $escapedCwd = $Ai0Cwd.Replace("'", "''")
            $escapedPwd = $pwdFile.Replace("'", "''")
            $escapedRc = $rcFile.Replace("'", "''")
            $wrapper = @"
Set-Location -LiteralPath '$escapedCwd'
`$global:LASTEXITCODE = 0
try {
$cmdTrim
    `$__rc = if (`$LASTEXITCODE -and `$LASTEXITCODE -ne 0) { [int]`$LASTEXITCODE } elseif (-not `$?) { 1 } else { 0 }
} catch {
    Write-Output (`$_ | Out-String)
    `$__rc = 1
}
[System.IO.File]::WriteAllText('$escapedPwd', (Get-Location).Path, [System.Text.Encoding]::UTF8)
[System.IO.File]::WriteAllText('$escapedRc', "`$__rc", [System.Text.Encoding]::UTF8)
exit `$__rc
"@
            [System.IO.File]::WriteAllText($scriptFile, $wrapper, [System.Text.Encoding]::UTF8)

            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = (Get-Process -Id $PID).Path
            $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptFile`""
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.CreateNoWindow = $true

            $buf = New-Object System.Text.StringBuilder
            $bufLock = New-Object Object
            $onData = {
                param($sender, $e)
                if ($null -ne $e.Data) {
                    [System.Threading.Monitor]::Enter($Event.MessageData.Lock)
                    try { $Event.MessageData.Buf.AppendLine($e.Data) | Out-Null } finally { [System.Threading.Monitor]::Exit($Event.MessageData.Lock) }
                }
            }

            $proc = New-Object System.Diagnostics.Process
            $proc.StartInfo = $psi
            $stateObj = @{ Buf = $buf; Lock = $bufLock }
            $outEv = Register-ObjectEvent -InputObject $proc -EventName OutputDataReceived -Action $onData -MessageData $stateObj
            $errEv = Register-ObjectEvent -InputObject $proc -EventName ErrorDataReceived -Action $onData -MessageData $stateObj

            $proc.Start() | Out-Null
            $proc.BeginOutputReadLine()
            $proc.BeginErrorReadLine()

            $cmdStart = Get-Date
            $lastFlush = $cmdStart

            try {
                while (-not $proc.HasExited) {
                    Start-Sleep -Milliseconds 200
                    $nowT = Get-Date
                    $chunk = ""
                    # Snapshot without clearing so failed sends never drop output
                    [System.Threading.Monitor]::Enter($bufLock)
                    try {
                        if ($buf.Length -gt 0 -and ((($nowT - $lastFlush).TotalSeconds -ge 1) -or ($buf.Length -ge $FlushBytes))) {
                            $chunk = $buf.ToString()
                        }
                    } finally { [System.Threading.Monitor]::Exit($bufLock) }

                    if ($chunk.Length -gt 0) {
                        # Bounded 1 x 8s chunk flush so timeout enforcement stays tight
                        if (Send-Frame $seq $chunkIdx "TYPE=CHUNK`n---`n${chunk}" 1 8) {
                            Write-Host $chunk -NoNewline
                            [System.Threading.Monitor]::Enter($bufLock)
                            try { $buf.Remove(0, $chunk.Length) | Out-Null } finally { [System.Threading.Monitor]::Exit($bufLock) }
                            $chunkIdx++
                            $lastFlush = Get-Date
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
            } finally {
                Unregister-Event -SourceIdentifier $outEv.Name -ErrorAction SilentlyContinue
                Unregister-Event -SourceIdentifier $errEv.Name -ErrorAction SilentlyContinue
                Remove-Job -Id $outEv.Id, $errEv.Id -Force -ErrorAction SilentlyContinue
            }

            [System.Threading.Monitor]::Enter($bufLock)
            try {
                if ($buf.Length -gt 0) { $finalChunk = $buf.ToString(); $buf.Clear() | Out-Null }
            } finally { [System.Threading.Monitor]::Exit($bufLock) }

            if ($finalChunk.Length -gt 0) { Write-Host $finalChunk -NoNewline }

            if ($timedOut -eq 0) {
                if (Test-Path $rcFile) {
                    $rc = [int](Get-Content -Raw $rcFile).Trim()
                } else {
                    $rc = $proc.ExitCode
                }
                if (Test-Path $pwdFile) {
                    $nextCwd = (Get-Content -Raw $pwdFile).Trim()
                    if (Test-Path -LiteralPath $nextCwd) { $Ai0Cwd = $nextCwd }
                }
            } else {
                Write-Host "[ai0] Command timed out after ${cmdTimeout}s."
                $finalChunk += "`n[ai0] command timed out after ${cmdTimeout}s`n"
            }
            $proc.Dispose()
        } else {
            Write-Host "[ai0] Command rejected."
            $finalChunk = "[ai0] command rejected by target user`n"
            $rc = 126
        }

        $endPayload = "TYPE=END`nEXIT=${rc}`nTIMED_OUT=${timedOut}`nCWD=${Ai0Cwd}`n---`n${finalChunk}"
        if (-not (Send-Frame $seq $chunkIdx $endPayload 6 45)) {
            Write-Warning "[ai0] failed to deliver final result for seq #${seq}"
        }
        $seq++
    }
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $Ai0Tmp
}
