param(
    [Parameter(Mandatory = $true)][string]$SshAlias,
    [Parameter(Mandatory = $true)][string]$AuthorizationPath,
    [Parameter(Mandatory = $true)][string]$RemoteOperatorCommand,
    [Parameter(Mandatory = $true)][string]$LogRoot
)

$ErrorActionPreference = 'Stop'
$ssh = Join-Path $env:WINDIR 'System32\OpenSSH\ssh.exe'
$scp = Join-Path $env:WINDIR 'System32\OpenSSH\scp.exe'
if (-not (Test-Path -LiteralPath $ssh -PathType Leaf)) { throw "OpenSSH client missing: $ssh" }
if (-not (Test-Path -LiteralPath $scp -PathType Leaf)) { throw "OpenSSH scp missing: $scp" }
if ($RemoteOperatorCommand -notmatch '^sudo env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/[A-Za-z0-9._/-]+/src python3 -m scripts\.operate_frozen_rst_once( [A-Za-z0-9_./:=+-]+)*$') {
    throw 'RemoteOperatorCommand is not the constrained frozen one-shot invocation.'
}
if ($AuthorizationPath -notmatch '^/home/[A-Za-z0-9._/-]+$') { throw 'AuthorizationPath must be an absolute VM1 path.' }

$runStamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$runId = "g5r4-$runStamp-$env:COMPUTERNAME-$PID"
$logDirectory = Join-Path $LogRoot $runId
$null = New-Item -ItemType Directory -Path $logDirectory -Force:$false
$transcriptPath = Join-Path $logDirectory 'powershell-transcript.txt'
$operatorCommandPath = Join-Path $logDirectory 'operator-command.txt'
$launchTimePath = Join-Path $logDirectory 'launch-time-utc.txt'
$remoteStdout = "/tmp/$runId.stdout"
$remoteStderr = "/tmp/$runId.stderr"
$launchUtc = [DateTime]::UtcNow.ToString('o')
Set-Content -LiteralPath $operatorCommandPath -Value $RemoteOperatorCommand -Encoding UTF8
Set-Content -LiteralPath $launchTimePath -Value $launchUtc -Encoding ASCII

function ConvertTo-PosixSingleQuoted([string]$Value) {
    return "'" + $Value.Replace("'", "'\''") + "'"
}

$quotedAuthorization = ConvertTo-PosixSingleQuoted $AuthorizationPath
$quotedStdout = ConvertTo-PosixSingleQuoted $remoteStdout
$quotedStderr = ConvertTo-PosixSingleQuoted $remoteStderr
$remoteScript = @"
set -o pipefail
umask 077
stdout_path=$quotedStdout
stderr_path=$quotedStderr
: > "`$stdout_path"
: > "`$stderr_path"
sudo -v || exit `$?
printf 'SUDO_CACHED_BEFORE_SIGNING\n'
while [ ! -f $quotedAuthorization ]; do sleep 1; done
printf 'AUTHORIZATION_FILE_PRESENT\n'
sha256sum $quotedAuthorization
printf 'Verify the authorization SHA256 against the signed local file, then press Enter to release the one-shot operator.\n'
IFS= read -r _
$RemoteOperatorCommand > >(tee -a "`$stdout_path") 2> >(tee -a "`$stderr_path" >&2)
operator_rc=`$?
wait
printf 'REMOTE_OPERATOR_EXIT_CODE=%d\n' "`$operator_rc" >> "`$stdout_path"
printf 'REMOTE_OPERATOR_EXIT_CODE=%d\n' "`$operator_rc"
exit "`$operator_rc"
"@
$remoteCommand = 'bash -c ' + (ConvertTo-PosixSingleQuoted $remoteScript)

$null = Start-Transcript -LiteralPath $transcriptPath -Force
$sshExitCode = $null
$remoteOperatorExitCode = $null
try {
    $Host.UI.RawUI.WindowTitle = 'G5R4-VM1-One-Shot'
    Write-Host "G5R4_LOG_DIRECTORY=$logDirectory"
    Write-Host "UTC_LAUNCH_TIMESTAMP=$launchUtc"
    Write-Host "OPERATOR_COMMAND=$RemoteOperatorCommand"
    Write-Host 'SSH TTY is interactive. This launcher performs one SSH invocation and never retries.'
    & $ssh -tt $SshAlias $remoteCommand
    $sshExitCode = $LASTEXITCODE
    Write-Host "SSH_EXIT_CODE=$sshExitCode"
    & $scp "$SshAlias`:$remoteStdout" "$SshAlias`:$remoteStderr" $logDirectory
    if ($LASTEXITCODE -ne 0) { throw "Remote log retrieval failed with exit code $LASTEXITCODE" }
    $localStdout = Join-Path $logDirectory "$runId.stdout"
    $localStderr = Join-Path $logDirectory "$runId.stderr"
    if (-not (Test-Path -LiteralPath $localStdout -PathType Leaf) -or (Get-Item -LiteralPath $localStdout).Length -le 0) {
        throw 'Remote stdout log is missing or empty.'
    }
    if (-not (Test-Path -LiteralPath $localStderr -PathType Leaf)) {
        throw 'Remote stderr log is missing.'
    }
    $stdoutText = Get-Content -LiteralPath $localStdout -Raw
    if ($stdoutText -match 'REMOTE_OPERATOR_EXIT_CODE=(\d+)') { $remoteOperatorExitCode = [int]$Matches[1] }
    if ($null -eq $remoteOperatorExitCode) { throw 'Remote operator exit code marker is missing.' }
    Set-Content -LiteralPath (Join-Path $logDirectory 'ssh-exit-code.txt') -Value $sshExitCode -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $logDirectory 'remote-operator-exit-code.txt') -Value $remoteOperatorExitCode -Encoding ASCII
    $finalPhase = if ($stdoutText -match 'FINAL_EXECUTION_PHASE=([^\r\n]+)') { $Matches[1] } else { 'unknown' }
    Set-Content -LiteralPath (Join-Path $logDirectory 'final-execution-phase.txt') -Value $finalPhase -Encoding ASCII
    Write-Host "REMOTE_OPERATOR_EXIT_CODE=$remoteOperatorExitCode"
    Write-Host "FINAL_EXECUTION_PHASE=$finalPhase"
} finally {
    $null = Stop-Transcript
}

if (-not (Test-Path -LiteralPath $transcriptPath -PathType Leaf) -or (Get-Item -LiteralPath $transcriptPath).Length -le 0) {
    throw 'PowerShell transcript is missing or empty.'
}
if ($null -eq $sshExitCode -or $null -eq $remoteOperatorExitCode) {
    throw 'Execution completion cannot be reported without both exit codes.'
}
Write-Host "TRANSCRIPT_VERIFIED=$transcriptPath"
Write-Host "REMOTE_STDOUT_VERIFIED=$localStdout"
Write-Host "REMOTE_STDERR_VERIFIED=$localStderr"
if ($sshExitCode -ne 0 -or $remoteOperatorExitCode -ne 0) { exit 1 }
exit 0
