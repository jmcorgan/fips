# Host checks for the Windows service installer, run against a release zip on
# a disposable Windows host (a GitHub Actions runner).
#
# Nothing under \etc\fips on the system drive is read by this release. The
# previous release read its config, key and peer lists from there, so each
# \etc\fips check below requires the file to be ignored and reported, and is
# paired with a control that shows the same file taking effect when it is
# read: by the previous release, or by naming it with -c.
#
# What differs between releases comes in as switches, which resolve.sh sets
# from the two versions; nothing here compares a version with a boundary:
#   -InstallerStops   this release's installer stops a running service and
#                     starts it again. Without it, the installer must fail
#                     over a running service and leave the old binary.
#   -OldStopHangs     the previous release's service never exits once it has
#                     had a TUN, so something has to end its process.
#
# Modes, each meant for its own fresh host:
#   fresh       installer on a clean host and on reruns: the ACL step, the
#               empty peer ACL files, peer lists planted in \etc\fips by a
#               standard user and not applied, with or without a current
#               file, reruns over existing files, which config file the
#               service loads, and the warnings naming the files in \etc\fips.
#   legacy      the installer's refusal when an \etc\fips peer list exists
#               with no current file, on a clean host and over an install.
#   keyrefusal  a console run that ignores a config, key and peer lists in
#               \etc\fips and names each in a warning, with the same config
#               named by -c as the control; then the installer's refusal when
#               \etc\fips\fips.key exists and C:\ProgramData\fips\fips.key
#               does not, on a clean host and over an install, with the case
#               where both exist as the control.
#   upgrade     the previous release installed with its installer and a
#               persistent key, then this release's installer:
#                 none      service stopped and waited for; the node address
#                           must be kept
#                 literal   wintun.dll in place, a peer connected, and
#                           sc.exe stop, the installer and sc.exe start run
#                           one after the other with no wait between them, as
#                           the zip's README.txt said up to v0.6.0, twice:
#                           over the previous release and over this one
#                 steps     the documented upgrade commands (a steps file
#                           beside this script), run as they stand from the
#                           new zip's folder, twice: over the previous release
#                           with a TUN and a connected peer, and over this
#                           release with a connected peer
#                 running   the installer alone, in this PowerShell, over a
#                           running service with a TUN and a connected peer:
#                           over the previous release, then refused, after
#                           which the service must be running again, then over
#                           this release. Only with -InstallerStops
#                 etcpeers  the previous release enforcing a peer list from
#                           \etc\fips; the installer must stop, and the list
#                           moved into C:\ProgramData\fips must be enforced
#   keymove     a previous-release service registered by hand with
#               fips.exe --install-service and running from \etc\fips with a
#               persistent key:
#                 notes     the release notes' order: the files moved into
#                           C:\ProgramData\fips first, then stop, install,
#                           start
#                 repoint   the installer run first; it stops, and its message
#                           is followed
#                 keyonly   the key moved without its settings: the service
#                           refuses to start and leaves the key, and starts
#                           with the old identity once persistent is set
#                 inplace   this release's binaries copied over the old ones
#                           with no installer: nothing in \etc\fips is used
#                           and each file there is named in a warning
#   repoint     a previous-release service registered by hand from another
#               folder, with its config in C:\ProgramData\fips and its start
#               type set to manual; the installer must repoint the service
#               and keep its start type.
#   docs        the package reference's install and remove commands with
#               wintun.dll in the zip's folder: the TUN adapter comes up with
#               its address, a stop finishes, a remove keeps the
#               configuration, a reinstall keeps the identity, and
#               -RemoveAll deletes the configuration.
#
# Every check prints one "CHECK <id> <PASS|FAIL|DATA|NOTRUN> :: <evidence>"
# line. The script exits 1 if any check fails, is not run, or never reports.
#
# Usage: installer-checks.ps1 -Mode <mode> -ZipDir <dir> [-OldZipDir <dir>]
#        [-Variant none|literal|steps|running|etcpeers|notes|repoint|keyonly|inplace]
#        [-WintunDll <path>] -ExpectVersion <text> [-OldVersion <text>]
#        [-InstallerStops] [-OldStopHangs] -OutDir <dir>

param(
    [Parameter(Mandatory = $true)] [ValidateSet('fresh', 'legacy', 'keyrefusal', 'upgrade', 'keymove', 'repoint', 'docs')] [string]$Mode,
    [Parameter(Mandatory = $true)] [string]$ZipDir,
    [string]$OldZipDir = '',
    [ValidateSet('none', 'literal', 'steps', 'running', 'etcpeers', 'notes', 'repoint', 'keyonly', 'inplace')] [string]$Variant = 'none',
    [string]$WintunDll = '',
    [Parameter(Mandatory = $true)] [string]$ExpectVersion,
    [string]$OldVersion = '',
    [switch]$InstallerStops,
    [switch]$OldStopHangs,
    [Parameter(Mandatory = $true)] [string]$OutDir
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Results = New-Object System.Collections.ArrayList
$PSExe = (Get-Process -Id $PID).Path
$InstallDir = "$env:ProgramFiles\fips"
$ConfigDir = "$env:ProgramData\fips"
$LegacyDir = "$env:SystemDrive\etc\fips"
# Console runs that test the drive-relative \etc\fips start here, on the system
# drive: the path resolves on the current drive, and $OutDir is on D:.
$SysOut = "$env:SystemDrive\fips-gate-out"
$OldDir = "$env:SystemDrive\fips-old"
$ServiceLog = "$ConfigDir\fips.log"
$Icacls = "$env:SystemRoot\System32\icacls.exe"
$Sc = "$env:SystemRoot\System32\sc.exe"
$SidSystem = 'S-1-5-18'
$SidAdmins = 'S-1-5-32-544'
$StdUser = 'fipsstd'
$StdPass = 'Fq7!' + (-join ((48..57) + (97..122) | Get-Random -Count 8 | ForEach-Object { [char]$_ }))
$StdSid = $null
$PeerProc = $null
$PeerSeq = 0
# The program the test peer runs, by default the zip's own fips.exe.
$PeerExe = Join-Path $ZipDir 'fips.exe'
# The daemon's own warning texts, matched as substrings of its log.
$WarnEtc = 'File in \etc\fips is not read'
$RefuseEphemeral = 'but node.identity.persistent is off'
# What the installer prints when it ends a service that outlasts its wait.
$EndsProcess = 'Ending its process...'
# sc.exe's exit code when it starts a service that is already running.
$AlreadyRunning = 1056
$EtcNames = @('fips.yaml', 'fips.key', 'peers.allow', 'peers.deny')
$EtcConfigRe = 'etc[\\/]fips[\\/]fips\.yaml'
$Expected = @{
    fresh      = @('env', 'version', '7-icacls-root', '1-fresh', '2-files', '1-rerun', '8-loaded-config',
                   'fresh-no-etc-warning', '2-acl-show', 'baseline-connect', '3-plant', '3-current-enforced',
                   '3-no-fallback', '3-start-warning', '5-legacy-with-current', '6-rerun-keeps-entry',
                   'rerun-service-running', '8-marker-ignored', '8-warning')
    legacy     = @('env', '4-clean-host-refusal', '4-moved-in', '4-existing-install-refusal')
    keyrefusal = @('env', 'etc-ignored', 'etc-named-control', 'key-clean-host-refusal',
                   'key-both-present-proceeds', 'key-existing-install-refusal')
    upgrade    = @{
        none     = @('env', 'upgrade-old-install', 'upgrade-old-persistent', 'upgrade-new-install',
                     'upgrade-stays-stopped', 'upgrade-updated', 'upgrade-address', 'upgrade-no-etc-warning',
                     'upgrade-qc-after')
        literal  = @('env', 'upgrade-old-install', 'upgrade-old-persistent', 'literal-old-tun', 'literal-install',
                     'literal-address', 'literal-tun', 'literal-rerun', 'literal-rerun-address')
        steps    = @('env', 'upgrade-old-install', 'upgrade-old-persistent', 'steps-old-tun', 'steps-old-stop',
                     'steps-install', 'steps-runs-new', 'steps-tun', 'steps-rerun-stop', 'steps-rerun',
                     'steps-rerun-runs-new', 'steps-rerun-tun')
        running  = @('env', 'upgrade-old-install', 'upgrade-old-persistent', 'running-old-tun', 'running-old-stop',
                     'running-install', 'running-peer-untouched', 'running-runs-new', 'running-tun', 'running-refusal',
                     'running-rerun', 'running-rerun-runs-new', 'running-rerun-tun')
        etcpeers = @('env', 'upgrade-old-install', 'etcpeers-old-enforces', 'etcpeers-refusal', 'etcpeers-moved-install',
                     'etcpeers-enforced', 'etcpeers-no-fallback')
    }
    keymove    = @{
        notes    = @('env', 'keymove-old-persistent', 'keymove-new-install', 'keymove-repointed', 'keymove-address',
                     'keymove-no-etc-warning', 'keymove-peers-enforced')
        repoint  = @('env', 'keymove-old-persistent', 'keymove-refusal', 'keymove-new-install', 'keymove-repointed',
                     'keymove-address', 'keymove-no-etc-warning')
        keyonly  = @('env', 'keymove-old-persistent', 'keymove-refusal', 'keymove-new-install', 'keyonly-start-refused',
                     'keyonly-recovered')
        inplace  = @('env', 'keymove-old-persistent', 'inplace-ignored', 'inplace-recovered')
    }
    repoint    = @('env', 'repoint-old-service', 'repoint-qc-before', 'repoint-install', 'repoint-updated',
                   'repoint-qc-after', 'repoint-start-type-kept', 'repoint-runs-new-binary')
    docs       = @('env', 'docs-install', 'docs-tun', 'docs-stop', 'docs-tun-again', 'docs-remove-keeps',
                   'docs-reinstall', 'docs-remove-all')
}

function Write-Check {
    <# Record one check result and print its line. #>
    param([string]$Id, [string]$Verdict, [string]$Evidence)
    $flat = ($Evidence -replace "`r", '' -replace "`n", ' | ')
    Write-Host "CHECK $Id $Verdict :: $flat"
    [void]$Results.Add([pscustomobject]@{ id = $Id; verdict = $Verdict; evidence = $flat })
}

function Invoke-Native {
    <# Run a native command; return its exit code and stdout/stderr text without throwing. #>
    param([string]$Exe, [string[]]$ArgList = @())
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $all = & $Exe @ArgList 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    $so = @(); $se = @(); $both = @()
    foreach ($o in @($all)) {
        $t = "$o"
        $both += $t
        if ($o -is [System.Management.Automation.ErrorRecord]) { $se += $t } else { $so += $t }
    }
    [pscustomobject]@{ Code = $code; Out = ($both -join "`n"); StdOut = ($so -join "`n"); StdErr = ($se -join "`n") }
}

function Save-Text {
    <# Write text into the output directory. #>
    param([string]$Name, [string]$Text)
    Set-Content -LiteralPath (Join-Path $OutDir $Name) -Value $Text -Encoding UTF8
}

function Invoke-Installer {
    <# Run install-service.ps1 from $Dir in a child process of this PowerShell edition. #>
    param([string]$Dir, [string]$Label)
    $installer = Join-Path $Dir 'install-service.ps1'
    $transcript = Join-Path $OutDir "installer-$Label.transcript.txt"
    $runner = Join-Path $PSScriptRoot 'run-installer.ps1'
    $r = Invoke-Native $PSExe @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runner,
        '-Installer', $installer, '-Transcript', $transcript)
    Save-Text "installer-$Label.output.txt" $r.Out
    Write-Host "---- installer $Label, exit $($r.Code) ----"
    Write-Host $r.Out
    Write-Host '----'
    $ex = (($r.Out -split "`n") | Where-Object { $_ -like 'INSTALLER_EXCEPTION*' }) -join ' '
    [pscustomobject]@{ Code = $r.Code; Out = $r.Out; Exception = $ex }
}

function Get-AclReport {
    <# Owner, access rules and icacls text for a path. #>
    param([string]$Path)
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    $text = ($rules | ForEach-Object {
            "$($_.IdentityReference.Value):$($_.AccessControlType):$($_.FileSystemRights):inherited=$($_.IsInherited)"
        }) -join '; '
    $ic = (Invoke-Native $Icacls @($Path)).Out
    [pscustomobject]@{ Owner = $owner; Rules = $rules; Text = $text; Protected = $acl.AreAccessRulesProtected; Icacls = $ic }
}

function Test-Restricted {
    <# Whether a path grants only SYSTEM and Administrators full control and is owned by Administrators. #>
    param([string]$Path, [bool]$WantInherited)
    $a = Get-AclReport $Path
    $ok = ($a.Owner -eq $SidAdmins) -and ($a.Rules.Count -gt 0)
    $sids = @{}
    foreach ($r in $a.Rules) {
        $sid = $r.IdentityReference.Value
        $sids[$sid] = $true
        if (($sid -ne $SidSystem) -and ($sid -ne $SidAdmins)) { $ok = $false }
        if ($r.AccessControlType -ne 'Allow') { $ok = $false }
        $full = [System.Security.AccessControl.FileSystemRights]::FullControl
        if (($r.FileSystemRights -band $full) -ne $full) { $ok = $false }
        if ($r.IsInherited -ne $WantInherited) { $ok = $false }
    }
    if (-not ($sids[$SidSystem] -and $sids[$SidAdmins])) { $ok = $false }
    if ((-not $WantInherited) -and (-not $a.Protected)) { $ok = $false }
    [pscustomobject]@{ Ok = $ok; Summary = "owner=$($a.Owner) protected=$($a.Protected) rules=[$($a.Text)]"; Icacls = $a.Icacls }
}

function Get-FileState {
    <# Length, SHA-256 and write time of a file, as one comparable string. #>
    param([string]$Path)
    $i = Get-Item -LiteralPath $Path -Force
    $h = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    "len=$($i.Length) sha256=$h mtime=$($i.LastWriteTimeUtc.ToString('o'))"
}

function Get-LogLines {
    <# All lines of the service log, or none if it does not exist. #>
    if (-not (Test-Path -LiteralPath $ServiceLog)) { return @() }
    @(Get-Content -LiteralPath $ServiceLog -Encoding UTF8)
}

function Get-LogSince {
    <# Service log lines after line $Since. #>
    param([int]$Since)
    $lines = Get-LogLines
    $out = @()
    for ($i = $Since; $i -lt $lines.Count; $i++) { $out += $lines[$i] }
    $out
}

function Find-Lines {
    <# Lines that contain a substring (ordinal match). #>
    param([string[]]$Lines, [string]$Text)
    if (-not $Lines) { return @() }
    @($Lines | Where-Object { $_ -and ($_.IndexOf($Text, [StringComparison]::Ordinal) -ge 0) })
}

function Wait-LogLine {
    <# Wait for a service log line after line $Since that contains every pattern. #>
    param([int]$Since, [string[]]$Patterns, [int]$Timeout = 20)
    $deadline = (Get-Date).AddSeconds($Timeout)
    do {
        $lines = Get-LogLines
        for ($i = $Since; $i -lt $lines.Count; $i++) {
            $hit = $true
            foreach ($p in $Patterns) { if ($lines[$i].IndexOf($p, [StringComparison]::Ordinal) -lt 0) { $hit = $false; break } }
            if ($hit) { return $lines[$i] }
        }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    $null
}

function Invoke-Fipsctl {
    <# Run fipsctl against a control port and return its result. #>
    param([string]$Ctl, [string]$Port, [string[]]$ArgList)
    $a = @()
    if ($Port) { $a += @('-s', $Port) }
    Invoke-Native $Ctl ($a + $ArgList)
}

function Get-Status {
    <# Parsed 'fipsctl show status' output, or $null when the daemon does not answer. #>
    param([string]$Ctl, [string]$Port = '')
    $r = Invoke-Fipsctl $Ctl $Port @('show', 'status')
    if ($r.Code -ne 0) { return $null }
    try { $r.StdOut | ConvertFrom-Json } catch { $null }
}

function Wait-Status {
    <# Wait until the daemon on a control port answers 'show status'. #>
    param([string]$Ctl, [string]$Port = '', [int]$Timeout = 60)
    $deadline = (Get-Date).AddSeconds($Timeout)
    do {
        $s = Get-Status $Ctl $Port
        if ($s) { return $s }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    $null
}

function Get-AclShow {
    <# Parsed 'fipsctl acl show' output from the service. #>
    $r = Invoke-Fipsctl "$InstallDir\fipsctl.exe" '' @('acl', 'show')
    Save-Text "acl-show-$([DateTime]::UtcNow.ToString('HHmmss')).json" $r.Out
    if ($r.Code -ne 0) { return $null }
    try { $r.StdOut | ConvertFrom-Json } catch { $null }
}

function Wait-AclShow {
    <# Wait until 'fipsctl acl show' satisfies a predicate; return the last reading. #>
    param([scriptblock]$Predicate, [int]$Timeout = 20)
    $deadline = (Get-Date).AddSeconds($Timeout)
    $last = $null
    do {
        $last = Get-AclShow
        if ($last -and (& $Predicate $last)) { return @{ Ok = $true; Acl = $last } }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    @{ Ok = $false; Acl = $last }
}

function Format-Acl {
    <# One-line summary of an 'acl show' reading. #>
    param($A)
    if (-not $A) { return 'acl show: no answer' }
    "allow_file=$($A.allow_file) deny_file=$($A.deny_file) effective_mode=$($A.effective_mode) deny_all=$($A.deny_all) allow_entries=$(@($A.allow_entries) -join ',') deny_entries=$(@($A.deny_entries) -join ',')"
}

function Start-FipsService {
    <# Start the service with Start-Service, as the release notes say, and wait for its control port. #>
    param([string]$Ctl = "$InstallDir\fipsctl.exe")
    $err = ''
    try { Start-Service -Name fips } catch { $err = "$($_.Exception.GetType().FullName): $($_.Exception.Message)" }
    Write-Host "Start-Service fips: $(if ($err) { $err } else { 'returned' })"
    $s = Wait-Status $Ctl '' 90
    $svc = Get-Service -Name fips
    [pscustomobject]@{ Status = $s; State = "$($svc.Status)"; ScOut = $err }
}

function Stop-FipsService {
    <# Stop the service with Stop-Service, as the release notes say, and wait for its process to exit. #>
    $svc = Get-Service -Name fips -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    if ($svc.Status -ne 'Stopped') {
        try { Stop-Service -Name fips -Force } catch { Write-Host "Stop-Service fips: $($_.Exception.Message)" }
    }
    $deadline = (Get-Date).AddSeconds(90)
    do {
        $svc = Get-Service -Name fips
        $procs = @(Get-Process -Name fips -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$InstallDir\*" -or $_.Path -like "$OldDir\*" })
        if (($svc.Status -eq 'Stopped') -and ($procs.Count -eq 0)) { return }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    throw "service fips did not stop within 90 s (state $($svc.Status))"
}

function Get-BinaryPath {
    <# BINARY_PATH_NAME from 'sc.exe qc fips', or the command's output when there is none. #>
    $r = Invoke-Native $Sc @('qc', 'fips')
    $line = @(($r.Out -split "`n") | Where-Object { $_ -match 'BINARY_PATH_NAME' }) | Select-Object -First 1
    if ($line) { return (($line -split ':', 2)[1]).Trim() }
    "(no BINARY_PATH_NAME; exit $($r.Code): $($r.Out))"
}

function Get-StartType {
    <# START_TYPE from 'sc.exe qc fips', or the command's output when there is none. #>
    $r = Invoke-Native $Sc @('qc', 'fips')
    $line = @(($r.Out -split "`n") | Where-Object { $_ -match 'START_TYPE' }) | Select-Object -First 1
    if ($line) { return ((($line -split ':', 2)[1]) -replace '\s+', ' ').Trim() }
    "(no START_TYPE; exit $($r.Code): $($r.Out))"
}

function Test-Repointed {
    <# Whether a BINARY_PATH_NAME names the installed fips.exe with --service. #>
    param([string]$BinaryPath)
    ($BinaryPath -like "*$InstallDir\fips.exe*") -and ($BinaryPath -like '*--service*') -and ($BinaryPath -notlike "*$OldDir\*")
}

function Test-PathLine {
    <# Whether a line of the text holds both the label and the path. The service
       command line it prints is quoted when the path has a space. #>
    param([string]$Text, [string]$Label, [string]$Path)
    $lines = @(Find-Lines ($Text -split "`r?`n") $Label)
    @(Find-Lines $lines $Path).Count -gt 0
}

function Get-FipsProcessPaths {
    <# Paths of the running fips.exe processes, comma-joined. #>
    @(Get-Process -Name fips -ErrorAction SilentlyContinue | ForEach-Object { $_.Path }) -join ','
}

function Wait-ServiceGone {
    <# Wait until no service named fips is registered. #>
    $deadline = (Get-Date).AddSeconds(60)
    do {
        if (-not (Get-Service -Name fips -ErrorAction SilentlyContinue)) { return $true }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    $false
}

function New-Key {
    <# Generate a throwaway identity with fipsctl keygen --stdout. #>
    $r = Invoke-Native (Join-Path $ZipDir 'fipsctl.exe') @('keygen', '--stdout')
    $lines = @($r.StdOut -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $nsec = $lines | Where-Object { $_ -like 'nsec1*' } | Select-Object -First 1
    $npub = $lines | Where-Object { $_ -like 'npub1*' } | Select-Object -First 1
    if (-not $nsec -or -not $npub) { throw "fipsctl keygen --stdout gave no key: exit $($r.Code) $($r.Out)" }
    [pscustomobject]@{ Nsec = $nsec; Npub = $npub }
}

function New-NodeYaml {
    <# A console node's config: a key file beside it, its own UDP and control ports, TUN and DNS off, optional static peer. #>
    param([int]$UdpPort, [int]$CtlPort, [string]$PeerNpub = '')
    $yaml = @"
node:
  identity:
    persistent: true
  control:
    socket_path: "$CtlPort"
tun:
  enabled: false
dns:
  enabled: false
transports:
  udp:
    bind_addr: "127.0.0.1:$UdpPort"
"@
    if ($PeerNpub) {
        $yaml += @"

peers:
  - npub: "$PeerNpub"
    alias: "service"
    addresses:
      - transport: udp
        addr: "127.0.0.1:2121"
    connect_policy: auto_connect
"@
    }
    $yaml
}

function Start-Console {
    <# Start a console fips from the zip with the given arguments; return the process and its log paths. #>
    param([string]$Dir, [string[]]$ArgList = @(), [string]$Exe = (Join-Path $ZipDir 'fips.exe'))
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $out = Join-Path $Dir 'stdout.log'
    $err = Join-Path $Dir 'stderr.log'
    $sp = @{
        FilePath = $Exe; WorkingDirectory = $Dir
        RedirectStandardOutput = $out; RedirectStandardError = $err; NoNewWindow = $true; PassThru = $true
    }
    # Start-Process refuses an empty -ArgumentList, so it is passed only when there is one.
    if ($ArgList.Count -gt 0) { $sp['ArgumentList'] = $ArgList }
    $p = Start-Process @sp
    [pscustomobject]@{ Proc = $p; Out = $out; Err = $err }
}

function Stop-Console {
    <# Stop a console fips started by Start-Console. #>
    param($C)
    if ($C -and $C.Proc -and -not $C.Proc.HasExited) {
        Stop-Process -Id $C.Proc.Id -Force
        $C.Proc.WaitForExit(15000) | Out-Null
    }
}

function Start-TestPeer {
    <# Start a console fips on 127.0.0.1 with its own key, dialing the service. #>
    param($Key, [string]$ServiceNpub)
    Stop-TestPeer
    $script:PeerSeq++
    $n = $script:PeerSeq
    $dir = Join-Path $OutDir "testpeer-$n"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $port = 21300 + $n
    # The config and its key stay out of the uploaded output directory.
    $cfgDir = Join-Path $SysOut "testpeer-$n"
    New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
    $cfg = Join-Path $cfgDir 'peer.yaml'
    Set-Content -LiteralPath $cfg -Value (New-NodeYaml (2200 + $n) $port $ServiceNpub) -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $cfgDir 'fips.key') -Value $Key.Nsec -Encoding ASCII
    $c = Start-Console $dir @('-c', "`"$cfg`"") $script:PeerExe
    $script:PeerProc = $c.Proc
    $script:PeerPort = "$port"
    $s = Wait-Status (Join-Path $ZipDir 'fipsctl.exe') "$port" 30
    if (-not $s) { throw "test peer $n did not answer on control port $port" }
    Write-Host "test peer $n started: pid $($script:PeerProc.Id) npub $($s.npub) control $port"
}

function Stop-TestPeer {
    <# Stop the running test peer, if any. #>
    if ($script:PeerProc -and -not $script:PeerProc.HasExited) {
        Stop-Process -Id $script:PeerProc.Id -Force
        $script:PeerProc.WaitForExit(15000) | Out-Null
    }
    $script:PeerProc = $null
}

function Test-PeerConnected {
    <# Whether the test peer and the service each list the other as an authenticated peer. #>
    param([string]$ServiceNpub, [string]$PeerNpub)
    $p = Invoke-Fipsctl (Join-Path $ZipDir 'fipsctl.exe') $script:PeerPort @('show', 'peers')
    $s = Invoke-Fipsctl "$InstallDir\fipsctl.exe" '' @('show', 'peers')
    [pscustomobject]@{
        PeerSees    = ($p.Code -eq 0) -and ($p.StdOut.Contains($ServiceNpub))
        ServiceSees = ($s.Code -eq 0) -and ($s.StdOut.Contains($PeerNpub))
    }
}

function Wait-PeerConnected {
    <# Wait until both sides list each other; return the last observation. #>
    param([string]$ServiceNpub, [string]$PeerNpub, [int]$Timeout = 60)
    $deadline = (Get-Date).AddSeconds($Timeout)
    do {
        $c = Test-PeerConnected $ServiceNpub $PeerNpub
        if ($c.PeerSees -and $c.ServiceSees) { return $c }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    $c
}

function New-StandardUser {
    <# Create a local account in Users only, and load the helper that acts as it. #>
    $r = Invoke-Native "$env:SystemRoot\System32\net.exe" @('user', $StdUser, $StdPass, '/add')
    if ($r.Code -ne 0) { throw "net user $StdUser /add failed: exit $($r.Code) $($r.Out)" }
    $script:StdSid = (New-Object System.Security.Principal.NTAccount("$env:COMPUTERNAME\$StdUser")).Translate(
        [System.Security.Principal.SecurityIdentifier]).Value
    $groups = (Invoke-Native "$env:SystemRoot\System32\net.exe" @('user', $StdUser)).Out
    Save-Text 'standard-user.txt' $groups
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

public static class FipsStdUser
{
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LogonUser(string user, string domain, string pass, int type, int provider,
        out SafeAccessTokenHandle token);

    public static string WriteFile(string user, string pass, string path, string content)
    {
        SafeAccessTokenHandle tok = null;
        int used = 0;
        int err = 0;
        foreach (int t in new int[] { 2, 3, 8 })
        {
            if (LogonUser(user, ".", pass, t, 0, out tok)) { used = t; break; }
            err = Marshal.GetLastWin32Error();
        }
        if (used == 0) throw new InvalidOperationException("LogonUser failed for " + user + ", Win32 error " + err);
        using (tok)
        {
            string who = null;
            bool admin = true;
            WindowsIdentity.RunImpersonated(tok, () =>
            {
                WindowsIdentity me = WindowsIdentity.GetCurrent();
                who = me.Name;
                admin = new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator);
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                File.WriteAllText(path, content);
            });
            return who + " (logon type " + used + ", administrator=" + admin + ")";
        }
    }
}
'@
    "$StdUser sid=$($script:StdSid)"
}

function Write-AsStandardUser {
    <# Write a file as the standard user; return who wrote it and the file's owner. #>
    param([string]$Path, [string]$Content)
    $who = [FipsStdUser]::WriteFile($StdUser, $StdPass, $Path, $Content)
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    [pscustomobject]@{ Who = $who; Owner = $owner; AsStd = ($owner -eq $script:StdSid) }
}

function Get-PersistentYaml {
    <# A zip's default fips.yaml with node.identity.persistent: true uncommented. #>
    param([string]$Dir)
    $old = Get-Content -LiteralPath (Join-Path $Dir 'fips.yaml') -Raw
    $new = [regex]::Replace($old, '(?m)^(\s*)# persistent: true', '$1persistent: true')
    if ($new -eq $old) { throw "could not enable persistent in $Dir\fips.yaml" }
    $new
}

function Test-PersistentOn {
    <# Whether a config file sets node.identity.persistent: true on an uncommented line. #>
    param([string]$Path)
    [bool](Select-String -LiteralPath $Path -Pattern '^\s*persistent:\s*true' -Quiet)
}

function Get-EtcWarnings {
    <# The daemon's \etc\fips warning lines among the given lines. #>
    param([string[]]$Lines)
    @(Find-Lines $Lines $WarnEtc)
}

function Get-EtcNamed {
    <# The \etc\fips file names the daemon's warnings name, sorted and comma-joined. #>
    param([string[]]$Lines)
    $warn = Get-EtcWarnings $Lines
    $hit = @()
    foreach ($n in $EtcNames) {
        $re = 'path=\S*etc[\\/]fips[\\/]' + [regex]::Escape($n) + '(\s|$)'
        if (@($warn | Where-Object { $_ -match $re }).Count -gt 0) { $hit += $n }
    }
    $hit -join ','
}

function Get-EtcFiles {
    <# The files present in \etc\fips that the daemon reports, comma-joined in the same order as Get-EtcNamed. #>
    @($EtcNames | Where-Object { Test-Path -LiteralPath "$LegacyDir\$_" }) -join ','
}

function Get-EtcHashes {
    <# Name and SHA-256 of every file in \etc\fips, as one comparable string. #>
    @(Get-ChildItem -LiteralPath $LegacyDir -Force | Sort-Object Name | ForEach-Object {
            "$($_.Name)=$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash)" }) -join ';'
}

function Get-EtcLoads {
    <# 'Loaded config file' and 'Loaded persistent identity' lines that name a file in \etc\fips. #>
    param([string[]]$Lines)
    @($Lines | Where-Object { $_ -and ($_ -match '(Loaded config file|identity from key file|key file)') -and
            ($_ -notlike "*$WarnEtc*") -and ($_ -match 'path=\S*etc[\\/]fips[\\/]') })
}

function Test-Open {
    <# Whether an 'acl show' reading admits every peer: no list in force. #>
    param($A)
    $A -and ($A.effective_mode -eq 'default_open') -and ($A.deny_all -ne $true) -and
        (@($A.deny_entries).Count -eq 0) -and (@($A.allow_entries).Count -eq 0)
}

function Get-Tun {
    <# Whether the FIPS adapter is up with the node's address, and its MTU and mesh route. #>
    param([string]$Address)
    $ad = Get-NetAdapter -Name 'FIPS' -ErrorAction SilentlyContinue
    if (-not $ad) { return [pscustomobject]@{ Ok = $false; Summary = 'no adapter named FIPS' } }
    $addrs = @(Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress -replace '%.*', '' })
    $ip = Get-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue
    $routes = @(Get-NetRoute -InterfaceIndex $ad.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object { $_.DestinationPrefix })
    $want = if ($Address) { [System.Net.IPAddress]::Parse($Address).ToString() } else { '(none)' }
    $has = @($addrs | Where-Object { [System.Net.IPAddress]::Parse($_).ToString() -eq $want }).Count -gt 0
    $ok = $has -and ("$($ad.Status)" -eq 'Up') -and ($routes -contains 'fd00::/8')
    [pscustomobject]@{ Ok = $ok; Summary = "adapter FIPS status=$($ad.Status) mtu=$($ip.NlMtu) addresses=[$($addrs -join ', ')] want=$want routes=[$($routes -join ', ')]" }
}

function Wait-Tun {
    <# Wait for the FIPS adapter to carry the node's address. #>
    param([string]$Address, [int]$Timeout = 30)
    $deadline = (Get-Date).AddSeconds($Timeout)
    do {
        $t = Get-Tun $Address
        if ($t.Ok) { return $t }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    $t
}

function Get-ServiceProcess {
    <# The running fips.exe started from the install folder, with its handle open so its exit time can be read later. #>
    $p = Get-Process -Name fips -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$InstallDir\*" } | Select-Object -First 1
    if ($p) { [void]$p.Handle }
    $p
}

function Test-InUseFailure {
    <# Whether an installer run failed because fips.exe was running. The console wraps the message, so white space is dropped. #>
    param($R)
    ($R.Code -ne 0) -and ($R.Out -replace '\s', '').Contains('fips.exe') -and
        ($R.Out -replace '\s', '').Contains('beingusedbyanotherprocess')
}

function Invoke-NotesUpgrade {
    <# The commands the zip's README.txt gave up to v0.6.0, typed one after the other from the new zip's folder:
       sc.exe stop fips, then install-service.ps1 under the powershell on the PATH. #>
    param([string]$Label)
    $p = Get-ServiceProcess
    $t0 = Get-Date
    $stop = Invoke-Native 'sc.exe' @('stop', 'fips')
    $tStop = ((Get-Date) - $t0).TotalSeconds
    Push-Location $ZipDir
    try { $r = Invoke-Native 'powershell' @('-ExecutionPolicy', 'Bypass', '-File', '.\install-service.ps1') } finally { Pop-Location }
    $tInstall = ((Get-Date) - $t0).TotalSeconds
    Save-Text "literal-$Label.output.txt" "$($stop.Out)`n----`n$($r.Out)"
    Write-Host "---- $Label`: sc.exe stop exit $($stop.Code), installer exit $($r.Code) ----"
    Write-Host $stop.Out
    Write-Host $r.Out
    Write-Host '----'
    $exited = 'no service process before the stop'
    $gone = $true
    if ($p) {
        $gone = $p.WaitForExit(120000)
        if ($gone) { $exited = '{0:N1} s' -f ($p.ExitTime - $t0).TotalSeconds }
        else { $exited = 'still running 120 s after the installer ended' }
    }
    $state = "$((Get-Service -Name fips -ErrorAction SilentlyContinue).Status)"
    $binNew = (Test-Path "$InstallDir\fips.exe") -and
        ((Get-FileHash "$InstallDir\fips.exe").Hash -eq (Get-FileHash (Join-Path $ZipDir 'fips.exe')).Hash)
    $ok = ($stop.Code -eq 0) -and ($r.Code -eq 0) -and $binNew -and $r.Out.Contains('FIPS service installed successfully')
    # An installer that does not stop the service itself meets a running fips.exe here.
    $expected = if ($InstallerStops) { $ok -and $gone } else { ($stop.Code -eq 0) -and (Test-InUseFailure $r) }
    $why = if ($ok) { '' } else { "; installer output: $($r.Out)" }
    [pscustomobject]@{
        Ok = $ok; Expected = $expected; Gone = $gone; Proc = $p
        Summary = ("installer expected to stop the service=$InstallerStops; " + 'sc.exe stop exit {0} after {1:N1} s; installer exit {2} at {3:N1} s; old service process exited at {4}; service state {5}; installed fips.exe is the new one={6}{7}' -f
            $stop.Code, $tStop, $r.Code, $tInstall, $exited, $state, $binNew, $why)
    }
}

function Repair-NotesUpgrade {
    <# After a failed first attempt, end the old process if it is still there and run the installer again. #>
    param($U, [string]$Label)
    if ($U.Ok) { return }
    if (-not $U.Gone) { Stop-Process -Id $U.Proc.Id -Force; [void]$U.Proc.WaitForExit(15000) }
    $r = Invoke-Installer $ZipDir "$Label-again"
    Write-Host "$Label installer run again once the old process was gone: exit $($r.Code)"
    if ($r.Code -ne 0) { throw "$Label failed again once the old process was gone" }
}

function Start-ByNotes {
    <# sc.exe start fips, then wait for the control port. #>
    $s = Invoke-Native 'sc.exe' @('start', 'fips')
    $st = Wait-Status "$InstallDir\fipsctl.exe" '' 90
    [pscustomobject]@{ Code = $s.Code; Out = $s.Out; Status = $st; State = "$((Get-Service -Name fips).Status)" }
}

function Record-Environment {
    <# Record the host, shell and elevation the checks ran under. #>
    $os = Get-CimInstance Win32_OperatingSystem
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    $groups = (Invoke-Native "$env:SystemRoot\System32\whoami.exe" @('/groups')).Out
    Save-Text 'whoami-groups.txt' $groups
    $priv = (Invoke-Native "$env:SystemRoot\System32\whoami.exe" @('/priv')).Out
    Save-Text 'whoami-priv.txt' $priv
    $privs = (($priv -split "`n") | Where-Object { $_ -match 'SeSecurityPrivilege|SeRestorePrivilege|SeTakeOwnershipPrivilege|SeBackupPrivilege' } |
        ForEach-Object { ($_ -replace '\s{2,}', ' ').Trim() }) -join '; '
    $high = $groups -match 'High Mandatory Level'
    $nodef = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name nodefaultadminowner -ErrorAction SilentlyContinue).nodefaultadminowner
    $var = [Environment]::GetEnvironmentVariable('FIPS_CONFIG', 'Machine')
    $pre = "configdir=$(Test-Path $ConfigDir) installdir=$(Test-Path $InstallDir) legacydir=$(Test-Path $LegacyDir) service=$([bool](Get-Service fips -ErrorAction SilentlyContinue)) machine FIPS_CONFIG=$var"
    $ev = "shell=$($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion) exe=$PSExe os=$($os.Caption) $($os.Version) " +
        "user=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) administrator=$admin high_integrity=$high " +
        "nodefaultadminowner=$nodef privileges=[$privs] zip=$ZipDir mode=$Mode variant=$Variant; before: $pre"
    $clean = -not (Test-Path $ConfigDir) -and -not (Test-Path $InstallDir) -and -not (Test-Path $LegacyDir) -and
        -not (Get-Service fips -ErrorAction SilentlyContinue) -and -not $var
    if ($admin -and $clean) { Write-Check 'env' 'PASS' $ev }
    elseif (-not $admin) { Write-Check 'env' 'FAIL' "not elevated: $ev" }
    else { Write-Check 'env' 'FAIL' "host not clean: $ev" }
}

function Invoke-Fresh {
    <# Checks 1, 2, 3, 5, 6, 7 and 8 on a clean host, plus the version and the unused-file warning. #>
    $v = Invoke-Native (Join-Path $ZipDir 'fips.exe') @('--version')
    $want = "fips $ExpectVersion"
    # --version prints a second line naming the target; the version is the first.
    $first = ($v.StdOut -split "`r?`n")[0].Trim()
    if (($v.Code -eq 0) -and ($first -eq $want)) { Write-Check 'version' 'PASS' "fips.exe --version: $first" }
    else { Write-Check 'version' 'FAIL' "exit $($v.Code); got '$first', want '$want'" }

    $ic = (Invoke-Native $Icacls @("$env:SystemDrive\")).Out
    Save-Text 'icacls-C-root.txt' $ic
    Write-Check '7-icacls-root' 'DATA' "runner, not a desktop host: icacls $env:SystemDrive\ = $ic; C:\etc exists before test=$(Test-Path "$env:SystemDrive\etc")"

    Write-Host (New-StandardUser)
    $peerKey = New-Key
    $otherKey = New-Key

    # Check 1: fresh install.
    $r = Invoke-Installer $ZipDir 'fresh'
    $dir = if (Test-Path -LiteralPath $ConfigDir) { Test-Restricted $ConfigDir $false } else { $null }
    $okOut = $r.Out.Contains("Restricted $ConfigDir to SYSTEM and Administrators") -and $r.Out.Contains('FIPS service installed successfully')
    if (($r.Code -eq 0) -and $okOut -and $dir -and $dir.Ok) {
        Write-Check '1-fresh' 'PASS' "exit 0; 'Restricted ... to SYSTEM and Administrators' and 'installed successfully' printed; dir $($dir.Summary)"
    } else {
        $ds = if ($dir) { $dir.Summary } else { 'config dir absent' }
        Write-Check '1-fresh' 'FAIL' "exit $($r.Code); exception: $($r.Exception); dir $ds"
        throw 'fresh install failed; later checks depend on it'
    }
    Save-Text 'icacls-configdir-fresh.txt' $dir.Icacls

    # Check 2: both peer files, empty, restricted, owned by Administrators.
    $ev = @(); $ok = $true
    foreach ($n in @('peers.allow', 'peers.deny')) {
        $p = "$ConfigDir\$n"
        if (-not (Test-Path -LiteralPath $p)) { $ok = $false; $ev += "$n missing"; continue }
        $len = (Get-Item -LiteralPath $p).Length
        $t = Test-Restricted $p $true
        Save-Text "icacls-$n-fresh.txt" $t.Icacls
        if (($len -ne 0) -or -not $t.Ok) { $ok = $false }
        $ev += "$n len=$len $($t.Summary)"
    }
    if ($ok) { Write-Check '2-files' 'PASS' ($ev -join '; ') } else { Write-Check '2-files' 'FAIL' ($ev -join '; ') }

    # Check 1: rerun over the fresh install, service not started.
    $r = Invoke-Installer $ZipDir 'rerun'
    $dir = Test-Restricted $ConfigDir $false
    if (($r.Code -eq 0) -and $r.Out.Contains('FIPS service installed successfully') -and $dir.Ok) {
        Write-Check '1-rerun' 'PASS' "exit 0; dir $($dir.Summary)"
    } else {
        Write-Check '1-rerun' 'FAIL' "exit $($r.Code); exception: $($r.Exception); dir $($dir.Summary)"
    }

    # Check 8: which config the service loads after a fresh install, no reboot.
    $machineVar = [Environment]::GetEnvironmentVariable('FIPS_CONFIG', 'Machine')
    $st = Start-FipsService
    if (-not $st.Status) { throw "service did not answer on its control port after Start-Service (state $($st.State)): $($st.ScOut)" }
    $svcNpub = $st.Status.npub
    $all = Get-LogLines
    $loaded = @($all | Where-Object { ($_ -like '*Loaded config file*') -or ($_ -like '*No config files found*') })
    if ($loaded.Count -gt 0) {
        Write-Check '8-loaded-config' 'DATA' "machine FIPS_CONFIG=$machineVar; service version=$($st.Status.version); service log: $($loaded -join ' || ')"
    } else {
        Write-Check '8-loaded-config' 'FAIL' "no 'Loaded config file' or 'No config files found' line in $ServiceLog"
    }

    # Healthy path for the warnings: nothing in \etc\fips, so neither is logged.
    $w = Get-EtcWarnings $all
    if (($w.Count -eq 0) -and ($st.Status.version -eq $ExpectVersion)) {
        Write-Check 'fresh-no-etc-warning' 'PASS' "no \etc\fips warning in the service log with \etc\fips absent=$(-not (Test-Path $LegacyDir)); version=$($st.Status.version)"
    } else {
        Write-Check 'fresh-no-etc-warning' 'FAIL' "version=$($st.Status.version) want $ExpectVersion; warnings: $($w -join ' || ')"
    }

    # Check 2: the service reads the ProgramData files and is open by default.
    $w = Wait-AclShow { param($a) ($a.allow_file -eq "$ConfigDir\peers.allow") -and ($a.deny_file -eq "$ConfigDir\peers.deny") -and ($a.effective_mode -eq 'default_open') } 10
    if ($w.Ok) { Write-Check '2-acl-show' 'PASS' (Format-Acl $w.Acl) } else { Write-Check '2-acl-show' 'FAIL' (Format-Acl $w.Acl) }

    # Baseline: the test peer connects before anything is planted.
    Start-TestPeer $peerKey $svcNpub
    $c = Wait-PeerConnected $svcNpub $peerKey.Npub 60
    if ($c.PeerSees -and $c.ServiceSees) {
        Write-Check 'baseline-connect' 'PASS' "test peer $($peerKey.Npub) and service $svcNpub list each other"
    } else {
        Write-Check 'baseline-connect' 'FAIL' "peer lists service=$($c.PeerSees) service lists peer=$($c.ServiceSees)"
        throw 'test peer does not connect with nothing planted; check 3 cannot be judged'
    }

    # Check 3: lists planted in \etc\fips by the standard user are not applied.
    $plantEv = @()
    $asStd = $true
    try {
        $d = Write-AsStandardUser "$LegacyDir\peers.deny" "ALL`r`n"
        $a = Write-AsStandardUser "$LegacyDir\peers.allow" "$($otherKey.Npub)`r`n"
        $asStd = $d.AsStd -and $a.AsStd
        $plantEv += "planted by $($d.Who); peers.deny owner=$($d.Owner) peers.allow owner=$($a.Owner) (standard user sid $StdSid)"
    } catch {
        $asStd = $false
        $plantEv += "acting as the standard user failed: $($_.Exception.GetType().FullName): $($_.Exception.Message); planted as administrator instead"
        New-Item -ItemType Directory -Force -Path $LegacyDir | Out-Null
        Set-Content -LiteralPath "$LegacyDir\peers.deny" -Value 'ALL' -Encoding ASCII
        Set-Content -LiteralPath "$LegacyDir\peers.allow" -Value $otherKey.Npub -Encoding ASCII
    }
    Start-Sleep -Seconds 5
    Start-TestPeer $peerKey $svcNpub
    $c = Wait-PeerConnected $svcNpub $peerKey.Npub 60
    $acl = Get-AclShow
    $ev = "$($plantEv -join ' ') ; restarted test peer connects: peer=$($c.PeerSees) service=$($c.ServiceSees) ; $(Format-Acl $acl)"
    if ($asStd -and $c.PeerSees -and $c.ServiceSees -and (Test-Open $acl)) { Write-Check '3-plant' 'PASS' $ev }
    elseif (-not $asStd) { Write-Check '3-plant' 'NOTRUN' "not planted as a standard user; $ev" }
    else { Write-Check '3-plant' 'FAIL' $ev }

    # Check 3, control: the current deny list does reject the test peer, so
    # the connections above and below show no list in force.
    Stop-TestPeer
    $mark = (Get-LogLines).Count
    Set-Content -LiteralPath "$ConfigDir\peers.deny" -Value $peerKey.Npub -Encoding ASCII
    $w = Wait-AclShow { param($a) @($a.deny_entries) -contains $peerKey.Npub } 20
    Start-TestPeer $peerKey $svcNpub
    $rejected = Wait-LogLine $mark @('Rejected peer by ACL', $peerKey.Npub) 45
    Start-Sleep -Seconds 5
    $c = Test-PeerConnected $svcNpub $peerKey.Npub
    $ev = "$(Format-Acl $w.Acl) ; rejection: $rejected ; peer lists service=$($c.PeerSees) service lists peer=$($c.ServiceSees)"
    if ($w.Ok -and $rejected -and -not $c.PeerSees) { Write-Check '3-current-enforced' 'PASS' $ev } else { Write-Check '3-current-enforced' 'FAIL' $ev }

    # Check 3: with the current deny list removed, the reload drops its entry
    # and does not fall back to the one in \etc\fips, which denies everyone.
    Stop-TestPeer
    Remove-Item -LiteralPath "$ConfigDir\peers.deny" -Force
    $w = Wait-AclShow { param($a) Test-Open $a } 20
    $mark = (Get-LogLines).Count
    Start-Sleep -Seconds 5
    Start-TestPeer $peerKey $svcNpub
    $c = Wait-PeerConnected $svcNpub $peerKey.Npub 60
    $acl = Get-AclShow
    $rej = @(Find-Lines (Get-LogSince $mark) 'Rejected peer by ACL')
    $ev = "$ConfigDir\peers.deny removed, $LegacyDir\peers.deny holds ALL; $(Format-Acl $acl) ; peer lists service=$($c.PeerSees) service lists peer=$($c.ServiceSees) ; rejections since: $($rej.Count)"
    if ($w.Ok -and (Test-Open $acl) -and $c.PeerSees -and $c.ServiceSees -and ($rej.Count -eq 0)) { Write-Check '3-no-fallback' 'PASS' $ev }
    else { Write-Check '3-no-fallback' 'FAIL' $ev }
    Stop-TestPeer
    New-Item -ItemType File -Path "$ConfigDir\peers.deny" | Out-Null

    # Check 3: the next start names both lists.
    Stop-FipsService
    $mark = (Get-LogLines).Count
    $st = Start-FipsService
    $since = Get-LogSince $mark
    $named = Get-EtcNamed $since
    $ev = "files in $LegacyDir`: $(Get-EtcFiles); named in warnings: $named; $((Get-EtcWarnings $since) -join ' || ')"
    if ($st.Status -and ($named -eq 'peers.allow,peers.deny')) { Write-Check '3-start-warning' 'PASS' $ev } else { Write-Check '3-start-warning' 'FAIL' $ev }

    # Check 5: a legacy list written by a standard user while the current files exist.
    Stop-FipsService
    $plant = $null
    try { $plant = Write-AsStandardUser "$LegacyDir\peers.deny" "ALL`r`n" } catch { $plant = $null }
    $before = @{}
    foreach ($n in @('peers.allow', 'peers.deny')) { $before[$n] = Get-FileState "$ConfigDir\$n" }
    $r = Invoke-Installer $ZipDir 'check5'
    $same = $true; $ev = @()
    foreach ($n in @('peers.allow', 'peers.deny')) {
        $after = Get-FileState "$ConfigDir\$n"
        if ($after -ne $before[$n]) { $same = $false }
        $ev += "$n before [$($before[$n])] after [$after]"
    }
    $who = if ($plant) { "legacy peers.deny written by $($plant.Who), owner $($plant.Owner)" } else { 'legacy peers.deny could not be written as the standard user' }
    $ev = "exit $($r.Code); $who; $($ev -join '; ')"
    if (($r.Code -eq 0) -and $same -and $plant -and $plant.AsStd) { Write-Check '5-legacy-with-current' 'PASS' $ev }
    elseif (-not ($plant -and $plant.AsStd) -and ($r.Code -eq 0) -and $same) { Write-Check '5-legacy-with-current' 'NOTRUN' "not as a standard user; $ev" }
    else { Write-Check '5-legacy-with-current' 'FAIL' "$ev; exception: $($r.Exception)" }

    # Check 6: an entry in peers.allow survives a rerun.
    Set-Content -LiteralPath "$ConfigDir\peers.allow" -Value $otherKey.Npub -Encoding ASCII
    $before = Get-FileState "$ConfigDir\peers.allow"
    $r = Invoke-Installer $ZipDir 'check6'
    $after = Get-FileState "$ConfigDir\peers.allow"
    $content = (Get-Content -LiteralPath "$ConfigDir\peers.allow" -Raw).Trim()
    $t = Test-Restricted "$ConfigDir\peers.allow" $true
    $st = Start-FipsService
    $acl = Get-AclShow
    $loadedEntry = $acl -and (@($acl.allow_entries) -contains $otherKey.Npub)
    $ev = "exit $($r.Code); before [$before] after [$after]; content=$content; $($t.Summary); service $(Format-Acl $acl)"
    if (($r.Code -eq 0) -and ($before -eq $after) -and ($content -eq $otherKey.Npub) -and $loadedEntry) { Write-Check '6-rerun-keeps-entry' 'PASS' $ev }
    else { Write-Check '6-rerun-keeps-entry' 'FAIL' "$ev; exception: $($r.Exception)" }

    # A rerun while the service is running.
    $p = Get-ServiceProcess
    $r = Invoke-Installer $ZipDir 'service-running'
    $now = Get-ServiceProcess
    $state = "$((Get-Service -Name fips).Status)"
    $ev = "exit $($r.Code); installer expected to stop the service=$InstallerStops; service process before pid $($p.Id), after pid $($now.Id); state=$state; exception: $($r.Exception)"
    $ok = if ($InstallerStops) { ($r.Code -eq 0) -and $p -and $now -and ($now.Id -ne $p.Id) -and ($state -eq 'Running') }
    else { (Test-InUseFailure $r) -and $p -and ($now.Id -eq $p.Id) }
    if ($ok) { Write-Check 'rerun-service-running' 'PASS' $ev } else { Write-Check 'rerun-service-running' 'FAIL' $ev }

    # Check 8, discriminator: a config planted at \etc\fips by the standard user.
    Stop-FipsService
    $mark = (Get-LogLines).Count
    $plant = $null
    $yaml = Get-Content -LiteralPath (Join-Path $ZipDir 'fips.yaml') -Raw
    try { $plant = Write-AsStandardUser "$LegacyDir\fips.yaml" $yaml } catch { Write-Host "marker as standard user failed: $($_.Exception.Message)" }
    if (-not $plant) { Set-Content -LiteralPath "$LegacyDir\fips.yaml" -Value $yaml -Encoding ASCII }
    $st = Start-FipsService
    $since = Get-LogSince $mark
    $loaded = @(Find-Lines $since 'Loaded config file')
    $by = if ($plant) { "written by $($plant.Who), owner $($plant.Owner)" } else { 'written by the administrator' }
    $ev = "$LegacyDir\fips.yaml $by; the service then logged: $($loaded -join ' || ')"
    if ($st.Status -and ($loaded.Count -eq 1) -and ($loaded[0] -like "*$ConfigDir\fips.yaml*") -and (@(Get-EtcLoads $since).Count -eq 0)) { Write-Check '8-marker-ignored' 'PASS' $ev }
    else { Write-Check '8-marker-ignored' 'FAIL' $ev }

    $named = Get-EtcNamed $since
    $ev = "files in $LegacyDir`: $(Get-EtcFiles); named in warnings: $named; $((Get-EtcWarnings $since) -join ' || ')"
    if ($named -eq 'fips.yaml,peers.allow,peers.deny') { Write-Check '8-warning' 'PASS' $ev } else { Write-Check '8-warning' 'FAIL' $ev }
    Stop-FipsService
}

function Invoke-Legacy {
    <# Check 4: the installer stops on a legacy peer list with no current file. #>
    $peerKey = New-Key

    # On a clean host.
    $pre = "before: configdir=$(Test-Path $ConfigDir) installdir=$(Test-Path $InstallDir) service=$([bool](Get-Service fips -ErrorAction SilentlyContinue))"
    New-Item -ItemType Directory -Force -Path $LegacyDir | Out-Null
    Set-Content -LiteralPath "$LegacyDir\peers.deny" -Value $peerKey.Npub -Encoding ASCII
    $r = Invoke-Installer $ZipDir 'check4-clean'
    $msg = $r.Out.Contains("$LegacyDir\peers.deny exists and $ConfigDir\peers.deny does not")
    $noPeer = -not (Test-Path "$ConfigDir\peers.allow") -and -not (Test-Path "$ConfigDir\peers.deny")
    $noBin = -not (Test-Path "$InstallDir\fips.exe") -and -not (Test-Path "$InstallDir\fipsctl.exe") -and -not (Test-Path "$InstallDir\fipstop.exe")
    $noSvc = -not [bool](Get-Service fips -ErrorAction SilentlyContinue)
    $noVar = -not [Environment]::GetEnvironmentVariable('FIPS_CONFIG', 'Machine')
    $left = if (Test-Path $ConfigDir) { "configdir left: $((Test-Restricted $ConfigDir $false).Summary) entries=$(@(Get-ChildItem $ConfigDir -Force).Count)" } else { 'no configdir' }
    $ev = "$pre; exit $($r.Code); refusal message=$msg; no peer file=$noPeer; no binaries=$noBin; no service=$noSvc; no FIPS_CONFIG=$noVar; $left; exception: $($r.Exception)"
    if (($r.Code -ne 0) -and $msg -and $noPeer -and $noBin -and $noSvc -and $noVar) { Write-Check '4-clean-host-refusal' 'PASS' $ev }
    else { Write-Check '4-clean-host-refusal' 'FAIL' $ev }

    # Move the file in and rerun: its ACL is reset and its entry enforced.
    Move-Item -LiteralPath "$LegacyDir\peers.deny" -Destination "$ConfigDir\peers.deny"
    $moved = Get-AclReport "$ConfigDir\peers.deny"
    Save-Text 'icacls-peers.deny-moved-in.txt' $moved.Icacls
    $before = (Get-FileHash "$ConfigDir\peers.deny" -Algorithm SHA256).Hash
    $r = Invoke-Installer $ZipDir 'check4-moved-in'
    $t = Test-Restricted "$ConfigDir\peers.deny" $true
    Save-Text 'icacls-peers.deny-after-rerun.txt' $t.Icacls
    $after = (Get-FileHash "$ConfigDir\peers.deny" -Algorithm SHA256).Hash
    $st = Start-FipsService
    $ok = ($r.Code -eq 0) -and $t.Ok -and ($before -eq $after) -and $st.Status
    $rej = $null; $acl = $null; $c = $null
    if ($st.Status) {
        $acl = Get-AclShow
        $mark = (Get-LogLines).Count
        Start-TestPeer $peerKey $st.Status.npub
        $rej = Wait-LogLine $mark @('Rejected peer by ACL', $peerKey.Npub) 45
        Start-Sleep -Seconds 5
        $c = Test-PeerConnected $st.Status.npub $peerKey.Npub
        Stop-TestPeer
        $ok = $ok -and $rej -and (@($acl.deny_entries) -contains $peerKey.Npub) -and -not $c.PeerSees
    }
    $ev = "moved-in acl before rerun: owner=$($moved.Owner) rules=[$($moved.Text)]; rerun exit $($r.Code); after: $($t.Summary); content unchanged=$($before -eq $after); " +
        "$(Format-Acl $acl); rejection: $rej; peer lists service=$($c.PeerSees) service lists peer=$($c.ServiceSees); exception: $($r.Exception)"
    if ($ok) { Write-Check '4-moved-in' 'PASS' $ev } else { Write-Check '4-moved-in' 'FAIL' $ev }

    # Over an existing install: binaries and service are left as they were.
    Stop-FipsService
    $s = Set-InstallSentinels
    Remove-Item -LiteralPath "$ConfigDir\peers.deny" -Force
    Set-Content -LiteralPath "$LegacyDir\peers.deny" -Value $peerKey.Npub -Encoding ASCII
    $r = Invoke-Installer $ZipDir 'check4-existing'
    $msg = $r.Out.Contains("$LegacyDir\peers.deny exists and $ConfigDir\peers.deny does not")
    $noPeer = -not (Test-Path "$ConfigDir\peers.deny")
    $same = Test-InstallSentinels $s
    $ev = "exit $($r.Code); refusal message=$msg; no current peers.deny=$noPeer; binaries untouched (write time still 2001-01-01)=$($same.Bin); service description and config unchanged=$($same.Svc); exception: $($r.Exception)"
    if (($r.Code -ne 0) -and $msg -and $noPeer -and $same.Bin -and $same.Svc) { Write-Check '4-existing-install-refusal' 'PASS' $ev }
    else { Write-Check '4-existing-install-refusal' 'FAIL' $ev }
}

function Set-InstallSentinels {
    <# Mark the installed binaries and the service so a later rerun's changes show. #>
    $sentinel = [DateTime]::new(2001, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    foreach ($b in @('fips.exe', 'fipsctl.exe', 'fipstop.exe')) { (Get-Item "$InstallDir\$b").LastWriteTimeUtc = $sentinel }
    [void](Invoke-Native $Sc @('description', 'fips', 'sentinel-description'))
    [pscustomobject]@{ Time = $sentinel; Qc = (Invoke-Native $Sc @('qc', 'fips')).Out }
}

function Test-InstallSentinels {
    <# Whether the binaries and the service still carry the sentinels. #>
    param($S)
    $bin = $true
    foreach ($b in @('fips.exe', 'fipsctl.exe', 'fipstop.exe')) { if ((Get-Item "$InstallDir\$b").LastWriteTimeUtc -ne $S.Time) { $bin = $false } }
    $desc = (Invoke-Native $Sc @('qdescription', 'fips')).Out
    $qc = (Invoke-Native $Sc @('qc', 'fips')).Out
    [pscustomobject]@{ Bin = $bin; Svc = ($desc.Contains('sentinel-description') -and ($qc -eq $S.Qc)) }
}

function Invoke-KeyRefusal {
    <# A console run with files in \etc\fips, then the \etc\fips\fips.key refusal and its control. #>
    $key = New-Key
    $keyMsg = "$LegacyDir\fips.key exists and $ConfigDir\fips.key does not"

    # A run with no -c finds a config, key and peer lists only in \etc\fips.
    # FIPS_CONFIG is unset (the env check), the working directory is empty and
    # C:\ProgramData\fips does not exist. It must use none of them, so the
    # control port that config names stays silent. A node on built-in defaults
    # has no transport and exits, so the log is what is judged.
    New-Item -ItemType Directory -Force -Path $LegacyDir | Out-Null
    Set-Content -LiteralPath "$LegacyDir\fips.yaml" -Value (New-NodeYaml 2290 21390) -Encoding ASCII
    Set-Content -LiteralPath "$LegacyDir\fips.key" -Value $key.Nsec -Encoding ASCII
    Set-Content -LiteralPath "$LegacyDir\peers.allow" -Value $key.Npub -Encoding ASCII
    Set-Content -LiteralPath "$LegacyDir\peers.deny" -Value 'ALL' -Encoding ASCII
    $before = Get-EtcHashes
    Remove-Item Env:FIPS_CONFIG -ErrorAction SilentlyContinue
    $c = Start-Console (Join-Path $SysOut 'etc-search') @()
    $s = Wait-Status (Join-Path $ZipDir 'fipsctl.exe') '21390' 15
    $ended = $c.Proc.HasExited
    Stop-Console $c
    $lines = @(Get-Content -LiteralPath $c.Out -Encoding UTF8) + @(Get-Content -LiteralPath $c.Err -Encoding UTF8)
    $none = @(Find-Lines $lines 'No config files found, using defaults')
    $loads = Get-EtcLoads $lines
    $named = Get-EtcNamed $lines
    $same = (Get-EtcHashes) -eq $before
    $end = @($lines | Where-Object { $_ -match ' ERROR ' }) -join ' || '
    $ev = "console fips with no -c: answered on that config's control port=$([bool]$s); '$($none -join ' || ')'; \etc\fips loads: $($loads.Count); its npub in the log=$([bool]@(Find-Lines $lines $key.Npub).Count); named in warnings: $named; files unchanged=$same; exited by itself=$ended $end; $((Get-EtcWarnings $lines) -join ' || ')"
    if (-not $s -and ($none.Count -eq 1) -and ($loads.Count -eq 0) -and (@(Find-Lines $lines $key.Npub).Count -eq 0) -and ($named -eq ($EtcNames -join ',')) -and $same) { Write-Check 'etc-ignored' 'PASS' $ev }
    else { Write-Check 'etc-ignored' 'FAIL' $ev }

    # Control: the same file named with -c is loaded with the key beside it,
    # so the config was usable. Only the peer lists are then reported.
    $c = Start-Console (Join-Path $SysOut 'etc-control') @('-c', "$LegacyDir\fips.yaml")
    $s = Wait-Status (Join-Path $ZipDir 'fipsctl.exe') '21390' 30
    Start-Sleep -Seconds 2
    Stop-Console $c
    $lines = @(Get-Content -LiteralPath $c.Out -Encoding UTF8) + @(Get-Content -LiteralPath $c.Err -Encoding UTF8)
    $named = Get-EtcNamed $lines
    $ev = "console fips with -c $LegacyDir\fips.yaml: answered=$([bool]$s) npub=$($s.npub) want $($key.Npub); \etc\fips loads: $((Get-EtcLoads $lines) -join ' || '); named in warnings: $named"
    if ($s -and ($s.npub -eq $key.Npub) -and (@(Get-EtcLoads $lines).Count -gt 0) -and ($named -eq 'peers.allow,peers.deny')) { Write-Check 'etc-named-control' 'PASS' $ev }
    else { Write-Check 'etc-named-control' 'FAIL' $ev }

    # Leave only the key and config in \etc\fips, and no C:\ProgramData\fips:
    # the first run writes its public key there.
    Remove-Item -LiteralPath "$LegacyDir\peers.allow", "$LegacyDir\peers.deny" -Force
    if (Test-Path -LiteralPath $ConfigDir) { Remove-Item -LiteralPath $ConfigDir -Recurse -Force }

    # The refusal on a clean host: \etc\fips\fips.key exists, the current one does not.
    $r = Invoke-Installer $ZipDir 'key-clean'
    $msg = $r.Out.Contains($keyMsg)
    $persistNamed = $r.Out.Contains('node.identity.persistent: true')
    $noPeer = -not (Test-Path "$ConfigDir\peers.allow") -and -not (Test-Path "$ConfigDir\peers.deny")
    $noBin = -not (Test-Path "$InstallDir\fips.exe") -and -not (Test-Path "$InstallDir\fipsctl.exe") -and -not (Test-Path "$InstallDir\fipstop.exe")
    $noCfg = -not (Test-Path "$ConfigDir\fips.yaml")
    $noSvc = -not [bool](Get-Service fips -ErrorAction SilentlyContinue)
    $noVar = -not [Environment]::GetEnvironmentVariable('FIPS_CONFIG', 'Machine')
    $keyKept = (Test-Path "$LegacyDir\fips.key") -and -not (Test-Path "$ConfigDir\fips.key")
    $ev = "exit $($r.Code); refusal message=$msg; names persistent=$persistNamed; no peer file=$noPeer; no binaries=$noBin; no config=$noCfg; no service=$noSvc; no FIPS_CONFIG=$noVar; key left where it was=$keyKept; exception: $($r.Exception)"
    if (($r.Code -ne 0) -and $msg -and $persistNamed -and $noPeer -and $noBin -and $noCfg -and $noSvc -and $noVar -and $keyKept) { Write-Check 'key-clean-host-refusal' 'PASS' $ev }
    else { Write-Check 'key-clean-host-refusal' 'FAIL' $ev }

    # Control: with a key at both paths the installer proceeds.
    Copy-Item -LiteralPath "$LegacyDir\fips.key" -Destination "$ConfigDir\fips.key"
    $r = Invoke-Installer $ZipDir 'key-both'
    $ok = ($r.Code -eq 0) -and $r.Out.Contains('FIPS service installed successfully') -and -not $r.Out.Contains($keyMsg) -and
        (Test-Path "$InstallDir\fips.exe") -and [bool](Get-Service fips -ErrorAction SilentlyContinue)
    $ev = "exit $($r.Code); installed=$(Test-Path "$InstallDir\fips.exe"); service=$([bool](Get-Service fips -ErrorAction SilentlyContinue)); refusal printed=$($r.Out.Contains($keyMsg)); exception: $($r.Exception)"
    if ($ok) { Write-Check 'key-both-present-proceeds' 'PASS' $ev } else { Write-Check 'key-both-present-proceeds' 'FAIL' $ev }

    # The refusal over an existing install leaves the install as it was.
    $s = Set-InstallSentinels
    Remove-Item -LiteralPath "$ConfigDir\fips.key" -Force
    $varBefore = [Environment]::GetEnvironmentVariable('FIPS_CONFIG', 'Machine')
    $r = Invoke-Installer $ZipDir 'key-existing'
    $msg = $r.Out.Contains($keyMsg)
    $same = Test-InstallSentinels $s
    $noKey = -not (Test-Path "$ConfigDir\fips.key")
    $ev = "exit $($r.Code); refusal message=$msg; binaries untouched=$($same.Bin); service description and config unchanged=$($same.Svc); no current key created=$noKey; FIPS_CONFIG before=$varBefore; exception: $($r.Exception)"
    if (($r.Code -ne 0) -and $msg -and $same.Bin -and $same.Svc -and $noKey) { Write-Check 'key-existing-install-refusal' 'PASS' $ev }
    else { Write-Check 'key-existing-install-refusal' 'FAIL' $ev }
}

function Invoke-Upgrade {
    <# Install the previous release with its installer and a persistent key, upgrade it, and compare addresses. #>
    $r = Invoke-Installer $OldZipDir 'old'
    if ($r.Code -eq 0) { Write-Check 'upgrade-old-install' 'PASS' 'previous release installer exit 0' }
    else { Write-Check 'upgrade-old-install' 'FAIL' "exit $($r.Code); exception: $($r.Exception)"; throw 'previous release install failed' }
    if ($Variant -eq 'etcpeers') { Invoke-UpgradeEtcPeers; return }

    Set-Content -LiteralPath "$ConfigDir\fips.yaml" -Value (Get-PersistentYaml $OldZipDir) -Encoding ASCII
    $st1 = Start-FipsService
    Stop-FipsService
    $st2 = Start-FipsService
    $a1 = if ($st1.Status) { $st1.Status.ipv6_addr } else { $null }
    $a2 = if ($st2.Status) { $st2.Status.ipv6_addr } else { $null }
    $hasKey = Test-Path "$ConfigDir\fips.key"
    $ev = "persistent: true in $ConfigDir\fips.yaml; previous version=$($st1.Status.version) address=$a1, after restart $a2; $ConfigDir\fips.key present=$hasKey"
    $oldOk = (-not $OldVersion) -or ($st1.Status.version -eq $OldVersion)
    $ev += "; want previous version $OldVersion"
    if ($a1 -and ($a1 -eq $a2) -and $hasKey -and $oldOk) { Write-Check 'upgrade-old-persistent' 'PASS' $ev }
    else { Write-Check 'upgrade-old-persistent' 'FAIL' $ev; throw 'previous release did not run with a persistent key; the upgrade cannot be judged' }

    if ($Variant -eq 'literal') { Invoke-UpgradeLiteral $a1; return }
    if ($Variant -eq 'steps') { Invoke-UpgradeSteps $a1; return }
    if ($Variant -eq 'running') { Invoke-UpgradeRunning $a1; return }

    # Stop the service and wait for its process, run the installer, start it.
    Stop-FipsService
    $r = Invoke-Installer $ZipDir 'upgrade'
    $binNew = (Get-FileHash "$InstallDir\fips.exe").Hash -eq (Get-FileHash (Join-Path $ZipDir 'fips.exe')).Hash
    if (($r.Code -eq 0) -and $binNew -and $r.Out.Contains('Config already exists, preserving')) { Write-Check 'upgrade-new-install' 'PASS' 'exit 0; installed fips.exe matches the zip under test; config preserved' }
    else { Write-Check 'upgrade-new-install' 'FAIL' "exit $($r.Code); binary replaced=$binNew; exception: $($r.Exception)"; throw 'install over the previous release failed' }

    # The installer starts only a service it stopped itself.
    $state = "$((Get-Service -Name fips).Status)"
    $ev = "service stopped before the installer ran; state after it: $state"
    if ($state -eq 'Stopped') { Write-Check 'upgrade-stays-stopped' 'PASS' $ev } else { Write-Check 'upgrade-stays-stopped' 'FAIL' $ev }

    # The existing registration already names the installed fips.exe, so the
    # service is updated and no binary path change is printed.
    $updated = $r.Out.Contains("Service 'fips' updated.")
    $wasLine = $r.Out.Contains('Binary path was:')
    $ev = "'Service 'fips' updated.' printed=$updated; 'Binary path was:' printed=$wasLine"
    if ($updated -and -not $wasLine) { Write-Check 'upgrade-updated' 'PASS' $ev } else { Write-Check 'upgrade-updated' 'FAIL' $ev }

    $mark = (Get-LogLines).Count
    $st3 = Start-FipsService
    $a3 = if ($st3.Status) { $st3.Status.ipv6_addr } else { $null }
    $since = Get-LogSince $mark
    $keyLine = @(Find-Lines $since 'Loaded persistent identity from key file' | Where-Object { $_ -like "*$ConfigDir\fips.key*" })
    $ident = @($since | Where-Object { $_ -match 'config|identity|key file| WARN ' })
    $ev = "previous address=$a1; after upgrade: version=$($st3.Status.version) address=$a3 service state=$($st3.State); service log: $($ident -join ' || ')"
    if ($a3 -and ($a3 -eq $a1) -and ($st3.State -eq 'Running') -and ($st3.Status.version -eq $ExpectVersion) -and ($keyLine.Count -gt 0)) { Write-Check 'upgrade-address' 'PASS' $ev }
    else { Write-Check 'upgrade-address' 'FAIL' $ev }

    $w = Get-EtcWarnings $since
    if ($w.Count -eq 0) { Write-Check 'upgrade-no-etc-warning' 'PASS' 'no \etc\fips warning after the upgrade' }
    else { Write-Check 'upgrade-no-etc-warning' 'FAIL' "warnings: $($w -join ' || ')" }

    $bp = Get-BinaryPath
    $ev = "BINARY_PATH_NAME=$bp; START_TYPE=$(Get-StartType); running fips processes: $(Get-FipsProcessPaths)"
    if (Test-Repointed $bp) { Write-Check 'upgrade-qc-after' 'PASS' $ev } else { Write-Check 'upgrade-qc-after' 'FAIL' $ev }
}

function Start-TunNode {
    <# Give the previous release wintun.dll, start it, and connect a test peer to it. #>
    param([string]$Address, $PeerKey)
    Stop-FipsService
    Copy-Item -LiteralPath $WintunDll -Destination $InstallDir
    $st = (Start-FipsService).Status
    $t = Wait-Tun $Address
    Start-TestPeer $PeerKey $st.npub
    $c = Wait-PeerConnected $st.npub $PeerKey.Npub 60
    $connected = $c.PeerSees -and $c.ServiceSees
    [pscustomobject]@{
        Ok = $t.Ok -and $connected -and ($st.version -eq $OldVersion)
        Summary = "version=$($st.version); $($t.Summary); test peer connected=$connected"
    }
}

function Invoke-UpgradeLiteral {
    <# sc.exe stop, the installer and sc.exe start run back to back over a node with a TUN and a connected peer, then again over this release. #>
    param([string]$Address)
    $peerKey = New-Key
    $n = Start-TunNode $Address $peerKey
    if ($n.Ok) { Write-Check 'literal-old-tun' 'PASS' $n.Summary } else { Write-Check 'literal-old-tun' 'FAIL' $n.Summary }

    $u = Invoke-NotesUpgrade 'upgrade'
    if ($u.Expected) { Write-Check 'literal-install' 'PASS' $u.Summary } else { Write-Check 'literal-install' 'FAIL' $u.Summary }
    Repair-NotesUpgrade $u 'literal-upgrade'

    $s = Start-ByNotes
    $ev = "sc.exe start exit $($s.Code); state=$($s.State) version=$($s.Status.version) address=$($s.Status.ipv6_addr), before the upgrade $Address"
    # An installer that stopped the service has already started it again.
    $started = ($s.Code -eq 0) -or ($InstallerStops -and ($s.Code -eq $AlreadyRunning))
    if ($started -and ($s.Status.ipv6_addr -eq $Address) -and ($s.Status.version -eq $ExpectVersion)) { Write-Check 'literal-address' 'PASS' $ev }
    else { Write-Check 'literal-address' 'FAIL' $ev }
    $t = Wait-Tun $Address
    $ev = "$($t.Summary); wintun.dll in $InstallDir=$(Test-Path "$InstallDir\wintun.dll"), in the new zip's folder=$(Test-Path (Join-Path $ZipDir 'wintun.dll'))"
    if ($t.Ok) { Write-Check 'literal-tun' 'PASS' $ev } else { Write-Check 'literal-tun' 'FAIL' $ev }

    # The same commands over this release, as its next upgrade will run them.
    $c = Wait-PeerConnected $s.Status.npub $peerKey.Npub 90
    $u = Invoke-NotesUpgrade 'rerun'
    $ev = "test peer connected before the stop=$($c.PeerSees -and $c.ServiceSees); $($u.Summary)"
    if ($u.Expected) { Write-Check 'literal-rerun' 'PASS' $ev } else { Write-Check 'literal-rerun' 'FAIL' $ev }
    Repair-NotesUpgrade $u 'literal-rerun'
    $s = Start-ByNotes
    $t = Wait-Tun $Address
    $ev = "sc.exe start exit $($s.Code); version=$($s.Status.version) address=$($s.Status.ipv6_addr); $($t.Summary)"
    if (($s.Status.ipv6_addr -eq $Address) -and $t.Ok) { Write-Check 'literal-rerun-address' 'PASS' $ev } else { Write-Check 'literal-rerun-address' 'FAIL' $ev }
}

function Invoke-StepsFile {
    <# Run the documented upgrade commands in a new process of this PowerShell and judge them: the
       installer and any sc.exe command exit 0, and the one fips.exe left is a new process of the installed binary. #>
    param([string]$Label)
    $steps = Join-Path $PSScriptRoot $(if ($InstallerStops) { 'upgrade-steps.txt' } else { 'upgrade-steps-v0.6.0.txt' })
    $record = Join-Path $OutDir "steps-$Label.json"
    $p = Get-ServiceProcess
    if (-not $p) { throw "no service process before the steps ($Label)" }
    $t0 = [DateTime]::UtcNow
    $r = Invoke-Native $PSExe @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'run-steps.ps1'),
        '-Steps', $steps, '-Dir', $ZipDir, '-Record', $record)
    $procs = @(Get-Process -Name fips -ErrorAction SilentlyContinue)
    Save-Text "steps-$Label.output.txt" $r.Out
    Write-Host "---- steps $Label, exit $($r.Code) ----"
    Write-Host $r.Out
    Write-Host '----'
    if (-not (Test-Path -LiteralPath $record)) { throw "the steps left no record ($Label): exit $($r.Code)" }
    $log = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
    $want = @(Get-Content -LiteralPath $steps | Where-Object { $_.Trim() })
    $ran = @($log | ForEach-Object { $_.line })
    if (($ran -join "`n") -cne ($want -join "`n")) { throw "the steps that ran are not the ones in the file ($Label)" }
    $at = { param([long]$Ticks) ($Ticks - $t0.Ticks) / 1e7 }
    $timeline = @($log | ForEach-Object {
            "[{0:N2}-{1:N2} s exit={2} errors={3}] {4}" -f (& $at $_.begin), (& $at $_.end), $_.exit, $_.errors, $_.line }) -join ' ; '

    $gone = $p.WaitForExit(0)
    $exitTicks = if ($gone) { $p.ExitTime.ToUniversalTime().Ticks } else { [long]::MaxValue }
    $exitCode = 'unread'
    if ($gone) { try { $exitCode = "$($p.ExitCode)" } catch { $exitCode = "unread: $($_.Exception.Message)" } }
    $exited = if ($gone) { '{0:N2} s, exit code {1}' -f (& $at $exitTicks), $exitCode } else { 'still running after the steps' }

    $inst = @($log | Where-Object { $_.line -like '*install-service.ps1*' })[0]
    $start = @($log | Where-Object { $_.line -like 'sc.exe start*' })[0]
    $stop = @($log | Where-Object { $_.line -like 'sc.exe stop*' })[0]
    $kill = @($log | Where-Object { $_.line -like 'Stop-Process*' })[0]
    $binNew = (Test-Path "$InstallDir\fips.exe") -and
        ((Get-FileHash "$InstallDir\fips.exe").Hash -eq (Get-FileHash (Join-Path $ZipDir 'fips.exe')).Hash)
    $left = @($procs | ForEach-Object { "pid $($_.Id) $($_.Path)" }) -join ', '
    $one = ($procs.Count -eq 1) -and ($procs[0].Id -ne $p.Id) -and ($procs[0].Path -eq "$InstallDir\fips.exe")
    # The old process must be gone before the installer begins, unless the installer is what stops it.
    $bound = if ($InstallerStops) { $inst.end } else { $inst.begin }
    $scOk = ((-not $stop) -or ($stop.exit -eq 0)) -and ((-not $start) -or ($start.exit -eq 0))
    $installed = ($inst.exit -eq 0) -and $r.Out.Contains('FIPS service installed successfully') -and $binNew
    [pscustomobject]@{
        Ok = $installed -and $gone -and ($exitTicks -le $bound) -and $scOk -and $one
        Gone = $gone; Proc = $p
        # Whether the old process had to be ended: it was still there when Stop-Process began, or the installer says so.
        Ended = $(if ($kill) { $exitTicks -gt $kill.begin } else { $r.Out.Contains($EndsProcess) })
        Exited = $exited
        Summary = "$timeline; old service process pid $($p.Id) exited at $exited; installed fips.exe is the new one=$binNew; fips.exe processes after the steps: $left"
    }
}

function Complete-Steps {
    <# After steps that failed, end the old process, install again and start, so the next check has a service to look at. #>
    param($U, [string]$Label)
    if ($U.Ok) { return }
    Repair-NotesUpgrade $U $Label
    [void](Invoke-Native 'sc.exe' @('start', 'fips'))
}

function Get-StepsNode {
    <# The service after the steps started it: whether it runs this release under the given address. #>
    param([string]$Address)
    $s = Wait-Status "$InstallDir\fipsctl.exe" '' 90
    $state = "$((Get-Service -Name fips).Status)"
    [pscustomobject]@{
        Ok = ($s.version -eq $ExpectVersion) -and ($s.ipv6_addr -eq $Address) -and ($state -eq 'Running'); Status = $s
        Summary = "state=$state version=$($s.version) address=$($s.ipv6_addr), before the steps $Address; BINARY_PATH_NAME=$(Get-BinaryPath); running: $(Get-FipsProcessPaths)"
    }
}

function Invoke-UpgradeSteps {
    <# The documented upgrade commands over the previous release with a TUN and a connected peer, then over this release with a connected peer. #>
    param([string]$Address)
    # Documented steps may act on every process named fips, as v0.6.0's do, so the peer runs under another name.
    New-Item -ItemType Directory -Force -Path $SysOut | Out-Null
    $script:PeerExe = Join-Path $SysOut 'testpeer.exe'
    Copy-Item -LiteralPath (Join-Path $ZipDir 'fips.exe') -Destination $script:PeerExe
    $peerKey = New-Key
    $n = Start-TunNode $Address $peerKey
    if ($n.Ok) { Write-Check 'steps-old-tun' 'PASS' $n.Summary } else { Write-Check 'steps-old-tun' 'FAIL' $n.Summary }

    $u = Invoke-StepsFile 'old'
    # Over a release whose stop hangs, a run without the hang would not show that the steps end such a service.
    $ev = "old service process had to be ended=$($u.Ended), expected=$OldStopHangs; exited at $($u.Exited)"
    if ($u.Ended -eq [bool]$OldStopHangs) { Write-Check 'steps-old-stop' 'PASS' $ev } else { Write-Check 'steps-old-stop' 'FAIL' $ev }
    if ($u.Ok) { Write-Check 'steps-install' 'PASS' $u.Summary } else { Write-Check 'steps-install' 'FAIL' $u.Summary }
    try {
        $scm = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager' } -MaxEvents 40 |
                Where-Object { $_.Message -like '*fips*' } | ForEach-Object { "$($_.TimeCreated.ToUniversalTime().ToString('o')) id=$($_.Id) $($_.Message)" })
        Save-Text 'steps-old.scm-events.txt' ($scm -join "`n")
        Save-Text 'steps-old.qfailure.txt' (Invoke-Native $Sc @('qfailure', 'fips')).Out
    } catch { Write-Host "reading the service events: $($_.Exception.Message)" }
    Complete-Steps $u 'steps-old'
    $n = Get-StepsNode $Address
    if ($n.Ok) { Write-Check 'steps-runs-new' 'PASS' $n.Summary } else { Write-Check 'steps-runs-new' 'FAIL' $n.Summary }
    $t = Wait-Tun $Address
    if ($t.Ok) { Write-Check 'steps-tun' 'PASS' $t.Summary } else { Write-Check 'steps-tun' 'FAIL' $t.Summary }

    # The same commands over this release, as its next upgrade will run them.
    $c = Wait-PeerConnected $n.Status.npub $peerKey.Npub 120
    $connected = $c.PeerSees -and $c.ServiceSees
    $u = Invoke-StepsFile 'rerun'
    $ev = "test peer connected before the stop=$connected; service process had to be ended=$($u.Ended); exited at $($u.Exited)"
    if ($connected -and $u.Gone -and -not $u.Ended) { Write-Check 'steps-rerun-stop' 'PASS' $ev } else { Write-Check 'steps-rerun-stop' 'FAIL' $ev }
    if ($u.Ok) { Write-Check 'steps-rerun' 'PASS' $u.Summary } else { Write-Check 'steps-rerun' 'FAIL' $u.Summary }
    Complete-Steps $u 'steps-rerun'
    $n = Get-StepsNode $Address
    if ($n.Ok) { Write-Check 'steps-rerun-runs-new' 'PASS' $n.Summary } else { Write-Check 'steps-rerun-runs-new' 'FAIL' $n.Summary }
    $t = Wait-Tun $Address
    if ($t.Ok) { Write-Check 'steps-rerun-tun' 'PASS' $t.Summary } else { Write-Check 'steps-rerun-tun' 'FAIL' $t.Summary }
}

function Invoke-OverRunning {
    <# Run this release's installer over the running service; report whether it stopped it, replaced it and started it again. #>
    param([string]$Label)
    $p = Get-ServiceProcess
    if (-not $p) { throw "no service process before the installer ($Label)" }
    $t0 = Get-Date
    $r = Invoke-Installer $ZipDir $Label
    $took = '{0:N1}' -f ((Get-Date) - $t0).TotalSeconds
    $gone = $p.WaitForExit(0)
    $now = Get-ServiceProcess
    $state = "$((Get-Service -Name fips).Status)"
    $restarted = $gone -and $now -and ($now.Id -ne $p.Id) -and ($state -eq 'Running')
    $binNew = (Get-FileHash "$InstallDir\fips.exe").Hash -eq (Get-FileHash (Join-Path $ZipDir 'fips.exe')).Hash
    [pscustomobject]@{
        Installed = ($r.Code -eq 0) -and $binNew -and $r.Out.Contains('FIPS service installed successfully') -and $restarted
        Restarted = $restarted; Code = $r.Code; Out = $r.Out; Gone = $gone; Ended = $r.Out.Contains($EndsProcess)
        Summary = "exit $($r.Code) after $took s; old service process pid $($p.Id) gone=$gone, ended by the installer=$($r.Out.Contains($EndsProcess)); now pid $($now.Id), state=$state; installed fips.exe is the new one=$binNew; exception: $($r.Exception)"
    }
}

function Invoke-UpgradeRunning {
    <# The installer alone, in this PowerShell, over a running node with a TUN and a connected peer. #>
    param([string]$Address)
    if (-not $InstallerStops) { throw 'this case is for an installer that stops a running service' }
    $peerKey = New-Key
    $n = Start-TunNode $Address $peerKey
    if ($n.Ok) { Write-Check 'running-old-tun' 'PASS' $n.Summary } else { Write-Check 'running-old-tun' 'FAIL' $n.Summary }

    $u = Invoke-OverRunning 'running-old'
    $ev = "ended by the installer=$($u.Ended), expected=$OldStopHangs; gone=$($u.Gone)"
    if ($u.Gone -and ($u.Ended -eq [bool]$OldStopHangs)) { Write-Check 'running-old-stop' 'PASS' $ev } else { Write-Check 'running-old-stop' 'FAIL' $ev }
    if ($u.Installed) { Write-Check 'running-install' 'PASS' $u.Summary }
    else { Write-Check 'running-install' 'FAIL' $u.Summary; throw 'the installer run over the running previous release failed' }

    # The test peer is another fips.exe, started by hand, which the installer must leave alone.
    $ev = "test peer pid $($script:PeerProc.Id) exited=$($script:PeerProc.HasExited)"
    if (-not $script:PeerProc.HasExited) { Write-Check 'running-peer-untouched' 'PASS' $ev } else { Write-Check 'running-peer-untouched' 'FAIL' $ev }
    $n = Get-StepsNode $Address
    if ($n.Ok) { Write-Check 'running-runs-new' 'PASS' $n.Summary } else { Write-Check 'running-runs-new' 'FAIL' $n.Summary }
    $t = Wait-Tun $Address
    if ($t.Ok) { Write-Check 'running-tun' 'PASS' $t.Summary } else { Write-Check 'running-tun' 'FAIL' $t.Summary }

    # A refusal after the stop: the node must be up again, and the installer must still fail.
    New-Item -ItemType Directory -Force -Path $LegacyDir | Out-Null
    Move-Item -LiteralPath "$ConfigDir\peers.deny" -Destination "$LegacyDir\peers.deny"
    $u = Invoke-OverRunning 'running-refused'
    $msg = $u.Out.Contains("$LegacyDir\peers.deny exists and $ConfigDir\peers.deny does not")
    $n = Get-StepsNode $Address
    $ev = "refusal message=$msg; $($u.Summary); $($n.Summary)"
    if (($u.Code -ne 0) -and $msg -and $u.Restarted -and $n.Ok) { Write-Check 'running-refusal' 'PASS' $ev } else { Write-Check 'running-refusal' 'FAIL' $ev }
    Move-Item -LiteralPath "$LegacyDir\peers.deny" -Destination "$ConfigDir\peers.deny"

    # Over this release, with a connected peer, as its next upgrade will run it.
    $c = Wait-PeerConnected $n.Status.npub $peerKey.Npub 120
    $connected = $c.PeerSees -and $c.ServiceSees
    $u = Invoke-OverRunning 'running-rerun'
    $ev = "test peer connected before the stop=$connected; $($u.Summary)"
    if ($connected -and $u.Installed -and -not $u.Ended) { Write-Check 'running-rerun' 'PASS' $ev } else { Write-Check 'running-rerun' 'FAIL' $ev }
    $n = Get-StepsNode $Address
    if ($n.Ok) { Write-Check 'running-rerun-runs-new' 'PASS' $n.Summary } else { Write-Check 'running-rerun-runs-new' 'FAIL' $n.Summary }
    $t = Wait-Tun $Address
    if ($t.Ok) { Write-Check 'running-rerun-tun' 'PASS' $t.Summary } else { Write-Check 'running-rerun-tun' 'FAIL' $t.Summary }
}

function Invoke-UpgradeEtcPeers {
    <# An installer-made previous-release service enforcing a peer list from \etc\fips, upgraded. #>
    $peerKey = New-Key
    New-Item -ItemType Directory -Force -Path $LegacyDir | Out-Null
    Set-Content -LiteralPath "$LegacyDir\peers.deny" -Value $peerKey.Npub -Encoding ASCII
    if (Test-Path "$ConfigDir\peers.deny") { Remove-Item -LiteralPath "$ConfigDir\peers.deny" -Force }
    $st = Start-FipsService
    $w = Wait-AclShow { param($a) @($a.deny_entries) -contains $peerKey.Npub } 20
    $ev = "previous version=$($st.Status.version); $(Format-Acl $w.Acl)"
    if ($w.Ok -and ($st.Status.version -eq $OldVersion) -and ($w.Acl.deny_file -ne "$ConfigDir\peers.deny")) { Write-Check 'etcpeers-old-enforces' 'PASS' $ev }
    else { Write-Check 'etcpeers-old-enforces' 'FAIL' $ev; throw 'the previous release did not enforce the list in \etc\fips; the upgrade cannot be judged' }

    Stop-FipsService
    $r = Invoke-Installer $ZipDir 'etcpeers-first'
    $msg = $r.Out.Contains("$LegacyDir\peers.deny exists and $ConfigDir\peers.deny does not")
    $binOld = (Get-FileHash "$InstallDir\fips.exe").Hash -eq (Get-FileHash (Join-Path $OldZipDir 'fips.exe')).Hash
    $ev = "exit $($r.Code); refusal message=$msg; previous fips.exe still installed=$binOld; exception: $($r.Exception)"
    if (($r.Code -ne 0) -and $msg -and $binOld) { Write-Check 'etcpeers-refusal' 'PASS' $ev } else { Write-Check 'etcpeers-refusal' 'FAIL' $ev }

    Move-Item -LiteralPath "$LegacyDir\peers.deny" -Destination "$ConfigDir\peers.deny"
    $r = Invoke-Installer $ZipDir 'etcpeers-second'
    $t = Test-Restricted "$ConfigDir\peers.deny" $true
    $ev = "exit $($r.Code); moved list $($t.Summary); exception: $($r.Exception)"
    if (($r.Code -eq 0) -and $t.Ok) { Write-Check 'etcpeers-moved-install' 'PASS' $ev } else { Write-Check 'etcpeers-moved-install' 'FAIL' $ev; throw 'the second installer run failed' }

    $mark = (Get-LogLines).Count
    $st = Start-FipsService
    $w = Wait-AclShow { param($a) @($a.deny_entries) -contains $peerKey.Npub } 20
    Start-TestPeer $peerKey $st.Status.npub
    $rej = Wait-LogLine $mark @('Rejected peer by ACL', $peerKey.Npub) 45
    $c = Test-PeerConnected $st.Status.npub $peerKey.Npub
    $warn = Get-EtcWarnings (Get-LogSince $mark)
    $ev = "version=$($st.Status.version); $(Format-Acl $w.Acl); rejection: $rej; peer lists service=$($c.PeerSees); \etc\fips warnings: $($warn.Count)"
    if ($w.Ok -and ($w.Acl.deny_file -eq "$ConfigDir\peers.deny") -and $rej -and -not $c.PeerSees -and ($warn.Count -eq 0) -and ($st.Status.version -eq $ExpectVersion)) { Write-Check 'etcpeers-enforced' 'PASS' $ev }
    else { Write-Check 'etcpeers-enforced' 'FAIL' $ev }

    # The list the previous release enforced has no effect on this one.
    Stop-TestPeer
    Move-Item -LiteralPath "$ConfigDir\peers.deny" -Destination "$LegacyDir\peers.deny"
    $w = Wait-AclShow { param($a) Test-Open $a } 20
    Start-TestPeer $peerKey $st.Status.npub
    $c = Wait-PeerConnected $st.Status.npub $peerKey.Npub 60
    $ev = "list back in $LegacyDir only: $(Format-Acl (Get-AclShow)); peer lists service=$($c.PeerSees) service lists peer=$($c.ServiceSees)"
    if ($w.Ok -and $c.PeerSees -and $c.ServiceSees) { Write-Check 'etcpeers-no-fallback' 'PASS' $ev } else { Write-Check 'etcpeers-no-fallback' 'FAIL' $ev }
    Stop-TestPeer
}

function Invoke-KeyMove {
    <# A hand-registered previous-release service running from \etc\fips, upgraded. #>
    if (-not $OldZipDir) { throw 'keymove needs -OldZipDir' }

    # The previous release unzipped to its own folder and registered by hand,
    # with its config and key in \etc\fips (no installer, no FIPS_CONFIG).
    $peerKey = New-Key
    New-Item -ItemType Directory -Force -Path $OldDir | Out-Null
    Copy-Item -Path (Join-Path $OldZipDir '*') -Destination $OldDir -Recurse -Force
    New-Item -ItemType Directory -Force -Path $LegacyDir | Out-Null
    Set-Content -LiteralPath "$LegacyDir\fips.yaml" -Value (Get-PersistentYaml $OldZipDir) -Encoding ASCII
    if ($Variant -in @('notes', 'inplace')) { Set-Content -LiteralPath "$LegacyDir\peers.deny" -Value $peerKey.Npub -Encoding ASCII }
    Push-Location $OldDir
    $reg = Invoke-Native "$OldDir\fips.exe" @('--install-service')
    Pop-Location
    Save-Text 'old-install-service.txt' $reg.Out
    if ($reg.Code -ne 0) { throw "previous fips.exe --install-service exited $($reg.Code): $($reg.Out)" }

    $st1 = Start-FipsService "$OldDir\fipsctl.exe"
    Stop-FipsService
    $st2 = Start-FipsService "$OldDir\fipsctl.exe"
    $a1 = if ($st1.Status) { $st1.Status.ipv6_addr } else { $null }
    $a2 = if ($st2.Status) { $st2.Status.ipv6_addr } else { $null }
    $loaded = @(Find-Lines (Get-LogLines) 'Loaded config file')
    $etcKey = Test-Path "$LegacyDir\fips.key"
    $pdKey = Test-Path "$ConfigDir\fips.key"
    $pdCfg = Test-Path "$ConfigDir\fips.yaml"
    $bp = Get-BinaryPath
    $ev = "previous version=$($st1.Status.version) address=$a1, after restart $a2; $LegacyDir\fips.key=$etcKey; $ConfigDir\fips.key=$pdKey; $ConfigDir\fips.yaml=$pdCfg; BINARY_PATH_NAME=$bp; machine FIPS_CONFIG=$([Environment]::GetEnvironmentVariable('FIPS_CONFIG', 'Machine')); loaded: $($loaded -join ' || '); want previous version $OldVersion"
    $onlyEtc = ($loaded.Count -gt 0) -and (@($loaded | Where-Object { $_ -notmatch $EtcConfigRe }).Count -eq 0)
    $oldOk = $st1.Status.version -eq $OldVersion
    if ($a1 -and ($a1 -eq $a2) -and $etcKey -and -not $pdKey -and -not $pdCfg -and $onlyEtc -and $oldOk -and -not (Test-Repointed $bp)) { Write-Check 'keymove-old-persistent' 'PASS' $ev }
    else { Write-Check 'keymove-old-persistent' 'FAIL' $ev; throw 'the previous release did not run from \etc\fips with a persistent key; the upgrade cannot be judged' }
    Save-Text 'legacydir-before-move.txt' ((Get-ChildItem -LiteralPath $LegacyDir -Force | Format-Table -AutoSize | Out-String))

    if ($Variant -eq 'inplace') { Invoke-InPlace $a1; return }

    if ($Variant -eq 'notes') {
        # Notes: move the files into C:\ProgramData\fips first, then stop.
        foreach ($n in $EtcNames) {
            if (Test-Path -LiteralPath "$LegacyDir\$n") { Move-Item -LiteralPath "$LegacyDir\$n" -Destination "$ConfigDir\$n" }
        }
        Stop-FipsService
    } else {
        # The installer first: it stops on the \etc\fips key.
        Stop-FipsService
        $r = Invoke-Installer $ZipDir 'keymove-first'
        $msg = $r.Out.Contains("$LegacyDir\fips.key exists and $ConfigDir\fips.key does not")
        $noBin = -not (Test-Path "$InstallDir\fips.exe")
        $ev = "exit $($r.Code); refusal message=$msg; no binaries installed=$noBin; exception: $($r.Exception)"
        if (($r.Code -ne 0) -and $msg -and $noBin) { Write-Check 'keymove-refusal' 'PASS' $ev } else { Write-Check 'keymove-refusal' 'FAIL' $ev }

        # Its message: move the key, carry the settings into
        # C:\ProgramData\fips\fips.yaml, delete \etc\fips\fips.yaml. The
        # keyonly variant moves the key alone.
        Move-Item -LiteralPath "$LegacyDir\fips.key" -Destination "$ConfigDir\fips.key"
        if ($Variant -ne 'keyonly') {
            Copy-Item -LiteralPath "$LegacyDir\fips.yaml" -Destination "$ConfigDir\fips.yaml"
            if (-not (Test-PersistentOn "$ConfigDir\fips.yaml")) { throw 'carried config does not set persistent: true' }
            Remove-Item -LiteralPath "$LegacyDir\fips.yaml" -Force
        }
    }
    Save-Text 'legacydir-after-move.txt' ((Get-ChildItem -LiteralPath $LegacyDir -Force | Format-Table -AutoSize | Out-String))

    $r = Invoke-Installer $ZipDir 'keymove-install'
    $binNew = (Test-Path "$InstallDir\fips.exe") -and ((Get-FileHash "$InstallDir\fips.exe").Hash -eq (Get-FileHash (Join-Path $ZipDir 'fips.exe')).Hash)
    $preserved = $r.Out.Contains('Config already exists, preserving')
    $ev = "exit $($r.Code); installed fips.exe matches the zip=$binNew; 'Config already exists, preserving' printed=$preserved; exception: $($r.Exception)"
    $wantPreserved = ($Variant -ne 'keyonly')
    if (($r.Code -eq 0) -and $binNew -and ($preserved -eq $wantPreserved)) { Write-Check 'keymove-new-install' 'PASS' $ev }
    else { Write-Check 'keymove-new-install' 'FAIL' $ev; throw 'the installer run failed' }

    if ($Variant -eq 'keyonly') { Invoke-KeyOnly $a1; return }

    $mark = (Get-LogLines).Count
    $st3 = Start-FipsService "$InstallDir\fipsctl.exe"
    $a3 = if ($st3.Status) { $st3.Status.ipv6_addr } else { $null }
    $since = Get-LogSince $mark
    $ident = @($since | Where-Object { $_ -match 'config|identity|key file| WARN ' })
    $base = "previous address=$a1; after: version=$($st3.Status.version) address=$a3 state=$($st3.State); service log: $($ident -join ' || ')"

    # The installer found the old registration and pointed it at the
    # installed fips.exe, printing the change.
    $bp = Get-BinaryPath
    $was = Test-PathLine $r.Out 'Binary path was:' "$OldDir\fips.exe"
    $now = Test-PathLine $r.Out 'Binary path now:' "$InstallDir\fips.exe"
    $updated = $r.Out.Contains("Service 'fips' updated.")
    $ev = "BINARY_PATH_NAME=$bp; installer printed updated=$updated, 'Binary path was: $OldDir\fips.exe'=$was, 'Binary path now: $InstallDir\fips.exe'=$now; running fips processes: $(Get-FipsProcessPaths)"
    if ((Test-Repointed $bp) -and $was -and $now -and $updated) { Write-Check 'keymove-repointed' 'PASS' $ev }
    else { Write-Check 'keymove-repointed' 'FAIL' $ev }

    $keyLine = @(Find-Lines $since 'Loaded persistent identity from key file' | Where-Object { $_ -like "*$ConfigDir\fips.key*" })
    $cfgLine = @(Find-Lines $since 'Loaded config file')
    $ok = $a3 -and ($a3 -eq $a1) -and ($st3.State -eq 'Running') -and ($st3.Status.version -eq $ExpectVersion) -and
        ($keyLine.Count -gt 0) -and ($cfgLine.Count -eq 1) -and ($cfgLine[0] -like "*$ConfigDir\fips.yaml*")
    if ($ok) { Write-Check 'keymove-address' 'PASS' $base } else { Write-Check 'keymove-address' 'FAIL' $base }
    $w = Get-EtcWarnings $since
    $left = @(Get-ChildItem -LiteralPath $LegacyDir -Force | ForEach-Object { $_.Name }) -join ','
    if ($w.Count -eq 0) { Write-Check 'keymove-no-etc-warning' 'PASS' "no \etc\fips warning; left in $LegacyDir`: $left" }
    else { Write-Check 'keymove-no-etc-warning' 'FAIL' "warnings: $($w -join ' || '); left in $LegacyDir`: $left" }

    if ($Variant -eq 'notes') {
        $w = Wait-AclShow { param($a) @($a.deny_entries) -contains $peerKey.Npub } 20
        $t = Test-Restricted "$ConfigDir\peers.deny" $true
        $ev = "$(Format-Acl $w.Acl); moved list $($t.Summary)"
        if ($w.Ok -and ($w.Acl.deny_file -eq "$ConfigDir\peers.deny") -and $t.Ok) { Write-Check 'keymove-peers-enforced' 'PASS' $ev }
        else { Write-Check 'keymove-peers-enforced' 'FAIL' $ev }
    }
}

function Invoke-KeyOnly {
    <# The key moved without node.identity.persistent: the start is refused and the key kept, until the setting is carried. #>
    param([string]$Address)
    $keyBefore = (Get-FileHash "$ConfigDir\fips.key").Hash
    $mark = (Get-LogLines).Count
    $err = ''
    try { Start-Service -Name fips } catch { $err = $_.Exception.Message }
    $line = Wait-LogLine $mark @($RefuseEphemeral, "$ConfigDir\fips.key") 30
    Start-Sleep -Seconds 3
    $s = Get-Status "$InstallDir\fipsctl.exe"
    $state = "$((Get-Service -Name fips).Status)"
    $kept = (Test-Path "$ConfigDir\fips.key") -and ((Get-FileHash "$ConfigDir\fips.key").Hash -eq $keyBefore)
    $aside = Test-Path "$ConfigDir\fips.key.unused"
    $ev = "service state=$state answered=$([bool]$s) Start-Service: $err; log: $line; key unchanged=$kept; fips.key.unused=$aside"
    if ($line -and -not $s -and ($state -eq 'Stopped') -and $kept -and -not $aside) { Write-Check 'keyonly-start-refused' 'PASS' $ev }
    else { Write-Check 'keyonly-start-refused' 'FAIL' $ev }

    Set-Content -LiteralPath "$ConfigDir\fips.yaml" -Value (Get-PersistentYaml $ZipDir) -Encoding ASCII
    $mark = (Get-LogLines).Count
    $st = Start-FipsService
    $named = Get-EtcNamed (Get-LogSince $mark)
    $ev = "persistent: true set; address=$($st.Status.ipv6_addr), before the upgrade $Address; version=$($st.Status.version); named in warnings: $named"
    if (($st.Status.ipv6_addr -eq $Address) -and ($st.Status.version -eq $ExpectVersion) -and ($named -eq 'fips.yaml')) { Write-Check 'keyonly-recovered' 'PASS' $ev }
    else { Write-Check 'keyonly-recovered' 'FAIL' $ev }
}

function Invoke-InPlace {
    <# This release's binaries over the old ones, no installer: nothing in \etc\fips is used, and moving the files restores the node. #>
    param([string]$Address)
    Stop-FipsService
    foreach ($b in @('fips.exe', 'fipsctl.exe', 'fipstop.exe')) { Copy-Item -LiteralPath (Join-Path $ZipDir $b) -Destination "$OldDir\$b" -Force }
    $before = Get-EtcHashes
    $present = Get-EtcFiles
    $mark = (Get-LogLines).Count
    $err = ''
    try { Start-Service -Name fips } catch { $err = $_.Exception.Message }
    $none = Wait-LogLine $mark @('No config files found, using defaults') 30
    $s = Wait-Status "$OldDir\fipsctl.exe" '' 15
    $since = Get-LogSince $mark
    $loads = Get-EtcLoads $since
    $named = Get-EtcNamed $since
    $same = (Get-EtcHashes) -eq $before
    $addrLine = @(Find-Lines $since $Address)
    $errs = @($since | Where-Object { $_ -match ' ERROR ' }) -join ' || '
    $ev = "Start-Service: $err; $none; answered=$([bool]$s) state=$((Get-Service -Name fips).Status) $errs; \etc\fips loads: $($loads.Count); old address in the log: $($addrLine.Count); files in $LegacyDir`: $present; named in warnings: $named; files unchanged=$same; $((Get-EtcWarnings $since) -join ' || ')"
    if ($none -and ($loads.Count -eq 0) -and ($addrLine.Count -eq 0) -and ($present -eq 'fips.yaml,fips.key,peers.deny') -and ($named -eq $present) -and $same) { Write-Check 'inplace-ignored' 'PASS' $ev }
    else { Write-Check 'inplace-ignored' 'FAIL' $ev }

    # The upgrade guide: move the files the node needs into C:\ProgramData\fips,
    # then run install-service.ps1.
    Stop-FipsService
    foreach ($n in $EtcNames) {
        if (Test-Path -LiteralPath "$LegacyDir\$n") { Move-Item -LiteralPath "$LegacyDir\$n" -Destination "$ConfigDir\$n" }
    }
    $r = Invoke-Installer $ZipDir 'inplace-recover'
    $st = Start-FipsService
    $ev = "files moved, installer exit $($r.Code); version=$($st.Status.version) address=$($st.Status.ipv6_addr), before the upgrade $Address; exception: $($r.Exception)"
    if (($r.Code -eq 0) -and ($st.Status.ipv6_addr -eq $Address)) { Write-Check 'inplace-recovered' 'PASS' $ev } else { Write-Check 'inplace-recovered' 'FAIL' $ev }
}

function Invoke-Docs {
    <# The package reference's install and remove commands, typed as it gives them, with wintun.dll in the zip's folder. #>
    $literal = {
        param([string[]]$A)
        Push-Location $ZipDir
        try { $x = Invoke-Native 'powershell' (@('-ExecutionPolicy', 'Bypass', '-File') + $A) } finally { Pop-Location }
        Write-Host "---- powershell -ExecutionPolicy Bypass -File $($A -join ' '), exit $($x.Code) ----"
        Write-Host $x.Out
        Write-Host '----'
        $x
    }
    Copy-Item -LiteralPath $WintunDll -Destination $ZipDir
    $r = & $literal @('install-service.ps1')
    $ok = ($r.Code -eq 0) -and $r.Out.Contains('FIPS service installed successfully') -and (Test-Path "$InstallDir\wintun.dll")
    $inPath = [Environment]::GetEnvironmentVariable('Path', 'Machine') -like "*$InstallDir*"
    $files = @(Get-ChildItem $ConfigDir -Force | ForEach-Object { $_.Name }) -join ','
    $ev = "exit $($r.Code); wintun.dll installed=$(Test-Path "$InstallDir\wintun.dll"); on the machine PATH=$inPath; $(Get-StartType); $ConfigDir`: $files"
    if ($ok -and $inPath -and ((Get-StartType) -like '*AUTO_START*')) { Write-Check 'docs-install' 'PASS' $ev } else { Write-Check 'docs-install' 'FAIL' "$ev; $($r.Out)"; throw 'the install failed' }

    Set-Content -LiteralPath "$ConfigDir\fips.yaml" -Value (Get-PersistentYaml $ZipDir) -Encoding ASCII
    $s = Start-ByNotes
    $addr = $s.Status.ipv6_addr
    $t = Wait-Tun $addr
    if ($s.Status -and $t.Ok) { Write-Check 'docs-tun' 'PASS' $t.Summary }
    else { Write-Check 'docs-tun' 'FAIL' "state=$($s.State) $($t.Summary); log: $((@(Get-LogLines) | Where-Object { $_ -match ' WARN | ERROR ' }) -join ' || ')" }

    # An idle adapter must not hold the stop.
    Start-Sleep -Seconds 5
    $p = Get-ServiceProcess
    $t0 = Get-Date
    $x = Invoke-Native 'sc.exe' @('stop', 'fips')
    $gone = $p.WaitForExit(60000)
    $took = '{0:N1}' -f ((Get-Date) - $t0).TotalSeconds
    $ev = "sc.exe stop exit $($x.Code); process exited=$gone after $took s; state=$((Get-Service fips).Status)"
    if (($x.Code -eq 0) -and $gone) { Write-Check 'docs-stop' 'PASS' $ev } else { Write-Check 'docs-stop' 'FAIL' $ev; if (-not $gone) { Stop-Process -Id $p.Id -Force } }

    $s = Start-ByNotes
    $t = Wait-Tun $addr
    $ev = "address kept=$($s.Status.ipv6_addr -eq $addr); $($t.Summary)"
    if (($s.Status.ipv6_addr -eq $addr) -and $t.Ok) { Write-Check 'docs-tun-again' 'PASS' $ev } else { Write-Check 'docs-tun-again' 'FAIL' $ev }

    # Remove, with the service running.
    $r = & $literal @('uninstall-service.ps1')
    $kept = @('fips.yaml', 'fips.key', 'fips.pub', 'hosts', 'peers.allow', 'peers.deny', 'fips.log' | Where-Object { Test-Path "$ConfigDir\$_" })
    $gone = Wait-ServiceGone
    $noDir = -not (Test-Path $InstallDir)
    $noPath = -not ([Environment]::GetEnvironmentVariable('Path', 'Machine') -like "*$InstallDir*")
    $noVar = -not [Environment]::GetEnvironmentVariable('FIPS_CONFIG', 'Machine')
    $ev = "exit $($r.Code); service gone=$gone; $InstallDir gone=$noDir; PATH entry gone=$noPath; FIPS_CONFIG gone=$noVar; kept in $ConfigDir`: $($kept -join ',')"
    if (($r.Code -eq 0) -and $gone -and $noDir -and $noPath -and $noVar -and ($kept.Count -eq 7)) { Write-Check 'docs-remove-keeps' 'PASS' $ev }
    else { Write-Check 'docs-remove-keeps' 'FAIL' "$ev; $($r.Out)" }

    $r = & $literal @('install-service.ps1')
    $s = Start-ByNotes
    $ev = "exit $($r.Code); address kept=$($s.Status.ipv6_addr -eq $addr) ($($s.Status.ipv6_addr))"
    if (($r.Code -eq 0) -and ($s.Status.ipv6_addr -eq $addr)) { Write-Check 'docs-reinstall' 'PASS' $ev } else { Write-Check 'docs-reinstall' 'FAIL' "$ev; $($r.Out)" }

    $r = & $literal @('uninstall-service.ps1', '-RemoveAll')
    $gone = Wait-ServiceGone
    $ev = "exit $($r.Code); service gone=$gone; $InstallDir gone=$(-not (Test-Path $InstallDir)); $ConfigDir gone=$(-not (Test-Path $ConfigDir))"
    if (($r.Code -eq 0) -and $gone -and -not (Test-Path $InstallDir) -and -not (Test-Path $ConfigDir)) { Write-Check 'docs-remove-all' 'PASS' $ev }
    else { Write-Check 'docs-remove-all' 'FAIL' "$ev; $($r.Out)" }
}

function Invoke-Repoint {
    <# A previous-release service registered by hand from another folder, upgraded. #>
    if (-not $OldZipDir) { throw 'repoint needs -OldZipDir' }

    # The previous release unzipped to its own folder and registered from
    # there, with its config and key in C:\ProgramData\fips, which the
    # previous release's config search reads, and its start type set to
    # manual so the installer can be seen keeping it.
    New-Item -ItemType Directory -Force -Path $OldDir | Out-Null
    Copy-Item -Path (Join-Path $OldZipDir '*') -Destination $OldDir -Recurse -Force
    New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
    Set-Content -LiteralPath "$ConfigDir\fips.yaml" -Value (Get-PersistentYaml $OldZipDir) -Encoding ASCII
    Push-Location $OldDir
    $reg = Invoke-Native "$OldDir\fips.exe" @('--install-service')
    Pop-Location
    Save-Text 'old-install-service.txt' $reg.Out
    if ($reg.Code -ne 0) { throw "previous fips.exe --install-service exited $($reg.Code): $($reg.Out)" }
    $cfg = Invoke-Native $Sc @('config', 'fips', 'start=', 'demand')
    if ($cfg.Code -ne 0) { throw "sc.exe config fips start= demand exited $($cfg.Code): $($cfg.Out)" }
    $startBefore = Get-StartType

    $st1 = Start-FipsService "$OldDir\fipsctl.exe"
    Stop-FipsService
    $st2 = Start-FipsService "$OldDir\fipsctl.exe"
    $a1 = if ($st1.Status) { $st1.Status.ipv6_addr } else { $null }
    $a2 = if ($st2.Status) { $st2.Status.ipv6_addr } else { $null }
    $loaded = @(Find-Lines (Get-LogLines) 'Loaded config file')
    $hasKey = Test-Path "$ConfigDir\fips.key"
    $oldOk = (-not $OldVersion) -or ($st1.Status.version -eq $OldVersion)
    $ev = "previous version=$($st1.Status.version) (want $OldVersion) address=$a1, after restart $a2; $ConfigDir\fips.key present=$hasKey; START_TYPE=$startBefore; machine FIPS_CONFIG=$([Environment]::GetEnvironmentVariable('FIPS_CONFIG', 'Machine')); loaded: $($loaded -join ' || '); running fips processes: $(Get-FipsProcessPaths)"
    if ($a1 -and ($a1 -eq $a2) -and $hasKey -and $oldOk -and ($startBefore -like '*DEMAND_START*')) { Write-Check 'repoint-old-service' 'PASS' $ev }
    else { Write-Check 'repoint-old-service' 'FAIL' $ev; throw 'the previous release did not run as a manual-start service with a persistent key; the upgrade cannot be judged' }

    Stop-FipsService
    $bp = Get-BinaryPath
    if (($bp -like "*$OldDir\fips.exe*") -and -not (Test-Repointed $bp)) { Write-Check 'repoint-qc-before' 'PASS' "BINARY_PATH_NAME=$bp; Test-Repointed=False" }
    else { Write-Check 'repoint-qc-before' 'FAIL' "BINARY_PATH_NAME=$bp" }

    $r = Invoke-Installer $ZipDir 'repoint'
    $binNew = (Test-Path "$InstallDir\fips.exe") -and ((Get-FileHash "$InstallDir\fips.exe").Hash -eq (Get-FileHash (Join-Path $ZipDir 'fips.exe')).Hash)
    $preserved = $r.Out.Contains('Config already exists, preserving')
    $ev = "installer exit $($r.Code); installed fips.exe matches the zip=$binNew; config preserved=$preserved; exception: $($r.Exception)"
    if (($r.Code -eq 0) -and $binNew -and $preserved) { Write-Check 'repoint-install' 'PASS' $ev }
    else { Write-Check 'repoint-install' 'FAIL' $ev; throw 'the installer run failed' }

    $bp = Get-BinaryPath
    $startAfter = Get-StartType
    $repointed = Test-Repointed $bp

    $mark = (Get-LogLines).Count
    $ctl = if ($repointed) { "$InstallDir\fipsctl.exe" } else { "$OldDir\fipsctl.exe" }
    $st3 = Start-FipsService $ctl
    $a3 = if ($st3.Status) { $st3.Status.ipv6_addr } else { $null }
    $since = Get-LogSince $mark
    $procs = Get-FipsProcessPaths
    $ident = @($since | Where-Object { $_ -match 'config|identity|key file| WARN ' })
    $base = "previous address=$a1; after: version=$($st3.Status.version) address=$a3 state=$($st3.State); running fips processes: $procs; service log: $($ident -join ' || ')"

    $was = Test-PathLine $r.Out 'Binary path was:' "$OldDir\fips.exe"
    $now = Test-PathLine $r.Out 'Binary path now:' "$InstallDir\fips.exe"
    $updated = $r.Out.Contains("Service 'fips' updated.")
    $ev = "installer printed 'Service 'fips' updated.'=$updated, 'Binary path was: $OldDir\fips.exe'=$was, 'Binary path now: $InstallDir\fips.exe'=$now"
    if ($updated -and $was -and $now) { Write-Check 'repoint-updated' 'PASS' $ev } else { Write-Check 'repoint-updated' 'FAIL' $ev }

    if ($repointed) { Write-Check 'repoint-qc-after' 'PASS' "BINARY_PATH_NAME=$bp" }
    else { Write-Check 'repoint-qc-after' 'FAIL' "BINARY_PATH_NAME=$bp" }

    $ev = "START_TYPE before=$startBefore after=$startAfter"
    if ($startAfter -eq $startBefore) { Write-Check 'repoint-start-type-kept' 'PASS' $ev } else { Write-Check 'repoint-start-type-kept' 'FAIL' $ev }

    $keyLine = @(Find-Lines $since 'Loaded persistent identity from key file' | Where-Object { $_ -like "*$ConfigDir\fips.key*" })
    $ok = $a3 -and ($a3 -eq $a1) -and ($st3.State -eq 'Running') -and ($st3.Status.version -eq $ExpectVersion) -and
        ($keyLine.Count -gt 0) -and ($procs -like "*$InstallDir\fips.exe*") -and ($procs -notlike "*$OldDir\*")
    if ($ok) { Write-Check 'repoint-runs-new-binary' 'PASS' $base } else { Write-Check 'repoint-runs-new-binary' 'FAIL' $base }
}

$fatal = $null
try {
    Record-Environment
    switch ($Mode) {
        'fresh' { Invoke-Fresh }
        'legacy' { Invoke-Legacy }
        'keyrefusal' { Invoke-KeyRefusal }
        'upgrade' { Invoke-Upgrade }
        'keymove' { Invoke-KeyMove }
        'repoint' { Invoke-Repoint }
        'docs' { Invoke-Docs }
    }
} catch {
    $fatal = "$($_.Exception.GetType().FullName): $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
    Write-Host "FATAL $fatal"
} finally {
    try { Stop-TestPeer } catch { Write-Host "stopping test peer: $($_.Exception.Message)" }
    if (Test-Path -LiteralPath $ServiceLog) { Copy-Item -LiteralPath $ServiceLog -Destination (Join-Path $OutDir 'service-fips.log') -Force }
    foreach ($d in @($ConfigDir, $LegacyDir)) {
        if (Test-Path -LiteralPath $d) {
            Save-Text "listing-$((Split-Path $d -Parent) -replace '[:\\]', '_')-$(Split-Path $d -Leaf).txt" ((Get-ChildItem -LiteralPath $d -Force | Format-Table -AutoSize | Out-String))
        }
    }
}

$want = if ($Mode -in @('keymove', 'upgrade')) { $Expected[$Mode][$Variant] } else { $Expected[$Mode] }
if (-not $want) { $want = @(); Write-Check 'harness' 'FAIL' "no expected check list for mode $Mode variant $Variant" }
$seen = @{}
foreach ($r in $Results) { $seen[$r.id] = $true }
foreach ($id in $want) {
    if (-not $seen[$id]) {
        $why = if ($fatal) { "stopped before this check: $fatal" } else { 'never reported' }
        Write-Check $id 'NOTRUN' $why
    }
}
if ($fatal) { Write-Check 'harness' 'FAIL' $fatal }

$Results | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $OutDir 'results.json') -Encoding UTF8
Write-Host ''
Write-Host "==== summary ($Mode, $Variant, $($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)) ===="
foreach ($r in $Results) { Write-Host ("{0,-8} {1}" -f $r.verdict, $r.id) }
$bad = @($Results | Where-Object { ($_.verdict -eq 'FAIL') -or ($_.verdict -eq 'NOTRUN') })
if ($bad.Count -gt 0) {
    Write-Host "RESULT: RED ($($bad.Count) failed or not run)"
    exit 1
}
Write-Host 'RESULT: GREEN'
exit 0
