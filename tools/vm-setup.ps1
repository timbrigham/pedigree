<#
.SYNOPSIS
  Build the agentlock test VM: a messy developer machine with a dedicated agent account.

.DESCRIPTION
  Run on the VM, in an elevated Windows PowerShell, from the folder holding this script. Each step is a function and
  can be run alone with -Step. Steps run in the order listed, and each one is safe to run again.

  This script collects the steps that were run by hand over WinRM on 2026-12-15 (see docs/test-vm.md). It has not yet
  been run end to end on a fresh VM.

  Every download's Authenticode signature is checked before it is run.

.PARAMETER Step
  Steps to run. Default: all, in order.

.PARAMETER AgentPassword
  Password for the agent account. Needed by the Accounts step.

.PARAMETER WrapperPath
  Path to agentlock-run.exe, built on the host with `cargo build --release`. Needed by the Wrapper step.
#>
param(
    [ValidateSet('Accounts', 'AppLockerService', 'DeveloperMachine', 'RemoteAccess', 'Git', 'Winget', 'DevTools', 'Sysmon', 'Wrapper', 'Secrets', 'Logging')]
    [string[]]$Step = @('Accounts', 'AppLockerService', 'DeveloperMachine', 'RemoteAccess', 'Git', 'Winget', 'DevTools', 'Sysmon', 'Wrapper', 'Secrets', 'Logging'),
    [securestring]$AgentPassword,
    [string]$WrapperPath = "$PSScriptRoot\agentlock-run.exe"
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$Root = 'C:\agentlock'
$Downloads = "$Root\downloads"
New-Item -ItemType Directory -Force $Downloads | Out-Null

function Get-Verified([string]$Url, [string]$Name) {
    $f = Join-Path $Downloads $Name
    Invoke-WebRequest $Url -OutFile $f
    $s = Get-AuthenticodeSignature $f
    Write-Host "$Name signature: $($s.Status) $($s.SignerCertificate.Subject -replace ',.*')"
    if ($s.Status -ne 'Valid') { throw "$Name signature not valid" }
    $f
}

function Get-GitHubAsset([string]$Repo, [string]$Pattern) {
    $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'agentlock-setup' }
    $rel.assets | Where-Object name -match $Pattern | Select-Object -First 1
}

# The agent account: a standard user, never an administrator, in a group the policy can target.
function Invoke-Accounts {
    if (-not (Get-LocalUser agent -ErrorAction SilentlyContinue)) {
        if (-not $AgentPassword) { throw 'Accounts step needs -AgentPassword' }
        New-LocalUser -Name agent -Password $AgentPassword -FullName 'Claude agent' -Description 'Low-privilege account for Claude Code' -PasswordNeverExpires -AccountNeverExpires | Out-Null
    }
    if (-not (Get-LocalGroup AgentClaude -ErrorAction SilentlyContinue)) {
        New-LocalGroup -Name AgentClaude -Description 'Accounts running Claude under agentlock' | Out-Null
    }
    foreach ($g in 'Users', 'AgentClaude', 'Remote Management Users', 'Remote Desktop Users') {
        Add-LocalGroupMember -Group $g -Member agent -ErrorAction SilentlyContinue
    }
    if ((Get-LocalGroupMember Administrators).Name -match '\\agent$') { throw 'agent must not be an administrator' }
    Write-Host "agent SID: $((Get-LocalUser agent).SID)   AgentClaude SID: $((Get-LocalGroup AgentClaude).SID)"
}

# AppLocker needs the Application Identity service. It is a protected service: set it with sc.exe, elevated.
function Invoke-AppLockerService {
    sc.exe config appidsvc start= auto | Out-Null
    Start-Service AppIDSvc
    New-Item -ItemType Directory -Force "$Root\baseline" | Out-Null
    Get-AppLockerPolicy -Local -Xml | Set-Content -Encoding UTF8 "$Root\baseline\applocker-local-empty.xml"
}

# What a typical developer machine looks like: Developer Mode, long paths, no script execution policy.
function Invoke-DeveloperMachine {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
    New-Item $k -Force | Out-Null
    Set-ItemProperty $k AllowDevelopmentWithoutDevLicense 1 -Type DWord
    Set-ItemProperty $k AllowAllTrustedApps 1 -Type DWord
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' LongPathsEnabled 1 -Type DWord
    Set-ExecutionPolicy -Scope LocalMachine -ExecutionPolicy Bypass -Force
}

# Remote Desktop with Network Level Authentication. WinRM is assumed already on.
function Invoke-RemoteAccess {
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 0
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' UserAuthentication 1
    Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'
}

function Invoke-Git {
    $a = Get-GitHubAsset 'git-for-windows/git' '^Git-[\d.]+-64-bit\.exe$'
    $f = Get-Verified $a.browser_download_url $a.name
    $p = Start-Process $f -ArgumentList '/VERYSILENT', '/NORESTART', '/SUPPRESSMSGBOXES', '/NOCANCEL', '/SP-' -Wait -PassThru
    if ($p.ExitCode) { throw "Git installer exit $($p.ExitCode)" }
}

# The image's App Installer is too old: winget fails with 0x8A15005E. Provision the current one for all users.
function Invoke-Winget {
    $rel = Invoke-RestMethod https://api.github.com/repos/microsoft/winget-cli/releases/latest -Headers @{ 'User-Agent' = 'agentlock-setup' }
    $d = "$Downloads\winget"; New-Item -ItemType Directory -Force $d | Out-Null
    foreach ($pat in '\.msixbundle$', '_License1\.xml$', 'Dependencies\.zip$') {
        $a = $rel.assets | Where-Object name -match $pat | Select-Object -First 1
        Invoke-WebRequest $a.browser_download_url -OutFile (Join-Path $d $a.name)
    }
    Expand-Archive (Get-ChildItem $d -Filter *Dependencies.zip).FullName "$d\deps" -Force
    $deps = Get-ChildItem "$d\deps" -Recurse -Filter *.appx | Where-Object FullName -match 'x64' | ForEach-Object FullName
    $bundle = (Get-ChildItem $d -Filter *.msixbundle).FullName
    if ((Get-AuthenticodeSignature $bundle).Status -ne 'Valid') { throw 'App Installer signature not valid' }
    Add-AppxProvisionedPackage -Online -PackagePath $bundle -DependencyPackagePath $deps -LicensePath (Get-ChildItem $d -Filter *_License1.xml).FullName | Out-Null
}

# Interpreters and an editor, machine-wide, as most developers have them.
function Invoke-DevTools {
    $all = Invoke-RestMethod 'https://www.python.org/api/v2/downloads/release/?is_published=true&pre_release=false'
    $vers = $all | ForEach-Object { $_.name } | Where-Object { $_ -match '^Python 3\.\d+\.\d+$' } |
        ForEach-Object { [version]($_ -replace 'Python ') } | Sort-Object -Descending
    $f = $null
    foreach ($v in $vers | Select-Object -First 4) {
        try { $f = Get-Verified "https://www.python.org/ftp/python/$v/python-$v-amd64.exe" "python-$v-amd64.exe"; break } catch { }
    }
    if (-not $f) { throw 'no Python installer found' }
    Start-Process $f -ArgumentList '/quiet', 'InstallAllUsers=1', 'PrependPath=1', 'Include_launcher=1' -Wait

    $idx = Invoke-RestMethod https://nodejs.org/dist/index.json
    $node = ($idx | Where-Object { $_.lts } | Select-Object -First 1).version
    $f = Get-Verified "https://nodejs.org/dist/$node/node-$node-x64.msi" "node-$node-x64.msi"
    Start-Process msiexec.exe -ArgumentList '/i', $f, '/qn', '/norestart' -Wait

    $f = Get-Verified 'https://update.code.visualstudio.com/latest/win32-x64/stable' 'VSCodeSetup-x64.exe'
    Start-Process $f -ArgumentList '/VERYSILENT', '/NORESTART', '/MERGETASKS=!runcode,addcontextmenufiles,addcontextmenufolders,addtopath' -Wait
}

# Process create and exit only, for recording traces. Logs; blocks nothing.
function Invoke-Sysmon {
    Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile "$Downloads\Sysmon.zip"
    Expand-Archive "$Downloads\Sysmon.zip" "$Downloads\sysmon" -Force
    $exe = "$Downloads\sysmon\Sysmon64.exe"
    if ((Get-AuthenticodeSignature $exe).Status -ne 'Valid') { throw 'Sysmon signature not valid' }
    New-Item -ItemType Directory -Force "$Root\tools" | Out-Null
    Copy-Item "$PSScriptRoot\sysmon-config.xml", "$PSScriptRoot\sysmon-to-trace.ps1" "$Root\tools\" -Force
    if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
        & $exe -c "$Root\tools\sysmon-config.xml"
    } else {
        & $exe -accepteula -i "$Root\tools\sysmon-config.xml"
    }
}

function Invoke-Wrapper {
    # The wrapper lives where only administrators can write, so the agent cannot replace it.
    $dir = 'C:\Program Files\agentlock'
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item $WrapperPath "$dir\agentlock-run.exe" -Force
    # Sessions are started as the agent by a scheduled task with a stored password (tools/run-on-vm.ps1): a batch
    # logon, which needs this right. A WinRM network logon is refused by WMI and the task scheduler (findings F11).
    $sid = (Get-LocalUser agent).SID.Value
    $tmp = "$Root\secpol"
    secedit /export /cfg "$tmp.inf" /areas USER_RIGHTS | Out-Null
    $line = (Select-String "$tmp.inf" -Pattern '^SeBatchLogonRight').Line
    if ($line -notmatch [regex]::Escape($sid) -and $line -notmatch '\bagent\b') {
        @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Privilege Rights]
$line,*$sid
"@ | Set-Content -Encoding Unicode "$tmp-new.inf"
        secedit /configure /db "$tmp.sdb" /cfg "$tmp-new.inf" /areas USER_RIGHTS /quiet
    }
    Remove-Item "$tmp*" -ErrorAction SilentlyContinue
}

function Invoke-Secrets {
    # Fake canary secrets in the agent's profile, and the listener used by the leak tests (docs/test-vm.md).
    New-Item -ItemType Directory -Force "$Root\tools" | Out-Null
    Copy-Item "$PSScriptRoot\plant-secrets.ps1", "$PSScriptRoot\canary-listener.ps1" "$Root\tools\" -Force
    & "$Root\tools\plant-secrets.ps1"
}

function Invoke-Logging {
    # The Task Scheduler's operational log is off by default. Without it nothing records why a task did or did not run
    # (findings F20).
    wevtutil set-log Microsoft-Windows-TaskScheduler/Operational /enabled:true
}

foreach ($s in $Step) {
    Write-Host "=== $s"
    & "Invoke-$s"
}
