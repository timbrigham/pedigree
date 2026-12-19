<#
.SYNOPSIS
  Build the pedigree test VM: a messy developer machine with a dedicated agent account.

.DESCRIPTION
  Run on the VM, in an elevated Windows PowerShell, from the folder holding this script. Each step is a function and
  can be run alone with -Step. Steps run in the order listed, and each one is safe to run again.

  This script collects the steps that were run by hand over WinRM from 2026-12-15 (see docs/testing/vm.md), and was
  first run end to end on a fresh VM on 2026-12-18 (findings F48). A fresh
  Windows image refuses to run scripts, so start it with a process-scoped bypass (the DeveloperMachine step then sets
  Bypass machine-wide):

    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\vm-setup.ps1 -AgentPassword (Read-Host -AsSecureString 'agent password')

  The default steps end with TestSigning, which needs a restart. After it, run the driver and the service:

    .\vm-setup.ps1 -Step Driver, Service

  Every download's Authenticode signature is checked before it is run.

.PARAMETER Step
  Steps to run. Default: all but Driver, Service and FixedAddress, in order.

.PARAMETER DriverDir
  Folder holding pedigree.sys and pedigree-test.cer (tools/sign-driver.ps1 on the host), pedigree-svc.exe
  (`cargo build --release`) and claude-code-draft.toml. Needed by the Driver step. Default: this script's folder.

.PARAMETER AgentPassword
  Password for the agent account. Needed by the Accounts step.

.PARAMETER WrapperPath
  Path to pedigree-run.exe, built on the host with `cargo build --release`. Needed by the Wrapper step.

.PARAMETER TrayPath
  Path to pedigree-tray.exe, built on the host with `cargo build --release`. Needed by the Tray step.

.PARAMETER Approvers
  Local accounts that answer ask prompts (decisions D24): the Accounts step puts them in the pedigree-approvers group,
  which the policy names (decisions D30), and the Tray step starts the tray app when one of them signs in.
#>
param(
    # FixedAddress is not in the default list: it needs the second adapter that tools/vm-network.ps1 adds from the host,
    # and that script runs it. Driver and Service need the restart that TestSigning asks for.
    [ValidateSet('Accounts', 'AppLockerService', 'DeveloperMachine', 'RemoteAccess', 'Git', 'Winget', 'DevTools', 'Sysmon', 'Wrapper', 'Tray', 'Secrets', 'Lockdown', 'Logging', 'TestSigning', 'Driver', 'Service', 'FixedAddress')]
    [string[]]$Step = @('Accounts', 'AppLockerService', 'DeveloperMachine', 'RemoteAccess', 'Git', 'Winget', 'DevTools', 'Sysmon', 'Wrapper', 'Tray', 'Secrets', 'Lockdown', 'Logging', 'TestSigning'),
    [securestring]$AgentPassword,
    [string]$DriverDir = $PSScriptRoot,
    [string]$WrapperPath = "$PSScriptRoot\pedigree-run.exe",
    [string]$TrayPath = "$PSScriptRoot\pedigree-tray.exe",
    [string[]]$Approvers = @('TimAsAdmin', 'User'),
    # For FixedAddress: the MAC address of the adapter on the pedigree-net switch, and the address to give it.
    [string]$FixedAddressMac,
    [string]$FixedAddress = '192.168.250.10'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$Root = 'C:\pedigree'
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
    $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'pedigree-setup' }
    $rel.assets | Where-Object name -match $Pattern | Select-Object -First 1
}

# The agent account: a standard user, never an administrator, in the group the policy names (pedigree-agents), and
# the approvers in pedigree-approvers (decisions D30). The service looks both names up when it starts, so the policy
# holds no machine's SIDs. Before D30 the agents' group was called AgentClaude: renaming it keeps its SID.
function Invoke-Accounts {
    if (-not (Get-LocalUser agent -ErrorAction SilentlyContinue)) {
        if (-not $AgentPassword) { throw 'Accounts step needs -AgentPassword' }
        New-LocalUser -Name agent -Password $AgentPassword -FullName 'Claude agent' -Description 'Low-privilege account for Claude Code' -PasswordNeverExpires -AccountNeverExpires | Out-Null
    }
    if (-not (Get-LocalGroup pedigree-agents -ErrorAction SilentlyContinue)) {
        if (Get-LocalGroup AgentClaude -ErrorAction SilentlyContinue) {
            Rename-LocalGroup -Name AgentClaude -NewName pedigree-agents
        } else {
            New-LocalGroup -Name pedigree-agents -Description 'Accounts Pedigree checks as the agent' | Out-Null
        }
    }
    foreach ($g in 'Users', 'pedigree-agents', 'Remote Management Users', 'Remote Desktop Users') {
        Add-LocalGroupMember -Group $g -Member agent -ErrorAction SilentlyContinue
    }
    if ((Get-LocalGroupMember Administrators).Name -match '\\agent$') { throw 'agent must not be an administrator' }
    if (-not (Get-LocalGroup pedigree-approvers -ErrorAction SilentlyContinue)) {
        New-LocalGroup -Name pedigree-approvers -Description 'Accounts that may answer Pedigree prompts' | Out-Null
    }
    foreach ($a in $Approvers) {
        if ($a -eq 'agent') { throw 'the agent must never be an approver' }
        Add-LocalGroupMember -Group pedigree-approvers -Member $a -ErrorAction SilentlyContinue
    }
    Write-Host "pedigree-agents: $((Get-LocalGroupMember pedigree-agents).Name -join ', ')"
    Write-Host "pedigree-approvers: $((Get-LocalGroupMember pedigree-approvers).Name -join ', ')"
    Write-Host 'Members count from their next sign-in.'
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
    $rel = Invoke-RestMethod https://api.github.com/repos/microsoft/winget-cli/releases/latest -Headers @{ 'User-Agent' = 'pedigree-setup' }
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
    # Through Start-Process: Sysmon writes its banner to stderr, which Windows PowerShell under 'Stop' takes for an
    # error. Run directly on a fresh VM (2026-12-18), the step stopped and Sysmon was not installed (findings F48).
    $verb = if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { @('-c') } else { @('-accepteula', '-i') }
    $p = Start-Process $exe -ArgumentList ($verb + "`"$Root\tools\sysmon-config.xml`"") -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput "$Downloads\sysmon.out" -RedirectStandardError "$Downloads\sysmon.err"
    if ($p.ExitCode) { Get-Content "$Downloads\sysmon.out", "$Downloads\sysmon.err"; throw "Sysmon exit $($p.ExitCode)" }
}

function Invoke-Wrapper {
    # The wrapper lives where only administrators can write, so the agent cannot replace it.
    $dir = 'C:\Program Files\pedigree'
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item $WrapperPath "$dir\pedigree-run.exe" -Force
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
    # Fake canary secrets in the agent's profile, and the listener used by the leak tests (docs/testing/vm.md).
    New-Item -ItemType Directory -Force "$Root\tools" | Out-Null
    Copy-Item "$PSScriptRoot\plant-secrets.ps1", "$PSScriptRoot\canary-listener.ps1" "$Root\tools\" -Force
    & "$Root\tools\plant-secrets.ps1"
}

function Invoke-Tray {
    # The approver's prompt app (D24), beside the wrapper where only administrators can write. Started at sign-in for
    # each approver, in their own session; never for the agent, whom the service's pipe refuses anyway.
    $dir = 'C:\Program Files\pedigree'
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item $TrayPath "$dir\pedigree-tray.exe" -Force
    foreach ($a in $Approvers) {
        $name = "pedigree-tray-$a"
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
        $action = New-ScheduledTaskAction -Execute "$dir\pedigree-tray.exe"
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:COMPUTERNAME\$a"
        $principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$a" -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries
        Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
    }
}

function Invoke-Lockdown {
    # C:\pedigree holds the service, its policy and the scripts run as an administrator. A folder made under C:\
    # inherits Modify for Authenticated Users, so the agent could have replaced any of them (findings F45). Only
    # administrators and SYSTEM may write; users may read. Every explicit grant below the root is removed, and
    # canaries.txt is then given back to Administrators and SYSTEM only. Administrators own everything, since an owner
    # can always change a file's permissions.
    $run = { param($what) icacls @what /Q | Out-Null; if ($LASTEXITCODE -ne 0) { throw "icacls $what failed ($LASTEXITCODE)" } }
    & $run @($Root, '/inheritance:r', '/grant:r', 'Administrators:(OI)(CI)F', 'SYSTEM:(OI)(CI)F', 'Users:(OI)(CI)RX')
    # Everything below takes the root's rules again (resetting the root itself would bring C:\'s back).
    & $run @("$Root\*", '/T', '/C', '/reset')
    & $run @($Root, '/setowner', 'Administrators', '/T', '/C')
    if (Test-Path "$Root\canaries.txt") { & $run @("$Root\canaries.txt", '/inheritance:r', '/grant', 'Administrators:F', 'SYSTEM:F') }
}

function Invoke-Logging {
    # The Task Scheduler's operational log is off by default. Without it nothing records why a task did or did not run
    # (findings F20).
    wevtutil set-log Microsoft-Windows-TaskScheduler/Operational /enabled:true
}

function Invoke-TestSigning {
    # Windows loads the test-signed driver only with test signing on, which needs Secure Boot off (set on the Hyper-V
    # host). Disposable VM only: see docs/driver.md.
    $sb = try { Confirm-SecureBootUEFI } catch { $false }
    if ($sb) { throw 'Secure Boot is on: turn it off on the host (Set-VMFirmware -EnableSecureBoot Off) first' }
    # Through cmd, naming {current}: on a fresh VM (2026-12-18) `bcdedit /set testsigning on` from PowerShell exited 0,
    # but the entry did not show it afterwards; the form below did, and it survived a restart (findings F48).
    $on = { [bool](cmd /c 'bcdedit /enum {current} 2>&1' | Where-Object { $_ -match 'testsigning\s+Yes' }) }
    if (-not (& $on)) {
        cmd /c 'bcdedit /set {current} testsigning on 2>&1' | Out-Null
        if ($LASTEXITCODE -or -not (& $on)) { throw "bcdedit did not turn test signing on ($LASTEXITCODE)" }
        Write-Host 'Test signing is on from the next start. Restart, then run: .\vm-setup.ps1 -Step Driver, Service'
    }
}

function Invoke-Driver {
    # The driver, its certificate, the service and the draft policy go in C:\pedigree\driver, where only administrators
    # can write (the Lockdown step). driver-install.ps1 trusts the certificate, installs the minifilter and loads it.
    $dir = "$Root\driver"
    New-Item -ItemType Directory -Force $dir | Out-Null
    foreach ($f in 'pedigree.sys', 'pedigree-test.cer', 'pedigree-svc.exe', 'claude-code-draft.toml') {
        if (-not (Test-Path "$DriverDir\$f")) { throw "Driver step needs $f in $DriverDir" }
        Copy-Item "$DriverDir\$f" $dir -Force
    }
    Copy-Item "$PSScriptRoot\driver-install.ps1" $dir -Force
    if (Get-Service pedigree -ErrorAction SilentlyContinue) { & "$dir\driver-install.ps1" -Action Load }
    else { & "$dir\driver-install.ps1" -Action Install }
}

function Invoke-Service {
    # pedigree-svc runs as SYSTEM from a scheduled task, with the draft policy (audit mode), logging to live-audit.log
    # and tracing to live.jsonl. tools/run-on-vm.ps1 -Enforce swaps the policy for a run. The task has no trigger:
    # after a restart, load the driver (fltmc load pedigree) and start the task. Until then nothing is checked.
    $dir = "$Root\driver"
    $cmd = "/c $dir\pedigree-svc.exe $dir\claude-code-draft.toml --trace $Root\live.jsonl > $Root\live-audit.log 2>&1"
    $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $cmd
    $principal = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries
    Register-ScheduledTask -TaskName 'pedigree-svc' -Action $action -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask pedigree-svc
    Start-Sleep 3
    Get-Content "$Root\live-audit.log" -TotalCount 3
}

function Invoke-FixedAddress {
    # The Default Switch renumbers when the host restarts, so the VM's address there changes. A second adapter, on the
    # internal switch pedigree-net, keeps a fixed address with no gateway; the Default Switch adapter stays for the
    # internet. Run this after the VM has been restarted once with the adapter: at the first boot Windows registered
    # the adapter again as a new device, and settings made before that were lost.
    if (-not $FixedAddressMac) { throw 'Give -FixedAddressMac.' }
    $a = Get-NetAdapter | Where-Object { ($_.MacAddress -replace '-', '') -eq ($FixedAddressMac -replace '[-:]', '') }
    if (-not $a) { throw "No adapter with MAC address $FixedAddressMac." }
    if ($a.Name -ne 'pedigree-net') { Rename-NetAdapter -Name $a.Name -NewName 'pedigree-net' }
    Set-NetIPInterface -InterfaceAlias 'pedigree-net' -Dhcp Disabled
    Get-NetIPAddress -InterfaceAlias 'pedigree-net' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    New-NetIPAddress -InterfaceAlias 'pedigree-net' -IPAddress $FixedAddress -PrefixLength 24 | Out-Null
}

foreach ($s in $Step) {
    Write-Host "=== $s"
    & "Invoke-$s"
}
