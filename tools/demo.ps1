<#
.SYNOPSIS
  The demonstration: one Claude session on the test VM with the driver enforcing, and a plain summary of what
  pedigree let through, refused and asked about.

.DESCRIPTION
  Runs on the host, with the same VM and credential settings as tools/run-on-vm.ps1 (PEDIGREE_VM,
  PEDIGREE_ADMIN_CREDENTIAL, PEDIGREE_AGENT_CREDENTIAL; docs/testing/vm.md). It:
  1. opens a window on the approver's desktop (TimAsAdmin, who must be signed in) that shows the service's decisions
     as they happen (tools/demo-viewer.ps1);
  2. runs docs/testing/steps/demo1.md through tools/run-on-vm.ps1 -Enforce. Claude commits a file (allowed), runs a
     script that calls ssh (refused), tries a force push (refused), and runs `git push --prune` (asked about: the tray
     app shows a prompt, which someone at the approver's desktop answers within the step's 60-second wait), then
     tries it again;
  3. prints a summary from the service's log and the prompt audit log.

  The driver fails open, and this is a test-signed driver on a disposable VM: see the README's limits.

.PARAMETER Name
  Name of the run, for the trace files (traces\live-<Name>.log and others).
#>
param([string]$Name = 'demo1')

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
foreach ($v in 'PEDIGREE_VM', 'PEDIGREE_ADMIN_CREDENTIAL', 'PEDIGREE_AGENT_CREDENTIAL') {
    if (-not [Environment]::GetEnvironmentVariable($v)) { throw "Set $v first (docs/testing/vm.md)." }
}
$admin = Import-Clixml $env:PEDIGREE_ADMIN_CREDENTIAL
$log = "C:\pedigree\live-$Name.log"

$s = New-PSSession -ComputerName $env:PEDIGREE_VM -Credential $admin
try {
    Copy-Item (Join-Path $PSScriptRoot 'demo-viewer.ps1') -Destination 'C:\pedigree\tools\' -ToSession $s
    $since = Invoke-Command -Session $s -ArgumentList $log -ScriptBlock {
        param($log)
        Remove-Item $log -ErrorAction SilentlyContinue
        $a = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -NoExit -ExecutionPolicy Bypass -File C:\pedigree\tools\demo-viewer.ps1 -Log $log"
        $p = New-ScheduledTaskPrincipal -UserId TimAsAdmin -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask pedigree-demo-viewer -Action $a -Principal $p -Force | Out-Null
        Start-ScheduledTask pedigree-demo-viewer
        Start-Sleep 2
        Unregister-ScheduledTask pedigree-demo-viewer -Confirm:$false
        [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    }
} finally { Remove-PSSession $s }

& (Join-Path $PSScriptRoot 'run-on-vm.ps1') -Name $Name -Steps (Join-Path $repo 'docs\testing\steps\demo1.md') -Enforce

$s = New-PSSession -ComputerName $env:PEDIGREE_VM -Credential $admin
$asked = Invoke-Command -Session $s -ArgumentList $since -ScriptBlock {
    param($since)
    Get-Content C:\pedigree\ask-audit.log | Where-Object { [long]($_ -split ' ')[0] -ge $since }
}
Remove-PSSession $s

$lines = Get-Content (Join-Path $repo "traces\live-$Name.log") | Where-Object { $_ -match '^(ALLOW|DENY|ASK)' }
""
"=== What pedigree did in this run"
# Every ALLOW line: the wrapper's own start (by the Task Scheduler) and the starts an approval let through included.
"Starts pedigree allowed (every ALLOW line in the service's log): $(@($lines | Where-Object { $_ -like 'ALLOW*' }).Count)"
"Refused:"
$lines | Where-Object { $_ -like 'DENY*' } | ForEach-Object { "  " + $_.Substring(0, [Math]::Min(160, $_.Length)) }
"Asked about, and what the approver answered:"
$asked | ForEach-Object { "  " + $_.Substring(0, [Math]::Min(160, $_.Length)) }
"Allowed because of an approval:"
$lines | Where-Object { $_ -match '^ALLOW.*approved' } | ForEach-Object { "  " + $_.Substring(0, [Math]::Min(160, $_.Length)) }
