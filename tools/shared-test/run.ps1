# Shared-account mode, live on the test VM (decisions D26). Run over WinRM as an administrator, after copying
# pedigree-svc.exe, pedigree-run.exe, shared.toml and probe.ps1 to C:\pedigree\shared-test.
# 1. With UAC at Windows' default, the service must refuse to serve the pipe.
# 2. With administrators always asked, a non-elevated client of the approver's account must be refused, an elevated
#    one served; the wrapper must run non-elevated and refuse elevated.
# Everything it changes is put back: the UAC value, the service task, the temporary tasks.
$ErrorActionPreference = 'Continue'
$dir = 'C:\pedigree\shared-test'
$uac = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$was = (Get-ItemProperty $uac).ConsentPromptBehaviorAdmin
icacls $dir /grant 'TimAsAdmin:(OI)(CI)M' | Out-Null
Remove-Item "$dir\svc-*.txt", "$dir\probe-*.txt", "$dir\ask-audit.log" -ErrorAction SilentlyContinue

function Start-Pipe($tag) {
    $a = New-ScheduledTaskAction -Execute cmd.exe -Argument "/c $dir\pedigree-svc.exe --ask-test $dir\shared.toml `"git push --prune origin`" > $dir\svc-$tag.txt 2>&1"
    Register-ScheduledTask pedigree-shared-pipe -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask pedigree-shared-pipe
    Start-Sleep 3
}
function Stop-Pipe {
    Stop-ScheduledTask pedigree-shared-pipe -ErrorAction SilentlyContinue
    Get-Process pedigree-svc -ErrorAction SilentlyContinue | Where-Object Path -like "$dir\*" | Stop-Process -Force
    Unregister-ScheduledTask pedigree-shared-pipe -Confirm:$false -ErrorAction SilentlyContinue
}
function Probe($level, $tag = $level) {
    $a = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File $dir\probe.ps1 -Out $dir\probe-$tag.txt"
    $p = New-ScheduledTaskPrincipal -UserId TimAsAdmin -LogonType Interactive -RunLevel $level
    Register-ScheduledTask "pedigree-shared-probe-$tag" -Action $a -Principal $p -Force | Out-Null
    Start-ScheduledTask "pedigree-shared-probe-$tag"
    $n = 0; while (-not (Test-Path "$dir\probe-$tag.txt") -and $n -lt 30) { Start-Sleep 1; $n++ }
    Unregister-ScheduledTask "pedigree-shared-probe-$tag" -Confirm:$false
}

Stop-ScheduledTask pedigree-svc
Get-Process pedigree-svc -ErrorAction SilentlyContinue | Where-Object Path -like 'C:\pedigree\driver\*' | Stop-Process -Force
Start-Sleep 2
try {
    "== UAC default: ConsentPromptBehaviorAdmin $was"
    Start-Pipe default
    Probe Highest
    Stop-Pipe
    Get-Content "$dir\svc-default.txt"
    Get-Content "$dir\probe-Highest.txt"
    Remove-Item "$dir\probe-Highest.txt"

    "== UAC always asks: ConsentPromptBehaviorAdmin 2"
    Set-ItemProperty $uac ConsentPromptBehaviorAdmin 2
    Start-Pipe always
    Probe Limited
    Probe Highest
    # 3. UAC weakened while the pipe is served: the next request must get no answer.
    Set-ItemProperty $uac ConsentPromptBehaviorAdmin 5
    Probe Highest weakened
    Stop-Pipe
    Get-Content "$dir\svc-always.txt"
    "-- not elevated:"; Get-Content "$dir\probe-Limited.txt"
    "-- elevated:"; Get-Content "$dir\probe-Highest.txt"
    "-- elevated, after UAC was set back to 5 while serving:"; Get-Content "$dir\probe-weakened.txt"
    "-- audit log:"; Get-Content "$dir\ask-audit.log" -ErrorAction SilentlyContinue
} finally {
    Stop-Pipe
    Set-ItemProperty $uac ConsentPromptBehaviorAdmin $was
    Start-ScheduledTask pedigree-svc
    Start-Sleep 3
    "== restored: ConsentPromptBehaviorAdmin " + (Get-ItemProperty $uac).ConsentPromptBehaviorAdmin + ", pedigree-svc " + (Get-ScheduledTask pedigree-svc).State
}
