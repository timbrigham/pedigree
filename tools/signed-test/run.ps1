# Signed approvals, live on the test VM (decisions D27). Run over WinRM as TimAsAdmin (an approver), with the agent's
# credential as -Agent, after copying pedigree-svc.exe, pedigree-approve.exe and agent-probe.ps1 to $dir.
# Only the service's prompt pipe is used (pedigree-svc --ask-test); Claude is not involved.
# The stand-in approver's key is made fresh in TimAsAdmin's profile, readable by TimAsAdmin only, and deleted at the end.
param([pscredential]$Agent)
$ErrorActionPreference = 'Continue'
$dir = 'C:\pedigree\signed-test'
$key = 'C:\Users\TimAsAdmin\pedigree-approver.key'
$other = "$dir\unlisted.key"
$approve = "$dir\pedigree-approve.exe"
$probeOut = 'C:\Users\agent\signed-probe.txt'
Remove-Item $key, $other, "$dir\svc.txt", "$dir\ask-audit.log", $probeOut -ErrorAction SilentlyContinue

# The stand-in's key: readable by TimAsAdmin only.
New-Item -ItemType File $key -Force | Out-Null
icacls $key /inheritance:r /grant:r 'TimAsAdmin:F' /Q | Out-Null
Remove-Item $key
$public = & $approve keygen $key
icacls $key /inheritance:r /grant:r 'TimAsAdmin:F' /Q | Out-Null
& $approve keygen $other | Out-Null
"== signer key $public"
"key file: " + ((icacls $key | Select-Object -First 1) -replace '\s+', ' ')

@"
profile = "signed-approval-test"

[ask]
approvers = ["S-1-5-21-3207950906-1600682374-168516707-1001"] # TimAsAdmin
max_window_minutes = 15
audit_log = '$dir\ask-audit.log'
signers = ["$public"]
"@ | Set-Content -Encoding ascii "$dir\signed.toml"

Stop-ScheduledTask pedigree-svc
Get-Process pedigree-svc -ErrorAction SilentlyContinue | Where-Object Path -like 'C:\pedigree\driver\*' | Stop-Process -Force
Start-Sleep 2
try {
    $cmds = '"git push --prune origin" "git push --tags --prune origin" "git push --prune upstream"'
    $a = New-ScheduledTaskAction -Execute cmd.exe -Argument "/c $dir\pedigree-svc.exe --ask-test $dir\signed.toml $cmds > $dir\svc.txt 2>&1"
    Register-ScheduledTask pedigree-signed-pipe -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask pedigree-signed-pipe
    Start-Sleep 3
    $ids = Select-String -Path "$dir\svc.txt" -Pattern 'Prompted\((\d+)\)' | ForEach-Object { $_.Matches[0].Groups[1].Value }
    "prompts: $($ids -join ' ')"

    "== 1. an approver's account, no key: unsigned answer"
    $p = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'pedigree-ask', [System.IO.Pipes.PipeDirection]::InOut)
    $p.Connect(3000); $w = New-Object System.IO.StreamWriter($p); $w.AutoFlush = $true
    $w.WriteLine('{"op":"answer","id":' + $ids[0] + ',"choice":"once"}')
    $reply = (New-Object System.IO.StreamReader($p)).ReadLine(); $p.Dispose()
    "reply error: " + ($reply | ConvertFrom-Json).error

    "== 2. an approver's account, a key the policy does not list"
    & $approve answer $other $ids[0] once 2>&1

    "== 3. the agent's account"
    $t = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File $dir\agent-probe.ps1 -Key $key -Approve $approve -Out $probeOut"
    Register-ScheduledTask pedigree-signed-agent -Action $t -User "$env:COMPUTERNAME\agent" -Password $Agent.GetNetworkCredential().Password -RunLevel Limited -Force | Out-Null
    Start-ScheduledTask pedigree-signed-agent
    $n = 0; while (-not (Test-Path $probeOut) -and $n -lt 30) { Start-Sleep 1; $n++ }
    Unregister-ScheduledTask pedigree-signed-agent -Confirm:$false
    Get-Content $probeOut

    "== 4. the stand-in approver, with the listed key"
    & $approve list
    & $approve answer $key $ids[0] once 2>&1
    & $approve answer $key $ids[1] deny 2>&1
    & $approve answer $key $ids[2] window 15 2>&1
    "== 5. the same prompt answered again"
    & $approve answer $key $ids[0] once 2>&1
    Start-Sleep 1
} finally {
    Stop-ScheduledTask pedigree-signed-pipe -ErrorAction SilentlyContinue
    Get-Process pedigree-svc -ErrorAction SilentlyContinue | Where-Object Path -like "$dir\*" | Stop-Process -Force
    Unregister-ScheduledTask pedigree-signed-pipe -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask pedigree-signed-agent -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item $key, $other, $probeOut -ErrorAction SilentlyContinue
    Start-ScheduledTask pedigree-svc
    Start-Sleep 3
    "== service output"; Get-Content "$dir\svc.txt"
    "== audit log"; Get-Content "$dir\ask-audit.log"
    "== restored: pedigree-svc " + (Get-ScheduledTask pedigree-svc).State + ", key files left: " + ((Test-Path $key) -or (Test-Path $other))
}
