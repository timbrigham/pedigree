<#
.SYNOPSIS
  Put a new build of pedigree-svc and the draft policy on the test VM, and restart the service on it.

.DESCRIPTION
  Runs on the host after a change to the engine or the policy format. The service rejects policy keys it does not
  know, so a policy that uses a new key needs the new service first. Builds pedigree-svc in release mode, then over
  WinRM stops the scheduled task pedigree-svc, replaces C:\pedigree\driver\pedigree-svc.exe and
  claude-code-draft.toml, starts the task again, and waits until the service has connected to the driver. The driver
  and the wrapper are not touched.

.PARAMETER Computer
  The VM's address.
#>
param(
    [string]$Computer = $env:PEDIGREE_VM,
    [string]$AdminCredential = $env:PEDIGREE_ADMIN_CREDENTIAL
)

$ErrorActionPreference = 'Stop'
foreach ($v in 'Computer', 'AdminCredential') {
    if (-not (Get-Variable $v -ValueOnly)) { throw "Give -$v, or set its environment variable (docs/testing/vm.md)." }
}
$repo = Split-Path $PSScriptRoot -Parent
Push-Location $repo
# Through cmd: Windows PowerShell treats a native program's progress on stderr as an error under 'Stop'.
try { cmd /c 'cargo build --release --bin pedigree-svc 2>&1'; if ($LASTEXITCODE) { throw 'cargo build failed' } } finally { Pop-Location }

$s = New-PSSession -ComputerName $Computer -Credential (Import-Clixml $AdminCredential)
try {
    Invoke-Command -Session $s -ScriptBlock {
        Stop-ScheduledTask pedigree-svc
        Get-Process pedigree-svc -ErrorAction SilentlyContinue | Stop-Process -Force
        $until = (Get-Date).AddSeconds(20)
        while ((Get-ScheduledTask pedigree-svc).State -eq 'Running' -or (Get-Process pedigree-svc -ErrorAction SilentlyContinue)) {
            if ((Get-Date) -gt $until) { throw 'pedigree-svc did not stop' }
            Start-Sleep -Milliseconds 300
        }
    }
    Copy-Item (Join-Path $repo 'target\release\pedigree-svc.exe') -Destination 'C:\pedigree\driver\' -ToSession $s
    Copy-Item (Join-Path $repo 'policy\claude-code-draft.toml') -Destination 'C:\pedigree\driver\' -ToSession $s
    Invoke-Command -Session $s -ScriptBlock {
        # The task's own command line names the policy and the log; read the log from it.
        $log = ((Get-ScheduledTask pedigree-svc).Actions[0].Arguments -split '> ')[1] -replace ' 2>&1$', ''
        Remove-Item $log -ErrorAction SilentlyContinue
        Start-ScheduledTask pedigree-svc
        $until = (Get-Date).AddSeconds(20)
        while (-not ((Test-Path $log) -and (Get-Content $log -TotalCount 1) -like 'connected to*')) {
            if ((Get-Date) -gt $until) { throw "pedigree-svc did not connect: $(Get-Content $log -Raw -ErrorAction SilentlyContinue)" }
            Start-Sleep -Milliseconds 300
        }
        "$log`: $(Get-Content $log -TotalCount 1)"
    }
} finally {
    Remove-PSSession $s
}
