<#
.SYNOPSIS
  STUB. Add or remove a Windows Firewall rule that blocks all outbound traffic for the agent account.

.DESCRIPTION
  Network egress is out of scope for agentlock (docs/network.md, decisions D13); a secure web gateway or the
  corporate firewall should handle it. This script only shows that a per-account block works on Windows: one
  outbound rule scoped to the account's SID. Loopback stays open.

  With the rule in place Claude Code itself cannot reach Anthropic's API, so it is for experiments, not for use.
  Not part of vm-setup.ps1.

  Run on the VM as an administrator.
#>
param(
    [Parameter(Mandatory)][ValidateSet('Add', 'Remove')][string]$Action,
    [string]$User = 'agent'
)

$ErrorActionPreference = 'Stop'
$name = 'agentlock-egress-block'
if ($Action -eq 'Add') {
    $sid = (Get-LocalUser $User).SID.Value
    New-NetFirewallRule -Name $name -DisplayName "agentlock stub: block outbound for $User" -Direction Outbound `
        -Action Block -LocalUser "D:(A;;CC;;;$sid)" | Out-Null
    "added $name for $User ($sid)"
} else {
    Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
    "removed $name"
}
