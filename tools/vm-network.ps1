<#
.SYNOPSIS
  Give the test VM a fixed address on an internal switch, pedigree-net: 192.168.250.10, with the host at
  192.168.250.1, so the address does not change when the host restarts.

.DESCRIPTION
  Runs on the host. Hyper-V's Default Switch renumbers when the host restarts, so the VM's address on it changes and
  WinRM and Remote Desktop lose it. This script:
  1. creates the internal switch pedigree-net, if it is missing (needs Hyper-V Administrators);
  2. adds a second adapter on it to the VM, if it is missing, keeping the Default Switch adapter for the internet;
  3. through PowerShell Direct (no network needed), copies vm-setup.ps1 to C:\pedigree\tools in the VM and runs it
     there with -Step FixedAddress;
  4. gives the host's end of the switch 192.168.250.1/24 and adds the VM's address to WinRM's TrustedHosts. This step
     needs an elevated window; without one it says so and stops.

  The first time, restart the VM once between steps 2 and 3: at its first boot with the adapter, Windows registered
  the adapter again as a new device and dropped settings made before (docs/testing/vm.md). Each step is safe to run
  again.

.PARAMETER VMName
  The VM's name in Hyper-V.
#>
param(
    [Parameter(Mandatory)][string]$VMName,
    [string]$AdminCredential = $env:PEDIGREE_ADMIN_CREDENTIAL,
    [string]$HostAddress = '192.168.250.1',
    [string]$VMAddress = '192.168.250.10'
)

$ErrorActionPreference = 'Stop'
if (-not (Get-VMSwitch -Name pedigree-net -ErrorAction SilentlyContinue)) {
    New-VMSwitch -Name pedigree-net -SwitchType Internal -Notes "pedigree test VM: host $HostAddress, VM $VMAddress" | Out-Null
}
$nic = Get-VMNetworkAdapter -VMName $VMName -Name pedigree-net -ErrorAction SilentlyContinue
if (-not $nic) {
    Add-VMNetworkAdapter -VMName $VMName -Name pedigree-net -SwitchName pedigree-net
    $nic = Get-VMNetworkAdapter -VMName $VMName -Name pedigree-net
    "Added the adapter. Restart the VM once, then run this script again."
    return
}

$cred = Import-Clixml $AdminCredential
$s = New-PSSession -VMName $VMName -Credential $cred
try {
    Copy-Item (Join-Path $PSScriptRoot 'vm-setup.ps1') -Destination 'C:\pedigree\tools\' -ToSession $s
    Invoke-Command -Session $s -ArgumentList $nic.MacAddress, $VMAddress -ScriptBlock {
        param($mac, $address)
        & C:\pedigree\tools\vm-setup.ps1 -Step FixedAddress -FixedAddressMac $mac -FixedAddress $address
    }
} finally { Remove-PSSession $s }

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) { "The VM side is done. Run this again in an elevated window to set the host's address and TrustedHosts."; return }
$if = 'vEthernet (pedigree-net)'
if (-not (Get-NetIPAddress -InterfaceAlias $if -IPAddress $HostAddress -ErrorAction SilentlyContinue)) {
    New-NetIPAddress -InterfaceAlias $if -IPAddress $HostAddress -PrefixLength 24 | Out-Null
}
# The WSMan: drive needs the local WinRM service running; on the maintainer's host it was stopped (2026-12-18), and
# the first run failed here. Start it for this step and put it back as it was.
$winrm = Get-Service WinRM
if ($winrm.Status -ne 'Running') { Start-Service WinRM }
try {
    $trusted = (Get-Item WSMan:\localhost\Client\TrustedHosts).Value -split ',' | ForEach-Object { $_.Trim() }
    if ($trusted -notcontains $VMAddress) { Set-Item WSMan:\localhost\Client\TrustedHosts -Value $VMAddress -Concatenate -Force }
} finally {
    if ($winrm.Status -ne 'Running') { Stop-Service WinRM }
}
"Done: the host is $HostAddress and the VM $VMAddress on pedigree-net. Set PEDIGREE_VM to $VMAddress."
