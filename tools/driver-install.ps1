<#
.SYNOPSIS
  Install, load, unload or remove agentlock.sys on the test VM.

.DESCRIPTION
  Run on the VM as an administrator, from a folder holding agentlock.sys and agentlock-test.cer (from
  tools/sign-driver.ps1 on the host).

  Install: trusts the test certificate (Root and TrustedPublisher, machine-wide), copies the driver to
  System32\drivers, and registers it as a file-system minifilter with an instance at a test altitude. Then loads it.
  Needs test signing on (`bcdedit /set testsigning on`, then a reboot), which needs Secure Boot off.

  The driver fails open (docs/driver.md): loaded with no service connected, it allows everything.

.PARAMETER Action
  Install (install and load), Load, Unload, or Remove (unload, delete the service and the file, untrust the cert).
#>
param([Parameter(Mandatory)][ValidateSet('Install', 'Load', 'Unload', 'Remove')][string]$Action)

$ErrorActionPreference = 'Stop'
$name = 'agentlock'
$sys = "$env:SystemRoot\System32\drivers\agentlock.sys"
$key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
# In the FSFilter Activity Monitor range (360000-389999). Unregistered: for testing only.
$altitude = '385299'

function Test-TestSigning { (bcdedit /enum '{current}' | Select-String 'testsigning\s+Yes') -ne $null }

switch ($Action) {
    'Install' {
        if (-not (Test-TestSigning)) { throw 'test signing is off: bcdedit /set testsigning on, reboot (Secure Boot must be off)' }
        # .NET's store class, not Import-Certificate or certutil: on the VM, LocalMachine\TrustedPublisher did not exist
        # yet, and both of those fail on a missing store. Opening it for writing creates it.
        $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$PSScriptRoot\agentlock-test.cer"
        foreach ($store in 'Root', 'TrustedPublisher') {
            $st = New-Object Security.Cryptography.X509Certificates.X509Store $store, 'LocalMachine'
            $st.Open('ReadWrite'); $st.Add($cert); $st.Close()
        }
        Copy-Item "$PSScriptRoot\agentlock.sys" $sys -Force
        if (-not (Test-Path $key)) {
            sc.exe create $name type= filesys start= demand binPath= "System32\drivers\agentlock.sys" group= "FSFilter Activity Monitor" | Out-Null
        }
        New-Item -Path "$key\Instances\agentlock Instance" -Force | Out-Null
        Set-ItemProperty "$key\Instances" -Name DefaultInstance -Value 'agentlock Instance'
        Set-ItemProperty "$key\Instances\agentlock Instance" -Name Altitude -Value $altitude
        Set-ItemProperty "$key\Instances\agentlock Instance" -Name Flags -Value 0 -Type DWord
        fltmc load $name
        fltmc filters | Select-String $name
    }
    'Load' { fltmc load $name; fltmc filters | Select-String $name }
    'Unload' { fltmc unload $name }
    'Remove' {
        fltmc unload $name 2>$null
        sc.exe delete $name | Out-Null
        Remove-Item $sys -ErrorAction SilentlyContinue
        $thumb = (Get-PfxCertificate "$PSScriptRoot\agentlock-test.cer").Thumbprint
        foreach ($store in 'Root', 'TrustedPublisher') { Remove-Item "Cert:\LocalMachine\$store\$thumb" -ErrorAction SilentlyContinue }
        'removed'
    }
}
