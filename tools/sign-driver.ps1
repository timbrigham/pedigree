<#
.SYNOPSIS
  Test-sign agentlock.sys on the host, and export the certificate the test VM must trust.

.DESCRIPTION
  Uses a self-signed code-signing certificate, "agentlock test signing", in the current user's store; it is created
  on first use. The certificate is trusted nowhere until it is imported on the test VM (tools/driver-install.ps1).
  Windows loads a driver signed this way only with test signing on, which needs Secure Boot off.

  The private key never leaves the host. Only the public certificate is exported, to target\driver\agentlock-test.cer.
#>
param([string]$Driver = "$PSScriptRoot\..\target\driver\Release\agentlock.sys")

$ErrorActionPreference = 'Stop'
$subject = 'CN=agentlock test signing'
$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date) } |
    Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Subject $subject -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My `
        -KeyUsage DigitalSignature -NotAfter (Get-Date).AddYears(1)
    "created $subject ($($cert.Thumbprint))"
}

$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.0.*\x64\signtool.exe" | Sort-Object FullName |
    Select-Object -Last 1
& $signtool.FullName sign /fd SHA256 /sha1 $cert.Thumbprint /s My $Driver
if ($LASTEXITCODE -ne 0) { throw "signtool failed: $LASTEXITCODE" }

$cer = Join-Path (Split-Path $Driver) '..\agentlock-test.cer'
Export-Certificate -Cert $cert -FilePath $cer | Out-Null
"signed $Driver; certificate for the VM: $((Resolve-Path $cer).Path)"
