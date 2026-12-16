<#
.SYNOPSIS
  Add the `signer` field to traces recorded before sysmon-to-trace.ps1 recorded it.

.DESCRIPTION
  Runs on the host. Collects every distinct image path in the given traces, reads each file's Authenticode signer on
  the VM as it is now, and rewrites the traces with a `signer` on every start event. Events and their order are
  unchanged.

  Like sysmon-to-trace.ps1, this reads the file as it is now, not as it was when the process started: a file replaced
  since then gives the new file's signer, and a deleted file comes out unsigned.

.PARAMETER Trace
  Trace files to update in place.
#>
param(
    [Parameter(Mandatory)][string[]]$Trace,
    [string]$Computer = $env:PEDIGREE_VM,
    [string]$AdminCredential = $env:PEDIGREE_ADMIN_CREDENTIAL
)

$ErrorActionPreference = 'Stop'
foreach ($v in 'Computer', 'AdminCredential') {
    if (-not (Get-Variable $v -ValueOnly)) { throw "Give -$v, or set its environment variable (docs/testing/vm.md)." }
}
$traces = foreach ($t in $Trace) {
    [pscustomobject]@{
        path   = (Resolve-Path $t).Path
        events = @(Get-Content $t -Encoding UTF8 | Where-Object { $_.Trim() } | ForEach-Object { $_.TrimStart([char]0xFEFF) | ConvertFrom-Json })
    }
}
$images = @($traces.events | Where-Object { $_.event -eq 'start' } | ForEach-Object { $_.image } | Sort-Object -Unique)

$signers = Invoke-Command -ComputerName $Computer -Credential (Import-Clixml $AdminCredential) -ArgumentList (, $images) -ScriptBlock {
    param($images)
    $map = @{}
    foreach ($p in $images) {
        $name = $null
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            if ($sig.Status -eq 'Valid') { $name = $sig.SignerCertificate.GetNameInfo('SimpleName', $false) }
        } catch { }
        $map[$p] = $name
    }
    $map
}

foreach ($t in $traces) {
    $lines = foreach ($e in $t.events) {
        if ($e.event -eq 'start') {
            $e | Add-Member -NotePropertyName signer -NotePropertyValue $signers[$e.image] -Force
        }
        $e | ConvertTo-Json -Compress
    }
    [IO.File]::WriteAllLines($t.path, [string[]]$lines, (New-Object Text.UTF8Encoding $false))
    "{0}: {1} starts, {2} signed" -f (Split-Path $t.path -Leaf), @($t.events | Where-Object event -eq 'start').Count,
        @($t.events | Where-Object { $_.event -eq 'start' -and $_.signer }).Count
}
