<#
.SYNOPSIS
  Convert Sysmon process events into an agentlock trace (one JSON event per line).

.DESCRIPTION
  Reads Sysmon event 1 (process create) and event 5 (process terminate) from the Sysmon operational log and writes
  them, oldest first, in the format the replay tool reads. Run it on the machine where Sysmon recorded, as an
  administrator (the Sysmon log is readable only by administrators).

  Sysmon records the user as DOMAIN\name, not as SIDs, and not the token's groups. This script translates the user to
  its SID and adds the SIDs of the local groups the user belongs to, as they are now. That is an approximation of the
  token at the time.

  Sysmon does not record signatures. The signer is read from the image file when this script runs, so it is wrong if
  the file was replaced or deleted since: deleted files come out unsigned. Live enforcement reads it at process start.

  Sysmon reports a process after it has started, so this is for audit replay, not enforcement.

.PARAMETER Since
  Only events at or after this time.

.PARAMETER Until
  Only events before this time. Default: no limit.

.PARAMETER Out
  Output file. Defaults to standard output.
#>
param(
    [datetime]$Since = (Get-Date).AddHours(-1),
    [datetime]$Until = [datetime]::MaxValue,
    [string]$Out
)

$ErrorActionPreference = 'Stop'

$sidCache = @{}
function Get-Sids([string]$user) {
    if ($sidCache.ContainsKey($user)) { return $sidCache[$user] }
    $sids = @()
    try {
        $sids += ([Security.Principal.NTAccount]$user).Translate([Security.Principal.SecurityIdentifier]).Value
        $name = $user.Split('\')[-1]
        foreach ($g in Get-LocalGroup) {
            $members = Get-LocalGroupMember $g -ErrorAction SilentlyContinue | ForEach-Object { $_.Name.Split('\')[-1] }
            if ($members -contains $name) { $sids += $g.SID.Value }
        }
    } catch { }
    $sidCache[$user] = $sids
    $sids
}

$signerCache = @{}
function Get-Signer([string]$path) {
    if ($signerCache.ContainsKey($path)) { return $signerCache[$path] }
    $name = $null
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
        if ($sig.Status -eq 'Valid') { $name = $sig.SignerCertificate.GetNameInfo('SimpleName', $false) }
    } catch { }
    $signerCache[$path] = $name
    $name
}

$filter = @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 5; StartTime = $Since }
if ($Until -ne [datetime]::MaxValue) { $filter.EndTime = $Until }
$events = Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue | Sort-Object RecordId

$lines = foreach ($e in $events) {
    $x = [xml]$e.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    if ($e.Id -eq 1) {
        [ordered]@{
            event        = 'start'
            pid          = [uint32]$d.ProcessId
            ppid         = [uint32]$d.ParentProcessId
            image        = $d.Image
            parent_image = $d.ParentImage
            command_line = $d.CommandLine
            sids         = @(Get-Sids $d.User)
            signer       = Get-Signer $d.Image
            time         = $d.UtcTime
        } | ConvertTo-Json -Compress
    } else {
        [ordered]@{ event = 'exit'; pid = [uint32]$d.ProcessId } | ConvertTo-Json -Compress
    }
}

if ($Out) { $lines | Set-Content -Encoding UTF8 $Out } else { $lines }
