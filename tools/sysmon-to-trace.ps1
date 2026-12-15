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

  Sysmon reports a process after it has started, so this is for audit replay, not enforcement.

.PARAMETER Since
  Only events at or after this time.

.PARAMETER Out
  Output file. Defaults to standard output.
#>
param(
    [datetime]$Since = (Get-Date).AddHours(-1),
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

$events = Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 5; StartTime = $Since
} -ErrorAction SilentlyContinue | Sort-Object RecordId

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
            time         = $d.UtcTime
        } | ConvertTo-Json -Compress
    } else {
        [ordered]@{ event = 'exit'; pid = [uint32]$d.ProcessId } | ConvertTo-Json -Compress
    }
}

if ($Out) { $lines | Set-Content -Encoding UTF8 $Out } else { $lines }
