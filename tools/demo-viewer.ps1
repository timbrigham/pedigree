# Shows the policy service's decisions as they happen, on the approver's desktop, for tools/demo.ps1. Runs as the
# approver (not elevated). Reads the service's log; changes nothing.
param([string]$Log)
$Host.UI.RawUI.WindowTitle = 'pedigree: decisions for the agent, live'
try { $Host.UI.RawUI.WindowSize = New-Object Management.Automation.Host.Size(150, 40) } catch {}
Write-Host "pedigree is deciding each program the agent starts. Waiting for the run to begin..." -ForegroundColor Cyan
while (-not (Test-Path $Log)) { Start-Sleep 1 }
Get-Content $Log -Wait | ForEach-Object {
    $line = $_.Substring(0, [Math]::Min(145, $_.Length))
    switch -Regex ($_) {
        '^DENY' { Write-Host $line -ForegroundColor Red }
        '^ASK' { Write-Host $line -ForegroundColor Yellow }
        '^ALLOW.*approved' { Write-Host $line -ForegroundColor Green; break }
        '^ALLOW' { Write-Host $line -ForegroundColor Gray }
        default {}
    }
}
