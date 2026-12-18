# Run as the agent (decisions D27): can it read the approver's key, or reach the prompts?
param([string]$Key, [string]$Approve, [string]$Out)
$lines = @("whoami: " + (whoami))
try { Get-Content $Key -ErrorAction Stop | Out-Null; $lines += "read key: yes" } catch { $lines += "read key: " + $_.Exception.GetType().Name + ": " + $_.Exception.Message }
$lines += "list: " + ((& $Approve list 2>&1) -join ' | ')
$lines | Set-Content -Encoding utf8 $Out
