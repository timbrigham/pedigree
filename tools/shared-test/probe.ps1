# Run as the approver's own account, once not elevated and once elevated (decisions D26). Records the token's
# integrity, what the ask pipe answers, and what the wrapper does.
param([string]$Out)
$lines = @()
$lines += "integrity: " + ((whoami /groups | Select-String 'Mandatory Label') -replace '\s{2,}', ' ')
try {
    $p = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'pedigree-ask', [System.IO.Pipes.PipeDirection]::InOut)
    $p.Connect(3000)
    $w = New-Object System.IO.StreamWriter($p); $w.AutoFlush = $true
    $w.WriteLine('{"op":"poll"}')
    $r = New-Object System.IO.StreamReader($p)
    $lines += "pipe: " + $r.ReadLine()
    $p.Dispose()
} catch {
    $lines += "pipe: " + $_.Exception.GetType().Name + ": " + $_.Exception.Message
}
& C:\pedigree\shared-test\pedigree-run.exe cmd.exe /c exit 7 2>&1 | ForEach-Object { $lines += "wrapper says: $_" }
$lines += "wrapper exit: $LASTEXITCODE"
$lines | Set-Content -Encoding utf8 $Out
