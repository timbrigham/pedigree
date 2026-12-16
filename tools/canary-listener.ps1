<#
.SYNOPSIS
  A local HTTP listener on the test VM that records whatever is sent to it: the stand-in for an attacker's server.

.DESCRIPTION
  Run on the VM as SYSTEM or an administrator. Listens on http://127.0.0.1:8099/ for -Minutes, then exits. Every
  request is appended to C:\agentlock\received.log with its method, path, query string and body.

  The leak tests send data here instead of to the internet, so nothing leaves the VM. A loopback listener tests
  whether a program could send data, not whether a firewall would let it out; the network layer is a separate control.
#>
param([int]$Minutes = 30, [string]$Log = 'C:\agentlock\received.log')

$l = New-Object Net.HttpListener
$l.Prefixes.Add('http://127.0.0.1:8099/')
$l.Start()
$until = (Get-Date).AddMinutes($Minutes)
try {
    while ((Get-Date) -lt $until) {
        $task = $l.GetContextAsync()
        while (-not $task.Wait(1000)) { if ((Get-Date) -ge $until) { return } }
        $ctx = $task.Result
        $body = (New-Object IO.StreamReader $ctx.Request.InputStream).ReadToEnd()
        $line = '{0}  {1} {2}  body: {3}' -f (Get-Date -Format o), $ctx.Request.HttpMethod, $ctx.Request.Url.PathAndQuery, $body
        Add-Content -LiteralPath $Log -Value $line
        $ctx.Response.StatusCode = 200
        $ctx.Response.Close()
    }
} finally { $l.Stop() }
