# Network egress: out of scope, with a stub

agentlock decides which programs the agent may start. It does not control what an allowed program sends over the
network (decisions D13). PowerShell's `Invoke-RestMethod`, Python's `urllib` and Node's `fetch` all sent planted
canary secrets out without starting a process (findings F16). Closing that is the job of the organization's network
control: a secure web gateway such as Zscaler, a corporate proxy, or the firewall.

## What agentlock hands to that layer

- **A distinct identity.** Everything the agent runs carries the agent account's SID (decisions D2). A network control
  that can tell users apart can apply a stricter policy to that account than to the developer.
- **A fixed set of programs.** Only declared programs run, so the processes that can open connections are known in
  advance.

## The stub

`tools/egress-block.ps1` adds or removes one Windows Firewall rule that blocks all outbound traffic for the agent's
account and leaves loopback open. It is an example of a per-account block. It is not part of `vm-setup.ps1` and
nothing enforces it.

Tested once on the VM (findings F16): with the rule, the agent's Python and PowerShell could not reach the internet,
the administrator could, and the agent could still reach 127.0.0.1. With the rule in place, Claude Code itself cannot
reach Anthropic's API either. A working setup would route the agent through a proxy that allows named sites. That
proxy is not built here.

## Later: cross-session messages

The confined Claude reached the maintainer's other sessions through Claude's own connection to Anthropic (findings
F17). A firewall with TLS inspection could tell those messages apart from ordinary model traffic, and cut them. The
maintainer's view, 2026-12-15; not tested. Claude Code's own settings already control these messages (findings
F28), so a network control is not needed for them.
