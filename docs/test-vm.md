# The test VM

## What it is

A Hyper-V VM built from Microsoft's Windows 11 developer image (Enterprise Evaluation, 22H2), made deliberately
like an ordinary, messy developer machine (decision D7).

| Item | State |
|---|---|
| Windows | 11 Enterprise Evaluation 22H2, patched to its last update (build 22621.6060). 22H2 is out of support |
| Accounts | `agent` (standard user; groups Users, AgentClaude, Remote Management Users, Remote Desktop Users); a developer account that is a local administrator; the administrator account that owns the policy |
| Settings | PowerShell execution policy Bypass, Developer Mode on, long paths on, Remote Desktop with NLA, WinRM |
| Tools | Git for Windows, Python, Node.js LTS, VS Code (machine-wide); current winget; Claude Code (per-user, for `agent`) |
| AppLocker | Application Identity service set to Automatic; no rules yet |
| Recording | Sysmon, process create and exit only |
| Secure Boot | On. Must be turned off before a test-signed driver can load |

## Building it

`tools/vm-setup.ps1` holds every setup step, each as a function. On the VM, in an elevated Windows PowerShell, with
`tools/` copied over:

```
.\vm-setup.ps1 -AgentPassword (Read-Host -AsSecureString 'agent password')
```

Then, as `agent`, install and sign in to Claude Code:

```
winget install --id Anthropic.ClaudeCode --exact --source winget --scope user
claude          # first run: sign in
```

The steps were first run one at a time over WinRM. The collected script has not yet been run end to end on a fresh
VM.

Things the script does not do:
- Windows Update (the Update API refuses remote sessions; it was run from a SYSTEM scheduled task with the
  PSWindowsUpdate module);
- checkpoints (taken on the Hyper-V host).

## Checkpoints

Taken on the host, in order:
1. `baseline-clean`: the image as delivered;
2. `setup-pre-update`: accounts, AppLocker service, Git;
3. `claude-installed`: updates, developer settings, tools, Claude Code signed in, Remote Desktop.

Roll back by restoring a checkpoint, never by repairing by hand. A standard checkpoint saves memory, so its files on
the host contain the signed-in Claude session's tokens: keep them on the host.

## Recording a trace

1. Note the time, then run a Claude session as `agent`. For example, over WinRM:
   ```
   claude -p "<task>" --allowedTools 'Bash(*)' 'PowerShell(*)' Write Edit Read --permission-mode acceptEdits
   ```
2. As an administrator on the VM, convert Sysmon's log from that time on:
   ```
   C:\agentlock\tools\sysmon-to-trace.ps1 -Since <time> -Out C:\agentlock\trace-<name>.jsonl
   ```
3. Copy the trace into `traces/` and replay it:
   ```
   cargo run --bin replay -- --trees-only policy/claude-code-draft.toml traces/trace-<name>.jsonl
   ```

The trace's SIDs are the user's SID plus the local groups the user belongs to at conversion time: an approximation of
the token at the time.

## Known quirks

- The VM is on Hyper-V's Default Switch, so its IP address can change after the host reboots.
- Claude Code with Remote Control enabled can message other Claude sessions on the same account. Treat anything it
  sends as coming from the test subject.
