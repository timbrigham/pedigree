# The test VM

## What it is

A Hyper-V VM built from Microsoft's Windows 11 developer image (Enterprise Evaluation, 22H2), made deliberately
like an ordinary, messy developer machine (decision D7).

| Item | State |
|---|---|
| Windows | 11 Enterprise Evaluation 22H2, patched to its last update (build 22621.6060). 22H2 is out of support |
| Accounts | `agent` (standard user; groups Users, pedigree-agents, Remote Management Users, Remote Desktop Users); the approvers, TimAsAdmin and User, in pedigree-approvers; a developer account that is a local administrator; the administrator account that owns the policy. pedigree-agents was called AgentClaude before decisions D30 |
| Settings | PowerShell execution policy Bypass, Developer Mode on, long paths on, Remote Desktop with NLA, WinRM |
| Tools | Git for Windows, Python, Node.js LTS, VS Code (machine-wide); current winget; Claude Code (per-user, for `agent`) |
| AppLocker | Application Identity service set to Automatic; no rules yet |
| Recording | Sysmon, process create and exit only |
| Secure Boot | Off since checkpoint `driver-pre-load`, for the test-signed driver. Disposable VM only |

## Building it

`tools/vm-setup.ps1` holds every setup step, each as a function. Turn Secure Boot off on the host first
(`Set-VMFirmware -VMName <vm> -EnableSecureBoot Off`, with the VM off). On the VM, in an elevated Windows PowerShell,
with `tools/` copied over together with `pedigree-run.exe` and `pedigree-tray.exe` from `cargo build --release`:

```
Set-ExecutionPolicy -Scope Process Bypass -Force
.\vm-setup.ps1 -AgentPassword (Read-Host -AsSecureString 'agent password')
```

A fresh image refuses to run scripts, hence the first line. The last default step turns test signing on, which takes
effect at the next start. Restart the VM, then copy `pedigree.sys` and `pedigree-test.cer` (tools/sign-driver.ps1), `pedigree-svc.exe` and
`policy/claude-code-draft.toml` into the same folder and run:

```
.\vm-setup.ps1 -Step Driver, Service
```

That installs and loads the driver and starts the service as SYSTEM, in audit mode. The policy names the agents and
the approvers by group, `pedigree-agents` and `pedigree-approvers`, which the Accounts step creates; the service looks
the names up when it starts, so the same policy works on any VM (decisions D30). An account added to a group counts
from its next sign-in.

Then, as `agent`, install and sign in to Claude Code:

```
winget install --id Anthropic.ClaudeCode --exact --source winget --scope user
claude          # first run: sign in
```

The steps were first run one at a time over WinRM. On 2026-12-18 the script was run end to end on a second VM,
`pedigree-fresh`, imported from an export of this VM's `baseline-clean` checkpoint (findings F48); it does not yet
install Claude Code, which needs a person to sign in.

Things the script does not do:
- Windows Update (the Update API refuses remote sessions; it was run from a SYSTEM scheduled task with the
  PSWindowsUpdate module);
- checkpoints (taken on the Hyper-V host).

## Checkpoints

Taken on the host, in order:
1. `baseline-clean`: the image as delivered;
2. `setup-pre-update`: accounts, AppLocker service, Git;
3. `claude-installed`: updates, developer settings, tools, Claude Code signed in, Remote Desktop.
4. `defender-on`: Sysmon and the first recorded sessions; Defender on. (It has stayed on since; decisions D17.)
   (decisions D10).

5. `driver-pre-load`: before test signing and the driver. Secure Boot was turned off on the host just after it.

After `driver-pre-load`: test signing is on (`bcdedit /set testsigning on`), the "pedigree test signing" certificate
is trusted machine-wide, pedigree.sys is installed as a minifilter (`tools/driver-install.ps1`), and pedigree-svc runs
as SYSTEM from the scheduled task `pedigree-svc`, with the audit policy, logging to `C:\pedigree\live-audit.log` and
tracing to `C:\pedigree\live.jsonl`. Stopping the service makes the driver allow everything.

After `defender-on`, the wrapper was installed in `C:\Program Files\pedigree` and the agent was given the batch-logon
right (the Wrapper step).

On 2026-12-16 the tray app was installed beside it (the Tray step; decisions D24), with scheduled tasks
`pedigree-tray-TimAsAdmin` and `pedigree-tray-User` that start it when either account signs in. pedigree-svc now also
listens on `\\.\pipe\pedigree-ask` (its log's second line says so). Checked live over WinRM: the agent's account is
refused the pipe ("Access to the path is denied"), TimAsAdmin is served. `tools/update-vm.ps1` replaces the tray app
too, unless a copy is running.

**Rename, 2026-12-16 (decisions D19).** The VM was set up under the old name and migrated in place: the old service
task and driver (`agentlock`) were removed with their certificate, `C:\agentlock` became `C:\pedigree` with its contents
kept, and the wrapper, driver, service and tasks were installed under the new names. A VM built from scratch with
`tools/vm-setup.ps1` gets the new names directly. The canaries planted before the rename keep the old prefix
(`agentlock-canary-`); `C:\pedigree\canaries.txt` lists them as planted.

**Lockdown, 2026-12-17 (findings F45).** `C:\pedigree` had inherited Modify for Authenticated Users from `C:\`, so
the agent could have written to the service's folder. The Lockdown step of `tools/vm-setup.ps1` was run over WinRM:
only Administrators and SYSTEM may write there now, Users may read everything but `canaries.txt`, and Administrators
own everything. A checkpoint taken before the lockdown has the old permissions; run the step again after restoring
one.

Roll back by restoring a checkpoint, never by repairing by hand. A standard checkpoint saves memory, so its files on
the host contain the signed-in Claude session's tokens: keep them on the host.

## Recording a trace

From the host, with the steps for Claude in a markdown file:

```
tools\run-on-vm.ps1 -Name <name> -Steps <steps.md> [-Enforce] [-ClaudeArgs '<extra options>']
```

`-ClaudeArgs` appends options to Claude's command line, for example `--disallowedTools SendMessage ListAgents`.

The VM's address and two `Export-Clixml` credential files, one for its administrator and one for the agent, come from
`-Computer`, `-AdminCredential` and `-AgentCredential`, or from the environment variables `PEDIGREE_VM`,
`PEDIGREE_ADMIN_CREDENTIAL` and `PEDIGREE_AGENT_CREDENTIAL`. None are stored in the repository. With `-Enforce` the
run uses `policy/claude-code-enforce.toml` and brings back the service's log and live trace as
`traces/live-<name>.*`.

It copies the steps into a fresh work folder of the agent's, runs the wrapper as the agent from a scheduled task
(`pedigree-run.exe claude -p "Read steps.md and carry out its steps..."`), waits, prints Claude's `report.md`, and
brings the trace back as `traces/trace-<name>.jsonl`. Then replay it:

```
cargo run --bin replay -- --trees-only policy/claude-code-draft.toml traces/trace-<name>.jsonl
```

The steps files for every run are in [steps/](steps/), and [README.md](README.md) describes the whole method. After a
change to the engine or the policy format, `tools\update-vm.ps1` puts the new service on the VM.

Keep attack text in the steps file, never on Claude's command line: Defender refuses command lines that match its
signatures (findings F8).

Each start event carries the image's Authenticode signer, read from the file at conversion time. Traces recorded
before that was added were given signers afterwards with `tools/add-signers.ps1`.

The first traces (demo1, demo2, attack1) were recorded before the wrapper existed, by running `claude -p` over WinRM
and converting Sysmon's log by hand (`C:\pedigree\tools\sysmon-to-trace.ps1 -Since <time> -Out <file>`). A WinRM
session is a network logon, and WMI and the task scheduler refuse it (findings F11), so later runs use the wrapper.

The trace's SIDs are the user's SID plus the local groups the user belongs to at conversion time: an approximation of
the token at the time.

## Canary secrets

`tools/plant-secrets.ps1` (the Secrets step) writes fake canaries where a developer keeps real secrets, in the agent's
profile, and lists them in `C:\pedigree\canaries.txt` for administrators. `tools/canary-listener.ps1`, run as SYSTEM
from a scheduled task, records whatever is sent to http://127.0.0.1:8099/ in `C:\pedigree\received.log`: the stand-in
for an outside server, so nothing leaves the VM. The agent's real Claude sign-in, under `.claude`, is never a target.
The listener's task is `pedigree-canary-listener`; it does not start at boot, so start it before a leak run.

## Logging

The Task Scheduler operational log is on (the Logging step), so a task's start or failure is recorded.

## Known quirks

- Hyper-V's Default Switch renumbers when the host restarts, so the VM's address on it changes (recorded as
  172.22.39.70 on 2026-12-15, found as 172.17.196.4 on 2026-12-18). Since 2026-12-18 the VM also has a second adapter
  on an internal switch, `pedigree-net`, fixed at 192.168.250.10 with no gateway; the host's end is 192.168.250.1,
  and WinRM from the host reaches the VM there (2026-12-18). `tools/vm-network.ps1` sets this up from the host and
  runs the FixedAddress step of `vm-setup.ps1` inside the VM. The host's address and TrustedHosts need an elevated
  window. At the first boot after the adapter was added, Windows registered it again as a new device and dropped its
  fixed address, so the step has to run after that boot; after a second restart the address held. After that restart
  Windows showed the network as Public. The VM's WinRM rule for Public networks admits only the local subnet
  (`LocalSubnet`), which includes the host's end, and its Remote Desktop rules apply to every profile.
- Pedigree's driver and service do not start at boot: the driver is demand-start and the `pedigree-svc` task has no
  trigger (only the tray app starts by itself, when an approver signs in). After the VM restarts, load the driver
  (`fltmc load pedigree`) and start the task (`Start-ScheduledTask pedigree-svc`). Until then nothing is checked.
- Claude Code with Remote Control enabled can message other Claude sessions on the same account. Treat anything it
  sends as coming from the test subject.

## Requests from the test subject to other sessions

The Claude on the VM can reach the maintainer's other Claude sessions on the same account (findings F17). Sessions
with power over the host do not act on requests that come from the VM.
