# Decisions

Newest last. Each entry: what was decided, why, and what it rules out. Facts are sourced in
[research/prior-art.md](research/prior-art.md).

## D1. Enforce at the operating system, not at the tool call (2026-12-15)

Hooks and permission rules see command text; the OS sees what runs. ActPlane (arXiv:2606.25189) measured on Linux
that tool-call guards miss indirect execution and OS-level enforcement catches most of it. Claude Code's docs say its
Bash rules match command text and are not a security boundary.

## D2. A dedicated low-privilege account per agent profile (2026-12-15)

Claude runs as its own standard user, in a group per profile. Every descendant inherits the token, so the account
marks the whole tree, and AppLocker rules can target that group. The account must never be an administrator: only
SYSTEM and Administrators can stop the AppLocker service (checked on the VM: `sc sdshow appidsvc` gives interactive
users query rights only).

## D3. No WDAC (2026-12-15)

App Control for Business (WDAC) has no condition on program arguments and none on parent and child. Its "process that
launched the app" basis is the managed-installer origin tag, not a general parent rule. It also applies to the whole
machine, not to one account.

## D4. Not dependent on the account alone: the parent-to-child map is the policy (2026-12-15)

The policy states explicitly which program may start which, with argument rules on each edge. The account is one
layer. Scope is lineage *or* identity (see [architecture](architecture.md)). AppLocker's rules can match only
publisher, path and hash, with no parent or argument condition, so it cannot carry this map. It remains a coarse outer
layer.

## D5. Enforcement by a kernel process-creation callback that defers to a user-land engine (2026-12-15)

Only a kernel callback (`PsSetCreateProcessNotifyRoutineEx`, setting `CreationStatus`) can refuse a process before it
runs with the parent, image and command line in hand. The user-land alternatives either can be bypassed or come too
late:
- hooking CreateProcess, which a direct system call bypasses;
- the Image File Execution Options "Debugger" gate, which a direct `NtCreateUserProcess` call skips;
- ETW watch-and-kill, which acts only after the process has run.

The driver stays minimal; all policy logic lives in the engine.

## D6. Write our own driver; signing later (2026-12-15)

No free tool ships a signed driver we could drive with our own engine. System Informer's driver has the right
mechanism but accepts only clients signed with its project's key. Sandboxie decides only its own sandboxing. The
open-source veto drivers, Rempart among them, are test-signed only. Research runs on the VM with test signing
(Secure Boot off). Production signing would need an EV certificate and Microsoft attestation; the maintainer is willing to
pay for the certificate if the concept works.

## D7. The test VM emulates a messy developer machine (2026-12-15)

A realistic target, not a hardened one:
- the developer's own account is a local administrator;
- PowerShell's execution policy is Bypass;
- Developer Mode is on;
- Git, Python, Node.js and VS Code are installed machine-wide.

The containment has to hold on the machines agents actually run on.

## D8. Record first, then write the map from what Claude actually does (2026-12-15)

The first draft map was a guess. It assumed Git Bash, and Claude Code on Windows uses cmd and PowerShell. Policies are
now built from Sysmon recordings of real sessions, replayed in audit mode until nothing legitimate is flagged.

## D9. Argument rules may differ per edge (2026-12-15)

Claude starts `powershell.exe -EncodedCommand` for its own command parser. Denying encoded PowerShell everywhere
would break Claude, and allowing it everywhere would open a bypass. An edge can therefore carry its own argument rules,
which replace the child program's rules for that edge.

## D10. No dependence on antivirus; results are measured with Defender off (2026-12-15)

In trace-attack1, Defender's command-line signatures refused one step (findings F8). Many machines run a different
product instead, such as CrowdStrike, and Defender then sits in passive mode. That product's rules are not ours to
count on. Pedigree must stop each incident by itself. The primary results column is measured with Defender's
real-time protection off. Defender's own catches are recorded as a separate layer, never as a result of ours.
(Superseded in part by D17: Defender was not turned off.)

## D11. The wrapper is the one entry point; a replay counts only what enforcement would have to stop (2026-12-15)

- **The wrapper is the only orphan.** `orphans = ["pedigree-run"]`: a process started as the agent with no tracked
  parent is refused unless it is the wrapper, installed where only administrators can write, and the wrapper may start
  only Claude. WMI, the task scheduler, COM servers and services start their processes outside any tree, so identity
  scope refuses them (trace-attack2b).
- **Sessions on the VM run under the wrapper, from a scheduled task.** That is a batch logon, the way a real
  deployment would start the agent, and unlike a WinRM network logon it can use WMI and the task scheduler (findings
  F11), so the escape routes can be tried for real.
- **Cascades are not denials.** A trace is recorded with nothing enforcing, so it holds processes that would never
  have existed: the children of a refused start. The replay reports them separately. Each denial left is something
  enforcement actually had to stop.

This rules out entry points other than the wrapper, including the agent's own Remote Desktop and WinRM sessions once
enforcing (findings F12).

## D12. Programs in folders the agent can write to are matched by signer as well as path (2026-12-15)

A path rule trusts whatever file sits at the path. Where the agent can write the folder, that is anything: in
trace-attack3 a copy of PowerShell placed at `.venv\Scripts\python.exe` passed as a virtual environment's python.
Such programs now name their Authenticode signer (`signer = [...]`), and the image must be validly signed by one of
them. Claude itself is one (winget installs it under the user's AppData) and is matched to Anthropic's signature.

Signer and not hash: hashes change with every release, and the venv launcher is copied into every new environment.
This rules out declaring an unsigned program in a writable folder by path alone. Such a program needs a hash key,
which does not exist yet.

## D13. Network egress is out of scope; it belongs to the organization's network control (2026-12-15)

Allowed interpreters can send data out without starting a process (findings F16), so process control cannot close
that path. The maintainer ruled that a secure web gateway such as Zscaler, or the company firewall, should handle it. Pedigree
keeps to process control. It hands the network layer a distinct account to apply a stricter policy to, and documents
a stub (`docs/network.md`, `tools/egress-block.ps1`): one per-account firewall rule, tested once and not developed
further.

This rules out building an egress proxy or allowlist in Pedigree, and it rules out claiming that Pedigree stops data
from leaving.

## D14. The driver is built on the host and only loaded on the test VM (2026-12-15)

The maintainer chose the host as the build machine. The test VM is the machine under attack: building there would put the
driver's source and binaries next to the agent it confines, and add a compiler to the developer machine being measured.
The Driver Kit was installed on the host. Built binaries are copied to the VM to be loaded.

The driver is a minifilter that only reports process starts and applies the service's answer. The policy stays in the
user-mode service, which reuses the same engine as the replay, so a live decision and a replayed one come from the
same code. Lineage is judged by the creating process, not by the parent Windows reports, which a creator can choose.


## D15. Any number of Claude sessions, every one through the wrapper (2026-12-15)

The maintainer's ruling: "It should be possible to support multiple Claude instances, however the wrapper should always be
applied."

- **Allowed:** each wrapper started from outside every tree (a terminal, a shortcut, the Task Scheduler) is a separate
  session root, and several can run at once. Each is confined by the same policy.
- **Refused:** Claude started any way but by the wrapper, and the wrapper started from inside a session: no program in
  the policy may start either.

This rules out making the wrapper accept starts only from the policy service, which was the earlier proposal.

What it leaves open: a session that registers a scheduled task can start a second wrapped session outside its own
tree, and can choose that session's arguments, for example to turn off Claude Code's own permission prompts. That
session is still confined by Pedigree, so it gains nothing Pedigree refuses. Restricting the arguments the wrapper
may pass to Claude would close the rest.

## D16. The wrapper refuses the options that turn off Claude Code's permission checks (2026-12-15)

The maintainer's choice, from the gap left open by D15. On its one edge to Claude, the wrapper refuses
`--dangerously-skip-permissions`, `--allow-dangerously-skip-permissions` and `--permission-mode bypassPermissions` (in
any case, and in the `=` form). Other options pass: the VM runner's `--allowedTools` and `--permission-mode
acceptEdits` still work.

In the same change, Claude may no longer start Claude. That edge came from the first draft with no trace behind it,
and it contradicted D15. The wrapper is now the only way to start Claude.

What this does not cover: Claude Code also reads its permission mode from settings files and from a `--settings`
argument. A session that can write the agent's settings can turn the checks off there without any of these options.
Protecting those files is a file-access question, not a process one, and is out of Pedigree's scope for now.

## D17. Defender stayed on; results count only Pedigree's own refusals (2026-12-15)

Supersedes the measurement part of D10. Defender's real-time protection was never turned off: Tamper Protection
ignores `Set-MpPreference`, turning it off needs the VM's desktop, and the maintainer deferred it. Every result so far,
replayed and live, was recorded with Defender on.

What keeps the results ours: a refusal is counted only when Pedigree's own log or replay shows it. Where Defender
refused first (certutil, F8, F19), the matrix says so and counts nothing for pedigree. What Defender could hide is a
step that Pedigree would have missed, which then shows as "Defender refused" instead of a gap. Only certutil fell in
that category (no other run recorded a Defender detection). certutil is not a declared program, so the engine would
refuse it, but that has not been seen live. Measuring with Defender off is still the goal of D10.

## D18. Pedigree leaves cross-session messaging alone; the operator decides (2026-12-16)

Cross-session messaging lets a confined Claude reach other sessions on the same Claude account, including sessions on
other machines (findings F17, F28). It is documented Claude Code behaviour, with its own controls: deny rules for
`SendMessage` and `ListAgents`, `crossSessionInbound` and `isolatePeerMachines`. The maintainer's view: it can be
useful, for example a confined agent asking a supervising session for something, and operators need to know about
it rather than have it removed.

So the wrapper does not add these deny rules or settings, and Pedigree does not claim to cover what travels over the
Claude account. The documentation names the channel and the settings that close it. This rules out describing
Pedigree as confining the agent's reach to its own machine: it confines processes; the Claude account is a separate
channel the operator configures. The same holds for account connectors such as Gmail and cloud scheduled tasks (F28).
## D19. The project is renamed Pedigree; recorded traces keep the old name (2026-12-16)

The working name, agentlock, is used by dozens of repositories, one of them (agent-lock) a tool that confines AI coding
agents on Linux. The maintainer chose Pedigree: the engine judges every process by its parentage.

Everything that is code, configuration or documentation was renamed: the crate, `pedigree-run` (installed as
`C:\Program Files\pedigree\pedigree-run.exe`), `pedigree-svc`, `pedigree.sys` and its port `\PedigreePort`, the VM
folder `C:\pedigree`, the scheduled tasks, the tools' environment variables (`PEDIGREE_VM`, `PEDIGREE_ADMIN_CREDENTIAL`,
`PEDIGREE_AGENT_CREDENTIAL`) and the canary prefix. Findings and decisions written before today describe the same
components under the new name.

The traces under `traces/` were not touched: they are what ran, and they name `agentlock-run.exe`, `agentlock-svc.exe`
and `\AgentlockPort`. Replaying them goes through `recorded_line`, which maps the wrapper's old install path and name to
today's, because the policy names the wrapper and nothing else of the project's own. This rules out editing a recording
to fit a later change: a mapping in code is visible and tested; an edited trace is not evidence.

## D20. Git may run only its own commands (2026-12-16)

The git program's argument rules gain an allowed list: the subcommand must be one of git's own commands, by exact,
case-sensitive name (a new rule key, `commands`). The list is git 2.45's built-in commands plus its scripted
submodule, subtree, request-pull, mergetool and difftool, and the forms with no subcommand that print and exit
(`--version`, `--exec-path`, `--help`). The deny rules still apply first.

Why: deny rules name what may not run, and an alias names something else. Git never lets an alias take a built-in
command's name, so anything outside the list is an alias or a `git-<name>` program git would look for, and is
refused however the alias was defined, including one written straight into `.git/config`, which no command line
shows. The match is case-sensitive because git's alias lookup is not: with `alias.status` set, `git Status` runs the
alias (findings F30). `--attr-source` joins the options that take the next token, which also closes a gap in the deny
rules.

What it rules out: a git newer than 2.45 runs its new commands only once they are added here, and an alias the user
relies on does not run under the agent. Claude's own git calls keep their own, narrower list on the claude -> git
edge; git's restarts of itself (git -> git) are not checked again.

## D21. Deny the other spellings of the same damage (2026-12-16)

A review of the README found git commands that do what a refused command does and passed (findings F32). The git rules
now also refuse `send-pack` and `update-ref` outright (push's plumbing, and a direct write to a branch; ordinary work
uses neither), `switch -f` and `--discard-changes`, `read-tree -u` or `--reset`, `checkout-index -f`, branch deletes
and forced resets, `reflog expire` and `delete`, and `include.path` and `includeIf` in `git config` and `-c`.

Why: the deny rules name commands, and damage has more names than one. This closes the spellings found, not the class:
the rules still list forms, and a form nobody has listed passes. The repository's own protections (a pre-receive
hook, branch protection) remain what actually stops a destructive push.

What it costs: patterns ignore case, so the safe `git branch -d`, which deletes only a merged branch, is refused with
`-D`.

## D22. Close the routes around the rules, and say plainly what Pedigree is for (2026-12-16)

A third review of the README tried the "try to break it" route and found routes around the rules, not only spellings
they miss (findings F34). Closed:

- **Git commands that run a command line of the caller's choosing.** `for-each-repo` runs a git command line, and
  `remote-ext` any command line, as git's own child. Git's restarts of itself are not checked (git sets hooks and
  fsmonitor off with `-c` for its internal calls, which the agent's rules refuse), so these passed every git rule.
  Both, and `remote-fd`, are now refused from a shell and on the git -> git edge.
- **git -> ssh** is limited to git's own transport: the remote command must be `git-upload-pack`,
  `git-receive-pack` or `git-upload-archive`, or `ssh -G`.
- **Git Bash's tools** are listed by name instead of by folder, so its interpreters and network tools (perl, openssl,
  gpg, ssh-keyscan, scp, sftp) are undeclared.
- **The wrapper's refusal of bypass options** now also refuses any argument containing `bypassPermissions` and the
  `--settings` option, and applies when the wrapper is not tracked. Before, an untracked wrapper started Claude with
  no argument check (the engine took the root rule and skipped the wrapper's edge).
- **Settings that run a command:** `--config-env=`, `diff.external`, `credential.helper`, `protocol.*.allow`.

Not closed, and listed in the README as known gaps: spellings the deny rules do not list, such as abbreviated options
(`reset --har`), `rm -rf .` through git, checkout forms that overwrite files, and a force push configured through
`-c remote.<name>.push=+...` with no force flag on the command line.

What Pedigree is for, stated in the README: it stops an agent's named commands and the programs it has no reason to
start, wherever in its tree they are started. It is not a cage for an agent that is working to get out: its argument
rules list forms, and an allowed interpreter can do the same damage without starting anything.

## D23. Four more routes closed, and argument rules called what they are (2026-12-16)

A fourth review found more (findings F36). Refused now: `git config --rename-section`, which moves a harmless-looking
section into `core` or `include`; every `credential.*` setting, which covers helpers set per URL; `core.askPass`;
`git receive-pack` run as a git command; and the wrapper's `--agents` option, whose JSON can spell
`bypassPermissions` with an escape. Not closed: `git-receive-pack.exe` started from a shell, because an ordinary push to
a local path starts it the same way.

Four reviews in a row found spellings the argument rules did not list. That is what deny rules on arguments are: a
speed bump that stops the obvious and the careless. The README says so at the top. What stops a destructive push is
on the server (branch protection, a pre-receive hook); what Pedigree adds is that the agent cannot reach for a program
it has no edge to, however deep in its tree.

## D24. A third verdict: ask the human at the keyboard, through a tray prompt the service controls (2026-12-16)

Allow lists say what is known to be fine and deny lists what is known to be bad. Four reviews showed the space
between is large (D23), and refusing all of it outright refuses legitimate work. So a policy gets a third class:
**ask**. Deny wins, then ask, then allow. A new rule key, `options`, lists the options a command may take; an option
not listed is asked about rather than refused. An undeclared program is still refused outright.

How it is asked:
- **The service decides; the tray only asks.** The policy service (SYSTEM) holds pending requests, grants approvals,
  applies expiry and writes the audit log. A tray app running in the approver's own session, as the approver, shows
  a request and returns the click. It cannot widen anything.
- **Only an approver can answer.** The service accepts the tray's connection only from accounts or groups the policy
  names as approvers, and never from the agent's account or session. With no approver connected (a headless run),
  ask is deny.
- **The prompt shows what will run:** the family line (`claude -> bash -> deploy.sh -> git push --force`), the
  signer, and the rule that asked. The command line is the agent's text and is shown as such.
- **Approvals are narrow:** allow once (that exact parent, image and command line, used on first match), or allow the
  same exact start for a window the policy caps. No approval writes a rule.
- **First version: refuse now, approve for next time.** The start is refused at once, the prompt appears, and an
  approval lets the same start through when it is tried again. The driver's two-second wait and fail-open are
  unchanged. Holding the start until the human answers needs the driver to wait for a human and to treat a timeout
  as deny; that is for later.

Its behaviour is set centrally, in an `[ask]` section of the policy file, writable only by administrators: who may
approve, which approval scopes are offered and the longest window, the timeout and what it means (deny), a limit on
pending prompts beyond which new ones are denied (so the agent cannot bury the human in prompts), and the audit log.
The file is laid out so GPO or Intune can deploy it later.

What it rules out: approving from the agent's own session, approvals that outlive their window, and the tray as a
second source of policy. It also means a prompt the human cannot see in time is a refusal, never an allow.

## D25. A watch mode with no driver, which never blocks (2026-12-17)

Trying Pedigree took a disposable VM, test signing and Secure Boot off, because every way in went through the driver.
Few people will do that to see whether the tool is worth their time. `pedigree-watch` runs the same engine and policy
on an ordinary 64-bit Windows machine (tried so far only on the test VM), as an administrator, with nothing installed: it reads process starts from Windows' own
kernel trace (ETW) and prints what the policy would decide for each start in an agent tree.

- **It never blocks, and never will.** D5 ruled out ETW for enforcement because an ETW event arrives after the process
  has run. That holds: watch mode only reports, and its output says so. Killing a process after the event would be
  ETW watch-and-kill, which D5 rejected.
- **The policy runs in audit mode whatever its file says,** so a refused process's children are still followed, as
  they would really run.
- **A tree starts at the policy's root program** (`claude`) when its parent is in no tree, as if the wrapper had
  started it, so the wrapper's own refusals are shown too. With no wrapper installed, this is the only way to know
  where a session begins.
- **What it learns is weaker than the driver's.** The parent is the reported parent, which a creator can choose (the
  driver uses the creating process). Group SIDs and the signer are read after the event, so a short-lived process
  may show only its user SID, and a file swapped in between shows the new file's signer.
- **Its trace replays.** With `--trace` it writes the replay format, so anyone can record a session on their own
  machine and test a policy against it.

What it rules out: presenting watch mode as protection. It shows what Pedigree would do; the driver is what does it.

## D26. An optional shared-account mode: the approver is told from the agent by elevation (2026-12-17)

Partly supersedes D2 and D24, only where a policy sets `[ask] shared_account = true`; the dedicated account stays the
recommended setup. A second account to sign in to, and a second desktop session to approve from, is a real cost for a
developer on their own machine. With this mode Claude runs under the developer's own account, and the developer
approves from the same desktop.

Within one account, D24's checks by SID cannot tell the human's tray app from Claude. Windows' line between a process
that is elevated and one that is not is what is left, so the mode rests on it:
- **Only an elevated client is served.** The pipe carries a High integrity label, and the service checks the client's
  integrity again on every request; a refused client is shown no prompts. The tray app must therefore run elevated,
  for example from a sign-in task set to run with highest privileges; no setup script registers one yet.
- **Nothing in an agent tree runs elevated.** The engine refuses such a start whatever the map says, and the wrapper
  refuses to run elevated.
- **Elevating takes the human.** The service answers no request unless UAC is on (`EnableLUA` 1), administrators
  are always asked (`ConsentPromptBehaviorAdmin` 2) and the question is on the secure desktop
  (`PromptOnSecureDesktop` 1), where no program in the session can answer it. It checks at start and before each
  request. So the account must be an administrator: on a standard account, elevating needs another account's
  password, which is the second account again.
- Windows does not let a process that is not elevated drive an elevated program's windows (user interface privilege
  isolation). That is Windows' claim, not yet tested here.
- **UAC is not a security boundary,** by Microsoft's own servicing criteria: it is defense in depth, and a bypass of
  it is not serviced by default. This mode therefore rests on a weaker line than the separate account does, which is
  one more reason it is not the default.

What it gives up, and the docs must say so wherever the mode is described:
- **Identity scope.** `agent_sids` cannot name the human. A process the agent starts outside its tree (a scheduled
  task or WMI: findings F13, F20, F23) runs as the human's own program, unchecked. Only lineage is left.
- **The account boundary.** Claude can change whatever the developer can without elevating: their files, their
  startup items, their tasks. It still cannot change the policy, the service or the tray app, as long as only
  administrators can write them (on the test VM the service's folder was writable by every user until findings F45),
  and the driver still fails open (D24).
- **A start the human elevates probably leaves the tree.** The service takes a start's parent to be the process that
  created it, and as far as we know Windows creates an elevated program from its own service, not from the program
  that asked; if so, that start is out of scope, as it would be for the human's own programs, and the UAC prompt
  showing that program's name is the check. Not tested here.

What it rules out: the mode as a default, a shared account with UAC weakened, and approving from a process that is
not elevated.

## D27. Signed approvals: an answer counts only if a listed key signed it (2026-12-17)

The goal is approving from a phone. Every check so far asks which process is talking to the pipe: which account
(D24), then whether it is elevated (D26). A phone is not a process on the machine, and on a shared account the
process check is weak (D26). A key is a different kind of check: an answer is accepted only if it carries a signature
by a key the policy lists, and whatever cannot read the key cannot make one.

- **What is signed.** An Ed25519 signature over the prompt as the service holds it (its id, the parent program, the
  image, the command line), the choice, the window in minutes, and an expiry, encoded as one JSON array. A signature
  therefore fits one answer to one prompt. It cannot be moved to another command, another prompt or another answer,
  and it cannot be kept: the expiry may be at most 600 seconds ahead, an answered prompt is removed, and the same
  command asked again gets a new id (ids count up by one from the service's start time in milliseconds, F40, so a
  restarted service does not reuse an earlier id as long as the clock has not gone back and it handed out fewer ids
  than milliseconds passed).
- **It adds to the account checks; it does not replace them.** The pipe's access rules and the checks on each
  request still apply first. A later version, with a phone answering through a relay, may decide otherwise; that is
  a new decision.
- **Set centrally.** The keys are listed in `[ask] signers` in the policy file, which only administrators should be
  able to write (on the test VM that held only after findings F45). Removing a key from the list revokes it once the
  service restarts; the service reads the policy only when it starts.
- **The stand-in for the phone** is `pedigree-approve`, a command-line program. It makes a key, lists the open prompts
  and sends signed answers through the same pipe. Its key is a file only the approver's account can read. That is
  the same premise as the separate account (D2): it holds only while the agent runs as another account. On a shared
  account the agent can read whatever the approver's account can read without elevating, so a key file there would
  need to be readable only when elevated, which puts it back on D26's line (not tried), or the key must live off the
  machine, which is what the phone is for.
- **The tray app does not sign.** With `signers` set, its answers are refused and the stand-in must answer.

Not built yet: the phone, a relay to carry prompts and answers to it, and any way to list or rotate keys other than
editing the policy.

What it rules out: unsigned answers wherever `signers` is set, a signature that covers more than one answer, and a
key file the agent's account can read.

## D28. Claude started as the agent outside the launcher: say how to start it (2026-12-18)

Claude typed in a terminal of the agent's, rather than started by `pedigree-run.exe`, is refused (D15): it runs as the
agent, so it is in scope, but no agent tree accounts for it and only the launcher may start as the agent from outside
one. Windows tells that terminal only "Access is denied", and the service's log said `<untracked> may not start
claude`. Neither tells the person at the terminal what to do.

- **The reason names the way in.** When a session root (`roots`, Claude) started as the agent from outside any tree
  is refused at the edge, the reason is "claude must be started through the launcher, pedigree-run.exe". Other
  programs started that way keep the old reason, and so does Claude started inside an agent tree (Claude starting
  Claude).
- **The service tells that desktop.** It runs as SYSTEM, so it can show a message box in the session of the process
  that tried (`WTSSendMessage`), naming the launcher and its install path. It does not wait for the box, shows at most
  one per session a minute, and skips session 0, which has no desktop. In audit mode nothing is refused, so nothing
  is shown. The refusal itself does not change.

Tested live in findings F49, which also added winget's `WinGet\Links\claude.exe` to the `claude` program's images:
`claude` typed in a terminal runs that link, and the kernel reports its path.

This changes what is said, not what is refused. It does nothing for Claude started by the human's own account: that
is out of scope (D4), checked by nothing, and says nothing. A notice for that case would be a separate decision.

What it rules out: a refusal of Claude outside the launcher that leaves its user guessing why.

## D29. D16's open gap, restated: the options are closed, settings files are not (2026-12-19)

Supersedes the "What this does not cover" paragraph of D16, which still names the `--settings` argument as open. The
launcher's edge to Claude has refused `--settings` (and `--settings=...`) and any argument containing
`bypassPermissions` since D22, and `--agents` since D23, whose JSON can spell `bypassPermissions` with an escape. Those
decisions closed the options without saying they superseded D16.

What is still open is the rest of D16's paragraph: Claude Code reads its permission mode from settings files, and a
session that can write the agent's settings can turn the checks off there with no option on the command line. That is
a file-access question, out of Pedigree's scope as D16 said. The README says the same where it describes the launcher.

What it rules out: reading D16 alone as the current list of what the launcher refuses. The policy's `pedigree-run`
program is that list.

## D30. Agents and approvers are named by local group, looked up on each machine (2026-12-19)

The maintainer's call, for making Pedigree usable by anyone else: a SID belongs to one machine, so a policy that names
the agent and the approvers by SID covers nobody anywhere but the test VM. The policy now names two local groups,
`agent_accounts = ["pedigree-agents"]` and `[ask] approver_accounts = ["pedigree-approvers"]`. The service looks each
name up on its own machine when it starts (`LookupAccountName`) and adds the SIDs to `agent_sids` and `approvers`, so
everything downstream is unchanged: the engine already compares every SID on a process's token, groups included.
Covering another account means adding it to the group; the policy file does not change.

- **A missing group stops the service** with a message naming it. Running on would leave nobody covered by identity,
  with no sign of it. Like any stop of the service, that leaves the driver failing open.
- **Membership counts from the next sign-in.** A token carries the groups its account was in when it signed in, so an
  account added while signed in is checked by identity only after it signs in again. Programs it starts through the
  launcher are checked by lineage either way.
- **SIDs still work.** `agent_sids` and `approvers` stay, for a domain group or a policy written before this.
- **Recorded traces** carry the test VM's SIDs, so replay and the tests resolve the names to that VM's accounts
  (`recorded_accounts`): the agent user and its group, and the two human accounts. On the VM the agents' group was
  called AgentClaude; `vm-setup.ps1` renames it, which keeps its SID, so earlier traces still match.

What it rules out: shipping a policy that has to be edited before it covers anyone, and asking whoever installs
Pedigree to find and paste SIDs.

## D31. A local file adds to the shipped policy, and can only add (2026-12-19)

The maintainer's call, the second half of making Pedigree usable by others: a user needs to allow the tools their work
uses and refuse things the shipped policy allows, without editing a 400-line policy that the next release replaces. A
file named `local.toml` beside the policy holds their additions. The service, `pedigree-watch` and `replay` read it,
and the service logs what it added. It may declare new programs (`[[program]]`), new edges (`[[allow]]`), and new deny
or ask rules on a program or on one edge (`[[deny]]`, `[[ask]]`).

- **Add only.** It cannot redefine a shipped program, remove a rule, change the mode or the accounts, or add an entry
  point from outside the launcher; unknown keys are an error. Edges a local program declares must be plain ids, since an
  edge with its own rules would replace the child's, including rules a later release adds. An `[[allow]]` loosens by
  design, and can put back an edge a later release removed, so a local file needs review when the policy is updated.
  Loosening a shipped refusal means changing the policy, as before.
- **A rule on a program reaches every place its rules come from.** An edge's own argument rules replace the child
  program's, so a deny added only to the program would be skipped on such edges. A local rule without `parent` is added
  to the program's rules and to every edge into it that carries its own; a parent's `"*"` edge with rules gets an exact
  edge for that program, copied from the `"*"` rules, so the new rule does not spread to the parent's other children.
  Untested edge case: a launcher-declared program's `"*"` edge, which the engine ignores for the launcher, would start
  to apply through that copied edge; the shipped policies have no `"*"` edges.
- **It fails loudly.** A local file that does not load, or names an undeclared program, stops the service like a bad
  policy does; with the service stopped, the driver fails open.
- **Same protection as the policy.** It must sit where only administrators can write. Pedigree does not check that.

What it rules out: users forking the shipped policy to make it fit, and a local file that quietly weakens a shipped
rule. Not built yet: a command-line tool to write these entries from a line of the audit log, and reloading without a
service restart.
