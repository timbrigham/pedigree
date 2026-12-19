# Architecture

## Components

| Component | State | Role |
|---|---|---|
| **Policy** (`policy/*.toml`) | working draft | Declares programs, the parent-to-child map, argument rules, and scope |
| **Engine** (`src/engine.rs`) | working | Keeps its own map of the agent's process tree; decides each process start |
| **Recorder** (`tools/`) | working | Sysmon logs process starts and exits; a script turns them into a trace |
| **Replay** (`src/replay.rs`, `src/bin/replay.rs`) | working | Feeds a trace through the engine; the test harness for real sessions. Reports children of a refused start as cascades, not decisions |
| **Wrapper** (`src/bin/pedigree-run.rs`) | first version | Starts Claude and waits; the root of every agent tree and the one sanctioned orphan. Checks nothing itself: the driver applies the policy to the wrapper's own start of Claude, including its option rules (D16) |
| **VM runner** (`tools/run-on-vm.ps1`) | working | Runs a Claude session on the VM as the agent, through the wrapper, and brings back its trace |
| **Driver** (`driver/`) | loaded on the test VM; blocked live in a short enforce test | Kernel process-creation callback that asks the service before each process runs (docs/driver.md) |
| **Network egress** | out of scope (D13) | Left to the organization's gateway or firewall; a per-account firewall rule is stubbed in `tools/egress-block.ps1` (docs/network.md) |
| **Policy service** (`src/bin/pedigree-svc.rs`) | working with the driver on the test VM | Runs the engine for the driver; finds each start's SIDs and signer, and writes a live trace. Keeps the prompt queue for ask rules and serves it on `\\.\pipe\pedigree-ask` |
| **Watch mode** (`src/bin/pedigree-watch.rs`) | tested live on the test VM (F38) | The engine on Windows' kernel trace (ETW), with no driver: prints what the policy would decide, blocks nothing (D25) |
| **Prompt queue** (`src/ask.rs`) | tested (synthetic) | Holds starts an ask rule refused; enforces the policy's `[ask]` section on every answer: who, how long, how many (D24) |
| **Tray app** (`src/bin/pedigree-tray.rs`) | tried live on the test VM with a person answering (F39) | Runs in the approver's session; shows each prompt and relays the answer. Decides nothing |

## The engine is a state machine

Events in, decisions out. It never looks at the machine itself, so the same code serves a recorded trace, a test,
and the policy service behind the driver.

- `start` event: pid, parent pid, image path, parent image path, command line, the SIDs on the new process's
  token, and the image's Authenticode signer, if it has a valid one.
- `exit` event: pid. The process leaves the tree, so a reused pid inherits nothing.

## How one process start is decided

1. **Find the parent.**
   - If the parent pid is tracked under a declared program, that program is the parent.
   - Otherwise, if the parent's image matches `wrapper`, the parent is `<wrapper>`.
   - Otherwise it is `<untracked>`.
2. **Scope.** Out of scope, and none of our business, unless the parent is tracked, the parent is the wrapper, or the
   new process carries one of `agent_sids`. Lineage or identity: either is enough. The shipped policy names the agents
   by local group instead (`agent_accounts = ["pedigree-agents"]`), which the service looks up when it starts and adds
   to `agent_sids` (D30), so any member of the group is in scope from its next sign-in.
3. **Match the child.** Its image path is matched against each program's `image` globs, first match wins. No match:
   denied as "not a declared program".
4. **Check the edge.** May this parent start this child?
   - From `<wrapper>`, the child must be in `roots`.
   - From `<untracked>`, the child must be in `orphans`.
   - From a program, the child must be in that program's `children`, or in `anywhere`.
5. **Check the arguments.** The command line is split the way the Microsoft C runtime splits it.
   - If the edge carries its own `args`, those apply. Otherwise the child program's `args` apply.
   - Deny rules first: any match denies.
   - Then, if there are allow rules, one must match.
   - Then ask rules: a match refuses the start as `ask`, unless an approval covers this exact start (parent program,
     image, command line). The service then offers it to the approver's tray app (below).
6. **Record.** Unless the start was denied, the new process joins the tree under its program id. In audit mode an
   undeclared program still joins, as `<unknown:path>`, so its own children stay in scope.

## Why both lineage and identity

- **Lineage alone** misses work started as the agent by something outside the tree: Task Scheduler, a COM server,
  WMI.
- **Identity alone** cannot tell "Claude ran git" from "the agent account ran git", and cannot express "git may start
  ssh but bash may not".

## What it cannot see

- **Anything an interpreter does without starting a process.** PowerShell's web cmdlets and Python's `urllib` are
  examples. Interpreters are declared programs, and what they do inside is out of reach.
- **Arguments a program reads from somewhere other than its command line.** The environment, stdin and files are
  examples; Claude's PowerShell launcher reads from the environment.
- **Programs that parse their command line their own way,** such as cmd.exe. Token rules on them are best effort.

These limits are the reason the map, not argument text, is the primary control. See [findings](findings.md).

## Asking a human (D24)

An ask refusal is a refusal: the driver is answered at once, as for a deny, and its two-second limit and fail-open
are unchanged. The service then puts the start in its prompt queue, unless the same start is already waiting, the
queue holds `max_pending` prompts, or the policy names no approvers; in those cases nobody is asked.

The tray app polls the pipe once a second. The pipe's DACL denies the agent's SIDs and admits only SYSTEM and the
policy's approvers; one instance is created at start, so nothing else can serve the name while the service runs.
For each request the service impersonates the client to read its token, and checks it again: an approver's SID
present, no agent SID. An answer is allow once, allow for a window no longer than `max_window_minutes`, or deny. A
prompt not answered within `prompt_seconds` closes and cannot be approved later. The queue drops such a prompt, and
logs `EXPIRED`, at the next request it handles: within a few seconds while a tray app polls, but only at the next ask
when none is running. While a dialog is open, the tray app asks the service every two seconds whether its prompt is
still listed, and closes the dialog when it is not (answered elsewhere, expired, or the service restarted). An
approval reaches the engine before the next start is decided; "allow once" is spent by the first retry, or lapses
after ten minutes.

With `shared_account` (D26) the agent and the approver are the same account, so the SID checks cannot tell them
apart, and elevation does instead:
- The pipe carries a High integrity label, so a client that is not elevated cannot open it, and the service checks
  the client's integrity again on every request. So the tray app must run elevated; no setup script starts it that
  way yet.
- The engine refuses any start in an agent tree whose token is at High integrity or above, and the wrapper refuses to
  run elevated.
- The service answers no request unless UAC is on, set to always ask administrators, on the secure desktop. It checks
  at start and again before each request.

With `signers` (D27) an answer also needs an Ed25519 signature by a listed key. What is signed is the prompt as the
service holds it (id, parent program, image, command line), the choice, the window and an expiry no more than ten
minutes ahead, so a signature fits one answer to one prompt and nothing else; an answered prompt is gone, and a new
ask of the same command gets a new id. The account checks still apply first. `pedigree-approve` is the stand-in
signer: it reads the prompts from the same pipe and signs with a key file that only the approver's account can read.
A phone, holding the key in its own key store, is meant to take its place.

The tray app shows the command line exactly as the agent wrote it, with control characters and the invisible and
direction-changing characters escaped, so the agent's text cannot add lines to the dialog or reorder what is read.

Not covered: a process that takes the pipe name before the service starts. The service then logs that it could not
create the pipe and every ask stays a refusal; a tray app connected to that process sees whatever it shows, but its
answers approve nothing.

