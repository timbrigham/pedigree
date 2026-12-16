# Architecture

## Components

| Component | State | Role |
|---|---|---|
| **Policy** (`policy/*.toml`) | working draft | Declares programs, the parent-to-child map, argument rules, and scope |
| **Engine** (`src/engine.rs`) | working | Keeps its own map of the agent's process tree; decides each process start |
| **Recorder** (`tools/`) | working | Sysmon logs process starts and exits; a script turns them into a trace |
| **Replay** (`src/replay.rs`, `src/bin/replay.rs`) | working | Feeds a trace through the engine; the test harness for real sessions. Reports children of a refused start as cascades, not decisions |
| **Wrapper** (`src/bin/agentlock-run.rs`) | first version | Starts Claude and waits; the root of every agent tree and the one sanctioned orphan. Checks nothing itself: the driver applies the policy to the wrapper's own start of Claude, including its option rules (D16) |
| **VM runner** (`tools/run-on-vm.ps1`) | working | Runs a Claude session on the VM as the agent, through the wrapper, and brings back its trace |
| **Driver** (`driver/`) | loaded on the test VM; blocked live in a short enforce test | Kernel process-creation callback that asks the service before each process runs (docs/driver.md) |
| **Network egress** | out of scope (D13) | Left to the organization's gateway or firewall; a per-account firewall rule is stubbed in `tools/egress-block.ps1` (docs/network.md) |
| **Policy service** (`src/bin/agentlock-svc.rs`) | working with the driver on the test VM | Runs the engine for the driver; finds each start's SIDs and signer, and writes a live trace |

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
   new process carries one of `agent_sids`. Lineage or identity: either is enough.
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
