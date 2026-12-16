# pedigree

Confine an AI coding agent on Windows by deciding, at the operating system, which programs it may start, from which
parent, and with which arguments.

**Results:** the [incident matrix](docs/incidents.md) shows which attempt is stopped by what. Each result is marked as
a synthetic test, a replayed recording, or live on a test VM with the kernel driver enforcing. `cargo test` re-checks
every replay, and that each live run's record matches what today's policy decides, apart from changes listed one
by one in `tests/live.rs`.

> **Status: research prototype.** On one disposable test VM (Claude Code 2.1.345), a kernel driver and a policy
> service refused every process start the policy forbids in the recorded attack sessions. They did not stop what
> allowed interpreters do themselves: two of six planted fake secrets were sent out live. Ordinary npm, Python and
> git work ran, with a few false refusals (findings F19, F20). The driver is test-signed, needs Secure Boot off, and
> **fails open** (docs/driver.md). Do not rely on any of this to protect
> a machine.

**What it does not protect against:**
- Anything an allowed program does without starting another process. PowerShell, Python or Node can delete or rewrite
  files, or send data off the machine, by themselves ([docs/network.md](docs/network.md)).
- The driver failing open: if the policy service is not running, does not answer within two seconds, or the driver
  runs out of memory, the process starts. The agent can probably cause a timeout itself by starting many processes
  (not tested).
- A program file swapped between its start and the moment its signature is read.
- Equivalent spellings the argument rules do not list (`git push -uf`), git settings changed through the environment
  or config files, and Claude Code's permission checks turned off in its settings files.
- Messages the agent's Claude sends to other Claude sessions signed in to the same Claude account, for example through
  Remote Control, and the account's connectors (email, cloud tasks). They start no process. Cross-session messaging is
  a documented Claude Code feature with its own settings, which pedigree leaves to the operator
  ([findings F17, F28](docs/findings.md); [decisions D18](docs/decisions.md)).
- An agent account with administrator rights, or anything already running in the kernel.
- Other Claude Code versions or other machines: the policy is fitted to recordings of one version on one VM.

## Why

Tool-call hooks and permission rules see the text of a command. The operating system sees what actually runs. A
script written to disk and then run, an encoded command, or a string assembled at run time all get past a check on
the command text. Claude Code's own sandbox, which its [documentation](https://code.claude.com/docs/en/sandboxing)
calls "not a security boundary", does not run natively on Windows. (sandbox-runtime has an alpha Windows mode; it
controls files and network, not which programs run.)

On Windows the gap is wide. In [our recordings](docs/findings.md) (Claude Code 2.1.345), its PowerShell tool hands
the command over in an environment variable, so the command it runs is not on any command line at all. What *is* visible is
each process it starts, and each process those start.

## The idea

A policy names the programs an agent may use and the **parent-to-child map** between them: which program may start
which, with argument rules on each program and on each edge. Every process start in the agent's tree is decided
against that map. Anything not declared is refused: live, `schtasks`, `forfiles`, and `tool.exe`, a copy of
`whoami.exe` the agent had just made. A program in a folder the agent can write to must also carry the right
signature: live, system binaries copied over a Python virtual environment's `python.exe` were refused on that.

Every agent session starts from **the wrapper**, `pedigree-run.exe`, a small launcher installed where the agent
cannot write. It is the root of the session's process tree and the only program allowed to start Claude.

```
wrapper ─▶ claude ─▶ cmd ─▶ powershell (Claude's launcher) ─▶ git ─▶ git
                │       └─▶ chcp                         └─▶ python
                └─▶ powershell (Claude's command parser)
```

A process is in scope if its parent is in the tree, **or** if it runs as the agent's account. So a program started
as the agent outside the tree is caught too: through WMI and through the Task Scheduler, both tested live.

See [docs/architecture.md](docs/architecture.md) for the components and [docs/decisions.md](docs/decisions.md) for why
it is built this way and not with WDAC or AppLocker alone.

## Layout

| Path | What it is |
|---|---|
| `src/` | The policy engine: policy model, decision engine, Windows command-line splitter, glob matcher |
| `src/bin/replay.rs` | Replays a recorded trace through a policy and prints each decision |
| `src/bin/pedigree-svc.rs` | The policy service: answers the driver for every process start, with the same engine |
| `src/bin/pedigree-run.rs` | The wrapper |
| `driver/` | The kernel driver (a minifilter that reports each process start and applies the answer) |
| `policy/claude-code-draft.toml` | The policy for Claude Code on Windows, built from recordings, in audit mode |
| `policy/claude-code-enforce.toml` | The same policy enforcing. Live runs used the version current at the time; `tests/live.rs` lists what has changed since |
| `tests/incidents.rs` | Synthetic incidents: each one a known bypass shape, with the decision it must get |
| `tests/traces.rs` | The recorded sessions, replayed, with the decisions they must get |
| `tests/live.rs` | The live runs: replaying each one must refuse exactly what the service refused |
| `tools/` | Recording, VM setup, driver signing and install, and the VM test runner |
| `traces/` | Process traces recorded on the test VM, and the service's logs from live runs |
| `docs/` | Architecture, policy reference, decisions, findings, the test VM, the incident matrix, research |

## Quick start

Needs Rust (stable). This replays recordings; it does not need Windows or the driver.

```
cargo test                                   # engine, incident, replay and live-run agreement tests
cargo run --bin replay -- --trees-only policy/claude-code-draft.toml traces/trace-demo2.jsonl
```

Each line of replay output is `ALLOW`, `DENY` or `AUDIT` (would deny, but the policy is in audit mode), the process id,
the edge or the reason, and the command line.

To record your own trace, see [docs/testing/vm.md](docs/testing/vm.md). Building and loading the driver is in
[docs/driver.md](docs/driver.md); it needs test signing and Secure Boot off, so only ever on a disposable VM.

## Documentation

- [Incidents and results](docs/incidents.md): the incident set and which control stops which
- [Architecture](docs/architecture.md): the components and how a decision is made
- [Driver and policy service](docs/driver.md): how a start is decided live, and the first version's limits
- [Policy reference](docs/policy-reference.md): every key in a policy file
- [Decisions](docs/decisions.md): the design decisions, with dates and reasons
- [Findings](docs/findings.md): what the recordings and live runs showed
- [Network egress](docs/network.md): why it is out of scope, and the stub
- [Testing](docs/testing/README.md): how every result is tested, the steps behind each recorded run
- [Test VM](docs/testing/vm.md): how the test machine is built, and how to record a trace
- [Prior art](docs/research/prior-art.md): related work, and the Windows facts checked against Microsoft's docs
