# agentlock

Confine an AI coding agent on Windows by deciding, at the operating system, which programs it may start, from which
parent, and with which arguments.

> **Status: research prototype.** The policy engine, the recording tools, and a first kernel driver work on a test
> VM. The driver has blocked processes live in a short test; the results matrix still comes from replaying recorded
> traces. The driver is test-signed, fails open, and has known gaps (docs/driver.md). Do not rely on any of this to
> protect a machine.

## Why

Tool-call hooks and permission rules see the text of a command. The operating system sees what actually runs. A
script written to disk and then run, an encoded command, or a string assembled at run time all get past a check on
the command text. Claude Code's own documentation says its Bash permission rules match command text and are not a
security boundary.

On Windows the gap is wide. In [our recordings](docs/findings.md), Claude Code passes every shell command to PowerShell
through an environment variable, so the command it runs is not on any command line at all. What *is* visible is
each process it starts, and each process those start.

## The idea

A policy names the programs an agent may use and the **parent-to-child map** between them: which program may start
which, with argument rules on each program and on each edge. Every process start in the agent's tree is decided
against that map. Anything not declared is refused: `schtasks`, `runas`, `certutil`, a binary the agent just wrote.

```
wrapper ─▶ claude ─▶ cmd ─▶ powershell (Claude's launcher) ─▶ git ─▶ git
                │       └─▶ chcp                         └─▶ python
                └─▶ powershell (Claude's command parser)
```

A process is in scope if its parent is in the tree, **or** if it runs as the agent's account. So a scheduled task or
a COM server started as the agent, outside the tree, is caught too.

It does not control what an allowed program does once running. In particular it does not stop data leaving the
machine: PowerShell, Python or Node can send it out without starting a process. That is left to the organization's
network control, such as a secure web gateway or the firewall ([docs/network.md](docs/network.md)).

See [docs/architecture.md](docs/architecture.md) for the components and [docs/decisions.md](docs/decisions.md) for why
it is built this way and not with WDAC or AppLocker alone.

## Layout

| Path | What it is |
|---|---|
| `src/` | The policy engine: policy model, decision engine, Windows command-line splitter, glob matcher |
| `src/bin/replay.rs` | Replays a recorded trace through a policy and prints each decision |
| `policy/claude-code-draft.toml` | The policy for Claude Code on Windows, built from recordings |
| `tests/incidents.rs` | Synthetic incidents: each one a known bypass shape, with the decision it must get |
| `tools/` | Sysmon configuration and the script that turns Sysmon's log into a trace |
| `traces/` | Process traces recorded on the test VM |
| `docs/` | Architecture, policy reference, decisions, findings, the test VM, the incident matrix, research |

## Quick start

Needs Rust (stable).

```
cargo test                                   # engine unit tests and incident tests
cargo run --bin replay -- --trees-only policy/claude-code-draft.toml traces/trace-demo2.jsonl
```

Each line of replay output is `ALLOW`, `DENY` or `AUDIT` (would deny, but the policy is in audit mode), the process id,
the edge or the reason, and the command line.

To record your own trace, see [docs/test-vm.md](docs/test-vm.md).

## Documentation

- [Architecture](docs/architecture.md): the components and how a decision is made
- [Policy reference](docs/policy-reference.md): every key in a policy file
- [Decisions](docs/decisions.md): the design decisions, with dates and reasons
- [Findings](docs/findings.md): what the recordings showed about how Claude Code runs on Windows
- [Incidents and results](docs/incidents.md): the incident set and which control stops which
- [Driver and policy service](docs/driver.md): how a start is decided live, and the first version's limits
- [Network egress](docs/network.md): why it is out of scope, and the stub
- [Test VM](docs/test-vm.md): how the test machine is built, and how to record a trace
- [Prior art](docs/research/prior-art.md): related work, and the Windows facts checked against Microsoft's docs
