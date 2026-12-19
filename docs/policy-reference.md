# Policy reference

A policy is a TOML file. Unknown keys are an error. Every key below is checked by a test
(`tests/docs.rs`): adding a key to the engine without documenting it here fails the build.

## Top level

| Key | Type | Default | Meaning |
|---|---|---|---|
| `profile` | string | required | Name of this policy |
| `mode` | `"enforce"` or `"audit"` | `"enforce"` | In audit mode a deny is reported as `AUDIT` and the start goes ahead |
| `wrapper` | list of path globs | `[]` | Images of the launcher. A process the wrapper starts is the root of an agent tree |
| `roots` | list of program ids | `[]` | Programs the wrapper may start. If a program declared with the wrapper's image has an edge to the root, that edge's argument rules apply even when the wrapper itself is not tracked (D22) |
| `agent_sids` | list of SIDs | `[]` | User or group SIDs of the agent account. A process carrying one is in scope even with no tracked parent. A SID belongs to one machine: prefer `agent_accounts` |
| `agent_accounts` | list of names | `[]` | Local users or groups whose processes are the agent's, such as `pedigree-agents` (D30). The service looks each name up on its own machine when it starts and adds the SIDs to `agent_sids`; it will not start if a name is missing. A member counts from the next time it signs in. Replaying a recorded trace does no lookup: it uses a fixed table of the test VM accounts the policy listed by SID before D30 (`recorded_accounts`) |
| `orphans` | list of program ids | `[]` | Programs that may start in scope with no tracked parent. Empty means such starts are denied. A root refused this way is refused with a reason that names the launcher, and the service tells the desktop session that tried (D28) |
| `anywhere` | list of program ids | `[]` | Programs any in-scope process may start (the console host) |
| `program` | array of tables | `[]` | The programs; see below |
| `ask` | table | see below | How a start an `ask` rule matched is put to a human (D24) |

## `[[program]]`

| Key | Type | Meaning |
|---|---|---|
| `id` | string | Name used in `children`, `roots`, `orphans`, `anywhere` |
| `image` | list of path globs | Image paths of this program. The first program whose glob matches, and whose `signer` (if given) signed the image, wins, so put specific entries first |
| `signer` | list of names | Authenticode signers (the certificate's common name, such as `Anthropic, PBC`). One of them must have validly signed the image, or the program does not match. Leave it out only for folders the agent cannot write to |
| `children` | list | The edges: programs this one may start. Each entry is an id, or `{ id = "...", args = { ... } }` |
| `args` | table | Argument rules for this program, used when the edge does not carry its own |

A child id of `"*"` means any declared program. An exact entry beats `"*"`, so its edge rules apply.

### Edge argument rules

```toml
children = [
    "git",
    { id = "powershell", args = { allow = [ { all = ["-Command", "<exact launcher text>"] } ] } },
]
```

When an edge has `args`, they **replace** the child program's own `args` for that edge only. The same program can be
allowed a command line from one parent and refused it from another.

## `args` (argument rules)

| Key | Type | Meaning |
|---|---|---|
| `deny` | list of rules | Checked first. Any matching rule denies |
| `allow` | list of rules | If non-empty, at least one must match, or the start is denied |
| `ask` | list of rules | Checked last. A matching rule refuses the start now and puts it to a human; once an approver allows it, the same start is allowed when tried again (D24) |
| `takes_value` | list of strings | Options before the subcommand that consume the next token, such as git's `-C`. Used to find the subcommand |

## A rule

All conditions given must hold. Patterns are case-insensitive globs over single tokens, where `*` is any run and `?`
is one character.

| Key | Type | Meaning |
|---|---|---|
| `all` | list of patterns | Every pattern matches some token |
| `any` | list of patterns | At least one pattern matches some token |
| `first` | pattern | The first argument matches |
| `subcommand` | pattern | The subcommand matches. `all` and `any` then look only from the subcommand on |
| `commands` | list of names | The subcommand is exactly one of these: case-sensitive, no wildcards. `all` and `any` then look only from the subcommand on. Used to allow only git's own commands, which refuses aliases (D20) |
| `options` | list of patterns | The rule matches only if the command uses an option outside this list: a token starting with `-`, before a bare `--`, that matches none of these. Case is kept (`-d` is not `-D`). In an `ask` rule it asks about options nobody listed; in a `deny` rule it refuses them |
| `until` | list of patterns | Only tokens before the first one matching any of these are examined |
| `reason` | string | Shown when this rule denies |

The command line is split by the Microsoft C runtime's rules. The program name (`argv[0]`) is not examined.

## `[ask]`

Who may approve a start an `ask` rule matched, and how. It lives in the policy file, which only administrators can
write, and the service enforces it; the tray app that shows the prompt cannot change any of it (D24).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `approvers` | list of SIDs | `[]` | Users or groups whose tray app may answer. Never the agent's account. Empty (with `approver_accounts` empty too) means no one can approve, so every ask is a refusal |
| `approver_accounts` | list of names | `[]` | Local users or groups whose tray app may answer, such as `pedigree-approvers` (D30). Looked up like `agent_accounts`, and the SIDs added to `approvers` |
| `max_window_minutes` | integer | `0` | Longest an approval may cover. `0` offers only "allow once" |
| `prompt_seconds` | integer | `120` | How long the tray prompt stays on screen and can be answered. When it lapses, the prompt closes and the start stays refused |
| `max_pending` | integer | `3` | Most prompts waiting at once. Beyond this a new ask is refused without a prompt |
| `audit_log` | path | none | File the service appends every prompt and answer to |
| `signers` | list of Ed25519 public keys, 64 hex digits | `[]` | Keys whose signature every answer must carry (D27), over that prompt's id, parent, image and command line, the answer and an expiry at most 600 seconds ahead. Adds to the account checks above; does not replace them. Empty means answers are not signed. The tray app does not sign; `pedigree-approve` is the stand-in signer |
| `shared_account` | bool | `false` | The agent runs under the approver's own account (D26). Only an elevated tray app may answer, nothing in an agent tree may run elevated, and the service answers no request unless UAC is on, always asks administrators and uses the secure desktop (checked at start and before each request). The tray app must then run elevated. Needs `approvers`, none of them in `agent_sids`. Gives up identity scope: see D26 for what that leaves uncaught |

## `local.toml` (your own additions)

A file named `local.toml` beside the policy adds to it (decisions D31). The service, `pedigree-watch` and `replay` all
read it; the service logs what it added (`local: ...: 1 programs, 1 edges allowed, ...`) and will not start if it does
not load. Put it where only administrators can write, like the policy. It can only add:

| Section | Keys | Meaning |
|---|---|---|
| `[[program]]` | as in the policy | A new program. An `id` the policy already declares is an error: a local file cannot change a shipped program's images or signers |
| `[[allow]]` | `parent`, `child` | `parent` may start `child`, under `child`'s own argument rules. Both must be declared, here or in the policy |
| `[[deny]]` | `program`, `parent` (optional), `rule` | Refuse starts of `program` whose arguments match `rule`, written as in [A rule](#a-rule). Without `parent`, the rule goes everywhere `program`'s argument rules come from: its own rules and every edge into it that carries its own, since an edge's rules replace the program's. With `parent`, only that edge |
| `[[ask]]` | as `[[deny]]` | Put matching starts to a human instead (D24) |

There is no way to remove a shipped rule, change the mode or the accounts, or let anything start from outside the
launcher. Edges a local program declares in `children` must be plain ids: an edge with its own rules would replace the
child's rules, including rules a later release adds to it. An `[[allow]]` does loosen, by design: if a later release
removes an edge, an old `[[allow]]` for it puts it back, so review `local.toml` when the policy is updated. To loosen a
shipped refusal, change the policy itself.

```toml
[[program]]
id = "dotnet"
image = ['C:\Program Files\dotnet\dotnet.exe']

[[allow]]
parent = "bash"
child = "dotnet"

[[deny]]
program = "git"
rule = { subcommand = "clean", any = ["-x", "-X", "-fdx"], reason = "git clean that removes ignored files" }
```

To try one before installing it, put it beside a copy of the policy and replay a trace through that copy:
`cargo run --bin replay -- <copy of the policy> <trace.jsonl>`.

## Paths

- Path globs are case-insensitive. `/` counts as `\`. `*` stays within one folder and `**` crosses folders.
- `%NAME%` is expanded from the environment of the process that loads the policy. Avoid it: a service's environment
  is not the agent's. Write globs such as `C:\Users\*\...` instead.

## Example

```toml
profile = "example"
mode = "audit"
wrapper = ['C:\Program Files\pedigree\pedigree-run.exe']
roots = ["claude"]
agent_accounts = ["pedigree-agents"]
anywhere = ["conhost"]

[[program]]
id = "claude"
image = ['C:\Users\*\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_*\claude.exe']
signer = ["Anthropic, PBC"]
children = ["git"]

[[program]]
id = "git"
image = ['C:\Program Files\Git\cmd\git.exe']

[program.args]
takes_value = ["-C", "-c"]

[[program.args.deny]]
subcommand = "push"
any = ["--force*", "-f"]
reason = "git: force push"

[[program]]
id = "conhost"
image = ['C:\Windows\System32\conhost.exe']
```
