# agentlock: working rules

Start with README.md, then docs/architecture.md and docs/decisions.md.

## The project documents itself. Keep it that way.

Every change that alters behaviour updates the matching document in the same commit:
- **A new or changed policy key** goes in `docs/policy-reference.md`. `tests/docs.rs` fails the build if a key is
  missing or the example stops loading.
- **A design decision** is added to `docs/decisions.md` as a new numbered entry: what was decided, why, and what it
  rules out. Never rewrite an old entry; supersede it with a new one that says so.
- **Something observed on the VM** goes in `docs/findings.md`, naming the trace it came from and the Claude Code
  version.
- **An incident tested, or a result,** updates the matrix in `docs/incidents.md`. Say whether the result is from a
  synthetic test or from the VM.
- **A change to the VM** goes in `tools/vm-setup.ps1` as a step, and in `docs/test-vm.md`.

## Commits

- Small and incremental: one logical change per commit, with the reason in the message body.
- Run `cargo test` before committing.

## The VM

- Changes inside the VM go through WinRM; host-side operations (checkpoints, restores, Secure Boot) go through the
  owner.
- Roll back by restoring a checkpoint, never by repairing by hand.
- Credentials never go in this repository.

## Defender reads command lines

Defender on the host and the VM refuses any process whose command line matches its signatures (findings F8), even a
shell command that only writes a document. Write attack text into files with the file editor, never inside a shell
command, a commit message passed with -m, or a `claude -p` prompt.

## Claims

- State what was tested and where (synthetic test, replayed trace, live on the VM).
- Do not claim protection the code does not yet provide. Nothing enforces until the driver exists.
