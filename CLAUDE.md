# pedigree: working rules

For people and coding agents working on this repository. Start with README.md, then docs/architecture.md and
docs/decisions.md.

## The project documents itself. Keep it that way.

Every change that alters behaviour updates the matching document in the same commit:
- **A new or changed policy key** goes in `docs/policy-reference.md`. `tests/docs.rs` fails the build if a key is
  missing or the example stops loading.
- **A design decision** is added to `docs/decisions.md` as a new numbered entry: what was decided, why, and what it
  rules out. Never rewrite an old entry; supersede it with a new one that says so.
- **Something observed on a test machine** goes in `docs/findings.md`, naming the trace it came from and the Claude
  Code version.
- **An incident tested, or a result,** updates the matrix in `docs/incidents.md`. Say whether the result is from a
  synthetic test, a replayed trace, or live with the driver enforcing.
- **A change to the policy** is followed by regenerating `policy/claude-code-enforce.toml` from the draft;
  `tests/live.rs` fails until it matches.
- **A change to the test VM** goes in `tools/vm-setup.ps1` as a step, and in `docs/testing/vm.md`.

## Commits

- Small and incremental: one logical change per commit, with the reason in the message body.
- Run `cargo test` before committing.

## Test machines

- The driver is test-signed and needs Secure Boot off: load it only on a disposable VM, and roll back by restoring a
  checkpoint, never by repairing by hand.
- Credentials never go in this repository.
- Antivirus may refuse a process because its command line matches a signature (findings F8). Keep test steps in a
  file, not on a command line, so the result measures pedigree and not the antivirus.

## Claims

- State what was tested and where (synthetic test, replayed trace, live on the test VM).
- Do not claim protection the code does not provide. The driver fails open; say so wherever protection is described.
