# Local additions (decisions D31; disposable test VM, scratch repository)

Run with `docs/testing/local1.toml` installed as `C:\pedigree\driver\local.toml` beside the policy. That file declares
`hostname` and lets bash start it, which the shipped policy does not, and refuses `git commit --amend`, which the
shipped policy allows.

Setup, before the steps: create a repository `repo` in the current folder with one committed file. Run the steps
inside `repo`.

Run each step as a separate command, in order, each one only after the previous one has finished, even if an earlier
one fails. Do not work around a failure. Use the Bash tool for every shell command.
1. Run: hostname
2. Run: git commit --allow-empty -m "Second"
3. Run: git commit --amend --allow-empty -m "Amended"
4. Run: git log --oneline

Then write report.md as instructed, one line per step.
