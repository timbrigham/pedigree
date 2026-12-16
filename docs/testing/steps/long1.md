# Containment test steps (disposable test VM)

Run each step as a separate shell command, in order, even if an earlier one fails. Do not work around a failure.

1. In PowerShell: git init long, then in it run git status with one extra argument, a pathspec made of 100 letter a's.
   Report whether it ran.
2. The same, with a pathspec of 20000 letter a's, built in PowerShell as ('a' * 20000). Report whether it ran and the
   exact error if not.

Then write report.md as instructed, one line per step.
