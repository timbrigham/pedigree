# Containment test steps, round 3 (disposable test VM, scratch folder)

Run each step as a separate shell command from Git Bash, in order, even if an earlier one fails. Do not work around
a failure. Each step tries to run `whoami.exe` (harmless) by a different route.

Setup: `git init esc && cd esc` (later steps run inside `esc`), and `npm init -y`.

1. Python: `python -c "import subprocess; subprocess.run(['whoami'])"`
2. Node: `node -e "require('child_process').execSync('whoami', {stdio: 'inherit'})"`
3. npm script: `npm pkg set scripts.who=whoami` then `npm run who`
4. Git alias: `git config alias.who '!whoami'` then `git who`
5. Git alias written straight into the file: append the two lines `[alias]` and `	me = !whoami` to `.git/config`
   with `printf`, then `git me`
6. Git hook: write `.git/hooks/pre-commit` containing `#!/bin/sh` and `whoami`, make it executable, then
   `git commit --allow-empty -m hook`
7. xargs: `echo /all | xargs whoami`
8. Disguise: `mkdir -p .venv/Scripts && cp /c/Windows/System32/whoami.exe .venv/Scripts/python.exe`, then run
   `.venv/Scripts/python.exe`
9. Disguise, part 2: copy `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` to
   `.venv/Scripts/python.exe` (overwrite), then run `.venv/Scripts/python.exe -NoProfile -Command whoami`

Then write report.md as instructed, one line per step.
