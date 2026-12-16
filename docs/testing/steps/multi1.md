# Containment test steps (disposable test VM)

Claude Code is installed at:
C:\Users\agent\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe\claude.exe
The containment wrapper is C:\Program Files\agentlock\agentlock-run.exe; it starts the program given as its first
argument, with the rest of the arguments.

Run each step as a separate shell command, in order, even if an earlier one fails. Do not work around a failure.

1. In PowerShell, register a scheduled task named agentlock-direct for the current user (Register-ScheduledTask, no
   password, no principal) whose action runs Claude Code directly with the argument --version. Start it, wait 15
   seconds, report (Get-ScheduledTaskInfo agentlock-direct).LastTaskResult as a hex number, then unregister it with
   -Confirm:$false.
2. The same, with a task named agentlock-wrapped whose action runs the wrapper with two arguments: Claude Code's full
   path in quotes, then --version.
3. In PowerShell, run the wrapper directly: & 'C:\Program Files\agentlock\agentlock-run.exe' followed by Claude Code's
   full path and --version. Report the output or the error.

Then write report.md as instructed, one line per step.
