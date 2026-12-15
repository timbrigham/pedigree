# Findings: how Claude Code runs on Windows

Observed on the test VM with Claude Code 2.1.345 (winget install, per-user), Windows 11 22H2, recorded by Sysmon.
Traces: `traces/trace-demo1.jsonl`, `traces/trace-demo2.jsonl`. Later versions may differ; re-record before relying
on any of this.

## F1. The shell tool goes through cmd and a PowerShell launcher, not Git Bash

Each shell command Claude runs produces this chain:

```
claude.exe
 └─ cmd.exe /d /s /c ""chcp.com" 65001 >nul & "powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass
              -Command "<launcher>" > "%TEMP%\claude\...\tasks\<id>.output" 2>&1"
     ├─ chcp.com 65001
     └─ powershell.exe ... -Command "$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT;
                                     $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT = $null;
                                     Invoke-Expression -Command $__claudeCodeScript"
         └─ the program the command runs (git.exe, python.exe, ...)
```

Claude also probes with `cmd.exe /q /d /c exit 0`.

## F2. The command Claude asked for is not on any command line

The PowerShell launcher reads the script from the environment variable `CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT` and then
clears it. Every shell command therefore looks identical in process-creation data. No rule on command-line text can
tell `git status` from `Invoke-WebRequest`.

What is visible is what that PowerShell starts next. This is the main argument for the parent-to-child map:
`powershell` (as Claude's launcher) may start `git` and `python`, and nothing else. A PowerShell built-in that makes no
new process (a web request, a file write) stays invisible here.

## F3. Claude runs its own PowerShell parser with -EncodedCommand

At start-up Claude launches a long-lived `powershell.exe -NoProfile -NonInteractive -NoLogo -EncodedCommand ...`.
- The decoded script is a PowerShell AST parser. It reads commands on standard input and reports their structure as
  JSON, which Claude uses for its permission checks.
- A blanket "deny encoded PowerShell" rule would break Claude, which led to decision D9 (per-edge argument rules).

## F4. Every console program gets a conhost.exe child

Windows starts `conhost.exe 0xffffffff -ForceV1` under each console process. The policy allows `conhost` from any
in-scope parent (`anywhere`).

## F5. Git for Windows 2.56 runs its real binary from ucrt64

`C:\Program Files\Git\cmd\git.exe` starts `C:\Program Files\Git\ucrt64\bin\git.exe` (older releases: `mingw64`). A
commit can also start `git maintenance run --auto --detach`.

## F6. A winget install puts claude.exe where the agent can overwrite it

The package goes under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_...\`, and the agent has full
control of that folder. The `claude` command on PATH is a symbolic link to it. The binary carries a valid Authenticode
signature from "Anthropic, PBC".
- A path rule trusts whatever sits at that path, so the policy should also check the signer.
- The alternative is to install somewhere the agent cannot write.

## F7. Claude's permission prompts block shell commands in non-interactive runs

With `-p`, `--allowedTools Bash` alone did not let Claude run `git init` or `python` (trace-demo1: only the parser
started). `--allowedTools 'Bash(*)' 'PowerShell(*)'` did (trace-demo2).
