# Prior art: OS-layer containment of AI coding agents

Gathered by three research subagents on 2026-12-15, each reading primary sources. Each item gives the URL it rests on.
Items marked **not verified** were not confirmed from a page actually read.

## 1. Claude Code's own sandbox

- It enforces filesystem writes, network access (a domain allow-list through a proxy) and hidden credential reads.
  The docs call it "not a security boundary." https://code.claude.com/docs/en/sandboxing
- **No native Windows support.** "On Windows, run Claude Code in WSL2 to use it." It uses bubblewrap and socat on
  Linux/WSL2, and Seatbelt on macOS (per the sandbox-runtime README). https://code.claude.com/docs/en/sandbox-setup
- Coverage:
  - Inside the sandbox: child processes of Bash, PowerShell and Monitor commands, plus subagents.
  - Outside it: command hooks, local MCP servers, plugin LSP servers, the status line, apiKeyHelper, and the
    Read/Edit/Write tools. https://code.claude.com/docs/en/sandbox-reference#what-runs-outside-the-sandbox
- Escape hatch: the model can retry a command outside the sandbox. `sandbox.allowUnsandboxedCommands: false` turns
  that off, and `sandbox.failIfUnavailable` makes Claude refuse to start rather than run unsandboxed.
  https://code.claude.com/docs/en/sandbox-setup#turn-off-unsandboxed-retries
- Permission rules match command text, by the docs' own account: "A Bash rule matches the command text Claude
  writes ... isn't a security boundary". `sh -c 'curl ...'` slips past `Bash(curl *)`.
  https://code.claude.com/docs/en/permissions#what-a-bash-rule-doesnt-match
- **anthropic-experimental/sandbox-runtime** (Apache-2.0, about 7.5k stars) has an alpha Windows mode. It uses a
  dedicated `srt-sandbox` user, a write-restricted token, NTFS ACEs, and a WFP filter on that user's SID. It controls
  files and network. **It has no control over which binaries run.** https://github.com/anthropic-experimental/sandbox-runtime

## 2. Research systems

- **ActPlane** (arXiv:2606.25189, MIT license, https://github.com/eunomia-bpf/ActPlane)
  - Linux only, built on BPF-LSM and eBPF. Exec rules can match argv tokens, and rules follow process lineage.
    Information-flow labels carry across fork, exec, read, write and connect.
  - Decision compliance was 75.8%, against 45–49% for prompt filters, tool regex and FIDES. It detected 77.2% of
    violations; the baselines detected 34–40%. Overhead was 1.9–8.4%.
  - Baselines drop "to near-zero" on the hidden and script trace families. Per-family numbers were not readable
    (they are in a heatmap).
  - Nothing in the paper or repo addresses Windows.
- **AgentSpec** (arXiv:2503.18666, ICSE 2026)
  - Enforces at the LangChain tool-call level and inspects code text, not the OS.
  - By its own account it works only "at discrete execution checkpoints", so it would not see a script written
    to disk and run later.
- **Cilium Tetragon** (https://tetragon.io/docs/concepts/tracing-policy/selectors/)
  - Selectors: `matchBinaries` (for scripts this matches the interpreter), `matchCmdArgs`, and `matchParentBinaries`
    with `followChildren` for any ancestor.
  - There is no UID selector. The docs' workaround uses `matchData` on cred.uid.
  - It can block an exec before it runs: an LSM `bprm_check_security` hook plus `Override`
    (examples/tracingpolicy/lsm_bprm_check.yaml). `Sigkill` alone "does not always stop the operation".

## 3. Other agent-containment projects

- On Linux and macOS: greywall, clampdown, cplt, oh-my-agentic-coder, Tego and agent-jail. They use Landlock,
  seccomp, bubblewrap, Seatbelt or BPF-LSM.
- On Windows:
  - **OpenAI Codex Windows sandbox:** dedicated low-privilege sandbox users, ACLs, a firewall rule and a private
    desktop. It does not use AppLocker or WDAC, and it does not restrict which binaries run.
    https://learn.chatgpt.com/docs/windows/windows-sandbox
  - **code-sbx and win-wrap:** AppContainer, with Job Objects in win-wrap. Small projects with no binary allow-list.
  - **ThreatLocker** (commercial): publishes a Claude Code policy that allow-lists executables and the child processes
    Claude Code may start. https://www.threatlocker.com/blog/applying-threatlocker-to-agentic-ai-tools
- **Gap:** I found no open-source project that confines a coding agent with AppLocker or App Control. The search was
  GitHub repository search plus one web search, so this is absence of evidence, not proof.

## 4. Windows facts (the "verify, don't assume" list)

| Claim | Result | Source |
|---|---|---|
| AppLocker needs AppIDSvc running | **Verified.** "Stopping this service prevents AppLocker policies from being enforced." It has been a protected process since Windows 10. | [configure-the-application-identity-service](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/configure-the-application-identity-service) |
| A standard user can't stop AppIDSvc | **Not verified.** The generic service default gives no STOP right to users, but AppIDSvc's own ACL must be checked on the VM with `sc sdshow appidsvc`. | [service-security-and-access-rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) |
| AppLocker is defense in depth; WDAC is stronger | **Verified.** "AppLocker is a defense-in-depth security feature and not considered a defensible Windows security feature." The PowerShell docs add: "Microsoft is no longer investing in AppLocker." | [applocker-overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview), [application-control](https://learn.microsoft.com/en-us/powershell/scripting/security/app-control/application-control) |
| Edition support | Since KB 5024351, every Windows 11 edition (Pro included) enforces AppLocker. | [requirements-to-use-applocker](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker) |
| AppLocker scopes per user or group; WDAC is machine-wide | **Verified both.** "App Control policies apply to the managed computer as a whole." | [appcontrol-and-applocker-overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol-and-applocker-overview) |
| AppLocker has no parent-process or command-line condition | **Verified.** The only conditions are publisher, path and file hash. App Control's "process that launched the app" is managed-installer origin only, with no general parent or argument rule. | [understanding-applocker-rule-condition-types](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-applocker-rule-condition-types) |
| Managed Installer tags files by lineage | **Verified.** It writes the `$KERNEL.SMARTLOCKER.ORIGINCLAIM` extended attribute to files that the installer's process tree writes. Tags count only on the OS volume. Microsoft calls it "heuristic-based". | [configure-authorized-apps-deployed-with-a-managed-installer](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/configure-authorized-apps-deployed-with-a-managed-installer) |
| Script rules put PowerShell in Constrained Language Mode | **Verified, with caveats.** PowerShell detects enforcement by test-running `__PSScriptPolicyTest_*` files in `%TEMP%`. Microsoft says Constrained Language Mode can't be bypassed only with App Control in System Lockdown. PowerShell 2.0 is removed in Windows 11 24H2. | [about_language_modes](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_language_modes) |

AppLocker's documented limits (security-considerations-for-applocker):
- It doesn't control applications after they launch.
- `SANDBOX_INERT` and `LOAD_IGNORE_CODE_AUTHZ_LEVEL` can bypass rules for child processes and DLLs.
- Script rules cover only VBScript, JScript, .bat, .cmd and PowerShell, **so python and node are not covered.**
- It cannot control WSL.

Microsoft's recommended block rules (LOLBins) are at
[applications-that-can-bypass-appcontrol](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/applications-that-can-bypass-appcontrol).
- The list includes mshta, msbuild, InstallUtil, cscript, wscript, wmic, wsl, bash, dotnet and windbg/cdb/kd.
- regsvr32 and rundll32 are not on it.
- The list is written for App Control. Using it for AppLocker is our own adaptation.

### Routes to run work under another identity

- **Task Scheduler:** a standard user can register a task without a password only as their own account
  (S4U or interactive). Any other identity needs that identity's password.
  [security-contexts-for-running-tasks](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)
- **Services:** only Administrators can create services. Third-party services whose ACLs grant users
  SERVICE_CHANGE_CONFIG are a route to running as LocalSystem, so audit them on the VM.
- **runas:** needs the target account's password, but `/savecred` reuses a stored credential. **Partially
  verified**, from an archived doc. Deny runas, and keep the agent account's credential vault empty.
- **WMI and DCOM servers running as another identity:** **not verified.** Test on the VM.

## 5. Commercial EPM products: parent-process and command-line rules

| Product | Parent condition | Command-line condition | Verified |
|---|---|---|---|
| BeyondTrust EPM-WM | Yes, with "match all parents in tree" | Yes | docs read |
| Delinea Privilege Manager | Yes | Yes (exact, partial or regex) | docs read |
| CyberArk EPM | Yes (AllAncestors) | Yes (including regex) | search summary only |
| Intune EPM | Not documented | Allow-listed arguments (elevation only) | docs read |
| ThreatLocker Ringfencing | Limits what an app may start (PowerShell, cmd and others) | not verified | vendor blog |

## 6. Where this project differs

1. **Windows-native and open source.** The open-source Windows agent sandboxes I found (Codex, sandbox-runtime alpha,
   the AppContainer projects) confine files and network. None restricts which binaries the agent may run. The commercial
   EPM products and ThreatLocker restrict binaries but are closed source and aren't built for agents.
2. **Account-as-lineage.** Every descendant inherits the agent account's token, so AppLocker rules scoped to that
   account's group cover the whole Claude process tree without a parent condition. That is the Windows answer to
   ActPlane's lineage tracking and Tetragon's `followChildren`.
3. **What AppLocker can't do, the wrapper supplies:** argument rules and the process-tree map, matching what
   BeyondTrust, Delinea and CyberArk do commercially.
4. **A published replay matrix** of which control stops which incident. ActPlane measures this on Linux. I found no
   Windows equivalent.

## 7. Design consequences to take into Phase 1

- **Maintainer's ruling (12-15): no WDAC.** WDAC has no condition on program arguments, and none on parent and child either.
  Its "process that launched the app" basis is the managed-installer origin tag, not a general parent rule. It is
  also machine-wide. AppLocker has neither condition, which is verified in section 4. Lineage therefore comes from
  the agent account, and arguments come from the wrapper.
- **Maintainer's ruling (12-15): not dependent on the account alone.** The goal is to represent the parent-to-child map
  explicitly (for example: claude may start git, git may start ssh, nothing else may start ssh), with argument rules
  on each edge. The account stays a layer, not the mechanism.
  - Blocking each process creation before it runs, with the parent, image and command line in hand, is available
    on Windows only from a kernel process-creation callback (PsSetCreateProcessNotifyRoutineEx sets CreationStatus to
    deny). That is the mechanism EPM products use.
  - User-land alternatives:
    - hooking CreateProcess inside the agent's processes, which a direct system call bypasses;
    - the Image File Execution Options "Debugger" gate, which the CreateProcess path honours and a direct
      NtCreateUserProcess call skips;
    - watching through Event Tracing for Windows (ETW) and killing afterwards, which races.
  - Proposed: a minimal callback driver that asks the user-land policy service for each decision. Test-signed on
    the VM; public distribution would need Microsoft attestation signing.
- **Open gap: argument rules for descendants.** The wrapper sees only its own launch of Claude.
  - Windows has no user-land equivalent of Linux seccomp user-notify for approving each process creation. Event
    Tracing for Windows (ETW) and process callbacks in user land see a process only after it starts.
  - Candidate without a driver: a broker pattern. AppLocker denies the agent group direct execution of sensitive tools
    such as git, curl or gh. The agent calls a small shim. The shim asks a broker service, running as a different and
    more privileged account, which checks the arguments and runs the real tool under a separate tool account.
  - The cost: those tools no longer run as the agent, so file access must be set for the tool account.
  - Test this in Phase 1 before deciding.
- **The interpreter hole is wider than PowerShell.** AppLocker script rules don't cover python, node or the Bash
  that Git ships, and Claude Code needs node to run at all. Options to test:
  - a hash allow-list for interpreters plus argument rules in the wrapper;
  - an agent profile with no general-purpose interpreter.
- Deny WSL and bash.exe to the agent group (AppLocker cannot see inside WSL).
- Things to check on the VM:
  - the ACL from `sc sdshow appidsvc`;
  - WMI and DCOM routes to running as another identity;
  - service ACLs that let users change config;
  - whether `%TEMP%` for the agent account breaks the PowerShell policy test.
- The closest designs to read in full before building: the sandbox-runtime Windows alpha, which uses a dedicated user
  and WFP and could be layered with ours, and ActPlane's policy DSL, which shows how to express lineage and
  information-flow rules.

## 8. Reusing an existing signed driver (searched 2026-12-15)

Question: is there a free tool whose driver could be reused, so that only the policy engine needs writing?
**Answer: no clean reuse found.**

| Tool | Blocks before run? | Parent / command line | Decision by our service? | Signed | Licence / status |
|---|---|---|---|---|---|
| Sysmon | No (logs only; its blocking events act on file writes and deletes) | log filters only | No | Microsoft | freeware |
| OpenEDR | No (monitors only; never sets CreationStatus) | n/a | No | not verified | stale since 2022 |
| Sandboxie Plus | Only for its own sandboxing decisions | No | No; driver checks its own certificate | yes | GPL |
| **System Informer** (KSystemInformer) | **Yes:** the client's reply sets CreationStatus | parent PID and command line are in the message | **Only for clients signed with the project's key**, or by Microsoft or an anti-malware vendor | Microsoft-signed | MIT; active |
| Elastic Defend | Blocklist by hash, name, path or signer; behaviour rules kill after the fact | No | No | yes | behaviour protection is paid |
| Fibratus | No (ETW; kills after) | Yes | n/a | no driver | Apache-2.0 |
| OSArmor | Yes, with parent and command-line rules (vendor claim) | Yes | No API | not verified | shareware |
| Rempart and other GitHub drivers | Yes | varies | **Yes** (the driver waits on FltSendMessage for the service's verdict) | **test-signed only** | Rempart is GPL-3.0 |

- **No Windows-native veto** with parent or command-line conditions exists besides AppLocker and WDAC. The fixed ASR
  rules can't be configured.
- **System Informer** is the best reference design: `KSystemInformer/informer_process.c` and `comms.c`. Its message
  carries no user SID, so the service would look it up from the PID.
- **Rempart** (https://github.com/Mitras310/Rempart) is the closest small codebase to start from. It fails open
  after a 4-second timeout.
  - Making a veto wait inside the callback brings the risk of hanging a critical region.
  - The timeout and fail-open or fail-closed behaviour are design decisions, not details.
- **Signing:** an EV certificate plus Microsoft attestation signing through Partner Center.
  https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation
  - Microsoft's April 2026 docs title attestation signing "for testing scenarios". Retail release through Windows
    Update needs HLK testing.
  - Whether an attestation-signed driver you install yourself keeps loading on retail Windows 11 is not verified
    for the long term.
  - Cost: not in Microsoft's docs. An EV certificate is likely a few hundred dollars a year (not verified).
- **Implication:** the research VM can run a test-signed driver (test-signing mode on, Memory Integrity checked
  separately), so the replay matrix does not wait on signing. Signing is a distribution decision for later.
