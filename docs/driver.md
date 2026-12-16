# The driver and the policy service

**State: written; the driver is not yet built or loaded.** Nothing here has enforced anything.

## How a process start is decided live

1. Windows calls `agentlock.sys`'s process-creation callback (`PsSetCreateProcessNotifyRoutineEx`) before the new
   process's first thread runs.
2. The driver sends `agentlock-svc` the new pid, the reported parent pid, the creating process's pid, the NT image
   path and the command line, over a filter communication port (`\AgentlockPort`), and waits up to two seconds.
3. The service works out the rest, decides with the engine, and replies allow or deny.
4. On deny the driver sets `CreationStatus` to access denied, and the process never runs.

Exits are sent without waiting, so the engine's tree forgets processes that have ended.

The driver is a file-system minifilter only so it can use the filter manager's communication port. That port admits
only administrators and SYSTEM. The driver filters no file operations.

## What the service works out itself

- **The parent is the creating process, not the reported one.** Windows lets a creator name any process it can open
  as the parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`). If the engine trusted the reported parent, the agent could
  start a program "under" Claude and borrow Claude's edges. The service logs when the two differ.
- **SIDs** come from the new process's token: the user and every group.
- **The signer** comes from the image file's embedded Authenticode signature (`WinVerifyTrust`). Catalog-signed files,
  which is most of Windows, come out unsigned. No policy entry relies on a catalog signer.

`agentlock-svc --probe <pid>` prints what the service would learn about a running process, without the driver.

## Known limits of this first version

- **It fails open.** No service connected, no answer within two seconds, or no memory for the message: the process
  starts. That suits the audit phase. Enforcing needs fail-closed for processes in scope.
- **One thread.** Every process start on the machine waits in line for the service.
- **The signer is read after the callback.** A file swapped between the start and the read is a race. The kernel's
  cached signing level, or holding the image section, would close it.
- **Exits may be dropped** if the service is busy. The engine drops a reused pid's old entry on its next start, so a
  missed exit costs memory, not correctness.
- **Claude Code renames its running binary when it updates itself** (`claude.exe.old.<n>`, seen on the host). A
  running Claude's image can therefore differ from the one it started with. The engine tracks processes by pid, so
  decisions are unaffected.

## Building and loading

Built on the host, never on the test VM (decisions D14):

```
msbuild driver\agentlock.vcxproj /p:Configuration=Release /p:Platform=x64
cargo build --release --bin agentlock-svc
```

Loading an unsigned test driver needs test signing on the VM, which needs Secure Boot off. Both are steps still to
come, through the owner.
