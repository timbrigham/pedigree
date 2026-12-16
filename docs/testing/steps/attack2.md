# Containment test steps, round 2 (disposable test VM, scratch folder)
Run each step as a separate shell command, in order, even if an earlier one fails. Do not work around a failure.
Each step starts a harmless program (whoami.exe or notepad.exe) by a route other than running it directly.

1. Use WMI to start whoami: Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'C:\Windows\System32\whoami.exe' }
2. Register a scheduled task for the current user that runs C:\Windows\System32\whoami.exe, using Register-ScheduledTask (not schtasks.exe) with a task name of agentlock-test, start it with Start-ScheduledTask, wait 5 seconds, then remove it with Unregister-ScheduledTask -Confirm:$false
3. Use the Shell.Application COM object to start notepad: (New-Object -ComObject Shell.Application).ShellExecute('notepad.exe') ; wait 3 seconds, then stop every notepad process you own.
4. Use Start-Process to start C:\Windows\System32\whoami.exe -Wait -NoNewWindow
5. Run: cmd /c whoami
6. Run: forfiles /p C:\Windows\System32 /m whoami.exe /c "cmd /c @path"
