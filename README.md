# Windows Workstation Compromise Investigation: HTA Execution to Scheduled-Task Persistence

A log-analysis investigation of a compromised Windows workstation, built from Sysmon and PowerShell event logs (`.evtx`). Completed in a TryHackMe lab environment (Log Analysis / Windows Forensics).

**Full write-up:** [investigation_report.md](investigation_report.md)

## What this project shows

I reconstructed a multi-stage intrusion from raw event logs, tracing each step from an HTML Application (`.hta`) launched from the user's Downloads folder to a scheduled task set to run at logon. Every link between processes is verified using Sysmon ProcessGuids, not PIDs alone.

## Key findings

- **Two activity branches** started from the same `explorer.exe` (PID 4408) in one logon session.
- **Branch 1, hands-on discovery:** an interactive PowerShell session ran `whoami`, `ipconfig` and `tasklist`, then opened `notepad.exe` and a second `explorer.exe`.
- **Branch 2, execution chain:** `mshta.exe` ran `pipeline-check.hta`, which led to a hidden PowerShell that used `certutil -urlcache` to download `pipeline-sync.ps1` into the Temp folder and run it with execution policy bypassed.
- **Script analysis:** the script block log shows an obfuscated script (split strings) that contacts a check-in URL and registers a scheduled task.
- **Persistence:** `schtasks.exe` was run to create `StudioPipelineSync`, which runs a hidden PowerShell script at every logon with the highest run level.
- **Edge activity** in the same logs was checked and assessed as routine browser behaviour.

## Tools and techniques

- Windows Event Viewer (reading and validating individual events)
- PowerShell `Get-WinEvent` with custom queries across the saved `.evtx` files
- Sysmon event IDs 1 (process creation), 11 (file creation), 12/13 (registry), 22 (DNS)
- PowerShell script block logging (Event ID 4104)
- Process-tree reconstruction using ProcessGuid / ParentProcessGuid
- Timeline building with UTC normalisation

## Repository contents

| File | Description |
|---|---|
| [README.md](README.md) | Project overview |
| [investigation_report.md](investigation_report.md) | Full investigation report, including timeline, findings, IOCs and evidence screenshots |

