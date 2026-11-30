# Test record: LSASS Memory Dump via comsvcs.dll MiniDump

| Field | Value |
|---|---|
| Rule | `rules/windows/process_creation/proc_creation_win_lsass_dump_comsvcs.yml` |
| ATT&CK | T1003.001 OS Credential Dumping: LSASS Memory |
| Atomic test | T1003.001-2 "Dump LSASS.exe Memory using comsvcs.dll" |
| Telemetry | Sysmon EID 1, Elastic Defend process events, PowerShell logs |
| Tested on | Windows 11 Enterprise (evaluation), Hyper-V, Elastic Stack 9.5.5 |
| Date | 2026-11-29 |
| Result | **Detected** |

## Run
```powershell
Invoke-AtomicTest T1003.001 -TestNumbers 2 -GetPrereqs
Invoke-AtomicTest T1003.001 -TestNumbers 2
Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
```

## Results
- Attack executed 23:14:32; rule alert fired 23:14:47 (high). Worst case latency is one 5-minute rule interval.
- Matching events by source (incl. cleanup): PowerShell logs 72.7%, Elastic Defend 13.6%, Sysmon 13.6%.
- Rule matched on process events (Sysmon and Defend). PowerShell log events also contained the attack command but are not covered by this rule.
- Elastic Defend on the Basic license raised no alert for the dump itself (behavior protection requires Platinum). This rule covered that gap.

## Tuning notes
- No false positives observed yet. Baseline over several days of normal VM use before promoting status beyond experimental.

## Gaps / bypasses
- Renamed rundll32 is covered by `OriginalFileName`. A renamed or relocated copy of comsvcs.dll is not; follow-up: image-load rule (Sysmon EID 7).
- The same attack launched from PowerShell is visible in PowerShell logs; follow-up: script-block rule (EID 4104) for `comsvcs` + `MiniDump`.