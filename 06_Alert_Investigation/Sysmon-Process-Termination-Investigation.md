# Sysmon Event ID 5 – Process Termination Investigation

## 1. Objective

Investigate Sysmon Event ID 5 to identify terminated processes, understand their activity patterns, and correlate process creation events with parent processes.

## 2. Event Information

- **Event ID:** 5
- **Event Name:** Process Terminated
- **Log Source:** Microsoft Sysmon Operational
- **SIEM:** Splunk Enterprise
- **Index:** main
- **Time Range:** Last 24 hours
- **Total Events:** 183

## 3. SPL Query – Event Count

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h
| rex field=_raw "<EventID>(?<Sysmon_Event_ID>\d+)</EventID>"
| search Sysmon_Event_ID=5
| stats count by Sysmon_Event_ID
```

## 4. SPL Query – Top Terminated Processes

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h
| rex field=_raw "<EventID>(?<Sysmon_Event_ID>\d+)</EventID>"
| search Sysmon_Event_ID=5
| rex field=_raw "<Data Name='Image'>(?<Process_Path>[^<]+)</Data>"
| stats count by Process_Path
| sort -count
| head 20
```

## 5. Observed Findings

A total of 183 process termination events were identified.

The main observed processes included:

- Microsoft VS Code (`Code.exe`) – 133 events.
- VS Code Copilot Runtime – 12 events.
- VS Code Inno Updater – 12 events.
- VS Code Tunnel – 12 events.
- Zoom – 7 events.
- VS Code Signing Utility – 4 events.
- VS Code installer and temporary setup components – additional events.

The results indicate that most recorded process terminations were associated with the VS Code application ecosystem.

## 6. Timeline Analysis

The termination timeline showed:

- Repeated Zoom process termination events.
- Multiple VS Code process terminations clustered around similar timestamps.
- VS Code updater and installer components terminating near the same time.
- Copilot Runtime termination activity associated with VS Code activity.

These patterns may be consistent with application shutdown, restart, update, or normal child-process lifecycle activity.

A process termination event alone does not establish a crash or malicious action.

## 7. Parent Process Correlation

Process creation events were examined to identify the parent processes associated with selected applications.

Observed relationships included:

| Child Process | Parent Process |
|---|---|
| Zoom.exe | svchost.exe |
| Code.exe | Code.exe |
| Copilot Runtime | Code.exe |
| Code.exe | explorer.exe |

The results indicate that VS Code created related child processes, including its Copilot Runtime component.

Zoom process creation was associated with svchost.exe. The exact service responsible was not independently verified.

This analysis used process creation records and did not establish direct PID-level correlation for every termination event.

## 8. Security Assessment

The observed process termination activity was largely associated with installed applications and their components.

The available evidence is consistent with normal application lifecycle activity, including possible application shutdowns, restarts, and updates.

No confirmed malicious process termination was identified in the reviewed evidence.

Further investigation would be appropriate if unexpected process termination coincides with service failures, suspicious parent processes, unusual execution paths, or security monitoring interruptions.

## 9. MITRE ATT&CK Reference

- **T1562.001 – Impair Defenses: Disable or Modify Tools**

This is a defensive monitoring reference for situations where security tools are intentionally disabled or impaired.

The reviewed events do not establish adversarial activity or intentional impairment of security tools.

## 10. Final Conclusion

Sysmon Event ID 5 successfully recorded process termination activity during the selected 24-hour period.

Most observed events were associated with Microsoft VS Code and related components, while additional activity involved Zoom.

Parent process analysis provided further context for selected application launches.

**Final Classification:** Informational – No confirmed malicious activity identified in the reviewed evidence.

## 11. Evidence and Screenshots

Recommended screenshots:

1. Event ID 5 total count.
2. Top terminated processes.
3. Process termination timeline.
4. Parent process correlation results.

**Privacy Note:** Redact usernames, hostnames, personal paths, temporary file identifiers, process GUIDs, and other endpoint-identifying information before sharing screenshots or publishing this report.