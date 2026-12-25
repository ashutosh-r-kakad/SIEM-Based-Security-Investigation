# Sysmon CreateRemoteThread Investigation

## 1. Objective
To investigate Sysmon Event ID 8 (CreateRemoteThread) and examine source and target processes for potentially suspicious remote thread creation activity.

## 2. Event Overview
- **Event ID:** 8
- **Event Name:** CreateRemoteThread
- **Log Source:** Microsoft-Windows-Sysmon/Operational
- **Time Range:** Last 24 hours
- **Total Events:** 2

## 3. Investigation Findings

Both events recorded the following process relationship:

| Attribute | Observed Value |
|---|---|
| Source Process | `C:\Windows\System32\dwm.exe` |
| Target Process | `C:\Windows\System32\csrss.exe` |
| Start Module | `-` |
| Start Function | `-` |
| Event Count | 2 |

The source and target are Windows system processes:
- `dwm.exe`: Desktop Window Manager.
- `csrss.exe`: Client/Server Runtime Subsystem.

The available logs did not provide sufficient process-creation correlation for the target process.

## 4. Correlation Analysis

The following checks were performed:

1. Searched for the target process creation event (Sysmon Event ID 1) within the available seven-day period.
2. Attempted to correlate the target process using its Process ID.
3. Neither search returned matching events.

This indicates that the required process-creation evidence was unavailable in the indexed time range. It does not establish that the process was malicious.

## 5. Security Assessment

- Two CreateRemoteThread events were observed.
- Both involved Windows system processes.
- StartModule and StartFunction were unavailable.
- Process-creation correlation could not be established.
- No confirmed malicious activity was identified from the available evidence.

**Classification:** Informational – Requires additional validation.

**Severity:** Informational.

## 6. MITRE ATT&CK Mapping

- **T1055 – Process Injection:** Relevant investigation technique because remote thread creation can be associated with process injection.

This is a contextual mapping only. The observed events do not independently confirm process injection or adversarial activity.

## 7. Recommended Follow-up

- Review additional Sysmon telemetry around the event timestamps.
- Validate the source and target process signatures and integrity.
- Correlate with endpoint security alerts and other available telemetry.
- Investigate further if similar events occur with unexpected processes.

## 8. Conclusion

Two Sysmon Event ID 8 events involving `dwm.exe` and `csrss.exe` were identified. Available process-creation correlation was insufficient to determine the exact context of the events.

No confirmed malicious activity was established. Further validation would be required before assigning a definitive security verdict.

## 9. Evidence Screenshots

Save relevant screenshots in:

`07_Screenshots/`

Suggested filename:

- `10-Sysmon-CreateRemoteThread-Events.png`
- `11-Sysmon-CreateRemoteThread-Correlation.png`

**Privacy Note:** Before publishing this project, redact actual hostnames, usernames, process GUIDs, SIDs, local IP addresses, personal file paths, and other identifying endpoint information. Use generic placeholders such as `HOSTNAME`, `USERNAME`, and `SOURCE_IP`.