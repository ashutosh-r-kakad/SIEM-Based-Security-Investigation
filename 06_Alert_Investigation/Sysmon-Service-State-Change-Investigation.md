# Sysmon Event ID 4 – Service State Change Investigation

## 1. Objective

Investigate Sysmon Event ID 4 to monitor Sysmon service state changes and identify unexpected service interruptions or restarts.

## 2. Event Information

- **Event ID:** 4
- **Event Name:** Sysmon Service State Changed
- **Log Source:** Microsoft Sysmon Operational
- **SIEM:** Splunk Enterprise
- **Index:** main
- **Time Range:** Last 24 hours
- **Total Events:** 3

## 3. SPL Query – Event Count

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h
| rex field=_raw "<EventID>(?<Sysmon_Event_ID>\d+)</EventID>"
| search Sysmon_Event_ID=4
| stats count by Sysmon_Event_ID
```

## 4. SPL Query – Service State Analysis

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h
| rex field=_raw "<EventID>(?<Sysmon_Event_ID>\d+)</EventID>"
| search Sysmon_Event_ID=4
| rex field=_raw "<Data Name='State'>(?<Service_State>[^<]+)</Data>"
| table _time Service_State
| sort -_time
```

## 5. Observed Findings

The investigation identified three Sysmon Event ID 4 records.

All three events reported the service state as:

- Started

No stopped-state event was observed in the reviewed results.

## 6. Sysmon Version Verification

The raw event data was examined for version information.

| Field | Observed Value |
|---|---|
| Sysmon Version | 15.31.0.0 |
| Schema Version | 4.91 |

The events consistently reported the same Sysmon version and schema version.

## 7. Security Assessment

The reviewed events indicate that the Sysmon service entered the Started state on three occasions during the selected time range.

No stopped-state event was identified in the reviewed data.

Repeated service-start events may occur during service initialization, system activity, or maintenance. Further correlation with Windows Service Control Manager logs may be useful if unexpected restarts are suspected.

The absence of a stopped event in these results does not prove that the service was continuously running throughout the entire period.

## 8. MITRE ATT&CK Reference

- **T1562.001 – Impair Defenses: Disable or Modify Tools**

This technique is relevant as a defensive monitoring reference when security monitoring tools are disabled or modified.

The reviewed events do not establish that an adversary attempted to impair Sysmon.

## 9. Final Conclusion

Sysmon Event ID 4 successfully captured three service-start events during the reviewed 24-hour period.

All observed events reported the service state as Started. No confirmed malicious service disruption was identified in the available evidence.

**Final Classification:** Informational – No confirmed malicious activity identified.

## 10. Evidence and Screenshots

Recommended evidence:

1. Event ID 4 event count.
2. Service state analysis results.
3. Sysmon version and schema verification.

**Privacy Note:** Redact hostnames, usernames, IP addresses, personal paths, and unique endpoint identifiers before publishing screenshots.