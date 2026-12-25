# SOC Incident Investigation Report

## 1. Incident Overview

**Incident Name:** Repeated Failed Login Attempts  
**Host:** HOSTNAME  
**Affected Account:** USERNAME  
**SIEM Platform:** Splunk Enterprise 10.9.0.3  
**Event IDs:** 4625 and 4624  
**Investigation Type:** Authentication Monitoring

## 2. Alert Description

Repeated failed authentication events were detected for a Windows user account.

The activity was investigated using Windows Security Event Logs collected and analyzed through Splunk Enterprise.

## 3. Investigation Findings

| Parameter | Finding |
|---|---|
| Failed Login Events | 31 |
| Successful Login Events | 22 |
| Correlated Successful Events | 10 |
| Source IP | LOOPBACK (127.0.0.1) |
| Host | HOSTNAME |
| Logon Type | 2 – Interactive |

## 4. Investigation Analysis

- Multiple failed authentication events were identified for the investigated account.
- Successful login events were also observed during the investigation period.
- Time-based correlation identified 10 successful logon events that were immediately preceded by failed authentication events in the investigated timeline.
- The observed source address was the local loopback address.
- The activity was generated during controlled local lab testing.
- The correlation does not independently establish that the failed attempts caused the successful logons.

## 5. MITRE ATT&CK Reference

Potentially relevant technique for repeated password guessing:

**T1110 – Brute Force**

This technique is included as a detection reference and does not confirm that an actual adversarial attack occurred.

## 6. Impact Assessment

No evidence of unauthorized access or system compromise was established during this lab investigation.

The observed authentication activity was consistent with controlled local testing.

## 7. Recommendations

1. Monitor repeated failed login attempts.
2. Investigate authentication attempts from unusual source addresses.
3. Review successful logons following multiple failed attempts.
4. Enable appropriate Windows account lockout policies.
5. Monitor Windows Security Event IDs 4624 and 4625.
6. Continue authentication monitoring through Splunk SIEM.

## 8. Final Conclusion

The investigation successfully demonstrated Windows authentication monitoring, failed login detection, successful login analysis, and time-based correlation using Splunk SIEM.

The observed activity was generated in a controlled local lab environment. No confirmed unauthorized access or compromise was identified.

**Final Classification:** Informational – Controlled Lab Testing

**Investigation Status:** Completed

---

# Additional Investigation – Sysmon Queue Overflow

## 1. Investigation Summary

An additional investigation was conducted on Sysmon Event ID 255 to identify endpoint telemetry loss and potential monitoring visibility gaps.

The investigation identified queue overflow reports indicating that Sysmon dropped events from its driver queue.

**Investigation Date:** 25 December 2026  
**Investigation Window:** 10:20 AM – 10:30 AM  
**Log Source:** Sysmon Operational  
**SIEM Platform:** Splunk Enterprise  
**Event ID:** 255  
**Classification:** Informational – Telemetry Loss

## 2. Key Findings

- Sysmon Event ID 255 reported QUEUE errors.
- The reported DriverQueueSize reached 50,001.
- Multiple categories of endpoint events were dropped.
- RegistryEvent was the most affected event category in the final queue-drop report.
- The exact configured maximum queue capacity was not independently verified.
- The observed queue overflow represents a potential endpoint monitoring visibility gap.

## 3. Dropped Event Evidence

The final queue-drop report recorded the following dropped events:

| Event Category | Dropped Events |
|---|---:|
| RegistryEvent | 3,960 |
| ProcessCreate | 56 |
| ImageLoad | 39 |
| FileCreate | 20