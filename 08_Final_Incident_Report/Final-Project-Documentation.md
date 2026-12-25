# SIEM-Based Security Investigation Using Splunk and Sysmon

## 1. Project Overview

This project demonstrates practical Security Operations Center (SOC) monitoring and investigation workflows using Splunk Enterprise, Windows Security Event Logs, and Microsoft Sysmon.

The project focuses on collecting endpoint telemetry, monitoring authentication activities, detecting suspicious patterns, investigating process and system events, identifying telemetry gaps, and documenting security findings.

The objective is to simulate essential SOC Analyst L1 responsibilities through hands-on security monitoring and investigation in a controlled Windows lab environment.

## 2. Project Objectives

- Collect and analyze Windows Security Event Logs.
- Integrate Sysmon Operational logs with Splunk.
- Monitor successful and failed authentication events.
- Detect repeated failed login attempts.
- Investigate suspicious authentication patterns.
- Analyze process creation and termination activities.
- Investigate file, registry, network, and DNS events.
- Identify Sysmon operational errors and telemetry loss.
- Develop SPL queries for security investigations.
- Map relevant findings to MITRE ATT&CK.
- Configure security alerts.
- Build a centralized SOC monitoring dashboard.
- Document investigation evidence and recommendations.

## 3. Tools and Technologies

| Tool | Purpose |
|---|---|
| Splunk Enterprise 10.9.0.3 | SIEM and log analysis |
| Microsoft Sysmon 15.31 | Endpoint telemetry collection |
| Windows Security Event Logs | Authentication monitoring |
| Windows Event Viewer | Event log verification |
| SPL | Search, detection, and investigation |
| MITRE ATT&CK | Threat technique reference |
| Visual Studio Code | Investigation documentation |

## 4. Lab Environment

The investigation was conducted in a controlled Windows endpoint environment.

**Log Sources:**
- Windows Security
- Microsoft-Windows-Sysmon/Operational

**SIEM Platform:** Splunk Enterprise 10.9.0.3

**Endpoint Monitoring:** Microsoft Sysmon 15.31

**Data Collection:** Windows Event Log integration with Splunk

Sensitive endpoint identifiers and personal information are excluded from this documentation.

## 5. Windows Security Event Investigation

The authentication investigation focused on the following Windows Security Event IDs:

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4672 | Special Privileges Assigned to a New Logon |
| 4798 | User's Local Group Membership Enumeration |
| 4799 | Security-Enabled Local Group Membership Enumeration |
| 4907 | Auditing Settings on Object Changed |

### Investigation Activities

- Failed login analysis using Event ID 4625.
- Successful login analysis using Event ID 4624.
- Repeated failed login detection.
- Time-based authentication correlation.
- Logon type analysis.
- Authentication source investigation.

## 6. Authentication Investigation Findings

The following results were observed during the controlled lab investigation:

| Finding | Result |
|---|---:|
| Failed Login Events | 31 |
| Successful Login Events | 22 |
| Correlated Successful Events | 10 |
| Source Address | LOOPBACK |
| Logon Type | 2 – Interactive |

### Analysis

- Multiple failed authentication events were identified.
- Successful login events were also observed.
- Time-based correlation identified 10 successful logon events immediately preceded by failed authentication events in the investigated timeline.
- The observed source address was the local loopback address.
- The activity was consistent with controlled local lab testing.

The correlation does not independently establish that the failed attempts caused the successful logons.

No confirmed unauthorized access or system compromise was established.

## 7. Security Alert Configuration

**Alert Name:** SOC - Multiple Failed Login Attempts

**Detection Logic:**
- Monitor Windows Event ID 4625.
- Identify three or more failed login attempts within five minutes.
- Group failed attempts by account and endpoint.

**Schedule:** Every 5 minutes

**Trigger Condition:** Number of Results greater than 0

**Validation:** The alert was tested using controlled failed login attempts.

The alert successfully identified the configured failed-login threshold.

Email notification configuration was postponed. The alert's search and triggering functionality was validated separately.

## 8. Sysmon Endpoint Telemetry Investigation

Sysmon was integrated with Splunk to collect and investigate endpoint telemetry from the Windows Sysmon Operational log channel.

The investigation covered the following observed event types:

| Event ID | Event Description | Investigation Focus |
|---|---|---|
| 1 | Process Creation | Process execution and parent-child relationships |
| 2 | File Creation Time Changed | File timestamp modification |
| 3 | Network Connection | Endpoint network connections |
| 4 | Sysmon Service State Changed | Sysmon service state |
| 5 | Process Terminated | Process termination activity |
| 6 | Driver Loaded | Driver loading and signature validation |
| 8 | CreateRemoteThread | Remote thread creation |
| 11 | File Create | File creation activity |
| 12 | Registry Object Create/Delete | Registry object changes |
| 13 | Registry Value Set | Registry value modifications |
| 22 | DNS Query | DNS lookup activity |
| 255 | Sysmon Error | Operational errors and telemetry loss |

### Investigation Activities

- Process creation and parent process analysis.
- Network connection investigation.
- DNS query analysis.
- Remote thread creation investigation.
- File creation monitoring.
- Registry object and value modification analysis.
- File creation timestamp change investigation.
- Sysmon service state monitoring.
- Process termination investigation.
- Driver signature validation.
- Sysmon operational error analysis.

The investigations identified both normal application activity and operational events requiring further monitoring. No confirmed malicious activity was established from the investigated evidence.

## 9. Sysmon Queue Overflow Investigation

An additional investigation was conducted using Sysmon Event ID 255.

### Key Findings

- Sysmon reported QUEUE errors.
- Reported DriverQueueSize reached 50,001.
- Multiple categories of endpoint events were dropped.
- RegistryEvent was the most affected category in the final queue-drop report.
- The exact configured maximum queue capacity was not independently verified.

### Dropped Event Evidence

| Event Category | Dropped Events |
|---|---:|
| RegistryEvent | 3,960 |
| ProcessCreate | 56 |
| ImageLoad | 39 |
| FileCreate | 20 |
| PipeEvent | 17 |
| ProcessTerminate | 3 |
| CreateRemoteThread | 1 |
| **Total** | **4,096** |

### Activity Correlation

During the same investigation window:

- 377 Registry Value Set events were observed.
- McAfee Framework Host accounted for 275 events.
- Approximately 73% of the observed Registry Value Set activity came from this process.
- A significant activity burst overlapped with the queue overflow reports.

This activity may have contributed to queue pressure, but the exact root cause was not conclusively established.

### SOC Recommendations

- Monitor Sysmon Event ID 255.
- Review high-volume endpoint event sources.
- Validate critical event collection.
- Monitor endpoint resource utilization.
- Review Sysmon configuration before approved tuning.
- Reassess telemetry visibility after configuration changes.

**Final Assessment:** Telemetry loss confirmed; queue overflow identified; root cause remains unconfirmed.

## 10. MITRE ATT&CK Mapping

| Observed Activity | Technique | Technique ID |
|---|---|---|
| Repeated Failed Login Attempts | Brute Force | T1110 |
| Password Guessing | Password Guessing | T1110.001 |
| Registry Modification | Modify Registry | T1112 |

These techniques are included as relevant detection and investigation references. Their inclusion does not confirm adversarial activity.

Valid Accounts (T1078) may be relevant in future investigations involving evidence of suspicious account use, but successful authentication events alone do not establish this technique.

## 11. SOC Security Monitoring Dashboard

A Splunk Classic Dashboard titled **SOC Security Monitoring Dashboard** was created.

The dashboard contains six panels:

1. Total Failed Login Attempts (4625)
2. Total Successful Logins (4624)
3. Failed vs Successful Login Comparison
4. Top Failed Login Accounts
5. Login Activity Over Time
6. Logon Type Analysis

**Dashboard Time Range:** Last 24 Hours

The dashboard provides centralized visibility into Windows authentication activity and supports security monitoring.

## 12. Skills Demonstrated

### SIEM and Log Analysis
- Splunk Enterprise administration fundamentals.
- Windows Event Log integration.
- Sysmon telemetry collection.
- SPL query development.
- Event filtering and aggregation.

### Security Monitoring
- Authentication monitoring.
- Failed login detection.
- Process and network event analysis.
- File and registry activity investigation.
- DNS event investigation.
- Telemetry loss identification.

### SOC Investigation
- Alert validation.
- Event correlation.
- Parent-child process analysis.
- Evidence-based investigation.
- MITRE ATT&CK mapping.
- Incident documentation.
- Security recommendations.

## 13. Project Outcome

The project demonstrated practical SOC monitoring and investigation workflows using Splunk Enterprise and Sysmon.

Major outcomes included:

- Windows authentication monitoring.
- Repeated failed login detection.
- Successful login analysis.
- Time-based event correlation.
- Security alert configuration and validation.
- Sysmon endpoint telemetry investigation.
- Investigation of 12 observed Sysmon event types.
- Identification of Sysmon queue overflow and telemetry loss.
- Development of a six-panel SOC monitoring dashboard.
- Documentation of investigation findings and recommendations.

## 14. Limitations

- Investigations were performed in a controlled local lab environment.
- Observed activity does not represent confirmed real-world attacks.
- Some event correlations were limited by available telemetry.
- Sysmon queue overflow root cause was not conclusively established.
- Email notification configuration remains postponed.
- Dashboard monitoring is focused primarily on Windows authentication activity.

## 15. Conclusion

This project provided hands-on experience with SIEM monitoring, endpoint telemetry analysis, authentication investigations, event correlation, alert validation, and security documentation.

By integrating Windows Security Event Logs and Sysmon with Splunk Enterprise, the project demonstrates foundational SOC Analyst L1 capabilities in monitoring, investigating, analyzing, and documenting security events.

The investigation also highlighted the importance of monitoring log collection health and identifying telemetry gaps that can affect security visibility.

**Project:** SIEM-Based Security Investigation Using Splunk and Sysmon

**Role:** SOC Analyst L1 – Security Monitoring and Investigation

**Project Environment:** Controlled Windows Lab

**Overall Status:** Core Investigations and Dashboard Completed; Final Portfolio Preparation Pending