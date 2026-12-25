# Important Windows Security Event IDs

## 1. Introduction

Windows Security Event IDs help SOC Analysts monitor authentication activities, account changes, privilege assignments, and potentially suspicious behavior.

These events are recorded in Windows Event Viewer under:

**Windows Logs → Security**

In this project, Windows Security events were collected and analyzed using Splunk Enterprise.

## 2. Event ID 4624 – Successful Logon

**Description:** An account successfully logged on to the system.

### Purpose

- Monitor successful authentication.
- Identify user and service login activity.
- Investigate unusual login patterns.
- Correlate successful logons with previous authentication failures.

### Important Fields

- Target Account Name
- Target Domain
- Logon Type
- Source Network Address
- Workstation Name
- Authentication Package
- Process Name

### SOC Investigation Focus

- Identify the account that logged on.
- Review the logon type.
- Examine the source address where available.
- Investigate unusual login times or locations.
- Correlate with failed login events.

## 3. Event ID 4625 – Failed Logon

**Description:** An account failed to log on to the system.

### Purpose

- Monitor failed authentication attempts.
- Detect repeated login failures.
- Investigate possible password guessing activity.
- Identify unusual authentication patterns.

### Important Fields

- Account For Which Logon Failed
- Failure Reason
- Logon Type
- Source Network Address
- Workstation Name
- Status
- SubStatus
- Process Name

### SOC Investigation Focus

- Identify the account associated with the failure.
- Determine the logon type.
- Review the failure status and substatus.
- Identify the source address where available.
- Count repeated failures within a defined time window.
- Check whether successful logons followed suspicious failure patterns.

## 4. Common Windows Logon Types

| Logon Type | Description |
|---|---|
| 2 | Interactive – Local interactive logon |
| 3 | Network – Network-based logon |
| 4 | Batch – Batch job logon |
| 5 | Service – Service logon |
| 7 | Unlock – Workstation unlock |
| 8 | NetworkCleartext – Network logon using cleartext credentials |
| 9 | NewCredentials – New credentials used for outbound connections |
| 10 | RemoteInteractive – Remote Desktop logon |
| 11 | CachedInteractive – Cached credentials logon |

**Important:** Logon Type 3 does not automatically indicate malicious remote access. It must be interpreted with the source, account, process, and surrounding events.

## 5. Important Authentication Failure Status Codes

| Status / SubStatus Code | Meaning |
|---|---|
| 0xC000006D | Generic logon failure |
| 0xC000006A | Incorrect password |
| 0xC0000064 | User account does not exist |
| 0xC0000234 | Account locked out |

### Status vs SubStatus

- **Status:** Provides the general authentication failure status.
- **SubStatus:** Provides a more specific reason for the failure when available.

For example, Status `0xC000006D` with SubStatus `0xC000006A` indicates a logon failure due to an incorrect password.

## 6. Additional Important Windows Security Event IDs

| Event ID | Description | Investigation Purpose |
|---|---|---|
| 4672 | Special Privileges Assigned to a New Logon | Review privileged logon activity |
| 4798 | User's Local Group Membership Enumeration | Investigate account group enumeration |
| 4799 | Security-Enabled Local Group Membership Enumeration | Investigate security group enumeration |
| 4907 | Auditing Settings on Object Changed | Review audit configuration changes |

These events provide additional context during Windows security investigations.

## 7. Project Investigation Findings

During the controlled lab investigation, the following results were observed:

| Investigation Parameter | Result |
|---|---:|
| Failed Login Events (4625) | 31 |
| Successful Login Events (4624) | 22 |
| Correlated Successful Events | 10 |
| Observed Logon Type | 2 – Interactive |
| Source Address | LOOPBACK |

### Analysis

- Multiple failed authentication events were identified.
- Successful authentication events were also observed.
- Time-based correlation identified 10 successful logon events immediately preceded by failed authentication events in the investigated timeline.
- The observed source address was the local loopback address.
- The activity was consistent with controlled local lab testing.

These findings do not independently establish a brute-force attack or unauthorized access.

## 8. SOC Detection Use Cases

Windows Security Event IDs can support the following SOC monitoring use cases:

1. Repeated failed login detection.
2. Successful login monitoring.
3. Failed-to-successful authentication correlation.
4. Account lockout investigation.
5. Remote Desktop authentication monitoring.
6. Privileged account activity investigation.
7. Unusual account and group enumeration monitoring.
8. Audit policy modification monitoring.

## 9. MITRE ATT&CK Reference

| Activity | Technique | ID |
|---|---|---|
| Repeated Failed Login Attempts | Brute Force | T1110 |
| Password Guessing | Password Guessing | T1110.001 |
| Suspicious Use of Accounts | Valid Accounts | T1078 |

These are relevant detection references. Their presence does not confirm adversarial activity.

## 10. Conclusion

Windows Security Event IDs provide valuable information for authentication monitoring, account activity analysis, and security investigations.

Understanding Event IDs, logon types, failure status codes, and event correlation is an important foundation for SOC Analyst L1 operations.

**SIEM Platform:** Splunk Enterprise 10.9.0.3

**Log Source:** Windows Security

**Project:** SIEM-Based Security Investigation Using Splunk and Sysmon