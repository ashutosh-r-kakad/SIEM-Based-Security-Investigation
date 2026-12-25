# Brute Force Detection and Investigation

## 1. Objective

The objective of this investigation is to analyze repeated failed and successful Windows authentication events using Splunk Enterprise.

The investigation focuses on identifying repeated failed logins, reviewing successful authentication activity, and assessing whether the observed pattern may indicate password guessing or brute-force behavior.

## 2. Investigation Environment

| Component | Details |
|---|---|
| SIEM Tool | Splunk Enterprise 10.9.0.3 |
| Operating System | Windows |
| Host | `HOSTNAME` |
| Index | `main` |
| Sourcetype | `WinEventLog:Security` |
| Time Range | Last 24 Hours |
| Failed Logon Event | 4625 |
| Successful Logon Event | 4624 |

## 3. Detection Methodology

The investigation used two Windows Security Event IDs:

- **Event ID 4625 – Failed Logon:** Records unsuccessful authentication attempts.
- **Event ID 4624 – Successful Logon:** Records successful authentication sessions.

The event counts were analyzed to identify accounts associated with repeated authentication failures and successful logons.

## 4. SPL Investigation Queries

### A. Failed Authentication Events

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-24h
| stats count by host
| sort -count
```

**Purpose:** Identify the number of failed authentication events reported by each host.

### B. Successful Authentication Events

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4624 earliest=-24h
| stats count by host
| sort -count
```

**Purpose:** Identify the number of successful authentication events reported by each host.

### C. Failed and Successful Authentication Comparison

```spl
index=main sourcetype="WinEventLog:Security" earliest=-24h (EventCode=4624 OR EventCode=4625)
| eval Login_Status=if(EventCode=4625,"Failed Login","Successful Login")
| stats count by Login_Status
```

**Purpose:** Compare failed and successful authentication activity during the selected investigation period.

## 5. Investigation Findings

The following results were observed during the last 24-hour investigation period.

| Account Category | Failed Logins | Successful Logins |
|---|---:|---:|
| Local User Account | 31 | 22 |
| SYSTEM | 0 | 164 |
| Splunk Service Account | 0 | 2 |

**Privacy Note:** The actual account name and endpoint hostname have been replaced with generic identifiers.

### Key Observations

- The local user account generated 31 failed authentication events.
- The same account category had 22 successful authentication events.
- SYSTEM generated 164 successful authentication events and no failed attempts in the observed results.
- The Splunk service account generated 2 successful authentication events and no failed attempts.

These counts represent authentication events, not necessarily unique users or distinct login sessions.

## 6. Security Analysis

The investigation identified repeated failed authentication activity associated with the local user account.

The 31 failed logon events indicate repeated authentication failures during the selected period.

However, the aggregate results do not establish:

- Whether all failed attempts occurred within a single five-minute window.
- Whether the successful logons occurred immediately after the failed attempts.
- Whether the authentication failures were caused by incorrect user input, automated activity, or malicious behavior.
- Whether any account was compromised.

SYSTEM and Splunk service authentication events should also be interpreted in their respective service contexts rather than treated as ordinary interactive user logins.

### Investigation Assessment

The observed activity is relevant to brute-force and password-guessing detection.

However, the available aggregate evidence is insufficient to confirm an actual brute-force attack or unauthorized account access.

Further timestamp-based correlation and contextual analysis are required.

## 7. MITRE ATT&CK Mapping

| Technique | Technique ID | Relevance |
|---|---|---|
| Brute Force | T1110 | Repeated failed authentication attempts |
| Password Guessing | T1110.001 | Possible explanation for repeated incorrect-password attempts |

These are relevant detection references, not confirmed adversary techniques.

## 8. SOC Analyst Relevance

This investigation demonstrates practical SOC L1 activities:

- Monitoring Windows authentication events.
- Identifying repeated failed login attempts.
- Comparing failed and successful authentication activity.
- Reviewing account-level authentication patterns.
- Investigating possible password-guessing behavior.
- Identifying when additional event correlation is required.
- Documenting findings without overstating security conclusions.

## 9. Conclusion

Splunk Enterprise successfully collected and analyzed Windows Security Event IDs 4625 and 4624.

The investigation identified 31 failed and 22 successful authentication events associated with the local user account during the selected 24-hour period.

Repeated authentication failures were detected and investigated. However, the aggregate findings alone did not establish a confirmed brute-force attack or unauthorized access.

The investigation demonstrates practical SIEM-based authentication monitoring and initial incident triage.

## 10. Investigation Status

**Initial Investigation:** Completed

**Repeated Failed Login Detection:** Successful

**Timestamp-Based Correlation:** Required for further assessment

**Confirmed Brute-Force Attack:** Not Established

**Classification:** Informational – Controlled Lab Investigation