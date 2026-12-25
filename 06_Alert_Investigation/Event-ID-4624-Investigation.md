# Event ID 4624 – Successful Logon Investigation

## 1. Objective

The objective of this investigation is to analyze successful Windows authentication events using Splunk Enterprise.

Windows Security Event ID 4624 is generated when a logon session is successfully created.

This investigation focuses on identifying successful logon activity, understanding logon types, and assessing authentication events from a SOC analyst perspective.

## 2. Investigation Environment

| Component | Details |
|---|---|
| SIEM Tool | Splunk Enterprise 10.9.0.3 |
| Operating System | Windows |
| Host | `HOSTNAME` |
| Event ID | 4624 |
| Log Channel | Security |
| Logon Type | 2 – Interactive |
| Index | `main` |

## 3. Investigation Query

The following SPL query was used to identify successful Windows logon events.

```spl id="2y5hcd"
index=main sourcetype="WinEventLog:Security" EventCode=4624 earliest=-24h
| stats count by host
| sort -count
```

To investigate Logon Type 2 activity:

```spl id="ab5u0n"
index=main sourcetype="WinEventLog:Security" EventCode=4624 earliest=-24h
| rex field=_raw "Logon Type:\s+(?<Logon_Type>\d+)"
| where Logon_Type="2"
| stats count by host Logon_Type
```

## 4. Investigation Findings

The following observations were recorded during the selected investigation period.

| Finding | Result |
|---|---|
| Event ID | 4624 |
| Matching Events | 22 |
| Logon Type | 2 – Interactive |
| Account Category | Local user account |
| Source Address | LOOPBACK |
| Host | `HOSTNAME` |

**Privacy Note:** Actual account names, endpoint identifiers, and IP addresses are intentionally excluded from this documentation.

## 5. Logon Type Analysis

Logon Type 2 represents an interactive logon.

It is generally associated with a user logging on locally through the Windows console.

Other important Windows logon types include:

| Logon Type | Description |
|---|---|
| 2 | Interactive |
| 3 | Network |
| 4 | Batch |
| 5 | Service |
| 7 | Unlock |
| 8 | NetworkCleartext |
| 9 | NewCredentials |
| 10 | RemoteInteractive |
| 11 | CachedInteractive |

Understanding logon types helps SOC analysts identify the authentication method and investigate unusual login activity.

## 6. Security Analysis

The investigation identified 22 successful interactive logon events associated with the local lab account.

The source address was identified as loopback, consistent with local endpoint activity.

The observations indicate successful local interactive authentication during the selected investigation period.

However:

- Event ID 4624 alone does not establish whether a login was authorized or unauthorized.
- A successful logon does not independently indicate account compromise.
- The number of matching events does not necessarily represent unique users or distinct interactive sessions.
- Additional context, such as account identity, timestamps, logon process, and surrounding security events, is required for deeper investigation.

No evidence of unauthorized access was established from the investigated events alone.

## 7. SOC Analyst Relevance

Event ID 4624 is useful for:

- Monitoring successful Windows authentication.
- Understanding normal user login patterns.
- Identifying unusual logon types.
- Investigating unexpected remote interactive logons.
- Correlating successful logons with preceding failed authentication events.
- Supporting authentication-related incident triage.

## 8. MITRE ATT&CK Reference

**T1078 – Valid Accounts**

This technique may be relevant when legitimate credentials are misused by an adversary.

However, Event ID 4624 alone does not confirm the use of valid accounts by an adversary. Additional evidence is required before assigning this technique to a confirmed incident.

## 9. Conclusion

Windows Security Event ID 4624 was successfully collected and investigated using Splunk Enterprise.

The investigation identified successful interactive logon activity and demonstrated how authentication events can be filtered, counted, and analyzed using SPL.

The findings were consistent with local lab activity, and no unauthorized access was established from the available evidence.

## 10. Investigation Status

**Investigation:** Completed

**Classification:** Informational – Controlled Lab Testing

**Confirmed Unauthorized Access:** Not Established