# Important SPL Queries for SOC Investigation

## 1. Introduction

Splunk Processing Language (SPL) is used to search, filter, analyze, aggregate, and visualize machine-generated data in Splunk Enterprise.

This document contains the important SPL queries used in the SIEM-Based Security Investigation project.

The queries focus on Windows Security Event Logs, authentication monitoring, failed-login detection, and SOC L1 investigation activities.

## 2. Verify Indexed Events

```spl
index=main earliest=-24h
| stats count by sourcetype
| sort -count
```

**Purpose:** Verify indexed events and identify available sourcetypes.

**Explanation:**
- `index=main` searches the main index.
- `earliest=-24h` searches the last 24 hours.
- `stats count by sourcetype` counts events for each sourcetype.
- `sort -count` sorts results in descending order.

**SOC Relevance:** Confirms whether expected log sources are sending data to Splunk.

## 3. Identify Windows Security Event IDs

```spl
index=main sourcetype="WinEventLog:Security" earliest=-24h
| stats count by EventCode
| sort -count
```

**Purpose:** Identify available Windows Security Event IDs.

**SOC Relevance:** Helps analysts identify which security events are available for investigation.

Important Event IDs include:

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4672 | Special Privileges Assigned |
| 4798 | User's Local Group Membership Enumerated |
| 4799 | Security-Enabled Local Group Membership Enumerated |
| 4907 | Auditing Settings Changed |

## 4. Detect Failed Login Attempts – Event ID 4625

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-24h
| stats count by host
| sort -count
```

**Purpose:** Identify and count failed authentication events by reporting host.

**SOC Relevance:** Helps identify endpoints generating failed authentication activity.

## 5. Detect Successful Logins – Event ID 4624

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4624 earliest=-24h
| stats count by host
| sort -count
```

**Purpose:** Identify successful authentication events.

**SOC Relevance:** Helps analysts monitor successful logons and establish normal authentication activity.

## 6. Extract Failed Login Account Details

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-24h
| rex field=_raw "Account For Which Logon Failed:\s+Security ID:[^\r\n]*\r?\n\s*Account Name:\s+(?P<Failed_Account>[^\r\n]+)"
| rex field=_raw "Logon Type:\s+(?P<Logon_Type>\d+)"
| rex field=_raw "Source Network Address:\s+(?P<Source_IP>[^\r\n]+)"
| rex field=_raw "Sub Status:\s+(?P<Failure_SubStatus>[^\r\n]+)"
| where isnotnull(Failed_Account)
| table _time Failed_Account Logon_Type Source_IP Failure_SubStatus
```

**Purpose:** Extract useful authentication details from failed logon events.

**Extracted Fields:**

| Field | Description |
|---|---|
| `_time` | Event timestamp |
| `Failed_Account` | Account involved in the failed logon |
| `Logon_Type` | Type of logon attempt |
| `Source_IP` | Source network address |
| `Failure_SubStatus` | Additional authentication failure information |

**SOC Relevance:** Provides useful context for investigating failed authentication attempts.

**Privacy Note:** Source IP addresses and account names must be redacted before publishing screenshots or investigation results.

## 7. Detect Multiple Failed Login Attempts

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-5m latest=now
| rex field=_raw "Account For Which Logon Failed:\s+Security ID:[^\r\n]*\r?\n\s*Account Name:\s+(?P<Failed_Account>[^\r\n]+)"
| where isnotnull(Failed_Account)
| stats count as Failed_Attempts by Failed_Account host
| where Failed_Attempts >= 3
| table Failed_Account host Failed_Attempts
```

**Purpose:** Detect accounts with three or more failed login attempts within the last five minutes.

**Detection Logic:**
- Searches Event ID 4625.
- Uses a five-minute search window.
- Groups failed attempts by account and host.
- Triggers a result when the count reaches three or more.

**SOC Relevance:** Helps identify repeated authentication failures that may indicate password guessing or brute-force activity.

**MITRE ATT&CK Reference:**
- T1110 – Brute Force
- T1110.001 – Password Guessing

**Important:** Repeated failed logons are suspicious indicators, but they do not independently confirm a brute-force attack.

## 8. Compare Failed and Successful Logins

```spl
index=main sourcetype="WinEventLog:Security" earliest=-24h (EventCode=4624 OR EventCode=4625)
| eval Login_Status=if(EventCode=4625,"Failed Login","Successful Login")
| stats count by Login_Status
```

**Purpose:** Compare successful and failed authentication events.

**SOC Relevance:** Helps analysts understand authentication patterns and identify unusual changes in failed-login activity.

## 9. Analyze Successful Logon Types

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4624 earliest=-24h
| rex field=_raw "Logon Type:\s+(?<Logon_Type>\d+)"
| eval Logon_Type_Name=case(
    Logon_Type="2","Interactive",
    Logon_Type="3","Network",
    Logon_Type="4","Batch",
    Logon_Type="5","Service",
    Logon_Type="7","Unlock",
    Logon_Type="8","NetworkCleartext",
    Logon_Type="9","NewCredentials",
    Logon_Type="10","RemoteInteractive",
    Logon_Type="11","CachedInteractive",
    true(),"Other or Unknown"
)
| stats count by Logon_Type Logon_Type_Name
| sort -count
```

**Purpose:** Identify different types of successful Windows logons.

**SOC Relevance:** Helps analysts distinguish interactive, network, service, and remote interactive logon activity.

## 10. Analyze Login Activity Over Time

```spl
index=main sourcetype="WinEventLog:Security" earliest=-24h (EventCode=4624 OR EventCode=4625)
| eval Login_Status=if(EventCode=4625,"Failed Login","Successful Login")
| timechart span=1h count by Login_Status
```

**Purpose:** Monitor successful and failed authentication activity over time.

**SOC Relevance:**
- Identifies unusual authentication spikes.
- Helps visualize login patterns.
- Supports time-based incident investigation.
- Helps correlate authentication activity with other security events.

## 11. Identify Failed Login Activity by Account

```spl
index=main sourcetype="WinEventLog: