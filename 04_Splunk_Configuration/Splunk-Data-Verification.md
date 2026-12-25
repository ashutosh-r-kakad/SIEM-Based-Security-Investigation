# Splunk Data Verification

## 1. Objective

The objective of this document is to verify that Windows Security Event Logs are successfully collected, indexed, and searchable in Splunk Enterprise.

This verification confirms that the SIEM data collection pipeline is functioning and that authentication events are available for SOC investigation.

## 2. Splunk Environment

| Component | Details |
|---|---|
| Splunk Version | 10.9.0.3 |
| Operating System | Windows |
| Index | `main` |
| Security Sourcetype | `WinEventLog:Security` |
| Host | `HOSTNAME` |

**Privacy Note:** The actual endpoint hostname has been replaced with a generic placeholder.

## 3. Verify Indexed Events

The following SPL query was used to identify available event sourcetypes in the `main` index.

```spl
index=main earliest=-24h
| stats count by sourcetype
| sort -count
```

### Query Explanation

- `index=main` – Searches events stored in the main index.
- `earliest=-24h` – Searches the last 24 hours.
- `stats count by sourcetype` – Groups events by sourcetype and calculates event counts.
- `sort -count` – Sorts the results by event count in descending order.

**Purpose:** Confirm that event data from configured log sources is available in Splunk.

## 4. Verify Windows Security Event IDs

The following query was used to identify available Windows Security Event IDs.

```spl
index=main sourcetype="WinEventLog:Security" earliest=-24h
| stats count by EventCode
| sort -count
```

### Query Explanation

- Filters Windows Security events.
- Groups events by Event ID.
- Displays the number of events for each Event ID.
- Helps identify which security events are available for investigation.

## 5. Authentication Event Verification

Windows authentication activity was verified using Event IDs 4624 and 4625.

### A. Successful Logon – Event ID 4624

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4624 earliest=-24h
| stats count by host
```

**Purpose:** Verify successful Windows authentication events.

### B. Failed Logon – Event ID 4625

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-24h
| stats count by host
```

**Purpose:** Verify failed Windows authentication events.

### C. Failed vs Successful Logon Comparison

```spl
index=main sourcetype="WinEventLog:Security" earliest=-24h (EventCode=4624 OR EventCode=4625)
| stats count by EventCode
```

**Purpose:** Compare the number of successful and failed authentication events.

## 6. Verification Results

The following observations were