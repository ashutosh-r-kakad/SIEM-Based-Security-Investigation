# Windows Log Integration with Splunk

## 1. Objective

The objective of this configuration is to integrate Windows Security Event Logs with Splunk Enterprise for centralized security monitoring and authentication event investigation.

This integration enables a SOC analyst to search, monitor, and investigate successful and failed Windows logon activities.

## 2. Log Source Details

| Component | Details |
|---|---|
| Operating System | Windows |
| Log Channel | Security |
| Splunk Index | `main` |
| Sourcetype | `WinEventLog:Security` |
| Host | `HOSTNAME` |
| Log Collection Method | Windows Event Log Input |

**Privacy Note:** The actual endpoint hostname and other identifying system details are intentionally replaced with generic placeholders.

## 3. Data Input Configuration

Windows Security Event Logs were configured as a data input in Splunk Enterprise.

The Security event channel was selected to collect authentication-related activities from the Windows operating system.

The Splunk Windows Event Log input was configured to collect events from the Security channel.

The configuration was validated through Splunk searches and event verification.

## 4. Important Security Events Collected

The following Windows Security Event IDs were used during authentication monitoring:

| Event ID | Description | SOC Relevance |
|---|---|---|
| 4624 | Successful Logon | Monitor successful authentication |
| 4625 | Failed Logon | Identify repeated authentication failures |

Additional Security Event IDs were also observed during the investigation, including:

- 4672 – Special Privileges Assigned to a New Logon
- 4798 – A User's Local Group Membership Was Enumerated
- 4799 – A Security-Enabled Local Group Membership Was Enumerated
- 4907 – Auditing Settings on an Object Were Changed

These events provide additional context for security monitoring and investigation.

## 5. Data Flow Architecture

The Windows Security Event Log collection process follows this sequence:

1. Windows generates security-related events.
2. Splunk collects events from the Windows Security channel.
3. Events are indexed in the `main` index.
4. Splunk makes the events available for searching and analysis.
5. SOC analysts investigate authentication activity using SPL queries.

**Data Flow:**

Windows Security Event Channel → Splunk Windows Event Log Input → Splunk Index (`main`) → Search & Reporting → Security Investigation

## 6. SPL Query – Event Collection Verification

The following SPL query was used to verify that Windows Security events were successfully collected in Splunk.

```spl
index=main sourcetype="WinEventLog:Security"
| stats count by EventCode
| sort -count
```

### Query Explanation

- `index=main` – Searches events stored in the main index.
- `sourcetype="WinEventLog:Security"` – Filters Windows Security Event Logs.
- `stats count by EventCode` – Counts events grouped by Event ID.
- `sort -count` – Sorts results from highest to lowest event count.

## 7. Authentication Event Investigation Queries

### A. Successful Logon – Event ID 4624

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4624
| stats count by Logon_Type
| sort -count
```

**Purpose:** Analyze successful logon activity by logon type.

### B. Failed Logon – Event ID 4625

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| stats count by host
| sort -count
```

**Purpose:** Identify and count failed authentication events by reporting host.

## 8. Integration Validation

The integration was validated by searching the `main` index with the Windows Security sourcetype.

The following observations confirmed successful data collection:

- Windows Security events were searchable in Splunk.
- Event IDs 4624 and 4625 were available for authentication investigation.
- Event counts could be grouped and analyzed using SPL.
- Collected events supported further security monitoring and investigation.

## 9. SOC Analyst Use Cases

The collected Windows Security events can support the following SOC L1 activities:

- Monitoring successful and failed logon attempts.
- Identifying repeated authentication failures.
- Investigating suspicious login patterns.
- Reviewing Windows logon types.
- Correlating failed and successful authentication activity.
- Supporting initial incident triage and investigation.

## 10. Conclusion

Windows Security Event Log integration with Splunk Enterprise established centralized visibility into Windows authentication activities.

The collected Security events provided the foundation for authentication monitoring, failed-login investigation, SPL-based analysis, and SOC alert development.

This integration formed an important component of the SIEM-Based Security Investigation project.