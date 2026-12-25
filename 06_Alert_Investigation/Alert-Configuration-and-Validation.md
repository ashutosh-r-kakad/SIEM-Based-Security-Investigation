# Alert Configuration and Validation

## 1. Project Details

| Component | Details |
|---|---|
| Project | SIEM-Based Security Investigation |
| SIEM Tool | Splunk Enterprise |
| Alert Name | SOC - Multiple Failed Login Attempts |
| Detection Event ID | 4625 |
| Log Source | Windows Security Event Logs |
| Index | `main` |
| Host | `HOSTNAME` |
| Detection Category | Authentication Monitoring |

## 2. Alert Objective

The objective of this alert is to detect repeated failed Windows authentication attempts that may indicate password guessing or brute-force activity.

The alert monitors Windows Security Event ID 4625 and identifies accounts generating three or more failed login attempts within a rolling five-minute search window.

## 3. Detection Rule

**Detection Condition:**

- Event ID: 4625 – Failed Logon
- Threshold: 3 or more failed attempts
- Time Window: 5 minutes
- Grouping: Failed account and reporting host

### SPL Detection Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-5m latest=now
| rex field=_raw "Account For Which Logon Failed:\s+Security ID:[^\r\n]*\r?\n\s*Account Name:\s+(?P<Failed_Account>[^\r\n]+)"
| where isnotnull(Failed_Account)
| stats count as Failed_Attempts by Failed_Account host
| where Failed_Attempts >= 3
| table Failed_Account host Failed_Attempts
```

### Detection Logic Explanation

1. Searches Windows Security Event ID 4625.
2. Extracts the failed account name.
3. Groups failed authentication events by account and host.
4. Counts the failed attempts.
5. Returns results when the count reaches three or more.

## 4. Alert Configuration

The following scheduled alert configuration was implemented in Splunk Enterprise.

| Configuration | Value |
|---|---|
| Alert Name | SOC - Multiple Failed Login Attempts |
| Alert Type | Scheduled |
| Cron Schedule | `*/5 * * * *` |
| Trigger Condition | Number of Results > 0 |
| Trigger Frequency | Once |
| Expiration | 24 hours |
| Action | Add to Triggered Alerts |

### Schedule Explanation

The cron expression `*/5 * * * *` schedules the alert to run every five minutes.

The SPL search examines the preceding five-minute period.

**Note:** Scheduled execution and search time range are separate settings. The alert checks for matching results each time the scheduled search runs.

## 5. Alert Validation

The alert was tested using controlled failed authentication attempts in the local lab environment.

### Validation Steps

1. Generated multiple incorrect Windows password attempts.
2. Verified that Windows recorded Event ID 4625.
3. Confirmed that Splunk collected the failed authentication events.
4. Executed the detection SPL query.
5. Verified that the query detected three failed attempts.
6. Configured the scheduled alert.
7. Reviewed the triggered alert history.

## 6. Validation Results

| Validation Item | Result |
|---|---|
| Detection Query | Successful |
| Failed Login Detection | Successful |
| Scheduled Alert | Successfully Triggered |
| Trigger History | 2 Entries |

The validation confirmed that the detection query identified repeated failed authentication attempts and that the scheduled alert generated trigger history entries.

**Evidence Note:** Two trigger-history entries were observed during validation. This does not necessarily represent two separate security incidents.

## 7. SOC Analyst Relevance

This alert demonstrates practical SOC L1 monitoring capabilities:

- Windows authentication event monitoring.
- Failed login detection.
- SPL-based detection logic.
- Threshold-based alert configuration.
- Scheduled SIEM alert execution.
- Alert trigger validation.
- Initial investigation of possible password-guessing activity.

## 8. MITRE ATT&CK Mapping

| Technique | Technique ID |
|---|---|
| Brute Force | T1110 |
| Password Guessing | T1110.001 |

These techniques are relevant detection references. The alert itself does not confirm an actual adversary or successful compromise.

## 9. Limitations

- Repeated failed logins may result from legitimate user mistakes or automated services.
- A threshold-based alert requires analyst investigation before classification.
- The five-minute search window may not detect slower password-guessing patterns.
- Alert execution and trigger history do not independently establish malicious activity.

## 10. Conclusion

The Splunk scheduled alert successfully detected repeated failed Windows authentication attempts during controlled lab testing.

The implementation demonstrated the ability to create a threshold-based detection rule, configure scheduled alert execution, and validate triggered alerts.

This alert forms an important component of the SIEM-Based Security Investigation project.

## 11. Status

**Detection Rule:** Validated

**Scheduled Alert:** Successfully Triggered

**Investigation Classification:** Controlled Lab Testing