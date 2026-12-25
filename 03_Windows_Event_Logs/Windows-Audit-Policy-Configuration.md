# Windows Audit Policy Configuration

## 1. Objective

The objective of configuring Windows Audit Policy is to record security-related activities, particularly successful and failed authentication attempts.

Windows Advanced Audit Policy helps generate security events that can be collected, monitored, and investigated through Splunk Enterprise.

## 2. Audit Policy Configuration

Windows Advanced Audit Policy was configured to support authentication monitoring.

The following audit settings were enabled:

| Audit Policy | Configuration | Purpose |
|---|---|---|
| Audit Logon | Success and Failure | Records logon and logoff-related authentication activity |
| Audit Account Logon | Success and Failure | Records account credential validation activity |

### Difference Between the Two Policies

**Audit Logon:**
- Tracks logon and logoff activity on the computer.
- Generates events such as successful and failed logons.
- Useful for identifying authentication activity on the endpoint.

**Audit Account Logon:**
- Tracks authentication credential validation.
- Particularly useful for domain account authentication scenarios.
- Can generate credential validation events depending on the authentication mechanism.

## 3. Configuration Steps

1. Open Windows Run using `Win + R`.
2. Type `secpol.msc`.
3. Open **Advanced Audit Policy Configuration**.
4. Expand **System Audit Policies**.
5. Navigate to **Logon/Logoff**.
6. Open **Audit Logon**.
7. Enable **Configure the following audit events**.
8. Select **Success** and **Failure**.
9. Apply the configuration.

For account authentication auditing:

1. Navigate to **Account Logon**.
2. Open the relevant audit policy.
3. Enable the required Success and Failure settings.
4. Apply the configuration.

**Note:** Available policies and their exact event coverage depend on the Windows edition and authentication environment.

## 4. Policy Verification

The following command can be used in an elevated Command Prompt to review the configured audit policies:

```cmd
auditpol /get /category:*
```

To review only Logon and Account Logon policies:

```cmd
auditpol /get /category:"Logon"
auditpol /get /category:"Account Logon"
```

The command output can be used to verify whether Success and Failure auditing are enabled.

## 5. Event Log Verification

Windows Event Viewer was used to verify generated authentication events.

**Navigation:**

Event Viewer → Windows Logs → Security

The following Event IDs were monitored:

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |

Additional security events were also observed during the investigation, including account enumeration and auditing configuration changes.

## 6. Splunk Integration

Windows Security Event Logs were collected and indexed in Splunk Enterprise.

| Parameter | Configuration |
|---|---|
| Index | `main` |
| Sourcetype | `WinEventLog:Security` |
| Log Source | Windows Security |

Splunk searches were used to verify event ingestion and investigate authentication activities.

## 7. Project Validation

The audit configuration supported the following practical activities:

- Generated controlled failed login attempts.
- Verified successful login events.
- Verified failed login events.
- Analyzed authentication event counts.
- Investigated logon types.
- Performed time-based authentication correlation.
- Validated the Splunk failed-login alert.

## 8. Security Considerations

- Audit policies should be configured according to organizational security requirements.
- Excessive auditing may increase event volume and storage requirements.
- Security logs should be protected against unauthorized access and modification.
- Audit configuration changes should be reviewed and documented.
- Event collection should be periodically validated to identify monitoring gaps.

## 9. Conclusion

Windows Advanced Audit Policy provided the foundation for collecting authentication-related security events.

By enabling appropriate Success and Failure auditing, Windows Security events could be collected and analyzed through Splunk Enterprise.

This configuration supported authentication monitoring, failed login detection, event correlation, and SOC Analyst L1 investigation workflows.

**Project:** SIEM-Based Security Investigation Using Splunk and Sysmon

**SIEM Platform:** Splunk Enterprise 10.9.0.3

**Log Source:** Windows Security