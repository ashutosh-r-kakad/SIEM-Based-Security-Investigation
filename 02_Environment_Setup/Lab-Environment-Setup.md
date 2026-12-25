# Lab Environment Setup

## 1. Objective

The objective of this lab was to configure a Windows endpoint environment for collecting, monitoring, and analyzing security events using Splunk Enterprise and Microsoft Sysmon.

The environment was designed to simulate basic SOC Analyst L1 monitoring and investigation activities.

## 2. System Environment

| Component | Details |
|---|---|
| Operating System | Windows |
| SIEM Platform | Splunk Enterprise |
| Splunk Version | 10.9.0.3 |
| Endpoint Monitoring | Microsoft Sysmon 15.31 |
| Hostname | HOSTNAME |
| Log Collection | Windows Event Log Integration |
| Security Log Index | main |
| Security Log Sourcetype | WinEventLog:Security |
| Sysmon Log Source | Microsoft-Windows-Sysmon/Operational |
| Sysmon Sourcetype | XmlWinEventLog:Microsoft-Windows-Sysmon/Operational |

## 3. Tools and Technologies Used

- Splunk Enterprise
- Microsoft Sysmon
- Windows Event Viewer
- Windows Security Auditing
- Splunk Search Processing Language (SPL)
- Visual Studio Code for documentation

## 4. Windows Security Event Collection

Windows Security Event Logs were configured as a data source in Splunk.

The following authentication-related events were collected and analyzed:

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4672 | Special Privileges Assigned to a New Logon |
| 4798 | User's Local Group Membership Enumeration |
| 4799 | Security-Enabled Local Group Membership Enumeration |
| 4907 | Auditing Settings on Object Changed |

Windows audit policies were configured to support successful and failed logon monitoring.

## 5. Sysmon Event Collection

Microsoft Sysmon 15.31 was installed and configured to generate detailed endpoint telemetry.

The Sysmon Operational event channel was integrated with Splunk.

The collected telemetry included:

- Process creation and termination.
- Network connections.
- DNS queries.
- File creation and timestamp changes.
- Registry modifications.
- Driver loading.
- Remote thread creation.
- Sysmon operational errors.

The collected events were analyzed using SPL queries and investigated for relevant security findings.

## 6. Splunk Data Integration

Windows Security and Sysmon logs were collected through Splunk Windows Event Log inputs.

**Security Log:**
- Index: `main`
- Sourcetype: `WinEventLog:Security`

**Sysmon Operational Log:**
- Index: `main`
- Sourcetype: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

The collected data was verified through Splunk searches.

## 7. Lab Validation

The environment was validated through the following activities:

1. Verified that Splunk Enterprise was installed and running.
2. Confirmed Windows Security Event Log collection.
3. Verified Sysmon service operation.
4. Confirmed Sysmon Operational event collection in Splunk.
5. Executed SPL searches to identify event types and counts.
6. Performed controlled failed login tests.
7. Validated security alert triggering.
8. Investigated Sysmon events and operational errors.

## 8. Security and Privacy Considerations

- The lab was operated in a controlled local Windows environment.
- Hostname and personal account information are excluded from public documentation.
- Sensitive endpoint identifiers and network details should be redacted before publishing screenshots or investigation evidence.
- Sysmon configuration changes should be reviewed and validated before implementation.

## 9. Conclusion

The Windows lab environment was successfully prepared for SIEM-based security monitoring and endpoint investigation.

Splunk Enterprise was integrated with Windows Security Event Logs and Sysmon Operational telemetry, providing the foundation for authentication monitoring, endpoint event investigation, alert validation, and SOC dashboard development.

**Environment Status:** Configured and Validated

**Project:** SIEM-Based Security Investigation Using Splunk and Sysmon