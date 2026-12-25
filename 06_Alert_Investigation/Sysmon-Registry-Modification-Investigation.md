# Sysmon Event ID 13 – Registry Modification Investigation

## 1. Objective
To investigate Windows Registry Value Set events captured by Sysmon Event ID 13 and identify potentially suspicious registry modifications.

## 2. Data Source
- SIEM: Splunk Enterprise
- Index: `main`
- Sourcetype: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
- Sysmon Event ID: 13 – Registry Value Set
- Time Range: Last 24 Hours

## 3. Event Analysis

A total of approximately 1,513 Event ID 13 events were observed during the initial investigation.

The top registry modifications involved:
- McAfee application configuration.
- Windows Application Compatibility Assistant records.
- VS Code file association settings.
- Zoom application configuration.
- Nahimic application registry entries.

These modifications were reviewed to identify unusual registry activity.

## 4. McAfee Registry Investigation

Registry modifications were observed under McAfee-related service configuration paths.

The investigated registry values included:

- `DWORD (0x00000003)` – Manual / Demand Start.
- `DWORD (0x00000004)` – Disabled.

The registry modifications were associated with the Windows Service Control Manager process (`services.exe`).

## 5. Service Verification

The McAfee services were independently checked using Windows PowerShell and the `Win32_Service` class.

| Service | State | Start Mode |
|---|---|---|
| McAfee Framework Host | Running | Automatic |
| McAfee Software Update | Stopped | Manual |
| McAfee WebAdvisor | Running | Automatic |

The executable paths were located under the McAfee installation directory.

The observed service configuration provides supporting context for the McAfee-related registry activity. However, the investigated scheduled-task registry entries have not been conclusively mapped to these three service configurations.

## 6. Security Assessment

The observed registry modifications appear consistent with software configuration or service-management activity.

No confirmed malicious registry modification was identified from the reviewed events.

However, the available evidence is insufficient to determine the exact reason for every registry value change.

## 7. Conclusion

Sysmon Event ID 13 successfully captured registry value modifications associated with multiple installed applications.

McAfee-related registry activity was further examined using Windows service information.

Based on the available evidence, no confirmed malicious activity was identified. The findings are classified as **Informational – Further Validation Not Required Based on Current Evidence**, with the limitation that the exact purpose of every scheduled-task registry change remains unverified.

## 8. MITRE ATT&CK Mapping

- T1112 – Modify Registry

This technique is included as a behavioral reference. The observed events do not establish malicious use of the technique.

## 9. Evidence and Privacy

Recommended evidence:
- Sysmon Event ID 13 registry modification results.
- McAfee service verification output.

Before publishing screenshots, redact:
- Hostname and username.
- User SID and personal file paths.
- Any unique endpoint identifiers.

Do not publish credentials, tokens, or other sensitive system information.