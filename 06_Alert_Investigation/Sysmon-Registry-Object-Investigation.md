# Sysmon Event ID 12 – Registry Object Create/Delete Investigation

## 1. Objective

To investigate Windows Registry Object Create/Delete events captured by Sysmon Event ID 12 and identify potentially suspicious registry modifications.

## 2. Data Source

- SIEM: Splunk Enterprise
- Index: `main`
- Sourcetype: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
- Sysmon Event ID: 12 – Registry Object Create/Delete
- Time Range: Last 24 Hours

## 3. Event Overview

A total of 462 Event ID 12 events were observed during the investigation.

Top observed registry activity included:

| Process | Event Type | Count |
|---|---|---:|
| McAfee Framework Host | DeleteKey | 393 |
| regsvr32.exe | DeleteKey | 30 |
| WMIADAP.EXE | DeleteValue | 24 |
| LogonUI.exe | DeleteValue | 9 |
| VMware authentication service | DeleteKey | 3 |
| WMIADAP.EXE | DeleteKey | 3 |

## 4. McAfee Registry Investigation

Multiple registry key deletion events were observed under:

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`

The events were associated with the McAfee Framework Host executable.

Multiple McAfee-related executable names appeared in the registry paths.

## 5. Process Creation Correlation

Sysmon Event ID 1 was used to correlate the registry activity with process creation events.

Observed process relationship:

- Parent Process: McAfee Framework Host (`mc-fw-host.exe`)
- Child Process: Windows `regsvr32.exe`
- Arguments: Silent mode (`/s`)
- DLL files:
  - `mc-sec-plugin-x86.dll`
  - `mc-sec-plugin-x64.dll`

The process creation events occurred around the same times as the related registry deletion events.

This supports an association between McAfee component management and the observed registry changes.

## 6. Digital Signature Verification

The two DLL files were checked using Windows PowerShell `Get-AuthenticodeSignature`.

| DLL File | Signature Status | Publisher |
|---|---|---|
| mc-sec-plugin-x86.dll | Valid | McAfee, LLC |
| mc-sec-plugin-x64.dll | Valid | McAfee, LLC |

Both files returned a Valid Authenticode signature.

A valid signature is a positive trust indicator, although it does not independently guarantee that a file is harmless.

## 7. Security Assessment

The following evidence was considered:

- Registry deletion events were associated with McAfee Framework Host.
- The parent-child process relationship connected McAfee Framework Host to `regsvr32.exe`.
- Command-line arguments referenced McAfee security plugin DLLs.
- Both DLL files had valid digital signatures from McAfee, LLC.

The observed activity is consistent with McAfee security component registration, unregistration, or maintenance operations.

No confirmed malicious registry modification was identified from the reviewed evidence.

## 8. Conclusion

Sysmon Event ID 12 successfully captured registry object deletion activity.

Correlation with Sysmon Event ID 1 and digital signature verification provided additional context for the McAfee-related registry operations.

**Final Classification: Informational – No Confirmed Malicious Activity Identified.**

This conclusion is limited to the events and files examined during this investigation.

## 9. MITRE ATT&CK Mapping

- T1112 – Modify Registry

This technique is included as a behavioral reference. The observed registry operations do not establish malicious use of the technique.

## 10. Evidence and Privacy

Recommended evidence:

1. Sysmon Event ID 12 registry activity results.
2. Process creation correlation results.
3. PowerShell DLL signature verification output.

Before publishing screenshots, redact:

- Hostname and username.
- User SID and personal file paths.
- Process IDs and unique identifiers.
- Certificate serial numbers and thumbprints.
- Other endpoint-specific information.