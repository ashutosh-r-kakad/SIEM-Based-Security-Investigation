# Sysmon Event ID 2 – File Creation Time Change Investigation

## 1. Objective
Investigate Sysmon Event ID 2 to identify processes modifying file creation timestamps and assess whether the observed activity is suspicious.

## 2. Event Information

- **Event ID:** 2
- **Event Name:** File Creation Time Changed
- **Log Source:** Microsoft Sysmon Operational
- **SIEM:** Splunk Enterprise
- **Index:** main
- **Sourcetype:** XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
- **Time Range:** Last 24 hours
- **Total Events:** 94

## 3. SPL Query – Event Count

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h
| rex field=_raw "<EventID>(?<Sysmon_Event_ID>\d+)</EventID>"
| search Sysmon_Event_ID=2
| stats count by Sysmon_Event_ID
```

## 4. SPL Query – File Activity Analysis

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h
| rex field=_raw "<EventID>(?<Sysmon_Event_ID>\d+)</EventID>"
| search Sysmon_Event_ID=2
| rex field=_raw "<Data Name='Image'>(?<Process_Path>[^<]+)</Data>"
| rex field=_raw "<Data Name='TargetFilename'>(?<Target_File>[^<]+)</Data>"
| stats count by Process_Path Target_File
| sort -count
| head 20
```

## 5. Observed Findings

The investigation identified the following activity:

- The observed process was Microsoft VS Code (`Code.exe`).
- File operations involved application cache, local storage, session storage, temporary files, and index files.
- Several files generated repeated timestamp-change events.
- The activity was consistent with application cache and storage operations.

## 6. Creation Timestamp Analysis

The raw event data was examined using:

- `CreationUtcTime`
- `PreviousCreationUtcTime`
- `TargetFilename`
- `Image`

Some events showed different previous and new creation timestamps, while other events showed identical timestamps.

Event ID 2 records file creation timestamp changes. It does not independently establish that file contents were modified.

## 7. Digital Signature Verification

The executable's Authenticode signature was checked using PowerShell.

```powershell
$file = "$env:LOCALAPPDATA\Programs\Microsoft VS Code\Code.exe"

Get-AuthenticodeSignature $file |
Select-Object Status, StatusMessage,
@{Name="Signer";Expression={$_.SignerCertificate.Subject}}
```

**Verification Result:**

- Status: Valid
- Status Message: Signature verified.
- Signer: Microsoft Corporation

The valid digital signature is a positive authenticity indicator for the executable.

## 8. Security Assessment

The observed file timestamp activity appears consistent with Microsoft VS Code cache and storage operations.

No confirmed malicious activity was identified in the reviewed evidence.

However, a valid digital signature alone does not prove that every associated activity is harmless. Additional investigation may be required if unusual file paths, unexpected processes, or suspicious execution patterns are observed.

## 9. MITRE ATT&CK Reference

- **Timestomp – T1070.006:** Indicator reference for techniques involving modification of file timestamps.

This is a behavioral reference only. The investigated events do not establish that an adversary performed timestomping.

## 10. Final Conclusion

Sysmon Event ID 2 successfully captured file creation timestamp changes associated with Microsoft VS Code.

The executable's digital signature was verified as valid, and the reviewed file activity was consistent with application cache and storage operations.

**Final Classification:** Informational – No confirmed malicious activity identified in the reviewed evidence.

## 11. Evidence and Screenshots

Recommended evidence:

1. Event ID 2 total event count.
2. Top file activity results.
3. Creation timestamp comparison.
4. Authenticode signature verification result.

**Privacy Note:** Redact hostnames, usernames, personal file paths, temporary file GUIDs, and other endpoint-identifying information before publishing screenshots or sharing documentation.