# Sysmon File Creation Investigation

## 1. Objective

To investigate Sysmon Event ID 11 (FileCreate) and identify processes responsible for creating files, assess their activity, and detect potentially suspicious file creation behavior.

## 2. Event Overview

- **Event ID:** 11
- **Event Name:** FileCreate
- **Log Source:** Microsoft-Windows-Sysmon/Operational
- **Time Range:** Last 24 hours
- **Total Events:** 789

## 3. Initial Investigation Findings

The initial analysis identified file creation activity associated with several processes:

| Process | Observed File Activity |
|---|---|
| Lenovo UDClientService.exe | DLL and plugin files |
| Lenovo UDClientService.exe | Certificate-related PEM file |
| WUDFHost.exe | Intel driver backup file |
| svchost.exe | McAfee scheduled task |
| mofcomp.exe | WMI AutoRecover MOF files |

## 4. Lenovo Service Investigation

A focused search identified 113 file creation events associated with:

`UDClientService.exe`

Observed files included:

- Microsoft.IdentityModel-related DLL files
- System utility DLL files
- AppProvisioningPlugin.exe
- LenovoOobePlugin.exe
- MessagingPlugin.exe
- AccumulatedCerts.pem
- Driver-related PNF files

## 5. Process Creation Correlation

Sysmon Event ID 1 identified two process creation events.

| Attribute | Observation |
|---|---|
| Process | UDClientService.exe |
| Parent Process | services.exe |
| Process Creation Events | 2 |

The process timeline showed file creation activity following service startup.

Observed sequence:

1. Lenovo service started.
2. Certificate-related file activity occurred.
3. Driver-related PNF files were created.
4. Multiple DLL and plugin files were created.
5. Similar activity appeared following another service startup.

This sequence is consistent with service-related provisioning or deployment activity.

## 6. Digital Signature Verification

PowerShell Authenticode signature verification was performed.

Command:

```powershell
Get-AuthenticodeSignature "C:\Windows\System32\drivers\Lenovo\udc\Service\UDClientService.exe" | Format-List Status,StatusMessage,SignerCertificate
```

Results:

| Attribute | Result |
|---|---|
| Signature Status | Valid |
| Status Message | Signature verified |
| Signer | Microsoft Windows Hardware Compatibility Publisher |
| Issuer | Microsoft Windows Third Party Component CA 2012 |

The executable's digital signature was successfully verified.

A valid digital signature is a positive trust indicator but does not independently guarantee that all associated activity is harmless.

## 7. Security Assessment

- File creation activity was observed from multiple processes.
- Lenovo UDClientService created multiple DLL and plugin files.
- The parent process was services.exe.
- File creation activity followed service startup.
- The executable's digital signature was valid.
- No confirmed malicious file creation was identified from the available evidence.

**Classification:** Informational – Observed application/service activity.

**Severity:** Informational.

## 8. MITRE ATT&CK Mapping

- **T1105 – Ingress Tool Transfer:** File creation can be relevant when investigating transferred tools or payloads.

This is a contextual reference only. The observed file creation events do not establish that adversarial file transfer occurred.

## 9. Conclusion

Sysmon Event ID 11 analysis identified 789 file creation events. Focused investigation of Lenovo UDClientService identified 113 related events.

Process creation correlation and digital signature verification provided additional context. The observed activity is consistent with Lenovo service-related provisioning or deployment operations.

No confirmed malicious activity was identified based on the available evidence.

## 10. Evidence Screenshots

Save screenshots in:

`07_Screenshots/`

Suggested filenames:

- `12-Sysmon-File-Creation-Overview.png`
- `13-Lenovo-File-Creation-Analysis.png`
- `14-Lenovo-Process-Correlation.png`
- `15-Authenticode-Signature-Verification.png`

## 11. Privacy and Evidence Handling

Before publishing this project, redact:

- Actual hostname and username
- Personal file paths
- Process GUIDs and SIDs
- Local and private IP addresses
- Certificate serial numbers and thumbprints
- Credentials, tokens, and other sensitive values

Use generic placeholders such as `HOSTNAME`, `USERNAME`, and `ENDPOINT` wherever needed.