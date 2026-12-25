# Sysmon Driver Load Investigation

## 1. Objective
The objective of this investigation was to analyze Sysmon Event ID 6 (Driver Loaded) using Splunk and identify potentially suspicious driver-loading activity.

## 2. Data Source
- SIEM Platform: Splunk Enterprise
- Index: `main`
- Sourcetype: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
- Event ID: 6
- Time Range: Last 24 Hours

## 3. Investigation Query

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h
| rex field=_raw "<EventID>(?<Sysmon_Event_ID>\d+)</EventID>"
| search Sysmon_Event_ID=6
| rex field=_raw "<Data Name='ImageLoaded'>(?<Driver_Path>[^<]+)</Data>"
| rex field=_raw "<Data Name='Signed'>(?<Signed>[^<]+)</Data>"
| rex field=_raw "<Data Name='Signature'>(?<Signature>[^<]+)</Data>"
| rex field=_raw "<Data Name='SignatureStatus'>(?<Signature_Status>[^<]+)</Data>"
| table _time Driver_Path Signed Signature Signature_Status
| sort -_time
```

## 4. Event Analysis

A total of **37 driver-loading events** were identified during the selected 24-hour period.

The following publishers were observed:

| Publisher | Signature Status | Event Count |
|---|---|---:|
| NVIDIA Corporation (combined capitalization variants) | Valid | 14 |
| Realtek Semiconductor Corp. | Valid | 8 |
| Lenovo | Valid | 6 |
| Tomasz Moń | Valid | 6 |
| Nmap Software LLC | Valid | 3 |
| **Total** | | **37** |

### Observed Drivers

- Lenovo driver: `FBNetFlt.sys`
- Realtek driver: `RTKVHD64.sys`
- NVIDIA drivers: `nvhda64v.sys`, `nvvhci.sys`, `nvpcf.sys`, `NvModuleTracker.sys`
- USBPcap driver: `USBPcap.sys`
- Npcap driver: `npcap.sys`

## 5. Digital Signature Verification

The Sysmon Event ID 6 records showed:

- Signed: `true`
- Signature Status: `Valid`

The observed drivers had valid digital signatures associated with their respective publishers.

A valid digital signature is a positive trust indicator. However, it does not independently guarantee that a driver is safe or free from vulnerabilities.

## 6. Key Observations

1. All 37 reviewed driver-loading events reported valid signatures.
2. Drivers were associated with recognized hardware, software, and packet-capture publishers.
3. Multiple driver-loading events occurred close together, consistent with driver initialization activity.
4. No unsigned or invalid-signature driver was identified in the reviewed events.
5. The Sysmon Event ID 6 XML records did not contain a driver-loading process image field, so the initiating process could not be established from these events alone.

## 7. Security Assessment

**Classification:** Informational

**Finding:** No confirmed malicious driver-loading activity was identified in the reviewed evidence.

The observed activity appeared consistent with legitimate hardware and software driver initialization. However, signature validity alone is insufficient to establish complete driver trustworthiness.

## 8. Limitations

- The investigation covered only the selected 24-hour period.
- Driver signatures were assessed using the values recorded by Sysmon.
- No independent malware analysis or vulnerability assessment was performed.
- The initiating process was not available in the reviewed Event ID 6 records.

## 9. Conclusion

The investigation identified 37 driver-loading events. All reviewed events reported valid digital signatures and were associated with identifiable software or hardware publishers.

No confirmed malicious driver-loading activity was identified in the available evidence.

This investigation demonstrates the use of Sysmon Event ID 6 and Splunk SPL for driver-load monitoring and basic security triage.

## 10. Privacy and Evidence Handling

Before publishing screenshots or sharing this report, redact:

- Hostnames and usernames
- SIDs and unique endpoint identifiers
- Driver hashes and other unique system identifiers
- Personal file paths and sensitive system metadata