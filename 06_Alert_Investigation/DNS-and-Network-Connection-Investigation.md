# DNS and Network Connection Investigation

## 1. Objective

To investigate DNS queries and correlate domain resolution events with network connection activity using Sysmon and Splunk Enterprise.

## 2. Environment

- SIEM Platform: Splunk Enterprise 10.9.0.3
- Endpoint Operating System: Windows
- Hostname: `HOSTNAME`
- Log Source: Microsoft Sysmon Operational
- Sysmon Event IDs:
  - Event ID 3 – Network Connection
  - Event ID 22 – DNS Query
- Analysis Time Range: Last 24 Hours

## 3. DNS Investigation

**Investigated Domain:** `default.exp-tas.com`

### Observed Findings

- Total DNS Events: 14
- DNS Query Status: 0 (Success)
- Initiating Processes:
  - Microsoft VS Code (`Code.exe`): 12 events
  - Microsoft Phone Experience Host: 2 events
- Resolved IP Address: `DESTINATION_IP`
- CNAME Chain: `e-0014.e-msedge.net`

The DNS investigation identified successful domain resolution requests originating from VS Code and Microsoft Phone Experience Host.

## 4. Network Connection Investigation

The DNS resolution findings were correlated with Sysmon Event ID 3 to identify corresponding network connection activity.

### Observed Findings

- Destination IP: `DESTINATION_IP`
- Destination Port: 443
- Protocol: TCP
- Initiating Process: Microsoft VS Code (`Code.exe`)
- Matching Network Events: 24

The results confirmed matching TCP/443 network connection events associated with the identified destination IP.

## 5. Time-Based Connection Analysis

Network connection events were grouped into five-minute intervals to understand connection frequency.

| Time (IST) | Connection Count |
|---|---:|
| 23:20 | 6 |
| 23:25 | 10 |
| 23:30 | 6 |
| 00:40 | 2 |
| **Total** | **24** |

### Key Observation

The highest activity was observed during the 23:25 five-minute interval, with 10 network connection events.

The observed frequency alone does not establish malicious beaconing or suspicious automated communication.

## 6. Investigation Conclusion

The investigation identified DNS resolution activity for `default.exp-tas.com`, followed by corresponding TCP/443 network connection events.

The observed activity was initiated by Microsoft VS Code (`Code.exe`).

The DNS and network events showed a correlation between domain resolution and subsequent network activity.

The activity appears consistent with application-related HTTPS communication. However, its legitimacy was not independently verified.

No confirmed malicious activity was established from the available evidence.

## 7. SOC Analyst Assessment

- **Classification:** Observed application-related network activity
- **Severity:** Informational
- **Investigation Status:** Completed
- **Confirmed Threat:** None identified
- **Evidence Sources:** Sysmon Event IDs 3 and 22
- **Recommended Follow-up:** Validate application ownership, destination reputation, and TLS connection details if further assurance is required.

## 8. Skills Demonstrated

- Sysmon Event Log Analysis
- DNS Query Investigation
- Network Connection Analysis
- Domain-to-IP Correlation
- Time-Based Event Correlation
- Splunk Search Processing Language (SPL)
- Security Event Investigation
- Incident Documentation and Reporting

## 9. Evidence and Screenshots

Recommended screenshots to attach:

1. DNS Query Investigation Results
2. Top DNS Domains Analysis
3. Domain Resolution Results
4. Network Connection Correlation
5. Time-Based Connection Analysis

**Note:** All identifying endpoint and network information should be redacted before publishing this project publicly.