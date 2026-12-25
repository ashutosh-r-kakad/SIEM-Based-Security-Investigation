# Sysmon Process Creation Investigation

## 1. Objective
To investigate process execution activity using Sysmon Event ID 1 and identify unusual process relationships, command-line activity, and potential security risks.

## 2. Data Source
- SIEM: Splunk Enterprise
- Log Source: Microsoft Sysmon Operational
- Event ID: 1 – Process Creation
- Time Range: Last 24 Hours

## 3. Investigation Activities

The investigation focused on process paths, parent processes, execution commands, and user context.

The following activities were observed:

| Process | Observed Activity | Assessment |
|---|---|---|
| whoami.exe | User identity and SID query | Contextual system information gathering |
| icacls.exe | Permission reset and inheritance configuration | Application directory permission management |
| wsl.exe | WSL distribution listing | WSL environment discovery |
| cmd.exe | Browser native messaging host execution | McAfee browser integration |

## 4. Key Findings

- VS Code initiated multiple child processes.
- The `whoami.exe` utility was used to retrieve user identity information.
- The `icacls.exe` utility performed permission-related operations on VS Code application directories.
- WSL commands were executed to list installed Linux distributions.
- McAfee WebAdvisor browser integration activity was observed.
- Repeated Splunk internal process executions were also observed during the investigation.

## 5. Security Analysis

The observed process execution patterns appear consistent with application and system operations based on the available parent-child relationships and command-line context.

No confirmed malicious process execution was identified from the reviewed events.

However, process creation logs alone cannot establish that every activity was legitimate. Further validation may include executable signatures, file hashes, application integrity, and correlated network activity.

## 6. MITRE ATT&CK Mapping

- T1059 – Command and Scripting Interpreter: Relevant to command interpreter activity.
- T1033 – System Owner/User Discovery: Relevant to the observed `whoami.exe` execution.

These are contextual technique mappings, not confirmation of adversarial activity.

## 7. Conclusion

Sysmon Event ID 1 provided visibility into process execution, parent-child relationships, and command-line activity.

The reviewed events showed application-related activity involving VS Code, WSL, Windows utilities, and McAfee WebAdvisor.

**Incident Classification:** Informational  
**Investigation Result:** No confirmed malicious activity identified in the reviewed sample.

## 8. Evidence

Recommended screenshot:
- Sysmon Event ID 1 process investigation results.
- Filtered process command-line investigation.
- Parent-child process relationship results.

**Privacy Note:** Redact usernames, hostnames, personal directory paths, SIDs, credentials, encrypted values, and other identifying information before sharing this document or its screenshots publicly.