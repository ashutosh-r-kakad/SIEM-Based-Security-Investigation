# SIEM-Based Security Investigation Using Splunk and Sysmon

## Project Overview

This project demonstrates a hands-on Security Information and Event Management (SIEM) investigation using **Splunk Enterprise, Windows Security Event Logs, and Sysmon**.

The objective was to collect and analyze Windows security telemetry, investigate authentication activities, detect repeated failed login attempts, examine process and system activity, configure security alerts, and visualize security events through a SOC monitoring dashboard.

The project simulates fundamental SOC Analyst L1 activities, including event monitoring, alert investigation, evidence analysis, and incident documentation.

## Objectives

- Collect Windows Security Event Logs and Sysmon telemetry.
- Integrate Windows event sources with Splunk.
- Analyze successful and failed authentication events.
- Detect repeated failed login attempts.
- Investigate suspicious login patterns.
- Analyze process creation, network connections, file activity, and registry modifications.
- Investigate Sysmon operational errors and telemetry gaps.
- Map relevant findings to the MITRE ATT&CK framework.
- Configure scheduled Splunk alerts.
- Build a SOC security monitoring dashboard.

## Tools & Technologies

| Tool / Technology | Purpose |
|---|---|
| Splunk Enterprise 10.9.0.3 | SIEM monitoring and log analysis |
| Windows Event Viewer | Windows event inspection |
| Windows Security Event Logs | Authentication and security monitoring |
| Sysmon 15.31 | Endpoint activity monitoring |
| Splunk Processing Language (SPL) | Searching and analyzing events |
| MITRE ATT&CK | Security technique mapping |
| Windows | Lab environment |

## Project Architecture

```text
Windows Endpoint
      |
      |-- Windows Security Event Logs
      |
      |-- Sysmon Operational Logs
      |
      v
Splunk Universal / Windows Event Log Inputs
      |
      v
Splunk Enterprise
      |
      |-- SPL Searches
      |-- Event Investigation
      |-- Alert Configuration
      |-- Dashboard Visualization
      |
      v
SOC Investigation & Documentation
```

## Windows Security Event Investigation

Important Windows Security Event IDs investigated:

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4672 | Special Privileges Assigned |
| 4798 | User's Local Group Membership Enumerated |
| 4799 | Security-Enabled Local Group Membership Enumerated |
| 4907 | Auditing Settings Changed |

### Authentication Investigation Highlights

- Identified 31 failed login events in the investigated dataset.
- Identified 22 successful interactive login events for the investigated account.
- Correlated 10 successful login events with an immediately preceding failed event in the analyzed timeline.
- Observed local loopback context in the investigated interactive logon events.
- No remote interactive logon activity was identified in the specific results reviewed.
- Tested detection of three failed login attempts within a five-minute window.

**Important:** The 22 successful events represent a specific filtered investigation. The dashboard's 195 successful login events represent a broader result set. These figures have different scopes and should not be treated as contradictory.

The authentication events were generated during controlled lab testing. The findings do not establish a real-world brute-force attack or system compromise.

## Sysmon Investigation

Sysmon telemetry was analyzed in Splunk to investigate endpoint activity.

The following 12 observed Sysmon Event IDs were investigated:

| Event ID | Description |
|---|---|
| 1 | Process Creation |
| 2 | File Creation Time Changed |
| 3 | Network Connection |
| 4 | Sysmon Service State Changed |
| 5 | Process Terminated |
| 6 | Driver Loaded |
| 8 | CreateRemoteThread |
| 11 | File Create |
| 12 | Registry Object Create/Delete |
| 13 | Registry Value Set |
| 22 | DNS Query |
| 255 | Sysmon Error |

### Sysmon Investigation Highlights

- Investigated process creation and termination activity.
- Examined network connection and DNS query events.
- Reviewed file creation and file timestamp changes.
- Investigated registry object and registry value modifications.
- Examined driver loading and service state changes.
- Reviewed CreateRemoteThread activity.
- Investigated Sysmon operational errors and driver queue overflow.

### Sysmon Event ID 255 – Queue Overflow

Sysmon Event ID 255 investigation identified driver queue overflow messages and dropped telemetry events.

The findings indicate a visibility gap caused by event queue pressure. A burst of registry activity overlapped with the observed queue errors, but the available evidence did not establish a definitive root cause.

Queue overflow is an endpoint monitoring limitation and is not, by itself, evidence of malware or compromise.

## Splunk Alert Configuration

Configured a scheduled Splunk alert:

**Alert Name:** SOC - Multiple Failed Login Attempts

| Setting | Configuration |
|---|---|
| Detection Event | Windows Event ID 4625 |
| Threshold | 3 or more failed attempts |
| Time Window | 5 minutes |
| Schedule | Every 5 minutes |
| Trigger Condition | Number of Results greater than 0 |
| Trigger Action | Add to Triggered Alerts |

The alert was tested using controlled failed login attempts and successfully triggered during validation.

Email notification delivery remains pending SMTP configuration.

## Splunk Security Monitoring Dashboard

Created a dashboard named **SOC Security Monitoring Dashboard**.

The dashboard contains six monitoring panels:

1. Total Failed Login Attempts (4625)
2. Total Successful Logins (4624)
3. Failed vs Successful Login Comparison
4. Top Failed Login Accounts
5. Login Activity Over Time
6. Logon Type Analysis

### Dashboard Screenshots

**Dashboard – Top Section**

![Dashboard Top](07_Screenshots/07-Dashboard-Top.png)

**Dashboard – Middle Section**

![Dashboard Middle](07_Screenshots/08-Dashboard-Middle.png)

**Dashboard – Bottom Section**

![Dashboard Bottom](07_Screenshots/09-Dashboard-Bottom.png)

## MITRE ATT&CK Mapping

The following techniques were used as investigation references:

| Technique ID | Technique | Investigation Context |
|---|---|---|
| T1110 | Brute Force | Repeated failed authentication attempts |
| T1110.001 | Password Guessing | Controlled password-failure testing |
| T1078 | Valid Accounts | Contextual reference when reviewing successful logons |

These mappings are investigative references, not confirmation of adversary activity.

## Skills Demonstrated

- SIEM monitoring and log analysis
- Splunk Enterprise administration fundamentals
- SPL search and data extraction
- Windows Security Event Log investigation
- Sysmon telemetry analysis
- Authentication monitoring
- Failed login detection
- Scheduled alert configuration
- Dashboard creation and visualization
- Process and network event investigation
- Registry and file activity analysis
- Basic incident investigation and reporting
- MITRE ATT&CK mapping
- Security monitoring and documentation

## Project Structure

```text
SIEM-Based-Security-Investigation/
|
|-- 01_Project_Overview/
|-- 02_Environment_Setup/
|-- 03_Windows_Event_Logs/
|-- 04_Splunk_Configuration/
|-- 05_SPL_Queries/
|-- 06_Alert_Investigation/
|-- 07_Screenshots/
|-- 08_Final_Incident_Report/
|
|-- README.md
```

## Project Status

**Completed – Hands-on SIEM Lab Project**

The project demonstrates Windows event collection, Splunk-based security monitoring, authentication detection, Sysmon investigation, alert validation, dashboard development, and incident documentation.

Email notification delivery is pending further SMTP configuration.

## Author

**Ashutosh Kakad**

Cybersecurity | SOC Analyst L1 Aspirant