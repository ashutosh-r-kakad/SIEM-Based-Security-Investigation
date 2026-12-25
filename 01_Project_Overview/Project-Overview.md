# SIEM-Based Security Investigation Using Splunk and Sysmon

## 🔍 Project Overview

This project demonstrates practical Security Operations Center (SOC) Analyst L1 workflows using Splunk Enterprise, Windows Security Event Logs, and Microsoft Sysmon.

It focuses on security monitoring, authentication analysis, endpoint telemetry investigation, alert validation, event correlation, and identifying monitoring visibility gaps.

The project was developed in a controlled Windows lab environment to gain hands-on experience with SIEM operations and security investigations.

## 🎯 Project Objectives

- Understand SIEM monitoring and log analysis.
- Collect Windows Security Event Logs.
- Integrate Sysmon endpoint telemetry with Splunk.
- Detect repeated failed login attempts.
- Investigate successful and failed authentication events.
- Analyze process creation and termination.
- Investigate file, registry, network, and DNS events.
- Identify Sysmon operational errors and telemetry loss.
- Develop SPL queries for security investigations.
- Map relevant findings to MITRE ATT&CK.
- Configure security alerts.
- Build a SOC monitoring dashboard.

## 🛠️ Tools and Technologies

| Tool | Purpose |
|---|---|
| Splunk Enterprise 10.9.0.3 | SIEM and log analysis |
| Microsoft Sysmon 15.31 | Endpoint telemetry collection |
| Windows Security Event Logs | Authentication monitoring |
| Windows Event Viewer | Event verification |
| SPL | Search and investigation |
| MITRE ATT&CK | Threat technique mapping |
| Visual Studio Code | Documentation |

## 🖥️ Project Environment

- SIEM Platform: Splunk Enterprise 10.9.0.3
- Operating System: Windows
- Endpoint Monitoring: Microsoft Sysmon 15.31
- Log Sources: Windows Security and Sysmon Operational
- Search Language: Splunk Processing Language (SPL)
- Framework: MITRE ATT&CK
- Environment: Controlled Local Lab

## 🔐 Key Investigations

### Windows Security Events

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4672 | Special Privileges Assigned |
| 4798 | User Group Membership Enumeration |
| 4799 | Security-Enabled Local Group Membership Enumeration |
| 4907 | Auditing Settings Changed |

### Sysmon Events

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

## 🚨 Security Alert

**Alert Name:** SOC - Multiple Failed Login Attempts

- Detection Threshold: 3 or more failed login attempts.
- Time Window: 5 minutes.
- Schedule: Every 5 minutes.
- Validation: Tested using controlled failed login attempts.

## 📊 SOC Monitoring Dashboard

Created a Splunk dashboard with six panels:

1. Total Failed Login Attempts
2. Total Successful Logins
3. Failed vs Successful Login Comparison
4. Top Failed Login Accounts
5. Login Activity Over Time
6. Logon Type Analysis

## ⚠️ Additional Investigation

Investigated Sysmon Event ID 255 and identified driver queue overflow reports.

- Reported DriverQueueSize: 50,001.
- Dropped endpoint telemetry: 4,096 events in the final queue-drop report.
- RegistryEvent was the most affected category.
- Root cause was not conclusively established.

This investigation demonstrated the importance of monitoring endpoint telemetry health and identifying visibility gaps.

## 🧠 Skills Demonstrated

- SIEM Monitoring
- Splunk Enterprise
- SPL Query Development
- Windows Event Log Analysis
- Sysmon Event Investigation
- Authentication Monitoring
- Failed Login Detection
- Alert Configuration and Validation
- Event Correlation
- Process and Registry Analysis
- Network and DNS Investigation
- MITRE ATT&CK Mapping
- Security Documentation

## 📌 Project Outcome

This project demonstrates foundational SOC Analyst L1 capabilities through practical security monitoring and investigation.

It includes Windows authentication analysis, Sysmon endpoint telemetry investigation, security alert validation, queue overflow analysis, and SOC dashboard development.

**Project Status:** Core Investigations and Dashboard Completed; Final Portfolio Preparation Pending.

**Role:** SOC Analyst L1 – Security Monitoring and Investigation

**Environment:** Controlled Windows Lab