# MITRE ATT&CK Mapping – SIEM Investigation

## 1. Objective

The objective of this document is to map authentication-related security activities observed during the SIEM investigation to relevant MITRE ATT&CK techniques.

MITRE ATT&CK provides a knowledge base of adversary tactics and techniques that helps SOC analysts understand and classify potentially suspicious activities.

## 2. MITRE ATT&CK Mapping

| Observed Activity | MITRE Technique | Technique ID | Assessment |
|---|---|---|---|
| Repeated Failed Logins | Brute Force | T1110 | Relevant detection reference |
| Password Guessing Pattern | Password Guessing | T1110.001 | Relevant detection reference |
| Successful Authentication | Valid Accounts | T1078 | Contextual reference only; not confirmed |

### Technique Details

**T1110 – Brute Force**

Brute Force involves attempting to gain access to accounts by repeatedly guessing credentials.

In this project, repeated Windows Event ID 4625 records were investigated to identify possible password-guessing activity.

**T1110.001 – Password Guessing**

Password Guessing is a sub-technique of Brute Force. It involves attempting to authenticate using guessed passwords.

The controlled lab test involving repeated incorrect password attempts provided practical experience in detecting this pattern.

**T1078 – Valid Accounts**

Valid Accounts involves adversaries using legitimate credentials to access systems.

Windows Event ID 4624 records successful logons. However, a successful logon alone does not establish malicious use of valid accounts.

Therefore, T1078 is included as a contextual investigation reference, not as a confirmed technique observed in this lab.

## 3. Investigation Evidence

The following evidence sources were used during the investigation:

- Windows Event ID 4625 – Failed Logon.
- Windows Event ID 4624 – Successful Logon.
- Splunk SPL query for repeated failed login detection.
- Controlled testing involving three incorrect password attempts within a five-minute window.
- Time-based correlation between failed and successful authentication events.

## 4. Splunk Detection Logic

The following SPL query was used to identify repeated failed login attempts.

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-5m latest=now
| rex field=_raw "Account For Which Logon Failed:\s+Security ID:[^\r\n]*\r?\n\s*Account Name:\s+(?P<Failed_Account>[^\r\n]+)"
| where isnotnull(Failed_Account)
| stats count as Failed_Attempts by Failed_Account host
| where Failed_Attempts >= 3
| table Failed_Account host Failed_Attempts
```

### Detection Logic Explanation

1. Searches Windows Security Event ID 4625.
2. Restricts the search to the previous five minutes.
3. Extracts the failed account name.
4. Groups events by account and host.
5. Identifies accounts with three or more failed attempts.

**Detection Objective:** Identify repeated authentication failures that may indicate password guessing or brute-force activity.

## 5. Investigation Analysis

The investigation demonstrated how repeated authentication failures can be monitored using Windows Security logs and Splunk SPL queries.

During controlled lab testing:

- Multiple incorrect password attempts were generated.
- Windows recorded the failed authentication attempts.
- Splunk collected and indexed the events.
- A detection query identified three failed attempts within five minutes.
- Successful authentication events were also investigated.
- Time-based correlation was performed to examine authentication sequences.

The correlation between failed and successful logons does not independently establish that the successful login resulted from the preceding failed attempts.

## 6. MITRE ATT&CK Assessment

| Technique ID | Technique | Project Assessment |
|---|---|---|
| T1110 | Brute Force | Relevant to repeated failed-login detection |
| T1110.001 | Password Guessing | Relevant to controlled incorrect-password testing |
| T1078 | Valid Accounts | Contextual reference; malicious use not established |

**Important Assessment Note:**

All authentication activities described in this project were generated during controlled local lab testing.

The observed events demonstrate detection and investigation capabilities. They do not establish that an actual adversary performed these techniques or that the endpoint was compromised.

## 7. SOC Analyst Relevance

MITRE ATT&CK mapping helps SOC analysts:

- Classify suspicious authentication patterns.
- Understand possible attacker techniques.
- Connect SIEM alerts with known attack behaviors.
- Improve incident investigation documentation.
- Communicate technical findings using a standardized framework.

## 8. Conclusion

MITRE ATT&CK mapping was performed to understand the relationship between Windows authentication events and credential-related attack techniques.

The project demonstrated practical detection of repeated failed logins using Splunk, investigation of successful authentication events, and mapping of relevant activities to MITRE ATT&CK.

The assessment distinguishes between observed authentication events, relevant detection references, and confirmed adversarial activity.

## 9. Project Status

**Documentation Status:** Completed

**Investigation Classification:** Controlled Lab Testing

**Confirmed Adversary Activity:** Not Established