# Suspicious Login Analysis

## 1. Objective

To investigate Windows successful logon events (Event ID 4624) and identify potentially suspicious logon types and remote login activity using Splunk.

## 2. Environment

- SIEM: Splunk Enterprise 10.9.0.3
- Endpoint: `HOSTNAME`
- Event ID: 4624 – Successful Logon
- Account: `USERNAME`

## 3. Findings

| Field | Result |
|---|---|
| Event ID | 4624 |
| Logon Type | 2 – Interactive |
| Source Address | LOOPBACK |
| Successful Logon Events | 22 |
| Endpoint | HOSTNAME |

## 4. Analysis

The investigation identified 22 successful logon events matching the selected search criteria.

All matching events were associated with Logon Type 2 (Interactive), indicating local interactive logon activity.

The recorded source address was identified as loopback. No remote interactive logon activity was identified in the investigated results.

These findings are consistent with local endpoint activity during lab testing. However, the results represent only the selected events and investigation time range.

## 5. Conclusion

No suspicious remote interactive login activity was identified in the investigated results.

The observed successful logon events are consistent with local lab activity. No evidence of unauthorized remote access was established from these events.

## 6. Investigation Status

**Status:** Completed

**Assessment:** Informational – No suspicious remote interactive login identified in the investigated data.

**Limitation:** This conclusion applies only to the events and time range examined. It does not establish that all login activity on the endpoint was benign.