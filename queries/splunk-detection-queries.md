# Splunk SOC Detection Queries

## Overview

This document contains reusable SPL queries for Windows authentication monitoring, suspicious login investigation, and potential brute-force detection.

## 1. Failed Authentication Events

Purpose: Identify failed Windows authentication events.

```spl
index=main sourcetype=csv EventCode=4625
| table _time Account_Name Source_Network_Address ComputerName
```

## 2. Failed Login Attempts by Source IP

Purpose: Identify source IP addresses generating repeated authentication failures.

```spl
index=main sourcetype=csv EventCode=4625
| stats count as Failed_Attempts by Source_Network_Address
| sort - Failed_Attempts
```

## 3. Failed Login Activity Over Time

Purpose: Identify authentication failure spikes in five-minute intervals.

```spl
index=main sourcetype=csv EventCode=4625
| timechart span=5m count as Failed_Logins
```

## 4. Potential Brute-Force Detection

Purpose: Identify five or more failed authentication attempts associated with the same source IP address and account within a fixed five-minute interval.

```spl
index=main sourcetype=csv EventCode=4625
| bin _time span=5m
| stats count as Failed_Attempts by _time Source_Network_Address Account_Name
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

## 5. Successful vs Failed Authentication

Purpose: Compare successful and failed Windows authentication events.

```spl
index=main sourcetype=csv (EventCode=4624 OR EventCode=4625)
| eval Login_Status=if(EventCode=4624,"Successful","Failed")
| stats count by Login_Status
```

## 6. Suspicious Source IP Investigation

Purpose: Investigate authentication activity associated with the prioritized source IP address.

```spl
index=main sourcetype=csv Source_Network_Address="192.168.1.50" (EventCode=4624 OR EventCode=4625)
| table _time EventCode Account_Name Source_Network_Address ComputerName
| sort 0 _time
```

## 7. Targeted Account Investigation

Purpose: Review successful and failed authentication events associated with the admin account.

```spl
index=main sourcetype=csv Account_Name="admin" (EventCode=4624 OR EventCode=4625)
| table _time EventCode Account_Name Source_Network_Address ComputerName
| sort 0 _time
```

## MITRE ATT&CK Mapping

- Tactic: Credential Access (TA0006)
- Technique: Brute Force (T1110)
- Potential Sub-technique: Password Guessing (T1110.001)

## Detection Limitations

- Fixed time buckets may miss activity across interval boundaries.
- Detection thresholds require tuning for production environments.
- Repeated authentication failures do not confirm malicious activity.
- Index names, source types, and field names may differ across environments.
- Additional telemetry is required to confirm account compromise.

## Query Validation

Queries 1-4 are documented in the project investigation.

Queries 5-7 are supplementary investigation queries and should be validated against the original dataset before operational use.

## Related Documentation

- [Project Overview](../README.md)
- [SOC Incident Investigation Report](../incident-report.md)

## Author

Fhariyazunnisa Abdul

M.S. in Management Information Systems

Auburn University at Montgomery
