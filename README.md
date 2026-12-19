# Splunk SOC Monitoring & Brute-Force Detection

## Project Overview

This hands-on cybersecurity home lab demonstrates a Security Operations Center (SOC) monitoring and investigation workflow using Splunk Enterprise.

The objective was to analyze Windows authentication logs, identify suspicious login activity, investigate potential brute-force attacks, and develop a centralized security monitoring dashboard.

| Project Details | Description |
|---|---|
| Project Type | Cybersecurity Home Lab |
| Platform | Splunk Enterprise 10.6.1.1 |
| Data Source | CSV-based Windows authentication dataset |
| Security Focus | Security Monitoring, Threat Detection, Incident Triage |
| Investigation Type | Potential Brute-Force Activity |
| Environment | Simulated Lab Environment |
| MITRE ATT&CK | T1110 - Brute Force |

## Tools and Technologies

- Splunk Enterprise
- Search Processing Language (SPL)
- Windows Authentication Logs
- Windows Security Event ID 4625
- CSV Log Analysis
- Security Dashboard Visualization
- MITRE ATT&CK Framework

## Project Objectives

- Import and analyze Windows authentication event data.
- Identify failed authentication attempts.
- Investigate suspicious source IP addresses and user accounts.
- Analyze authentication activity over time.
- Identify potential brute-force patterns using threshold-based detection.
- Investigate successful authentication following repeated failures.
- Develop a centralized SOC monitoring dashboard.
- Document investigation findings and recommended response actions.

## Investigation Workflow

1. Data ingestion and log analysis
2. Failed authentication event identification
3. Source IP analysis
4. Time-based event correlation
5. Threshold-based brute-force detection
6. Authentication activity investigation
7. Dashboard visualization
8. Investigation documentation and response recommendations

## 1. Failed Authentication Event Investigation

Windows Security Event ID 4625 represents a failed account logon.

The following SPL query was used to identify failed authentication events and review relevant investigation fields.

```spl
index=main sourcetype=csv EventCode=4625
| table _time Account_Name Source_Network_Address ComputerName
```

The query returned 31 failed authentication events.

### Investigation Evidence

![Failed Authentication Event Investigation](brute%20force%20investigation.png)

## 2. Failed Login Analysis by Source IP

The following SPL query aggregates failed authentication attempts by source IP address.

```spl
index=main sourcetype=csv EventCode=4625
| stats count as Failed_Attempts by Source_Network_Address
| sort - Failed_Attempts
```

### Investigation Results

| Source IP Address | Failed Attempts |
|---|---:|
| 192.168.1.50 | 12 |
| 192.168.1.77 | 8 |
| 192.168.1.88 | 6 |
| 192.168.1.60 | 5 |
| **Total** | **31** |

The source IP address 192.168.1.50 generated the highest number of failed authentication events and was prioritized for further investigation.

### Query Results

![Failed Login Counts by Source IP](01-Failed-Login-Events.png)

### Failed Login Visualization

![Failed Login Visualization](03-Failed-Login-Bar-Chart.png)

## 3. Failed Authentication Activity Over Time

The following SPL query was used to visualize failed authentication activity in five-minute intervals.

```spl
index=main sourcetype=csv EventCode=4625
| timechart span=5m count as Failed_Logins
```

This visualization helps identify authentication failure spikes and periods of potentially suspicious activity.

## 4. Potential Brute-Force Detection

A threshold-based detection query was used to identify repeated authentication failures associated with the same source IP address and user account.

```spl
index=main sourcetype=csv EventCode=4625
| bin _time span=5m
| stats count as Failed_Attempts by _time Source_Network_Address Account_Name
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

### Detection Logic

- Event type: Failed authentication
- Windows Event ID: 4625
- Threshold: Five or more failed attempts
- Time interval: Fixed five-minute buckets
- Grouping: Source IP address and account name

### Detection Results

| Source IP Address | Account | Matching Groups |
|---|---|---:|
| 192.168.1.50 | admin | 2 |
| 192.168.1.60 | jane | 1 |
| 192.168.1.77 | administrator | 1 |
| 192.168.1.88 | service_account | 1 |
| **Total** | | **5** |

The detection query returned five threshold-matching groups containing a total of 25 failed authentication events.

These results represent potential brute-force activity requiring further investigation rather than confirmed malicious activity.

### Detection Evidence

![Brute-Force Detection Query Results](02-Failed-Logins-By-IP.png)

## 5. Authentication Event Correlation

Further investigation focused on authentication activity associated with the following entities:

| Investigation Field | Observed Value |
|---|---|
| Source IP Address | 192.168.1.50 |
| User Account | admin |
| Destination Host | WIN-SERVER01 |
| Observed Activity | Repeated failures followed by successful authentication |
| Investigation Date | November 15, 2026 |

The authentication event screenshot shows 11 visible consecutive failed login events followed by a successful login involving the same source IP address, account, and destination host.

The aggregate search separately reports 12 failed authentication events associated with this source IP address.

This pattern is consistent with possible password-guessing activity and warrants additional investigation.

However, successful authentication following repeated failures does not independently establish unauthorized access or account compromise.

### Authentication Investigation Evidence

![Failed Logins Followed by Successful Authentication](login%20event%20investigation.png)

## 6. SOC Security Monitoring Dashboard

A centralized Splunk dashboard was developed to visualize authentication activity and support SOC monitoring.

### Dashboard Panels

1. Failed Login Attempts by Source IP
2. Failed Login Attempts Over Time
3. Successful vs Failed Login Attempts
4. Potential Brute-Force Attack Detection

### SOC Monitoring Dashboard

![SOC Monitoring Dashboard](SOC%20Dashboard.png)

### Final Detection Dashboard

![Final Detection Dashboard](07-Final-Detection-Dashboard.png)

## 7. MITRE ATT&CK Mapping

| Category | Mapping |
|---|---|
| Tactic | Credential Access |
| Tactic ID | TA0006 |
| Technique | Brute Force |
| Technique ID | T1110 |
| Potential Sub-technique | Password Guessing |
| Sub-technique ID | T1110.001 |

The observed authentication failure pattern is consistent with potential brute-force or password-guessing behavior.

This mapping represents a possible adversary technique and does not confirm malicious intent.

Reference: [MITRE ATT&CK - Brute Force](https://attack.mitre.org/techniques/T1110/)

## 8. SOC Incident Triage

| Investigation Field | Assessment |
|---|---|
| Alert Name | Potential Brute-Force Activity |
| Alert Category | Suspicious Authentication |
| Suggested Severity | Medium |
| Investigation Priority | High for the admin account |
| Primary Source IP | 192.168.1.50 |
| Affected Account | admin |
| Destination Host | WIN-SERVER01 |
| Classification | Suspicious Activity |
| Account Compromise | Not Confirmed |
| Recommended Action | Further Investigation |

### Severity Justification

Repeated authentication failures followed by a successful login increase the potential security risk.

The account name admin warrants additional attention, although its actual privileges have not been independently verified.

The suggested severity is a lab-based assessment and would depend on organizational policies, account privileges, asset criticality, and supporting evidence in a production environment.

## 9. Recommended SOC Response

If similar activity were detected in a production environment, the following actions would be recommended:

1. Review the affected account's authentication history.
2. Investigate the source IP address and associated endpoint.
3. Correlate successful and failed authentication events.
4. Verify whether the successful login was authorized.
5. Review endpoint telemetry and related security logs.
6. Confirm account privileges and potential business impact.
7. Escalate suspicious findings according to incident response procedures.
8. Document investigation findings and recommended remediation.

These actions are recommendations only. No production containment or remediation was performed as part of this lab.

## 10. Potential False Positives

Repeated authentication failures may also result from legitimate activity, including:

- Incorrect password entry by legitimate users.
- Expired passwords.
- Misconfigured applications or services.
- Outdated stored credentials.
- Automated authentication retries.
- Scheduled administrative activities.

Additional context is required before classifying authentication activity as malicious.

## 11. Detection Limitations

- The investigation uses a CSV-based lab dataset rather than live production telemetry.
- The detection threshold is designed for demonstration purposes.
- Fixed five-minute intervals may miss activity occurring across time-bucket boundaries.
- Low-frequency password-guessing attempts may not meet the detection threshold.
- The query does not automatically correlate failed logins with subsequent successful authentication.
- Endpoint telemetry and additional identity context were not available.
- The exact event timeline and time-bucket counts require reconciliation against the original CSV dataset.
- The available evidence does not confirm unauthorized account access.

## 12. Future Improvements

- Validate event timestamps against the original dataset.
- Implement rolling-window authentication detection.
- Develop automated failed-to-successful login correlation.
- Configure scheduled Splunk alerts.
- Incorporate additional Windows authentication and endpoint telemetry.
- Tune detection thresholds to reduce false positives.
- Develop a structured SOC incident report.

## 13. Skills Demonstrated

- Security Information and Event Management (SIEM)
- Splunk Search Processing Language (SPL)
- Security Event Monitoring
- Windows Authentication Log Analysis
- Threat Detection
- Threshold-Based Detection
- Source IP Investigation
- Authentication Event Correlation
- SOC Alert Triage
- MITRE ATT&CK Mapping
- Security Dashboard Development
- Investigation Documentation

## Project Outcome

This project demonstrates foundational SOC Analyst Level 1 capabilities through hands-on authentication log analysis, SPL queries, suspicious activity investigation, threshold-based detection, and dashboard development.

### Key Results

- Analyzed 31 failed authentication events.
- Identified four source IP addresses associated with failed logins.
- Identified five threshold-matching detection groups.
- Investigated repeated authentication failures followed by a successful login.
- Developed a four-panel SOC security monitoring dashboard.
- Documented potential threats, detection limitations, and recommended response actions.

## Disclaimer

This project was conducted in a controlled cybersecurity learning environment for educational and professional portfolio development purposes.

The findings represent simulated security investigation scenarios and do not indicate an actual organizational security breach.

## Author

**Fhariyazunnisa Abdul**

M.S. in Management Information Systems  
Auburn University at Montgomery

Aspiring SOC Analyst | Cybersecurity | Security Monitoring | Threat Detection

- [Portfolio](https://fhariyaz0802-dev.github.io/portfolio-site/)
- [GitHub](https://github.com/fhariyaz0802-dev)
- [TryHackMe](https://tryhackme.com/p/fhariyazabdul)
- ## SOC Incident Investigation Report

A structured SOC Level 1 investigation report documenting suspicious authentication activity, evidence analysis, incident triage, MITRE ATT&CK mapping, severity assessment, and recommended response actions in a simulated lab environment.

[View Full SOC Incident Investigation Report](./incident-report.md)


