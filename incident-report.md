# SOC Incident Investigation Report

## Potential Brute-Force Authentication Activity

## 1. Incident Information

| Incident Field | Details |
|---|---|
| Incident ID | SOC-LAB-001 |
| Incident Name | Potential Brute-Force Authentication Activity |
| Investigation Date | November 15, 2026 |
| Analyst | Fhariyazunnisa Abdul |
| Analyst Role | SOC Analyst Level 1 - Simulated Lab |
| Detection Platform | Splunk Enterprise |
| Data Source | Windows Authentication Logs - CSV Dataset |
| Incident Category | Suspicious Authentication Activity |
| Suggested Severity | Medium |
| Investigation Priority | High for the admin account |
| Investigation Status | Initial Triage Completed |
| Classification | Suspicious Activity |
| Account Compromise | Not Confirmed |
| Environment | Simulated Cybersecurity Home Lab |

## 2. Executive Summary

During a simulated SOC monitoring investigation using Splunk Enterprise, repeated Windows authentication failures were identified across multiple source IP addresses and user accounts.

A total of 31 failed authentication events were identified across four source IP addresses.

The source IP address 192.168.1.50 generated the highest number of failed authentication events and was prioritized for further investigation.

Threshold-based detection identified five groups of repeated authentication failures within fixed five-minute intervals.

Further investigation identified repeated failed authentication attempts followed by successful authentication involving the admin account on WIN-SERVER01.

The observed activity is consistent with potential brute-force or password-guessing behavior.

However, the available evidence does not independently confirm unauthorized access or account compromise.

## 3. Investigation Objectives

- Identify suspicious authentication activity.
- Analyze Windows failed authentication events.
- Identify source IP addresses associated with repeated failures.
- Investigate affected user accounts.
- Detect potential brute-force authentication patterns.
- Correlate failed and successful authentication activity.
- Assess potential security risks.
- Map observed activity to MITRE ATT&CK.
- Document findings and recommended response actions.

## 4. Tools and Technologies

- Splunk Enterprise
- Search Processing Language (SPL)
- Windows Authentication Logs
- Windows Security Event ID 4625
- CSV Log Analysis
- Security Dashboard Visualization
- MITRE ATT&CK Framework

## 5. Initial Alert Detection

Windows Security Event ID 4625 represents a failed account logon.

The following SPL query was used to identify failed authentication events.

```spl
index=main sourcetype=csv EventCode=4625
| table _time Account_Name Source_Network_Address ComputerName
```

### Investigation Findings

- Total failed authentication events: 31
- Multiple source IP addresses were identified.
- Multiple user accounts experienced authentication failures.
- Repeated authentication failures required further investigation.

### Evidence 01 - Failed Authentication Events

![Failed Authentication Events](screenshots/brute%20force%20investigation.png)

## 6. Source IP Investigation

The following SPL query was used to identify source IP addresses generating repeated authentication failures.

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

The source IP address 192.168.1.50 generated the highest number of failed authentication events.

This source was prioritized for additional investigation.

### Evidence 02 - Failed Login Counts by Source IP

![Failed Login Counts by Source IP](screenshots/01-Failed-Login-Events.png)

### Evidence 03 - Failed Login Visualization

![Failed Login Visualization](screenshots/03-Failed-Login-Bar-Chart.png)

## 7. Time-Based Authentication Analysis

The following SPL query was used to analyze authentication failures over time.

```spl
index=main sourcetype=csv EventCode=4625
| timechart span=5m count as Failed_Logins
```

Time-based analysis supports the identification of authentication failure spikes and periods of potentially suspicious activity.

The resulting visualization is included in the SOC monitoring dashboard.

## 8. Potential Brute-Force Detection

A threshold-based detection query was used to identify repeated authentication failures associated with the same source IP address and user account.

### Detection Query

```spl
index=main sourcetype=csv EventCode=4625
| bin _time span=5m
| stats count as Failed_Attempts by _time Source_Network_Address Account_Name
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

### Detection Criteria

| Detection Field | Configuration |
|---|---|
| Event ID | 4625 |
| Event Type | Failed Authentication |
| Threshold | Five or more failed attempts |
| Time Interval | Fixed five-minute buckets |
| Grouping | Source IP address and account name |
| Detection Category | Potential Brute-Force Activity |

### Detection Results

| Source IP Address | User Account | Matching Groups |
|---|---|---:|
| 192.168.1.50 | admin | 2 |
| 192.168.1.60 | jane | 1 |
| 192.168.1.77 | administrator | 1 |
| 192.168.1.88 | service_account | 1 |
| **Total** | | **5** |

The detection query identified five threshold-matching groups requiring further investigation.

These groups represent potentially suspicious authentication patterns rather than confirmed attacks.

### Evidence 04 - Brute-Force Detection Results

![Brute-Force Detection Results](screenshots/02-Failed-Logins-By-IP.png)

## 9. Authentication Event Correlation

Further investigation focused on the source IP address with the highest number of failed authentication attempts.

### Investigated Entities

| Investigation Field | Observed Value |
|---|---|
| Source IP Address | 192.168.1.50 |
| User Account | admin |
| Destination Host | WIN-SERVER01 |
| Investigation Date | November 15, 2026 |
| Observed Activity | Repeated authentication failures followed by successful authentication |
| Account Compromise | Not Confirmed |

### Investigation Timeline

| Observed Time | Event |
|---|---|
| 10:01 AM - 10:11 AM | 11 visible failed authentication events |
| 10:12 AM | Successful authentication |

The authentication event screenshot shows 11 visible consecutive failed login events followed by successful authentication involving the same source IP address, user account, and destination host.

The aggregate search separately reports 12 failed authentication events associated with this source IP address.

The difference between the aggregate count and the visible timeline requires reconciliation against the original CSV dataset.

### Analyst Assessment

Repeated authentication failures followed by successful authentication may indicate potential password-guessing activity.

However, legitimate user activity, incorrect passwords, or other authentication-related issues may produce similar patterns.

Additional evidence is required to determine whether the successful authentication was authorized.

### Evidence 05 - Authentication Event Correlation

![Authentication Event Correlation](screenshots/login%20event%20investigation.png)

## 10. SOC Security Monitoring Dashboard

A centralized Splunk dashboard was developed to support authentication monitoring, security event visualization, and initial SOC investigation.

### Dashboard Components

| Dashboard Panel | Purpose |
|---|---|
| Failed Login Attempts by Source IP | Identify sources generating repeated failures |
| Failed Login Attempts Over Time | Identify authentication failure spikes |
| Successful vs Failed Login Attempts | Compare authentication outcomes |
| Potential Brute-Force Attack Detection | Identify threshold-matching authentication patterns |

### Evidence 06 - SOC Monitoring Dashboard

![SOC Security Monitoring Dashboard](screenshots/SOC%20Dashboard.png)

### Evidence 07 - Final Detection Dashboard

![Final Detection Dashboard](screenshots/07-Final-Detection-Dashboard.png)

The dashboard provides a centralized view of authentication activity and supports initial security monitoring and investigation workflows.

## 11. Indicators and Investigated Entities

| Indicator Type | Observed Value | Assessment |
|---|---|---|
| Source IP | 192.168.1.50 | Highest failed login count |
| Source IP | 192.168.1.77 | Repeated authentication failures |
| Source IP | 192.168.1.88 | Repeated authentication failures |
| Source IP | 192.168.1.60 | Repeated authentication failures |
| User Account | admin | Prioritized for investigation |
| User Account | administrator | Repeated authentication failures |
| User Account | service_account | Repeated authentication failures |
| User Account | jane | Repeated authentication failures |
| Destination Host | WIN-SERVER01 | Host associated with investigated authentication activity |

These values represent investigated entities within a simulated environment.

They should not be treated as confirmed malicious indicators of compromise.

## 12. MITRE ATT&CK Mapping

| Category | Mapping |
|---|---|
| Tactic | Credential Access |
| Tactic ID | TA0006 |
| Technique | Brute Force |
| Technique ID | T1110 |
| Potential Sub-technique | Password Guessing |
| Sub-technique ID | T1110.001 |

The observed authentication pattern is consistent with potential password-guessing behavior.

This mapping represents a possible adversary technique and does not confirm malicious intent.

### MITRE ATT&CK References

- [Credential Access - TA0006](https://attack.mitre.org/tactics/TA0006/)
- [Brute Force - T1110](https://attack.mitre.org/techniques/T1110/)
- [Password Guessing - T1110.001](https://attack.mitre.org/techniques/T1110/001/)

## 13. Incident Severity Assessment

| Assessment Field | Classification |
|---|---|
| Suggested Severity | Medium |
| Investigation Priority | High for the admin account |
| Potential Impact | Unauthorized account access |
| Confirmed Impact | Not Established |
| Account Compromise | Not Confirmed |
| Recommended Action | Further Investigation |

### Severity Justification

Repeated authentication failures followed by successful authentication increase the potential security risk.

The account name admin warrants additional investigation because it may be associated with administrative access.

However, the actual privileges of the account have not been independently verified.

The suggested severity is based on the simulated investigation and would depend on organizational policies, account privileges, asset criticality, and supporting evidence in a production environment.

## 14. Potential False Positives

Repeated authentication failures may result from legitimate activities, including:

- Incorrect passwords entered by legitimate users.
- Expired passwords.
- Misconfigured applications or services.
- Outdated stored credentials.
- Automated authentication retries.
- Scheduled administrative activities.
- Legitimate users experiencing authentication difficulties.

Additional investigation is required before classifying the observed activity as malicious.

## 15. Recommended SOC Response

### Initial Investigation

1. Review the affected account's authentication history.
2. Investigate the source IP address and associated endpoint.
3. Correlate failed and successful authentication events.
4. Verify whether the successful authentication was authorized.
5. Review endpoint telemetry and related security logs.
6. Confirm the privileges associated with the affected account.

### Conditional Containment Recommendations

If additional evidence confirms unauthorized activity:

1. Escalate the incident to the appropriate SOC or incident response team.
2. Consider temporarily restricting the affected account according to organizational policy.
3. Investigate active sessions and revoke unauthorized sessions when appropriate.
4. Evaluate whether a password reset is required.
5. Consider endpoint isolation if supporting evidence indicates compromise.
6. Preserve relevant investigation evidence.

### Recovery and Prevention Recommendations

- Enforce multi-factor authentication where appropriate.
- Review account lockout policies.
- Review privileged account access.
- Monitor repeated authentication failures.
- Configure scheduled security alerts.
- Improve authentication detection and correlation rules.
- Review password and access management policies.

These actions are recommendations only.

No production containment, remediation, account restrictions, or endpoint isolation were performed during this simulated investigation.

## 16. Escalation Criteria

Escalation to a higher-level SOC analyst or incident response team would be appropriate if additional investigation identifies:

- Confirmed unauthorized authentication.
- Confirmed privileged account compromise.
- Suspicious activity following successful authentication.
- Evidence of lateral movement.
- Multiple affected systems or accounts.
- Suspicious endpoint activity.
- Evidence of unauthorized access to sensitive information.

## 17. Detection Limitations

- The investigation uses a simulated CSV-based dataset.
- Live production security telemetry was not available.
- Endpoint detection and response telemetry was not available.
- Account privileges were not independently verified.
- The detection threshold was designed for educational purposes.
- Fixed five-minute buckets may miss activity across time-bucket boundaries.
- Low-frequency password-guessing attempts may not meet the detection threshold.
- The detection query does not automatically correlate failed authentication with subsequent successful authentication.
- Exact event timestamps and time-bucket counts require reconciliation against the original dataset.
- The available evidence does not establish unauthorized access or account compromise.

## 18. Investigation Conclusion

The simulated investigation identified repeated authentication failures across four source IP addresses.

The source IP address 192.168.1.50 generated the highest number of failed authentication events.

Threshold-based detection identified five matching authentication failure groups.

Further investigation identified repeated authentication failures followed by successful authentication involving the admin account on WIN-SERVER01.

The observed activity is consistent with potential brute-force or password-guessing behavior.

However, additional evidence is required to confirm malicious intent or unauthorized access.

### Final Investigation Disposition

| Field | Final Assessment |
|---|---|
| Detection Outcome | Potential Brute-Force Activity Identified |
| Classification | Suspicious Activity |
| Suggested Severity | Medium |
| Account Compromise | Not Confirmed |
| Initial Triage | Completed |
| Recommended Next Step | Further Investigation |
| Production Remediation | Not Performed |

## 19. Lessons Learned

This investigation demonstrates the importance of:

- Monitoring Windows authentication events.
- Identifying repeated authentication failures.
- Investigating source IP addresses and user accounts.
- Applying threshold-based detection logic.
- Correlating failed and successful authentication activity.
- Distinguishing suspicious activity from confirmed security incidents.
- Documenting investigation evidence.
- Understanding detection limitations.
- Applying MITRE ATT&CK mapping.
- Following structured SOC investigation workflows.

## 20. Skills Demonstrated

- Security Information and Event Management (SIEM)
- Splunk Enterprise
- Search Processing Language (SPL)
- Windows Authentication Log Analysis
- Security Event Monitoring
- Threat Detection
- Authentication Event Correlation
- Threshold-Based Detection
- SOC Alert Triage
- Incident Investigation
- Incident Severity Assessment
- MITRE ATT&CK Mapping
- Security Dashboard Development
- Incident Response Recommendations
- Security Investigation Documentation

## 21. Evidence Inventory

| Evidence ID | Evidence Description | File |
|---|---|---|
| E01 | Failed Authentication Events | [View Evidence](screenshots/brute%20force%20investigation.png) |
| E02 | Failed Login Counts by Source IP | [View Evidence](screenshots/01-Failed-Login-Events.png) |
| E03 | Failed Login Bar Chart | [View Evidence](screenshots/03-Failed-Login-Bar-Chart.png) |
| E04 | Brute-Force Detection Results | [View Evidence](screenshots/02-Failed-Logins-By-IP.png) |
| E05 | Authentication Event Correlation | [View Evidence](screenshots/login%20event%20investigation.png) |
| E06 | SOC Monitoring Dashboard | [View Evidence](screenshots/SOC%20Dashboard.png) |
| E07 | Final Detection Dashboard | [View Evidence](screenshots/07-Final-Detection-Dashboard.png) |

## Disclaimer

This investigation was conducted in a controlled cybersecurity home lab for educational and professional portfolio development purposes.

All findings represent simulated security investigation scenarios.

This report does not document an actual organizational security breach or production incident response activity.

## Analyst Information

**Fhariyazunnisa Abdul**

M.S. in Management Information Systems  
Auburn University at Montgomery

Aspiring SOC Analyst | Cybersecurity | Security Monitoring | Threat Detection

### Professional Links

- [Portfolio](https://fhariyaz0802-dev.github.io/portfolio-site/)
- [LinkedIn](https://www.linkedin.com/in/fhariyazunnisa/)
- [GitHub](https://github.com/fhariyaz0802-dev)
- [TryHackMe](https://tryhackme.com/p/fhariyazabdul)

---

[Return to Project Overview](./README.md)


