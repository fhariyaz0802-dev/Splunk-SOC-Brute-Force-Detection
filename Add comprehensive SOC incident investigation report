# SOC Incident Investigation Report

## Potential Brute-Force Activity Followed by Successful Authentication

## 1. Incident Information

| Field | Details |
|---|---|
| Incident ID | SOC-LAB-001 |
| Analyst | Fhariyazunnisa Abdul |
| Event Date | November 15, 2026 |
| Detection Platform | Splunk Enterprise 10.6.1.1 |
| Incident Category | Suspicious Authentication |
| Suggested Severity | Medium |
| Investigation Priority | High |
| Environment | Simulated Cybersecurity Home Lab |
| Status | Initial Triage Completed |
| Disposition | Further Investigation Recommended |

## 2. Executive Summary

A simulated security investigation was conducted using Splunk Enterprise to identify suspicious Windows authentication activity and potential brute-force attacks.

Analysis identified 31 failed authentication events associated with four source IP addresses. The source IP address 192.168.1.50 generated the highest number of failed authentication attempts.

Further investigation identified repeated failed login attempts followed by successful authentication involving the admin account on WIN-SERVER01.

The observed behavior is consistent with potential password-guessing activity. However, the available evidence does not confirm unauthorized access or account compromise.

## 3. Investigation Objectives

- Identify failed Windows authentication events.
- Investigate suspicious source IP addresses.
- Identify repeated authentication failures.
- Apply threshold-based brute-force detection.
- Investigate successful authentication following repeated failures.
- Assess potential security risks.
- Document findings and recommended response actions.

## 4. Investigation Environment

| Component | Description |
|---|---|
| SIEM Platform | Splunk Enterprise |
| Query Language | SPL |
| Data Source | CSV-based Windows authentication dataset |
| Failed Authentication Event | Windows Event ID 4625 |
| Investigation Method | Log Analysis and Event Correlation |
| Detection Method | Threshold-Based Detection |

## 5. Detection and Investigation Methodology

### 5.1 Failed Authentication Event Analysis

Windows Security Event ID 4625 represents a failed account logon.

The following SPL query was used to investigate failed authentication events.

```spl
index=main sourcetype=csv EventCode=4625
| table _time Account_Name Source_Network_Address ComputerName
```

Result: 31 failed authentication events.

![Failed Authentication Events](brute%20force%20investigation.png)

### 5.2 Source IP Analysis

```spl
index=main sourcetype=csv EventCode=4625
| stats count as Failed_Attempts by Source_Network_Address
| sort - Failed_Attempts
```

| Source IP Address | Failed Attempts |
|---|---:|
| 192.168.1.50 | 12 |
| 192.168.1.77 | 8 |
| 192.168.1.88 | 6 |
| 192.168.1.60 | 5 |
| Total | 31 |

The source IP address 192.168.1.50 was prioritized because it generated the highest number of failed authentication attempts.

![Failed Login Counts by Source IP](01-Failed-Login-Events.png)

![Failed Login Visualization](03-Failed-Login-Bar-Chart.png)

### 5.3 Time-Based Authentication Analysis

```spl
index=main sourcetype=csv EventCode=4625
| timechart span=5m count as Failed_Logins
```

This query visualizes failed authentication activity in five-minute intervals to identify suspicious spikes.

### 5.4 Brute-Force Detection

```spl
index=main sourcetype=csv EventCode=4625
| bin _time span=5m
| stats count as Failed_Attempts by _time Source_Network_Address Account_Name
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

Detection criteria:

- Five or more failed authentication attempts.
- Fixed five-minute time intervals.
- Events grouped by source IP address and account name.

### Detection Results

| Source IP | Account | Matching Groups |
|---|---|---:|
| 192.168.1.50 | admin | 2 |
| 192.168.1.60 | jane | 1 |
| 192.168.1.77 | administrator | 1 |
| 192.168.1.88 | service_account | 1 |
| Total | | 5 |

The detection query returned five threshold-matching groups containing 25 failed authentication events.

These results identify suspicious patterns requiring further investigation rather than confirmed attacks.

![Brute-Force Detection Results](02-Failed-Logins-By-IP.png)

## 6. Authentication Event Correlation

Further investigation focused on the following entities.

| Field | Observed Value |
|---|---|
| Source IP Address | 192.168.1.50 |
| Account Name | admin |
| Destination Host | WIN-SERVER01 |
| Observed Behavior | Repeated failed logins followed by successful authentication |

The authentication investigation screenshot shows 11 visible consecutive failed login events followed by successful authentication involving the same account, source IP address, and destination host.

The aggregate search separately reports 12 failed authentication attempts associated with this source IP address.

This pattern warrants further investigation because repeated authentication failures followed by successful authentication may indicate password-guessing activity.

![Authentication Event Correlation](login%20event%20investigation.png)

## 7. Observed Incident Timeline

Date: November 15, 2026

| Time | Observed Activity |
|---|---|
| 10:01 AM | First visible failed authentication event |
| 10:02 AM - 10:10 AM | Continued failed authentication attempts |
| 10:11 AM | Last visible failed authentication event before success |
| 10:12 AM | Successful authentication involving the same account, source IP, and host |

The screenshot contains 11 visible failed authentication events before the successful login.

The aggregate search reports 12 failures for the source IP address.

The exact event sequence and fixed five-minute detection counts require reconciliation against the original CSV dataset. The timezone was not independently verified.

## 8. Suspicious Entities and Observables

| Observable Type | Value | Context |
|---|---|---|
| Source IP Address | 192.168.1.50 | Highest failed login count |
| User Account | admin | Account associated with repeated failures and success |
| Destination Host | WIN-SERVER01 | Host associated with authentication activity |
| Event ID | 4625 | Failed Windows authentication |

These are suspicious observables within the simulated dataset, not confirmed malicious indicators of compromise.

## 9. MITRE ATT&CK Mapping

| Category | Mapping |
|---|---|
| Tactic | Credential Access |
| Tactic ID | TA0006 |
| Technique | Brute Force |
| Technique ID | T1110 |
| Potential Sub-technique | Password Guessing |
| Sub-technique ID | T1110.001 |

The observed behavior is consistent with potential password-guessing activity.

This mapping represents a possible adversary technique and does not establish malicious intent.

References:

- https://attack.mitre.org/techniques/T1110/
- https://attack.mitre.org/techniques/T1110/001/

## 10. Severity and Risk Assessment

| Assessment Field | Result |
|---|---|
| Suggested Severity | Medium |
| Investigation Priority | High |
| Suspicious Authentication | Observed |
| Malicious Intent | Not Confirmed |
| Unauthorized Access | Not Confirmed |
| Account Compromise | Not Confirmed |
| Business Impact | Not Established |

### Severity Justification

Repeated failed authentication attempts followed by successful authentication increase the potential security risk.

The admin account warrants prioritized investigation because it may have elevated privileges. However, its actual privileges and the legitimacy of the successful authentication have not been verified.

Severity should be reassessed if additional evidence confirms unauthorized access, privileged account compromise, or other malicious activity.

This severity classification is a proposed lab assessment rather than an organizational incident classification.

## 11. Potential Business Impact

If unauthorized access were confirmed in a production environment, potential consequences could include:

- Unauthorized access to organizational systems.
- Exposure of sensitive information.
- Misuse of account privileges.
- Unauthorized system modifications.
- Lateral movement within the network.
- Disruption of business operations.

No actual business impact was established in this simulated investigation.

## 12. Potential False Positives

Repeated authentication failures may also result from legitimate activity, including:

- Incorrect password entry.
- Expired passwords.
- Outdated stored credentials.
- Misconfigured applications or services.
- Automated authentication retries.
- Legitimate administrative activities.

Additional investigation is required to distinguish legitimate authentication failures from malicious activity.

## 13. SOC Monitoring Dashboard

A centralized Splunk dashboard was developed to support authentication monitoring and investigation.

The dashboard contains four monitoring panels:

1. Failed Login Attempts by Source IP
2. Failed Login Attempts Over Time
3. Successful vs Failed Login Attempts
4. Potential Brute-Force Attack Detection

![SOC Security Monitoring Dashboard](SOC%20Dashboard.png)

![Final Detection Dashboard](07-Final-Detection-Dashboard.png)

## 14. Investigation Actions Performed

- Reviewed Windows authentication events.
- Filtered failed authentication events using Event ID 4625.
- Aggregated failed login attempts by source IP address.
- Analyzed authentication failure trends.
- Applied threshold-based brute-force detection.
- Reviewed repeated failures followed by successful authentication.
- Created dashboard visualizations.
- Documented investigation findings and supporting evidence.

## 15. Recommended Incident Response Actions

### Identification and Validation

- Verify the legitimacy of the successful authentication.
- Review the affected account's authentication history.
- Investigate the source endpoint.
- Confirm the account's privileges.
- Review related endpoint and identity telemetry.

### Escalation

- Escalate suspicious findings to a Tier 2 SOC analyst when justified.
- Provide relevant authentication logs and investigation evidence.
- Communicate the suspected technique and potential security impact.

### Conditional Containment

If unauthorized activity is confirmed and organizational procedures permit:

- Temporarily restrict or disable the affected account.
- Revoke suspicious active sessions.
- Reset compromised credentials.
- Isolate affected endpoints if necessary.
- Apply appropriate network restrictions.

### Recovery and Monitoring

- Verify that the affected account and endpoint are secure.
- Restore authorized access according to organizational procedures.
- Monitor for recurring suspicious authentication activity.
- Review and improve detection logic.

These are recommended response actions only. No production containment, eradication, or recovery activities were performed.

## 16. SOC Escalation Summary

| Field | Details |
|---|---|
| Escalation Recommendation | Tier 2 SOC Investigation |
| Reason | Repeated failed authentication followed by successful login |
| Suggested Severity | Medium |
| Investigation Priority | High |
| Primary Source IP | 192.168.1.50 |
| Account | admin |
| Host | WIN-SERVER01 |
| Supporting Evidence | Splunk query results and authentication screenshots |
| Requested Investigation | Validate successful authentication and review endpoint activity |

Escalation is recommended if similar activity occurs in a production environment and cannot be resolved during initial triage.

No actual escalation was performed in this home lab.

## 17. Detection Limitations

- The investigation uses a simulated CSV-based dataset.
- Live production authentication telemetry was not available.
- Fixed five-minute buckets may miss activity across time boundaries.
- Low-frequency authentication attacks may not meet the configured threshold.
- The detection query does not automatically correlate failures with subsequent successful authentication.
- Additional endpoint and identity telemetry was unavailable.
- Account privileges were not independently verified.
- Exact event timestamps and detection counts require CSV validation.
- The available evidence does not confirm account compromise.

## 18. Lessons Learned

- Authentication failures alone do not establish malicious activity.
- Successful authentication following repeated failures requires additional context.
- Detection thresholds should be tuned to organizational authentication patterns.
- Event correlation is important for effective SOC investigations.
- Accurate evidence documentation supports incident triage and escalation.
- Analysts should distinguish observed evidence from assumptions and conclusions.

## 19. Future Improvements

- Validate the original CSV dataset and event timestamps.
- Implement rolling-window brute-force detection.
- Develop automated failed-to-successful authentication correlation.
- Configure scheduled Splunk alerts.
- Incorporate additional Windows and endpoint telemetry.
- Improve detection accuracy through threshold tuning.
- Document repeatable investigation procedures.

## 20. Final Incident Disposition

| Field | Assessment |
|---|---|
| Detection Threshold | Matched |
| Classification | Suspicious Authentication Activity |
| Suspected Technique | Potential Brute Force |
| Malicious Activity | Not Confirmed |
| Account Compromise | Not Confirmed |
| Initial Lab Triage | Completed |
| Recommended Disposition | Further Investigation |

## 21. Conclusion

This investigation demonstrates a foundational SOC Analyst workflow involving security event monitoring, authentication log analysis, threshold-based detection, suspicious activity investigation, dashboard visualization, and incident documentation.

The investigation identified 31 failed authentication events across four source IP addresses and five threshold-matching detection groups.

Repeated authentication failures followed by successful authentication were observed for the admin account. Additional evidence would be required to determine whether the activity represents unauthorized access.

## 22. Skills Demonstrated

- Security Information and Event Management (SIEM)
- Splunk Enterprise
- Search Processing Language (SPL)
- Windows Authentication Log Analysis
- Security Monitoring
- Threat Detection
- SOC Alert Triage
- Authentication Event Correlation
- Incident Investigation
- Severity Assessment
- MITRE ATT&CK Mapping
- Incident Documentation
- Escalation Procedures
- Security Dashboard Development

## Project Documentation

[Return to Project README](README.md)

## Disclaimer

This incident report documents a simulated cybersecurity home lab investigation conducted for educational and professional portfolio development purposes.

The investigation does not represent an actual organizational security incident. All response, escalation, containment, and recovery actions are recommendations unless explicitly identified as performed.

---

## Prepared By

**Fhariyazunnisa Abdul**

M.S. in Management Information Systems

Auburn University at Montgomery

Aspiring SOC Analyst | Cybersecurity | Threat Detection | Security Monitoring

- [Portfolio](https://fhariyaz0802-dev.github.io/portfolio-site/)
- [GitHub](https://github.com/fhariyaz0802-dev)
- [TryHackMe](https://tryhackme.com/p/fhariyazabdul)

