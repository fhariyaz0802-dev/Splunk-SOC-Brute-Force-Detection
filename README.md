# Splunk SOC Monitoring & Brute-Force Detection

## Project Overview

This project demonstrates a hands-on Security Operations Center (SOC) monitoring and investigation workflow using Splunk Enterprise.

The objective was to analyze Windows authentication logs, identify suspicious failed login activity, investigate potential brute-force attacks, and develop a centralized security monitoring dashboard.

| Project Information | Details |
|---|---|
| Project Type | Cybersecurity Home Lab |
| Platform | Splunk Enterprise 10.6.1 |
| Log Source | CSV-based Windows authentication dataset |
| Investigation Type | Suspicious Authentication Activity |
| Focus | SIEM Monitoring, Threat Detection, Alert Triage, Incident Investigation |

## Tools and Technologies

- Splunk Enterprise
- Search Processing Language (SPL)
- Windows Security Event Logs
- CSV Log Analysis
- Security Dashboard Visualization
- MITRE ATT&CK Framework

## Project Objectives

- Import and analyze Windows authentication logs.
- Identify failed login attempts using Windows Event ID 4625.
- Investigate suspicious source IP addresses.
- Analyze authentication activity over time.
- Compare successful and failed login events.
- Detect potential brute-force authentication patterns.
- Develop a centralized SOC monitoring dashboard.
- Document investigation findings and response recommendations.

## SOC Investigation Workflow

1. Log Collection and Ingestion
2. Authentication Event Analysis
3. Suspicious Activity Detection
4. Initial Alert Triage
5. Evidence Collection and Investigation
6. Incident Classification
7. Documentation and Escalation Recommendations

## SPL Queries and Detection Methodology

### 1. Investigate Failed Login Events

```spl
index=main sourcetype=csv EventCode=4625
| table _time Account_Name Source_Network_Address Login_Status ComputerName
```

**Purpose:**

Identify failed authentication events and review timestamps, usernames, source IP addresses, login status, and affected computers.

**Investigation Evidence:**

![Failed Login Events](01-Failed-Login-Events.png)

### 2. Identify Source IPs with Failed Login Attempts

```spl
index=main sourcetype=csv EventCode=4625
| stats count as Failed_Attempts by Source_Network_Address
| sort - Failed_Attempts
```

**Purpose:**

Identify source IP addresses generating repeated failed authentication attempts.

**Detection Results:**

| Source IP Address | Failed Attempts |
|---|---:|
| 192.168.1.50 | 12 |
| 192.168.1.77 | 8 |
| 192.168.1.88 | 6 |
| 192.168.1.60 | 5 |
| **Total** | **31** |

The source IP address `192.168.1.50` generated the highest number of failed authentication attempts.

**Investigation Evidence:**

![Failed Logins by IP](02-Failed-Logins-By-IP.png)

![Failed Login Visualization](03-Failed-Login-Bar-Chart.png)

### 3. Analyze Failed Login Attempts Over Time

```spl
index=main sourcetype=csv EventCode=4625
| timechart span=5m count as Failed_Logins
```

**Purpose:**

Visualize failed authentication events in five-minute intervals to identify unusual spikes and suspicious login patterns.

### 4. Detect Potential Brute-Force Activity

```spl
index=main sourcetype=csv EventCode=4625
| bin _time span=5m
| stats count as Failed_Attempts by _time Source_Network_Address Account_Name
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

**Detection Logic:**

The query identifies source IP and account combinations generating five or more failed authentication attempts within a fixed five-minute interval.

This threshold is intended for demonstration purposes and requires tuning based on normal authentication behavior in production environments.

**Investigation Evidence:**

![Brute-Force Investigation](brute%20force%20investigation.png)

### 5. Authentication Event Investigation

Successful and failed authentication events were reviewed to identify suspicious login patterns and determine whether successful authentication followed repeated failures.

![Login Event Investigation](login%20event%20investigation.png)

## SOC Security Monitoring Dashboard

A centralized Splunk dashboard was developed to visualize authentication activity and support security monitoring.

### Dashboard Components

| Monitoring Panel | Purpose |
|---|---|
| Failed Login Attempts by Source IP | Identify sources generating repeated authentication failures |
| Failed Login Attempts Over Time | Visualize authentication failure trends and spikes |
| Successful vs Failed Login Attempts | Compare authentication outcomes |
| Potential Brute-Force Detection | Identify activity meeting the configured detection threshold |

### SOC Monitoring Dashboard

![SOC Monitoring Dashboard](SOC%20Dashboard.png)

### Final Detection Dashboard

![Final Detection Dashboard](07-Final-Detection-Dashboard.png)

## Security Investigation Findings

The authentication dataset contained 31 failed login events associated with four source IP addresses.

Key findings include:

- The source IP address `192.168.1.50` generated the highest number of failed authentication attempts, with 12 recorded failures.
- Authentication activity from the primary source IP involved the `admin` account.
- A successful authentication event for the `admin` account was observed following repeated failures from the same source IP.
- The observed authentication pattern is consistent with potential password-guessing activity and warrants further investigation.

The available evidence does not independently confirm unauthorized access or account compromise.

## MITRE ATT&CK Mapping

| Tactic | Technique | Technique ID |
|---|---|---|
| Credential Access | Brute Force | T1110 |
| Credential Access | Password Guessing | T1110.001 |

The observed pattern of repeated authentication failures followed by successful authentication may be consistent with brute-force or password-guessing activity.

This mapping represents a suspected technique based on the available lab evidence rather than confirmed adversary activity.

References:

- [MITRE ATT&CK - Brute Force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK - Password Guessing](https://attack.mitre.org/techniques/T1110/001/)

## SOC Incident Classification

| Incident Information | Details |
|---|---|
| Incident ID | SOC-001 |
| Incident Category | Suspicious Authentication Activity |
| Detection Source | Splunk Enterprise |
| Windows Event ID | 4625 - Failed Logon |
| Total Failed Authentication Events | 31 |
| Observed Source IP Addresses | 4 |
| Primary Source IP | 192.168.1.50 |
| Failed Attempts from Primary Source | 12 |
| Affected Account | admin |
| Proposed Severity | Medium |
| Investigation Verdict | Suspicious Authentication Activity |
| Account Compromise | Not Confirmed |
| Recommended Action | Further Investigation and Escalation |

### Severity Justification

Medium severity is proposed for this simulated investigation because repeated authentication failures followed by a successful login involving the `admin` account may indicate unauthorized authentication activity.

The final severity would depend on account privileges, asset criticality, source IP context, and additional investigation evidence.

## Recommended SOC Response

### Initial Triage

- Review the affected account and authentication event details.
- Validate the source IP address and associated endpoint.
- Review the frequency and timing of authentication failures.

### Further Investigation

- Correlate successful authentication events with preceding failures.
- Review historical authentication activity for the affected account.
- Determine whether the login originated from an authorized user or device.
- Review available endpoint and network telemetry for additional suspicious activity.

### Containment Recommendations

If unauthorized access is confirmed:

- Escalate the incident to the appropriate security team.
- Recommend credential reset or account restrictions according to organizational procedures.
- Review active sessions and additional affected assets.
- Evaluate appropriate source IP restrictions based on investigation findings.

### Documentation and Escalation

- Record relevant timestamps, source IP addresses, and affected accounts.
- Document detection logic, investigation findings, and supporting evidence.
- Escalate unresolved suspicious activity for further investigation.

These actions represent recommended response procedures and were not executed against a production environment.

## Investigation Limitations

- The project uses a CSV-based authentication dataset in a controlled home lab.
- The detection rule uses a demonstration threshold that requires tuning for production environments.
- Fixed five-minute time windows may miss activity occurring across interval boundaries.
- Failed authentication attempts can also result from legitimate user errors or misconfigured services.
- Additional authentication, endpoint, and network telemetry would be required to confirm account compromise.

## Skills Demonstrated

- Security Information and Event Management (SIEM)
- Splunk Search Processing Language (SPL)
- Security Event Monitoring
- Windows Authentication Log Analysis
- Brute-Force Detection
- Authentication Event Correlation
- Source IP Investigation
- Security Dashboard Development
- SOC Alert Triage
- MITRE ATT&CK Mapping
- Incident Classification
- Security Investigation Documentation

## Project Outcome

Developed a Splunk-based SOC monitoring dashboard and investigated suspicious authentication activity using structured detection queries and security analysis techniques.

The project demonstrates foundational SOC Analyst Level 1 competencies in security monitoring, log analysis, threat detection, alert investigation, incident classification, and response recommendations.

## Disclaimer

This project was conducted for educational and professional portfolio purposes in a controlled home lab environment.

The investigation represents simulated security activity and does not involve a production security incident.

## Author

**Fhariyazunnisa Abdul**

M.S. in Management Information Systems

Cybersecurity | Security Operations | Threat Detection

- [LinkedIn](https://www.linkedin.com/in/fhariyazunnisa/)
- [GitHub](https://github.com/fhariyaz0802-dev)
- [Cybersecurity Portfolio](https://fhariyaz0802-dev.github.io/portfolio-site/)
- [TryHackMe](https://tryhackme.com/p/fhariyazabdul)


