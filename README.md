# SSH Brute-Force Log Detector

A lightweight Python security automation tool that parses SSH authentication logs, detects repeated failed login attempts, and generates a structured JSON incident report.

## Features
- Parses raw SSH authentication logs using regular expressions (`re`).
- Flags IP addresses exceeding a configurable failed-login threshold.
- Assigns severity levels (`MEDIUM` / `HIGH`) and remediation steps.
- Exports findings to `incident_report.json` for SIEM ingestion or triage.

## How to Run
```bash
python detector.py
```

## Demo & Output

### 1. Terminal Execution
![Terminal Output](terminal_output.png)

### 2. Generated Incident Report (`incident_report.json`)
![JSON Report](json_report.png)

## Future Improvements
- Add real-time log tailing (`tail -f`) for continuous monitoring.
- Integrate GeoIP lookup and AbuseIPDB API enrichment for flagged IPs.
- Send automated webhook alerts to Slack or Microsoft Teams on `HIGH` severity incidents.
