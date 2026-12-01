# SSH Brute-Force Log Detector

A lightweight Python security automation tool that parses authentication logs, detects repeated failed login attempts, and generates a structured JSON incident report.

## Features
- Parses raw SSH authentication logs using regular expressions (`re`).
- Flags IP addresses exceeding a configurable failed-login threshold.
- Assigns severity levels (`MEDIUM` / `HIGH`) and remediation steps.
- Exports findings to `incident_report.json` for SIEM ingestion or triage.

## How to Run
```bash
python detector.py
```

## Output
Generates `incident_report.json` containing timestamps, flagged source IPs, attempt counts, and recommended actions.
