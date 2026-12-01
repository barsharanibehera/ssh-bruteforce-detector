import json
import re
from collections import Counter
from datetime import datetime

LOG_FILE = "sample_auth.log"
REPORT_FILE = "incident_report.json"
THRESHOLD = 3


def analyze_logs(file_path, threshold):
    failed_ips = Counter()
    ip_pattern = re.compile(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)")

    with open(file_path, "r") as file:
        for line in file:
            match = ip_pattern.search(line)
            if match:
                ip = match.group(1)
                failed_ips[ip] += 1

    alerts = []
    for ip, count in failed_ips.items():
        if count >= threshold:
            alerts.append({
                "source_ip": ip,
                "failed_attempts": count,
                "severity": "HIGH" if count >= 5 else "MEDIUM",
                "recommendation": f"Block IP {ip} in firewall and review auth logs."
            })

    report = {
        "scan_timestamp": datetime.now().isoformat(),
        "log_file_analyzed": file_path,
        "alert_threshold": threshold,
        "total_suspicious_ips": len(alerts),
        "alerts": alerts
    }

    with open(REPORT_FILE, "w") as out_file:
        json.dump(report, out_file, indent=4)

    print(f"[+] Scan complete. Found {len(alerts)} suspicious IP(s).")
    print(f"[+] Report saved to {REPORT_FILE}")


if __name__ == "__main__":
    analyze_logs(LOG_FILE, THRESHOLD)
