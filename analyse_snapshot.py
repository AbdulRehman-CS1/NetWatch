import os
from datetime import datetime

date_str = datetime.now().strftime("%Y%m%d")
report_dir = os.path.expanduser(f"~/forensics_report_{date_str}")
summary_path = os.path.join(report_dir, "summary_report.txt")

summary = []

def read_and_flag(file, keyword=None, limit=10):
    path = os.path.join(report_dir, file)
    if os.path.exists(path):
        with open(path) as f:
            lines = f.readlines()
            if keyword:
                lines = [l for l in lines if keyword in l]
            if lines:
                return lines[:limit]
    return []

# Detect authentication failures
auth_fails = read_and_flag("auth_failures.txt")
if auth_fails:
    summary.append("⚠️ AUTHENTICATION FAILURES:\n" + "".join(auth_fails))

# Suspicious network connections
suspicious_conns = []
net_conns = read_and_flag("network_connections.txt")
for line in net_conns:
    if "ESTAB" in line and "127.0.0.1" not in line and "::1" not in line:
        suspicious_conns.append(line)
if suspicious_conns:
    summary.append("🔗 EXTERNAL CONNECTIONS:\n" + "".join(suspicious_conns[:10]))

# World writable files
writable_files = read_and_flag("world_writable.txt", limit=5)
if writable_files:
    summary.append("🔓 WORLD WRITABLE FILES:\n" + "".join(writable_files))

# Hidden files
hidden_files = read_and_flag("hidden_files.txt", limit=5)
if hidden_files:
    summary.append("👻 HIDDEN FILES:\n" + "".join(hidden_files))

# Recently modified files
recent_files = read_and_flag("recently_modified.txt", limit=5)
if recent_files:
    summary.append("🕒 RECENTLY MODIFIED FILES:\n" + "".join(recent_files))

# Write final summary
with open(summary_path, "w") as f:
    if summary:
        f.write("\n\n".join(summary))
    else:
        f.write("✅ No anomalies detected in current snapshot.")

print(f"[+] Summary report saved to {summary_path}")
