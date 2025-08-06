#!/bin/bash

REPORT_DIR=~/forensics_report_$(date +%Y%m%d)
mkdir -p "$REPORT_DIR"

echo "[+] Collecting System Info"
uname -a > "$REPORT_DIR/system_info.txt"

echo "[+] Collecting Process List"
ps aux > "$REPORT_DIR/processes.txt"

echo "[+] Collecting Network Connections"
ss -tunap > "$REPORT_DIR/network_connections.txt"

echo "[+] Collecting Logged-in Users"
who > "$REPORT_DIR/logged_in_users.txt"
last -a | head -n 20 > "$REPORT_DIR/login_history.txt"

echo "[+] Listing Users"
cut -d: -f1 /etc/passwd > "$REPORT_DIR/all_users.txt"

echo "[+] Extracting System Logs"
journalctl -n 1000 > "$REPORT_DIR/system_logs.txt"
journalctl -xe | grep "authentication failure" > "$REPORT_DIR/auth_failures.txt"

echo "[+] Checking Recently Modified Files"
find /etc /home /var -type f -mtime -2 2>/dev/null > "$REPORT_DIR/recently_modified.txt"

echo "[+] Checking for Hidden Files"
find / -type f -name ".*" 2>/dev/null > "$REPORT_DIR/hidden_files.txt"

echo "[+] Checking for World-Writable Files"
find / -type f -perm -0002 -ls 2>/dev/null > "$REPORT_DIR/world_writable.txt"

# Optional: Capture 30 seconds of traffic (if tcpdump is installed)
if command -v tcpdump &> /dev/null; then
  echo "[+] Capturing 30 seconds of network traffic"
  timeout 30 tcpdump -w "$REPORT_DIR/capture.pcap"
fi

echo "[+] System Snapshot Complete"
tar -czf "$REPORT_DIR.tar.gz" "$REPORT_DIR"
