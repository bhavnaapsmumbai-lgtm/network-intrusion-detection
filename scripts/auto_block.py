#!/usr/bin/env python3
"""Reads Suricata fast.log and blocks source IPs that triggered LAB attack rules."""
import re, subprocess, argparse, datetime

ATTACK_SIDS = {"1000002", "1000003", "1000004"}  # port scan, SQLi attempt, sqlmap
PATTERN = re.compile(r"\[1:(\d+):\d+\] (LAB[^\[]*)\[\*\*\].*\{(\w+)\} ([\d.]+):\d+ -> ([\d.]+):\d+")

ap = argparse.ArgumentParser()
ap.add_argument("--log", default="/var/log/suricata/fast.log")
ap.add_argument("--blocklist", default="logs/blocklist.txt")
ap.add_argument("--apply", action="store_true", help="really add iptables DROP rules")
args = ap.parse_args()

def own_ips():
    ips = set(subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split())
    gw = subprocess.run("ip route | awk '/default/ {print $3}'", shell=True, capture_output=True, text=True).stdout.split()
    return ips | set(gw) | {"127.0.0.1"}

safe = own_ips()
hits = {}
for line in open(args.log, errors="replace"):
    m = PATTERN.search(line)
    if m and m.group(1) in ATTACK_SIDS:
        hits.setdefault(m.group(4), set()).add(m.group(2).strip())

for ip, reasons in hits.items():
    if ip in safe:
        print(f"SKIP  {ip}  (whitelisted: this machine or gateway)")
        continue
    status = "DRY-RUN"
    if args.apply:
        try:
            r = subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True, text=True)
            status = "BLOCKED" if r.returncode == 0 else "FAILED (" + r.stderr.strip() + ")"
        except FileNotFoundError:
            status = "FAILED (iptables not installed)"
    print(f"{status}  {ip}  reasons: {'; '.join(sorted(reasons))}")
    with open(args.blocklist, "a") as f:
        f.write(f"{datetime.datetime.now().isoformat()} {status} {ip} {'; '.join(sorted(reasons))}\n")
if not hits:
    print("No attack alerts found.")
