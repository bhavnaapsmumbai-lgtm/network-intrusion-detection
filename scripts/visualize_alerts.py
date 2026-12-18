#!/usr/bin/env python3
"""Builds a chart of Suricata alerts from fast.log."""
import re, collections, datetime
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

PAT = re.compile(r"^(\S+)\s+\[\*\*\] \[1:\d+:\d+\] (LAB[^\[]*)\[\*\*\]")
by_rule = collections.Counter()
by_minute = collections.Counter()
for line in open("logs/fast.log", errors="replace"):
    m = PAT.match(line)
    if not m:
        continue
    ts = datetime.datetime.strptime(m.group(1).split(".")[0], "%m/%d/%Y-%H:%M:%S")
    by_rule[m.group(2).strip().replace("LAB ", "")] += 1
    by_minute[ts.strftime("%H:%M")] += 1

fig, (a1, a2) = plt.subplots(1, 2, figsize=(13, 5))
rules = list(by_rule.keys())
a1.barh(rules, [by_rule[r] for r in rules], color="#c0392b")
a1.set_title("Alerts by detection rule")
a1.set_xlabel("Number of alerts")
a1.tick_params(axis="y", labelsize=8)
mins = sorted(by_minute)
a2.bar(mins, [by_minute[x] for x in mins], color="#2c3e50")
a2.set_title("Alerts over time (per minute)")
a2.set_xlabel("Time (HH:MM)")
a2.set_ylabel("Number of alerts")
a2.tick_params(axis="x", rotation=45)
plt.tight_layout()
plt.savefig("screenshots/alerts-chart.png", dpi=130)
print("Total alerts:", sum(by_rule.values()))
for r, c in by_rule.most_common():
    print(f"  {c:4}  {r}")
