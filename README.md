# Network Intrusion Detection System (Suricata)

Task 4 of the cybersecurity internship: set up a network-based intrusion detection system, configure rules and alerts, monitor traffic, implement a response mechanism and visualize detected attacks.

## Environment
- Ubuntu on WSL2 (Windows), Suricata 8.0.3, Python 3, `iptables`, `nmap`, `curl`
- Monitored interface: `eth0`
- All tests were run only against my own machine and a public test site (example.com).

## What was built
| Requirement | Implementation |
|---|---|
| Set up a NIDS | Suricata installed and run in IDS mode on `eth0` |
| Configure rules and alerts | 4 custom rules in `rules/local.rules` |
| Monitor traffic | Live capture, alerts written to `/var/log/suricata/fast.log` (copy in `logs/fast.log`) |
| Response mechanism | `scripts/auto_block.py` reads alerts and blocks attacker IPs with `iptables` |
| Visualization | `scripts/visualize_alerts.py` produces `screenshots/alerts-chart.png` |

## Detection rules
| SID | Detects | How |
|---|---|---|
| 1000001 | ICMP ping request | ICMP echo request (type 8) |
| 1000002 | TCP port scan | 15 or more SYN packets from one source within 5 seconds |
| 1000003 | SQL injection attempt | HTTP URI containing `union` followed by `select` |
| 1000004 | Hacking-tool scanner | HTTP User-Agent containing `sqlmap` |

## Test attacks used
- `ping -c 3 1.1.1.1` triggers rule 1000001
- `nmap -sS -p 1-200 <gateway>` triggers rule 1000002
- `curl "http://example.com/?id=1 UNION SELECT username,password FROM users"` triggers rule 1000003
- `curl -A "sqlmap/1.7" http://example.com/` triggers rule 1000004

All four rules produced alerts in `fast.log`.

## Automated response
`scripts/auto_block.py` parses `fast.log`, finds source IPs that triggered the attack rules (1000002 to 1000004) and adds an `iptables` DROP rule for each.

Safety features:
- **Whitelist:** it never blocks this machine's own addresses, the default gateway or localhost. Running it on the real log correctly skipped my own IP, because the lab attacks came from my machine.
- **Dry-run by default:** it only changes the firewall when run with `--apply`.
- **Audit trail:** every decision is appended to `logs/blocklist.txt`.

Because the real attacker in this lab is my own machine, the blocking step was demonstrated on a sample log (`logs/sample-attack.log`) with a fake attacker from the reserved documentation range `203.0.113.50`. The DROP rule was created and verified (`logs/iptables-after-block.txt`), then removed.

## Visualization
`screenshots/alerts-chart.png` shows alerts per detection rule and alerts over time.

![Alerts chart](screenshots/alerts-chart.png)

## Issues found while testing
- **Duplicate Suricata processes:** the first test attacks produced no alerts for the new rules. `ps aux` showed three Suricata instances (the Ubuntu system service plus two manual starts) sharing the same capture, so traffic was split between instances that did not have the new rules. Stopping all of them with `sudo pkill -f -i suricata` and starting a single instance fixed it.
- **WSL limitation:** Suricata logs an `af-packet fanout not supported` error because the WSL kernel lacks that feature. It falls back to a single capture thread, and detection works normally. It is run with `-k none` to skip checksum validation, which is unreliable on virtual interfaces.
- **Missing `iptables`:** the script crashed when `iptables` was not installed, so it now handles that case and logs a failure instead.

## Limitations
- The rules are simple signature rules for a lab. A production deployment would use a maintained ruleset such as Emerging Threats and tune it to reduce false positives.
- Traffic was generated on one machine, so this does not cover a real multi-host network or a mirrored switch port.
- Automatic blocking can cause outages if it blocks a legitimate IP, which is why the whitelist and dry-run default exist.

## How to reproduce
```bash
sudo apt install -y suricata nmap curl iptables python3-matplotlib
sudo suricata -c /etc/suricata/suricata.yaml -S rules/local.rules -i eth0 -k none -D
# generate the test attacks above, then:
sudo python3 scripts/auto_block.py                      # dry-run on the live log
sudo python3 scripts/auto_block.py --log logs/sample-attack.log --apply
python3 scripts/visualize_alerts.py
```

## Repository layout
- `rules/`: custom Suricata rules
- `scripts/`: response and visualization scripts
- `logs/`: alert log, blocklist, firewall output, sample attack log
- `screenshots/`: alert chart
