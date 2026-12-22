# Task 4: Network Intrusion Detection System (Suricata)

I set up Suricata on Windows as a network intrusion detection system, wrote my own rules, watched live traffic, and responded to a detected event with Windows Firewall.

## Tools
- Suricata (IDS engine) with Npcap
- Windows Command Prompt (Administrator)
- Windows Firewall (`netsh`)

## 1. Setup
Installed Suricata and checked it with `suricata.exe -V`.

![Install check](install.png)

## 2. Rules
Custom rules are in `local.rules` and load from `rules\local.rules`.

| Rule | Detects | Protocol |
|---|---|---|
| sid 1000001 | Ping (ICMP echo request) | ICMP |
| sid 1000002 | DNS lookup for example.com | UDP port 53 |
| sid 1000003 | HTTP request to example.com | TCP port 80 |

![Rules and config](rules.png)
![Rules file](rules2.png)

## 3. Monitoring
Suricata ran against my network adapter and watched traffic continuously. I loaded my rules with `-S rules\local.rules` after a YAML `rule-files` error.

    suricata.exe -c suricata.yaml -S rules\local.rules -i <my-ip>

![Suricata running](running.png)

## 4. Alerts
I triggered the rules with `ping 8.8.8.8`, `nslookup example.com` and `curl http://example.com`. Alerts were written to `log\fast.log`.

![Alerts](alerts.png)

## 5. Response
After detecting the ping, I blocked the address with Windows Firewall, confirmed the ping failed, then removed the rule.

    netsh advfirewall firewall add rule name="Block test IP 8.8.8.8" dir=out action=block remoteip=8.8.8.8

![Response](response.png)
![Ping blocked](response2.png)

## What I learned
- An IDS detects and alerts; an IPS also blocks traffic.
- A rule has an action, protocol, addresses and ports, then options like `msg` and `sid`.
- Alerts only appear if the rules actually load, so I tested the configuration first.
- Here the response was done by hand; it could be automated.

Tested only on my own network.
