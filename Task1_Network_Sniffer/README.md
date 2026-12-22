# Task 1: Basic Network Sniffer

A Python and Scapy tool that captures packets and shows source and destination IPs, protocol, ports and payload.

## Setup
1. Install Python 3 (and Npcap on Windows).
2. `pip install scapy`

## Run (Administrator on Windows)
    python sniffer.py -c 20
    python sniffer.py -f icmp -c 8
    python sniffer.py -f "udp port 53" -c 6
    python sniffer.py -f "tcp port 80" -c 15

## How data flows
An application's data is wrapped in a TCP or UDP segment (ports), then an IP packet (addresses), then a frame (MAC addresses).

## My analysis 
| Test | Protocol | Ports / type | What I saw |
|---|---|---|---|
| ping | ICMP | type 8 and 0 | My laptop sent a request and 8.8.8.8 replied |
| nslookup | UDP | port 53 | My laptop asked for the address of example.com |
| HTTP request | TCP | port 80 | The request and page were readable, not encrypted |
## Screenshots
![Setup](setup.png)

![Mixed traffic](traffic.png)

![Ping test](ping.png)

![DNS test](dns.png)

![HTTP test](http.png)
