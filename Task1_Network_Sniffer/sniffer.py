"""Basic network sniffer (CodeAlpha, Task 1). Capture only on networks you are allowed to monitor."""
import argparse
from datetime import datetime

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, IPv6, Raw, sniff, wrpcap


def preview(data, limit=80):
    """Turn raw bytes into readable text; unprintable bytes become dots."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])


def show(packet):
    """Print one line of addresses and protocol, plus DNS name and payload if present."""
    time = datetime.now().strftime("%H:%M:%S")

    # Layer 3: who is talking to whom
    if IP in packet:
        src, dst = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        src, dst = packet[IPv6].src, packet[IPv6].dst
    elif ARP in packet:
        print(f"[{time}] ARP    {packet[ARP].psrc} -> {packet[ARP].pdst}")
        return
    else:
        return

    # Layer 4: which protocol and ports
    proto, ports = "OTHER", ""
    if TCP in packet:
        proto = "TCP"
        ports = f"ports {packet[TCP].sport} -> {packet[TCP].dport}  flags {packet[TCP].flags}"
    elif UDP in packet:
        proto = "UDP"
        ports = f"ports {packet[UDP].sport} -> {packet[UDP].dport}"
    elif ICMP in packet:
        proto = "ICMP"
        ports = f"type {packet[ICMP].type}"

    print(f"[{time}] {proto:<6} {src} -> {dst}  {ports}  ({len(packet)} bytes)")

    # Application data
    if DNS in packet and DNSQR in packet:
        print(f"    DNS name: {packet[DNSQR].qname.decode(errors='replace')}")
    if Raw in packet:
        print(f"    Payload: {preview(packet[Raw].load)}")


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer")
    parser.add_argument("-c", "--count", type=int, default=20, help="packets to capture")
    parser.add_argument("-f", "--filter", help='capture filter, e.g. "icmp" or "tcp port 80"')
    parser.add_argument("-o", "--output", help="save packets to a .pcap file")
    args = parser.parse_args()

    print(f"Capturing {args.count} packets... press Ctrl+C to stop.")
    packets = sniff(prn=show, count=args.count, filter=args.filter)
    print(f"Done. Captured {len(packets)} packets.")

    if args.output:
        wrpcap(args.output, packets)
        print(f"Saved to {args.output}")


if __name__ == "__main__":
    main()
