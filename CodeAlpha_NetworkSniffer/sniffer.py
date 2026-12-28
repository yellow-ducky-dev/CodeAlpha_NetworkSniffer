#!/usr/bin/env python3
"""Basic network sniffer. Capture only on networks you own or may test."""
import argparse
from datetime import datetime
from scapy.all import sniff, wrpcap, rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR, Raw

def describe(p):
    t = datetime.fromtimestamp(float(p.time)).strftime("%H:%M:%S")
    if ARP in p:
        return f"{t} ARP   {p[ARP].psrc} -> {p[ARP].pdst}"
    ip = p.getlayer(IP) or p.getlayer(IPv6)
    if ip is None:
        return f"{t} OTHER {p.summary()}"
    proto, sp, dp, info = "IP", "", "", ""
    if TCP in p:
        proto, sp, dp, info = "TCP", f":{p[TCP].sport}", f":{p[TCP].dport}", f"flags={p[TCP].flags}"
    elif UDP in p:
        proto, sp, dp = "UDP", f":{p[UDP].sport}", f":{p[UDP].dport}"
    elif ICMP in p:
        proto, info = "ICMP", f"type={p[ICMP].type}"
    if DNS in p and DNSQR in p:
        info += f" DNS={p[DNSQR].qname.decode(errors='replace')}"
    line = f"{t} {proto:<5} {ip.src}{sp} -> {ip.dst}{dp} len={len(p)} {info}"
    if Raw in p:
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in bytes(p[Raw])[:64])
        line += f"\n      payload: {text}"
    return line

def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("-i", "--iface")
    a.add_argument("-c", "--count", type=int, default=0, help="0 = until Ctrl+C")
    a.add_argument("-f", "--filter", help='BPF filter, e.g. "tcp port 80"')
    a.add_argument("-w", "--write", help="save capture to .pcap")
    a.add_argument("-r", "--read", help="analyse an existing .pcap")
    args = a.parse_args()
    if args.read:
        for p in rdpcap(args.read):
            print(describe(p))
        return
    try:
        packets = sniff(iface=args.iface, count=args.count, filter=args.filter,
                        store=bool(args.write), prn=lambda p: print(describe(p)))
    except PermissionError:
        raise SystemExit("Run with sudo (Linux) or as Administrator with Npcap (Windows).")
    if args.write:
        wrpcap(args.write, packets)

if __name__ == "__main__":
    main()
