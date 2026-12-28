# Basic Network Sniffer
Python/Scapy packet capture showing source/destination IPs, ports, protocol, DNS queries and payload.

    pip install scapy
    sudo python3 sniffer.py -c 20
    sudo python3 sniffer.py -f "tcp port 80" -w http.pcap
    python3 sniffer.py -r http.pcap

## How data flows
Each packet is layered: Ethernet (MAC addresses) > IP (source/destination) > TCP/UDP (ports) > application data (DNS, HTTP).
TCP opens with SYN, SYN-ACK, ACK (flags S, SA, A). UDP has no handshake. ARP maps IPs to MACs on the local network.
HTTP payloads are readable; HTTPS payloads are encrypted.

Capture only on networks you own or have permission to test.
