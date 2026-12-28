# Network Intrusion Detection System (Suricata)
## Setup (Ubuntu)
    sudo apt install suricata
    sudo cp local.rules /etc/suricata/rules/local.rules
In /etc/suricata/suricata.yaml set HOME_NET to your lab subnet, set af-packet interface, and add `- local.rules` under rule-files.

    sudo suricata -T -c /etc/suricata/suricata.yaml
    sudo systemctl restart suricata
    sudo python3 respond.py            # monitor
    sudo python3 respond.py --block --allow YOUR_GATEWAY_IP YOUR_ADMIN_IP

## Test (only against your own lab VM, from a second machine)
    ping -i 0.2 -c 30 TARGET
    sudo nmap -sS -p 1-100 TARGET
    curl "http://TARGET/?q=union+select"
    curl --path-as-is "http://TARGET/../../etc/passwd"
HTTP tests need a web server on the target. The chart of alerts prints on Ctrl+C.

## Limits
Thresholds are lab values and will need tuning. SYN rules can match spoofed addresses, so auto-blocking can be abused; keep the allow list.
