#!/usr/bin/env python3
"""Watch Suricata eve.json, log alerts, chart them, optionally block sources."""
import argparse, collections, ipaddress, json, subprocess, time

def parse(line):
    try:
        e = json.loads(line)
    except json.JSONDecodeError:
        return None
    return e if e.get("event_type") == "alert" else None

def follow(path, replay):
    with open(path) as f:
        if not replay:
            f.seek(0, 2)
        buf = ""
        while True:
            buf += f.readline()
            if buf.endswith("\n"):
                yield buf
                buf = ""
            elif replay:
                return
            else:
                time.sleep(0.5)

def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--log", default="/var/log/suricata/eve.json")
    a.add_argument("--replay", action="store_true", help="read existing log then exit")
    a.add_argument("--block", action="store_true", help="add iptables DROP rules (root)")
    a.add_argument("--allow", nargs="*", default=[], help="IPs never to block")
    args = a.parse_args()
    stats, blocked = collections.Counter(), set()
    safe = set(args.allow) | {"127.0.0.1", "::1"}
    try:
        for line in follow(args.log, args.replay):
            e = parse(line)
            if not e:
                continue
            src, sig = e.get("src_ip", ""), e["alert"]["signature"]
            stats[sig] += 1
            print(f"{e.get('timestamp')} ALERT {sig} from {src} to {e.get('dest_ip')}")
            if args.block and src not in safe | blocked:
                ip = ipaddress.ip_address(src)
                tool = "iptables" if ip.version == 4 else "ip6tables"
                subprocess.run([tool, "-I", "INPUT", "-s", str(ip), "-j", "DROP"], check=True)
                blocked.add(src)
                print(f"  blocked {src}")
    except KeyboardInterrupt:
        pass
    print("\nAlerts by type")
    for sig, n in stats.most_common():
        print(f"{sig:<32} {'#' * min(n, 40)} {n}")

if __name__ == "__main__":
    main()
