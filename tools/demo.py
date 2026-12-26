#!/usr/bin/env python3
"""Send invented traffic and events to a running aunox, the way Graylog would.

    python3 tools/demo.py --host 127.0.0.1 --seconds 120

Flows go as GELF UDP (NetFlow fields) to the flows port, logins and DHCP
leases to the events port. All names and addresses are made up.
Timeline: steady traffic from the start; a new laptop gets a DHCP lease at
20 s and starts talking at 40 s; failed SSH logins at 30 s; a port scan from
the Internet at 50 s; an internal host scans a server at 70 s.
"""

import argparse
import gzip
import json
import random
import socket
import time

SERVERS = {"10.20.1.1": "gw-router", "10.20.1.4": "web-proxy", "10.20.1.8": "log-server", "10.20.1.10": "files",
           "10.20.1.12": "db-01", "10.20.1.20": "app-01", "10.20.1.30": "monitor"}
OFFICE = {f"10.20.2.{i}": f"pc-{i:02d}" for i in range(11, 24)}
VPN = {"10.20.9.5": "vpn-anna", "10.20.9.6": "vpn-marko"}
INTERNET = ["13.107.4.52", "142.250.180.14", "151.101.1.140", "104.16.132.229", "52.95.110.1"]
SCANNER = "3.120.45.77"
NAT_GW = "192.168.100.2"      # router after NAT: many short connections to many Internet hosts

TALK = [  # (src pool, dst, port, bytes per flow)
    (list(OFFICE), "10.20.1.4", 443, 40_000), (list(OFFICE), "10.20.1.10", 445, 400_000),
    (list(OFFICE), "10.20.1.20", 8080, 60_000), (["10.20.1.20"], "10.20.1.12", 5432, 20_000),
    (["10.20.1.4"], "10.20.1.20", 8080, 50_000), (list(VPN), "10.20.1.10", 445, 900_000),
    (["10.20.1.30"], "10.20.1.12", 10050, 2_000), (list(OFFICE), "INTERNET", 443, 150_000),
    (["10.20.1.4"], "INTERNET", 443, 300_000), (["10.20.1.8"], "10.20.1.10", 2049, 2_000_000),
]


ROUTER = "10.20.1.1"   # NetFlow exporter: Graylog puts it in the message source ("host")


def gelf(fields: dict, host: str = "demo") -> bytes:
    msg = {"version": "1.1", "host": host, "short_message": "demo", "timestamp": time.time()}
    msg.update({"_" + k: v for k, v in fields.items()})
    return gzip.compress(json.dumps(msg).encode())


def flow(src, dst, port, nbytes, proto="TCP", flags=0x1b):
    """flags: 0x1b = normal TCP connection (SYN, ACK, PSH, FIN), 0x02 = SYN only (scan)"""
    return {"nf_src_address": src, "nf_dst_address": dst, "nf_src_port": random.randint(40000, 60000),
            "nf_dst_port": port, "nf_proto_name": proto, "nf_bytes": nbytes, "nf_pkts": max(1, nbytes // 1200),
            "nf_tcp_flags": flags if proto == "TCP" else 0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--flows-port", type=int, default=12202)
    ap.add_argument("--events-port", type=int, default=12201)
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--rate", type=int, default=40, help="flows per second")
    a = ap.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    F, E = (a.host, a.flows_port), (a.host, a.events_port)
    send = lambda fields, to: sock.sendto(gelf(fields, ROUTER if to == F else "demo"), to)
    t0 = time.time()
    done = set()
    # names as the events pack would deliver them
    for ip, name in SERVERS.items():
        send({"graph_kind": "linux", "graph_method": "ssh", "graph_ok": True, "graph_user": "admin",
              "graph_src": "10.20.2.11", "graph_target": ip, "graph_target_host": name}, E)
    for ip, name in OFFICE.items():
        send({"graph_kind": "dhcp", "graph_ip": ip, "graph_mac": "02:00:00:00:02:%02x" % int(ip.split(".")[-1]),
              "graph_hostname": name, "graph_dhcp_action": "assigned"}, E)
    for ip, name in VPN.items():
        user = name.split("-")[1]
        send({"graph_kind": "netdev", "graph_method": "ovpn", "graph_ok": True, "graph_user": user,
              "graph_vpn_ip": ip, "graph_src": "89.164.10.%d" % random.randint(2, 250), "graph_target": "10.20.1.1",
              "graph_target_name": "gw-router"}, E)
    while time.time() - t0 < a.seconds:
        el = time.time() - t0
        for _ in range(a.rate):
            pool, dst, port, b = random.choice(TALK)
            dst = random.choice(INTERNET) if dst == "INTERNET" else dst
            send(flow(random.choice(pool), dst, port, int(b * random.uniform(0.3, 1.7))), F)
        for _ in range(15):                     # NAT gateway noise, tiny but answered connections
            send(flow(NAT_GW, "%d.%d.%d.%d" % (random.choice([13, 20, 40, 52, 104, 142, 151, 185]), random.randint(0, 255),
                                               random.randint(0, 255), random.randint(1, 254)), 443, random.randint(60, 250)), F)
        if el > 20 and "dhcp" not in done:
            done.add("dhcp")
            send({"graph_kind": "dhcp", "graph_ip": "10.20.2.44", "graph_mac": "02:00:00:00:02:2c",
                  "graph_hostname": "new-laptop", "graph_dhcp_action": "assigned"}, E)
            print(f"{el:5.0f}s DHCP lease for new-laptop 10.20.2.44")
        if el > 40:
            send(flow("10.20.2.44", "10.20.1.4", 443, 80_000), F)
        if el > 45:                             # new behaviour: an office PC starts using RDP to the database server
            send(flow("10.20.2.13", "10.20.1.12", 3389, 400_000), F)
        if el > 30 and "ssh" not in done:
            done.add("ssh")
            for user in ("root", "admin", "backup", "root"):
                send({"graph_kind": "linux", "graph_method": "ssh", "graph_ok": False, "graph_user": user,
                      "graph_src": "10.20.2.17", "graph_target": "10.20.1.20", "graph_target_host": "app-01"}, E)
            print(f"{el:5.0f}s 4 failed SSH logins from pc-17 to app-01")
        if el > 50 and "hscan" not in done:
            done.add("hscan")
            for ip in list(SERVERS) + list(OFFICE)[:6]:
                send(flow(SCANNER, ip, 22, 60, flags=0x02), F)
            print(f"{el:5.0f}s horizontal scan from {SCANNER} on port 22")
        if el > 70 and "vscan" not in done:
            done.add("vscan")
            for port in range(20, 45):
                send(flow("10.20.2.21", "10.20.1.12", port, 58, flags=0x02), F)
            print(f"{el:5.0f}s vertical scan from pc-21 to db-01")
        time.sleep(1)
    print("done")


if __name__ == "__main__":
    main()
