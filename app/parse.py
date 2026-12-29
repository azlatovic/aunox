"""Turn Graylog messages into flows and events.

Flows come from the NetFlow Graylog (fields nf_*), either one per message
(built-in Python engine) or already summed by the built-in Vector.
Events come from any Graylog that runs the aunox events content pack
(fields graph_*).
"""

from __future__ import annotations

import re

import ipaddress
import json
from dataclasses import dataclass, field as dfield

from .gelf import field


@dataclass(slots=True)
class Flow:
    src: str
    dst: str
    port: int
    proto: str
    bytes: int
    flows: int = 1
    probes: int = 0           # flows that look like connection attempts (TCP without ACK, tiny UDP/ICMP)
    exp: str = ""             # NetFlow exporter (the router that saw the flow): Graylog message source
    weak: int = 0             # flows that do not prove that the other side exists (refused, a lone ACK, one-way UDP or ping)


@dataclass(slots=True)
class Event:
    kind: str                 # login | dhcp
    src: str = ""             # who acts (login source, DHCP client IP)
    target: str = ""          # system logged into
    ok: bool | None = None
    user: str = ""
    method: str = ""
    name: str = ""            # host name learned (DHCP host name, target host name)
    mac: str = ""
    vpn_ip: str = ""
    action: str = ""          # DHCP: assigned | deassigned
    extra: dict = dfield(default_factory=dict)


def _ip(v) -> str:
    s = str(v or "").strip()
    if s.startswith("::ffff:"):
        s = s[7:]
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return ""


def _int(v, default=0) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _bool(v) -> bool | None:
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    return None


def _nobody(ip: str, broadcasts=frozenset()) -> bool:
    """Broadcast, multicast and empty addresses: a message to everyone, not a conversation. Neither end of a flow may
    be one, because turning client and server round can put it on either side."""
    if ip in broadcasts:
        return True
    a = ipaddress.ip_address(ip)
    return a.is_multicast or a.is_unspecified or (a.version == 4 and ip.endswith(".255"))


def flow_from_netflow(msg: dict, is_internal, ignore_ports: set[int], ignore_hosts: set[str], probe_max: int = 300,
                      broadcasts=frozenset()) -> Flow | None:
    """One Graylog NetFlow message -> Flow in client -> server direction, or None for noise."""
    src, dst = _ip(field(msg, "nf_src_address")), _ip(field(msg, "nf_dst_address"))
    if not src or not dst:
        return None
    sport, dport = _int(field(msg, "nf_src_port")), _int(field(msg, "nf_dst_port"))
    proto = str(field(msg, "nf_proto_name", "") or "").upper() or str(field(msg, "nf_proto", ""))
    nbytes = _int(field(msg, "nf_bytes"))
    flags = field(msg, "nf_tcp_flags")
    # ICMP has no ports; most devices put type * 256 + code there. An error (unreachable, time exceeded ...) is what a
    # router says about somebody else's packet: a server that is down for a minute would look like a scan of its clients
    if proto in ("ICMP", "1") and not sport and dport // 256 in ICMP_ERRORS:
        return None
    # a server's answer (low source port, high destination port) is turned into client -> server
    # (NFS clients use source ports 512-1023, so there the size says nothing: 111 and 2049 are always the server)
    rpc_client = lambda p: 512 <= p < 1024
    if sport in (111, 2049) and rpc_client(dport):
        answer = True
    elif dport in (111, 2049) and rpc_client(sport):
        answer = False
    else:
        answer = bool(sport and dport and sport < dport and (dport >= 32768 or sport < 1024 <= dport))
    if proto in ("TCP", "6") and _int(flags, -1) >= 0 and _int(flags) & 0x12 == 2:
        answer = False                      # a SYN without ACK: whoever sent it is the client, whatever the ports
    if answer:
        src, dst, dport = dst, src, sport
    probe = is_probe(proto, flags, nbytes, probe_max)
    return accept(Flow(src, dst, dport, proto, nbytes, 1, probe, exporter(msg),
                       0 if probe else is_weak(proto, flags, nbytes, probe_max, answer)),
                  is_internal, ignore_ports, ignore_hosts, broadcasts)


# names some devices send in DHCP that say nothing about them (an interface or a placeholder)
NO_NAME = re.compile(r"^(wlan\d*|eth\d*|en[ops]\w*|wl\w*\d|lan\d*|localhost|\(none\)|none|unknown|android|espressif|esp32|esp8266|-)$", re.I)


def useful_name(name: str) -> str:
    name = name.strip()
    return "" if not name or NO_NAME.match(name) else name


def exporter(msg: dict) -> str:
    """The device that sent the NetFlow: Graylog puts it in the message source (GELF "host")."""
    v = msg.get("host") or field(msg, "source") or field(msg, "gl2_remote_ip") or ""
    return str(v).strip()[:64]


def is_probe(proto: str, flags, nbytes: int, probe_max: int) -> int:
    """1 if the flow looks like a connection attempt. TCP: no ACK ever seen (scan, refused or
    unanswered SYN). Without TCP flags, or for UDP/ICMP: a very small flow."""
    if proto in ("TCP", "6") and flags is not None and str(flags).strip() != "":
        try:
            fl = int(float(flags))
            return 0 if fl & 0x10 or fl % 16 == 4 else 1       # a reset alone is somebody's answer, not an attempt
        except (TypeError, ValueError):
            pass
    return 1 if nbytes <= probe_max else 0


ICMP_ERRORS = (3, 4, 5, 11, 12)      # unreachable, source quench, redirect, time exceeded, bad header
ONE_WAY_MAX = 5000      # bytes of UDP or ping to somebody who never said anything


def is_weak(proto: str, flags, nbytes: int, probe_max: int, answer: bool) -> int:
    """1 if the flow is no attempt, but no proof of a conversation either. TCP: only bare ACKs or a reset (a refused
    connection, a firewall answering for nobody, the ACK ping of a scanner, a keepalive), in few bytes.
    UDP/ICMP: not much, and not an answer. The Vector template has the same rule."""
    if proto in ("TCP", "6"):
        try:
            fl = int(float(flags))
        except (TypeError, ValueError):
            return 0
        return int(fl % 16 == 4 or fl & 0x1F == 0x10) if nbytes <= probe_max else 0
    return int(not answer and nbytes <= ONE_WAY_MAX)


def accept(f: Flow, is_internal, ignore_ports: set[int], ignore_hosts: set[str], broadcasts=frozenset()) -> Flow | None:
    if not (is_internal(f.src) or is_internal(f.dst)):
        return None
    if _nobody(f.dst, broadcasts) or _nobody(f.src, broadcasts) or f.port in ignore_ports:
        return None
    if f.src in ignore_hosts or f.dst in ignore_hosts:
        return None
    return f


def flow_from_batch_item(item: dict) -> Flow | None:
    """One summed record from the built-in Vector."""
    src, dst = _ip(item.get("src")), _ip(item.get("dst"))
    if not src or not dst:
        return None
    return Flow(src, dst, _int(item.get("port")), str(item.get("proto") or ""), _int(item.get("bytes")),
                max(1, _int(item.get("flows"), 1)), _int(item.get("probes")), str(item.get("exp") or "")[:64], _int(item.get("weak")))


WIN_PREFIXES = ("winlogbeat_winlog_event_data_", "winlog_event_data_", "")      # Graylog Beats input with and without prefix, NXLog
WIN_REASONS = {"0xc0000064": "no such user", "0xc000006a": "wrong password", "0xc0000072": "account disabled",
               "0xc0000234": "account locked", "0xc0000193": "account expired", "0xc0000071": "password expired",
               "0x6": "no such user", "0x18": "wrong password", "0x12": "account disabled or locked", "0x17": "password expired"}
WIN_TYPES = {"2": "Windows console", "3": "Windows network", "7": "Windows unlock", "8": "Windows network", "10": "Windows RDP"}


def windows_login(msg: dict) -> Event | None:
    """Windows Security log: 4625 failed, 4771 failed at the domain controller (Kerberos), 4624 successful."""
    code = ""
    for k in ("winlogbeat_event_code", "winlogbeat_winlog_event_id", "event_code", "EventID"):
        code = str(field(msg, k, "") or "")
        if code:
            break
    if code not in ("4625", "4771", "4624"):
        return None

    def data(name: str) -> str:
        for p in WIN_PREFIXES:
            v = field(msg, p + name)
            if v not in (None, ""):
                return str(v).strip()
        return ""
    user = data("TargetUserName")
    if user in ("-", "ANONYMOUS LOGON"):
        user = ""
    if user.endswith("$"):                  # the machine itself, not a person
        return None
    src = _ip(data("IpAddress"))
    if src and ipaddress.ip_address(src).is_loopback:
        src = ""
    if code == "4624" and not src:
        return None
    status = data("SubStatus").lower()
    if status in ("", "0x0"):
        status = data("Status").lower()
    return Event(kind="login", src=src, ok=code == "4624", user=user.lower()[:64],
                 method="Windows Kerberos" if code == "4771" else WIN_TYPES.get(data("LogonType"), "Windows"),
                 name=str(msg.get("host") or "")[:64], extra={"system": "windows", "reason": WIN_REASONS.get(status, "")})


NC_LOGIN = re.compile(r'^Login (successful|failed): "?([^"]*)')


def nextcloud_login(msg: dict) -> Event | None:
    """Nextcloud audit log over syslog, whatever its tag (the Graylog rule of the content pack knows only one)."""
    if not str(field(msg, "application_name", "") or "").lower().startswith("nextcloud"):
        return None
    text = str(msg.get("message") or msg.get("short_message") or "")
    try:
        j = json.loads(text[text.index("{"):])
    except ValueError:
        return None
    m = NC_LOGIN.match(str(j.get("message") or "")) if isinstance(j, dict) else None
    if not m:
        return None
    src = _ip(j.get("remoteAddr"))
    if src and ipaddress.ip_address(src).is_loopback:
        src = ""
    return Event(kind="login", src=src, target=_ip(field(msg, "aunox_from")) or _ip(field(msg, "gl2_remote_ip")), ok=m[1] == "successful",
                 user=m[2].lower()[:64], method="web", name=str(msg.get("host") or "")[:64], extra={"system": "web"})


def event_from_message(msg: dict) -> Event | None:
    kind = str(field(msg, "graph_kind", "") or "").lower()
    if not kind:
        return windows_login(msg) or nextcloud_login(msg)
    if kind == "dhcp":
        ip = _ip(field(msg, "graph_ip"))
        if not ip:
            return None
        return Event(kind="dhcp", src=ip, mac=str(field(msg, "graph_mac", "") or "").lower(),
                     name=useful_name(str(field(msg, "graph_hostname", "") or "")),
                     action=str(field(msg, "graph_dhcp_action", "assigned") or "assigned").lower())
    # every other kind is a login (linux, pve, netdev, web)
    src = _ip(field(msg, "graph_src"))
    target = _ip(field(msg, "graph_target")) or _ip(msg.get("gl2_remote_ip"))
    if not src and not target:
        return None
    return Event(kind="login", src=src, target=target, ok=_bool(field(msg, "graph_ok")),
                 user=str(field(msg, "graph_user", "") or "")[:64],
                 method=str(field(msg, "graph_method", "") or kind)[:32],
                 name=str(field(msg, "graph_target_name", "") or field(msg, "graph_target_host", "") or msg.get("host", "") or "")[:64],
                 vpn_ip=_ip(field(msg, "graph_vpn_ip")),
                 extra={"system": kind})
