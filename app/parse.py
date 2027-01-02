"""Turn Graylog messages into flows and events.

Flows come from the NetFlow Graylog (fields nf_*), either one per message
(built-in Python engine) or already summed by the built-in Vector.
Events come from any Graylog that runs the aunox events content pack
(fields graph_*).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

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


def _win_code(msg: dict) -> str:
    for k in ("winlogbeat_event_code", "winlogbeat_winlog_event_id", "event_code", "EventID"):
        code = str(field(msg, k, "") or "")
        if code:
            return code
    return ""


def _win_data(msg: dict, name: str) -> str:
    for p in WIN_PREFIXES:
        v = field(msg, p + name)
        if v not in (None, ""):
            return str(v).strip()
    return ""


def windows_login(msg: dict) -> Event | None:
    """Windows Security log: 4625 failed, 4771 failed at the domain controller (Kerberos), 4624 successful."""
    code = _win_code(msg)
    if code not in ("4625", "4771", "4624"):
        return None

    def data(name: str) -> str:
        return _win_data(msg, name)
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
                 name=str(msg.get("host") or "")[:64], extra={"system": "windows", "reason": WIN_REASONS.get(status, ""), "at": _event_time(msg)})


SQL_CLIENT = re.compile(r"\[[^\[\]:]{1,20}: ?([0-9A-Fa-f.:]+)\]\s*$")           # [CLIENT: 192.0.2.7], also <local machine>, <named pipe>
SQL_USER = re.compile(r"^[^']*'([^']*)'")
SQL_REASONS = (("could not find a login", "no such user"), ("password did not match", "wrong password"), ("password for the login", "wrong password"),
               ("disabled", "account disabled"), ("authentication only", "SQL logins are switched off"), ("locked out", "account locked"),
               ("access validation failed", "no access to this server"))


def mssql_login(msg: dict) -> Event | None:
    """Microsoft SQL Server, Windows Application log: 18456 failed, 18453 and 18454 successful (off by default)."""
    code = _win_code(msg)
    if code not in ("18456", "18453", "18454"):
        return None
    app = next((v for v in (str(field(msg, k, "") or "") for k in ("winlogbeat_winlog_provider_name", "winlogbeat_event_provider",
                                                                   "winlog_provider_name", "SourceName")) if v), "")
    if not app.upper().startswith("MSSQL"):
        return None
    text = str(msg.get("message") or msg.get("short_message") or "")
    m = SQL_CLIENT.search(_win_data(msg, "param3")) or SQL_CLIENT.search(text)
    src = _ip(m[1]) if m else ""
    if src and ipaddress.ip_address(src).is_loopback:
        src = ""
    u = SQL_USER.match(text)
    why = (_win_data(msg, "param2") or text).lower()
    reason, ok = next((r for words, r in SQL_REASONS if words in why), ""), code != "18456"
    if not ok and "failed to open" in why:          # the password was right, the database is missing or closed to this user
        reason, ok = "database not available", None
    instance = app.partition("$")[2]
    return Event(kind="login", src=src, target=_ip(field(msg, "aunox_from")), ok=ok, user=(_win_data(msg, "param1") or (u[1] if u else "")).lower()[:64],
                 method="MSSQL", name=str(msg.get("host") or "")[:64],
                 extra={"system": "mssql", "at": _event_time(msg), "reason": ", ".join(x for x in (reason, f"instance {instance[:32]}" if instance else "") if x)})


def _at(text: str) -> int:
    """Seconds since 1970 of a time without a zone, taken as UTC; 0 if it is none."""
    try:
        return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return 0


# the fields IIS writes unless somebody chose others; X-Forwarded-For comes last if it was added
IIS_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (\S+) [A-Z]+ (\S+) \S+ (\d+) (\S+) (\S+) \S+ \S+ 401 1 (\d+) \d+(?: (\S.*))?$")
IIS_REASONS = {"1326": "wrong user or password", "1327": "account restriction", "1328": "outside the allowed hours", "1329": "not allowed from there",
               "1330": "password expired", "1331": "account disabled", "1793": "account expired", "1907": "password must be changed", "1909": "account locked",
               "2148074252": "wrong user or password"}      # SEC_E_LOGON_DENIED: how NTLM and Kerberos report it; 2148074254 is an ordinary step


PROXY_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128")]


def iis_login(msg: dict) -> Event | None:
    """Microsoft IIS, W3C log through Filebeat: Windows and Basic authentication that failed. A 401 with another reason
    is an ordinary step of signing in with Windows."""
    if str(field(msg, "filebeat_aunox_app", "") or "") != "iis":
        return None
    m = IIS_LINE.match(str(msg.get("message") or msg.get("short_message") or "").strip())
    if not m or m[7] not in IIS_REASONS:
        return None
    src = _ip(m[6])
    if m[8] and src and any(ipaddress.ip_address(src) in n for n in PROXY_NETS):      # only a proxy of ours is believed, and it adds its own word last
        src = _ip(re.split(r"[,+\s]+", m[8].strip(" ,+\"-"))[-1]) or src
    user = "" if m[5] == "-" else m[5]
    return Event(kind="login", src="" if src and ipaddress.ip_address(src).is_loopback else src, target=_ip(m[2]) or _ip(field(msg, "aunox_from")), ok=False,
                 user=user.lower()[:64], method="IIS", name=str(msg.get("host") or "")[:64],
                 extra={"system": "iis", "reason": f"{IIS_REASONS[m[7]]}, {m[3][:60]}", "at": _at(m[1])})


PG_FAIL = re.compile(r"FATAL:\s+(?:(\w+) authentication failed for user \"([^\"]*)\"|no pg_hba\.conf entry for (?:replication connection from )?host \"([^\"]*)\", user \"([^\"]*)\"|role \"([^\"]*)\" does not exist)")
PG_FROM = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?=\(\d+\)|[\s,;\]|]|$)")


def postgresql_login(msg: dict) -> Event | None:
    """PostgreSQL, its log file through Filebeat or syslog. The address is there only if log_line_prefix has %h or %r."""
    if str(field(msg, "filebeat_aunox_app", "") or "") != "postgresql" and not str(field(msg, "application_name", "") or "").lower().startswith("postgres"):
        return None
    text = str(msg.get("message") or msg.get("short_message") or "")
    m = PG_FAIL.search(text)
    if not m:
        return None
    src = _ip(m[3]) if m[3] else next((ip for ip in map(_ip, reversed(PG_FROM.findall(text[:m.start()]))) if ip), "")
    if src and ipaddress.ip_address(src).is_loopback:
        src = ""
    reason = "not allowed by pg_hba.conf" if m[3] is not None else "no such user" if m[5] is not None else ("wrong user or password" if m[1] in ("password", "scram") else m[1])
    return Event(kind="login", src=src, target=_ip(field(msg, "aunox_from")), ok=False, user=(m[2] or m[4] or m[5] or "").lower()[:64],
                 method="PostgreSQL", name=str(msg.get("host") or "")[:64], extra={"system": "postgresql", "reason": reason})


def _event_time(msg: dict) -> int:
    """When it happened, for logs that are read from a store and may be old. Winlogbeat gives the exact time."""
    t = msg.get("timestamp")
    try:
        return int(float(t))
    except (TypeError, ValueError):
        pass
    try:
        return int(datetime.fromisoformat(str(t).replace("Z", "+00:00")).timestamp())
    except ValueError:
        return 0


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
        return windows_login(msg) or mssql_login(msg) or iis_login(msg) or postgresql_login(msg) or nextcloud_login(msg)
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
