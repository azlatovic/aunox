"""Settings: one YAML file in the data directory, defaults for everything else."""

from __future__ import annotations

import copy
import ipaddress
import os
import secrets
import threading
from pathlib import Path
from typing import Any

import yaml

DATA_DIR = Path(os.environ.get("AUNOX_DATA", "/data"))
CONFIG_FILE = DATA_DIR / "aunox.yaml"

DEFAULTS: dict[str, Any] = {
    "site": {"name": "", "admin_password": ""},   # admin_password holds a PBKDF2 hash, never plain text
    "ui": {"lang": "en", "max_internet_nodes": 30, "new_host_minutes": 20, "max_alarm_targets_shown": 10},
    "ports": {"http": 8090, "events": 12201, "flows": 12202, "findings": 12203},
    "flows": {
        "engine": "auto",            # auto | vector | python
        "batch_seconds": 10,
        # flows to these destination ports are background noise, not communication
        "ignore_ports": [53, 67, 68, 123, 137, 138, 161, 162, 1900, 5353, 5678, 10001],
        "show_attempts": False, "ignore_hosts": [],          # e.g. the Zabbix server: monitoring is not communication
    },
    # pages of web applications that take logins, as IIS writes them; * at the end = everything that begins so
    "web": {"login_paths": ["/login", "/account/login", "/user/login", "/api/login", "/api/auth/login", "/api/v1/auth/login", "/wp-login.php"]},
    # the same address on the Internet at even intervals (see regular.py)
    "regular": {"enabled": True, "learn_days": 7, "min_hours": 4, "min_contacts": 12, "max_bytes": 50000, "keep_days": 60},
    "updates": {"check": True},      # ask GitHub for the newest version when the settings page opens
    # Graylog addresses allowed to send GELF; empty = accept from anyone
    "senders": [],
    # Internal networks with display names. Addresses outside them and outside
    # private ranges are shown in the "Internet" group.
    "networks": [],
    "hosts": {},                     # ip -> fixed display name
    # ip -> role: monitoring (Zabbix, Graylog), router (gateways, NAT), scanner (your own scanners)
    "roles": {},
    # routers by NetFlow exporter address: {"192.0.2.1": {"model": "..."}}; the model is shown only once you set it
    # services shown by name: [{"name": "cloud.example.com", "label": "Cloud"}]; their addresses come from DNS.
    # services_dns: a second DNS server to ask, for names with another address outside (split DNS)
    "services": [],
    "services_dns": "",
    "routers": {},
    # virtual machines placed on a hypervisor by hand: {"192.0.2.40": "192.0.2.13"}; beats the automatic guess
    "vms": {},
    "detection": {
        "failed_logins": {"count": 3, "window_s": 120},
        "password_spraying": {"users": 3, "window_s": 120},
        # one account tried from many addresses; accounts are counted per site (networks[].site), never across sites
        "account_attack": {"sources": 5, "window_s": 3600},
        "vertical_scan": {"ports": 15, "window_s": 60},
        "horizontal_scan": {"hosts": 10, "window_s": 60},
        # from the log of IIS: one address sends a login form this often, or asks for this many pages that do not exist
        "web_logins": {"count": 10, "window_s": 300},
        "web_scan": {"pages": 20, "window_s": 300},
        "probe_max_bytes_per_flow": 300,   # flows this small count as probes in scan rules
        "alarm_quiet_minutes": 10,         # an alarm closes after this long without new evidence
        # a successful login after this many failed ones from inside is taken for a guessed password (from outside: any alarm)
        "guessed_min_fails": 8,
        "ignore_sources": [],              # addresses that never raise alarms (own scanners, monitoring)
        "outbound_internet_scans": False,  # internal host -> many Internet addresses is normal browsing, not a scan
        "max_targets_stored": 200,         # per alarm; the rest is only counted
    },
    # Microsoft 365 sign-ins (cloudlogs2gelf): people mistype more there and an office shares one address
    "m365": {
        "failed_logins": {"count": 10, "window_s": 900},
        "password_spraying": {"users": 5, "window_s": 900},
        "slow_spraying": {"users": 8, "window_s": 86400},
        "account_attack": {"sources": 5, "window_s": 3600},
        "office_users": 3,                 # an address this many people signed in from is their office ...
        "office_factor": 2,                # ... and gets limits this many times higher
        "late_hours": 24,                  # older events are listed but raise no alarm
    },
    "tenants": {},                         # Microsoft 365 tenant id -> site, where the names differ
    # findings of the log anomaly detector: marked on the graph from this score on; log_sources links a source
    # name in the logs to a host by hand: {"mail": "192.0.2.25"}
    "detector": {"enabled": True, "min_score": 0.7, "keep_days": 7},
    "log_sources": {},
    # alarms sent to other systems, from this level on (1 reconnaissance ... 4 serious); off until switched on
    "outputs": {
        # http: delivered only when Graylog answers 202; key: made by aunox, carried by the content pack "alarms"
        "graylog": {"enabled": False, "host": "", "port": 12203, "protocol": "http", "min_level": 2, "key": "", "key_rev": 0,
                    # mail_to: who gets the mails of the content pack "mail"; url: this page, for links in alarms
                    "mail_to": [], "mail_rev": 0, "url": "",
                    # the content pack "logs" as it was downloaded last: Graylog wants a new number for every change
                    "pack_hash": "", "pack_rev": 0},
        "webhook": {"enabled": False, "url": "", "min_level": 3},
    },
    # the scheme on the settings page: this aunox as Graylog reaches it, the Graylog with NetFlow, the page of
    # cloudlogs2gelf. Only shown and written into content packs; the Graylog with the logs is outputs.graylog.host
    "links": {"aunox": "", "netflow": "", "cloudlogs": ""},
    # learned normal traffic: after learn_days, traffic never seen before is "new behaviour"
    "baseline": {"enabled": True, "learn_days": 7, "normal_after_days": 2, "keep_days": 30, "keep_marked_days": 365,
                 # administration: SSH, Telnet, RDP, VNC, WinRM, WinBox, MikroTik API, Proxmox
                 "admin_ports": [22, 23, 3389, 5900, 5901, 5985, 5986, 8291, 8728, 8729, 8006],
                 "max_entries": 200000, "events": True},
    # reverse DNS (PTR) names for addresses on the graph, cached by the record's TTL
    "rdns": {"enabled": True, "per_second": 2, "attackers": False, "internal": False,
             "min_ttl": 3600, "max_ttl": 86400, "retry": 1800, "server": ""},
    "archives": {
        "a": {"step_s": 60, "slots": 60},      # 1 h by minute, per host pair and port
        "b": {"step_s": 300, "slots": 96},     # 8 h by 5 min, per host pair
        "c": {"step_s": 900, "slots": 96},     # 24 h by 15 min, per host
        "status_hours": 24,
        "fold_bytes": 200000,                  # Internet peers below this per slot are folded in B and C
    },
}

_lock = threading.Lock()

# address ranges treated as internal even when not listed in "networks"
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


class Settings:
    def __init__(self, path: Path = CONFIG_FILE):
        self.path = path
        self._handed = path.with_name("new-password")
        self.data: dict[str, Any] = copy.deepcopy(DEFAULTS)
        self.ingest_token = secrets.token_urlsafe(24)   # shared only with the built-in Vector
        self.reload()
        self.take_password()

    # The command line runs beside the server, which holds all settings in memory and would write the old password back.
    # So the command line leaves the new one (its hash; empty = ask on the setup page) in a file, and the server takes it.
    def hand_over_password(self, hashed: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._handed.with_suffix(".tmp")
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(hashed)
        os.replace(tmp, self._handed)

    def take_password(self) -> bool:
        """True if the command line has changed the password since the last call."""
        try:
            hashed = self._handed.read_text()
        except FileNotFoundError:
            return False
        self.data["site"]["admin_password"] = hashed
        self.save()
        self._handed.unlink(missing_ok=True)
        return True

    def reload(self) -> None:
        raw: dict = {}
        if self.path.exists():
            with self.path.open() as f:
                raw = yaml.safe_load(f) or {}
        self.data = _merge(DEFAULTS, raw)
        self._nets = []
        for n in self.data.get("networks") or []:
            try:
                self._nets.append((ipaddress.ip_network(str(n["cidr"]), strict=False), str(n.get("name", ""))))
            except (ValueError, KeyError):
                continue
        self._nets.sort(key=lambda x: x[0].prefixlen, reverse=True)
        # their broadcast addresses: nobody lives there (a /31 or /32 has none)
        self.broadcasts = {str(n.broadcast_address) for n, _ in self._nets if n.version == 4 and n.prefixlen < 31}
        self._groups: dict[str, tuple[str, str, bool]] = {}   # address -> group, cleared when networks change

    def save(self) -> None:
        with _lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            with tmp.open("w") as f:
                yaml.safe_dump(self.data, f, sort_keys=False, allow_unicode=True)
            os.replace(tmp, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        self.reload()

    def __getitem__(self, key: str) -> Any:
        return self.data[key]

    # ---- networks -------------------------------------------------------
    def group_of(self, ip: str) -> tuple[str, str, bool]:
        """Return (group id, label, internal) for an address (cached: the graph asks this very often)."""
        g = self._groups.get(ip)
        if g is None:
            if len(self._groups) > 200000:
                self._groups = {}
            g = self._groups[ip] = self._group_of(ip)
        return g

    def site_of_group(self, gid: str) -> str:
        """The site (company, location) a network belongs to: set in Objects, or taken from a name like "Site - network"."""
        for n in self.data["networks"] or []:
            if str(n.get("cidr")) == gid:
                if n.get("site") is not None:
                    return str(n["site"])
                name = str(n.get("name") or "")
                return name.split(" - ", 1)[0].strip() if " - " in name else ""
        return ""

    def sites(self) -> list[str]:
        return sorted({self.site_of_group(str(n.get("cidr"))) for n in self.data["networks"] or []} - {""})

    def site_of(self, ip: str) -> str:
        return self.site_of_group(self.group_of(ip)[0]) if ip else ""

    def _group_of(self, ip: str) -> tuple[str, str, bool]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ("net", "Internet", False)
        for net, name in self._nets:
            if addr in net:
                gid = str(net)
                return (gid, f"{net}" + (f" · {name}" if name else ""), True)
        if any(addr in n for n in PRIVATE):
            if addr.version == 4:
                net = ipaddress.ip_network(f"{ip}/24", strict=False)
                return (str(net), str(net), True)
            return ("v6-local", "IPv6 local", True)
        return ("net", "Internet", False)

    def is_internal(self, ip: str) -> bool:
        return self.group_of(ip)[2]

    def role(self, ip: str) -> str:
        return str((self.data.get("roles") or {}).get(ip, ""))

    def sender_allowed(self, ip: str) -> bool:
        allowed = self.data.get("senders") or []
        return not allowed or ip in allowed or ip == "127.0.0.1"

    @property
    def configured(self) -> bool:
        return bool(self.data["site"].get("admin_password"))
