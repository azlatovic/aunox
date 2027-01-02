#!/usr/bin/env python3
"""
aunox-anomaly: the log anomaly detector of Aurum NOX.

Logs come in, nothing is fetched: from the Vector inside aunox (one JSON line per log over TCP), or, without aunox,
straight from a Graylog output (GELF UDP), both on LISTEN_PORT. Every POLL_INTERVAL_SEC seconds it looks at what
arrived for:
  1. new kinds of messages (Drain3 templates), scored by the words they contain
       -> anomaly_type = new_template / new_template_for_source
  2. new identifier values where values are normally stable
       (words, codes, IP addresses, labelled numbers such as "port 22", "status=500")
       Plain numbers without a label (durations, sizes, uptimes, counters) are ignored.
       -> anomaly_type = param_new_value
  3. sudden increase of a known error / hardware message -> anomaly_type = error_spike
  4. unusual volume per source (spike / silence)          -> anomaly_type = volume_spike / volume_drop
Findings go to aunox (GELF UDP) and, if GELF_HOST is set, to a Graylog GELF TCP input.
"""
import faulthandler
import gzip
import hashlib
import ipaddress
import json
import logging
import math
import os
import pickle
import re
import signal
import socket
import socketserver
import threading
import time
import zlib
from collections import Counter, deque
from datetime import datetime, timezone

from drain3 import TemplateMiner
from drain3.file_persistence import FilePersistence
from drain3.masking import MaskingInstruction
from drain3.template_miner_config import TemplateMinerConfig

DETECTOR_NAME = "graylog-anomaly"
VERSION = "0.6.1"


# --------------------------------------------------------------------------- config
def env(name, default=None, cast=str):
    v = os.environ.get(name, default)
    if v is None or v == "":
        raise SystemExit(f"Missing environment variable: {name}")
    return cast(v)


def env_list(name, default):
    return [x.strip().lower() for x in os.environ.get(name, default).split(",") if x.strip()]


CFG = {
    "listen_port": env("LISTEN_PORT", "12210", int),
    "exclude": set(env_list("EXCLUDE_SOURCES", "")),              # log sources that are only noise
    "gelf_host": os.environ.get("GELF_HOST", "").strip(),         # findings also to Graylog; empty = off
    "gelf_port": env("GELF_PORT", "12201", int),
    "aunox_host": os.environ.get("AUNOX_HOST", "").strip(),      # empty = off
    "aunox_port": env("AUNOX_PORT", "12203", int),
    "poll": env("POLL_INTERVAL_SEC", "60", int),
    "max_queue": env("MAX_QUEUE", "200000", int),                  # logs waiting for the next look
    "bucket_min": env("VOLUME_BUCKET_MIN", "5", int),
    "volume_z": env("VOLUME_Z", "4", float),
    "volume_min": env("VOLUME_MIN_COUNT", "20", int),
    "spike_factor": env("SPIKE_FACTOR", "2", float),
    "vmax_decay": env("SPIKE_MAX_DECAY", "0.9995", float),
    "silence_min_expected": env("SILENCE_MIN_EXPECTED", "1", float),
    "silence_min_minutes": env("SILENCE_MIN_MINUTES", "30", float),
    "silence_gap_factor": env("SILENCE_GAP_FACTOR", "1.5", float),
    "volume_history_hours": env("VOLUME_HISTORY_HOURS", "24", float),
    "silence_learn_hours": env("SILENCE_LEARN_HOURS", "72", float),
    "error_spike_min": env("ERROR_SPIKE_MIN", "10", int),
    "param_min_seen": env("PARAM_MIN_SEEN", "50", int),
    "param_max_distinct": env("PARAM_MAX_DISTINCT", "10", int),
    "score_hw": env("SCORE_HARDWARE", "0.95", float),
    "score_err": env("SCORE_ERROR", "0.85", float),
    "score_warn": env("SCORE_WARNING", "0.7", float),
    "score_other": env("SCORE_OTHER", "0.4", float),
    "score_param": env("SCORE_PARAM_NEW_VALUE", "0.6", float),
    "kw_hw": env_list("KEYWORDS_HARDWARE",
                      "hardware error*,machine check,mce,edac,ecc,smart,smartd,i/o error*,io error*,"
                      "media error*,bad sector*,sector*,uncorrectable,degraded,raid*,disk fail*,drive fail*,"
                      "temperature,overheat*,thermal,fan,fans,fan speed,power supply,psu,ipmi*,nvme*,"
                      "ata error*,scsi error*,hard resetting link,link reset,battery,on battery,ups"),
    "kw_err": env_list("KEYWORDS_ERROR",
                       "error*,err,fail*,fatal,critical,crit,panic*,denied,refused,timeout,timed out,"
                       "unreachable,corrupt*,segfault,oom*,out of memory,killed,abort*,exception*,"
                       "unauthorized,authentication failure,invalid user,invalid password,bad password,locked out"),
    "kw_warn": env_list("KEYWORDS_WARNING",
                        "warn*,retry*,invalid,unable,cannot,can't,could not,not found,lost,down,reset,"
                        "reject*,blocked,deprecated"),
    "id_labels": set(env_list("ID_LABELS",
                              "port,sport,dport,srcport,dstport,spt,dpt,src,dst,proto,protocol,tcp,udp,icmp,"
                              "uid,gid,euid,eventid,event_id,status,code,errno,err,error,rc,exit,signal,vlan")),
    "silent_hours": env("LEARNING_SILENT_HOURS", "24", float),
    "learning_days": env("LEARNING_DAYS", "7", float),
    "cooldown_min": env("ALERT_COOLDOWN_MIN", "30", int),
    "max_alerts": env("MAX_ALERTS_PER_POLL", "50", int),
    "data_dir": env("DATA_DIR", "/data"),
    "log_level": env("LOG_LEVEL", "INFO"),
}

logging.basicConfig(level=CFG["log_level"], format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("detector")
logging.getLogger("drain3").setLevel(logging.WARNING)


# --------------------------------------------------------------------------- keywords
def kw_regex(words):
    """'fail*' = prefix (failed, failure...), 'err' = whole word only."""
    parts = []
    for w in words:
        if w.endswith("*"):
            parts.append(re.escape(w[:-1]))
        else:
            parts.append(re.escape(w) + r"(?![a-z0-9])")
    if not parts:
        return None
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(parts) + ")", re.IGNORECASE)


KW = [
    ("hardware", CFG["score_hw"], kw_regex(CFG["kw_hw"])),
    ("error", CFG["score_err"], kw_regex(CFG["kw_err"])),
    ("warning", CFG["score_warn"], kw_regex(CFG["kw_warn"])),
]


def severity(text):
    """Returns (score, category, matched_word) for the most severe keyword found."""
    for cat, score, rx in KW:
        if rx is None:
            continue
        m = rx.search(text or "")
        if m:
            return score, cat, m.group(0)
    return CFG["score_other"], "other", None


# --------------------------------------------------------------------------- drain3
MASKS = ["UUID", "IP", "EMAIL", "HEX", "NUM"]
PLACEHOLDER = re.compile(r"<(\*|" + "|".join(MASKS) + r")>")
LABEL_BEFORE = re.compile(r"([A-Za-z][A-Za-z0-9_\-]*)\s*[=:/#]?\s*$")
HAS_LETTER = re.compile(r"[A-Za-z]")
HEX_NUM = re.compile(r"0[xX][0-9a-fA-F]+|(?=[0-9a-fA-F]*[0-9])(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{8,}")


def value_kind(val, mask, label):
    """What a value is; None = ignore. Plain and hex numbers count only with a label from ID_LABELS."""
    labelled = bool(label) and label in CFG["id_labels"]
    if mask == "IP":
        return "ip"
    if HEX_NUM.fullmatch(val) or mask == "HEX":
        return "labelled" if labelled else None
    if HAS_LETTER.search(val):
        return "word"
    return "labelled" if labelled else None


def build_miner():
    c = TemplateMinerConfig()
    c.drain_sim_th = 0.4
    c.drain_depth = 4
    c.drain_max_children = 100
    c.drain_max_clusters = 10000
    c.parametrize_numeric_tokens = True
    c.mask_prefix = "<"
    c.mask_suffix = ">"
    b, e = r"((?<=[^A-Za-z0-9])|^)", r"((?=[^A-Za-z0-9])|$)"
    c.masking_instructions = [
        MaskingInstruction(b + r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})" + e, "UUID"),
        MaskingInstruction(b + r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(:\d+)?" + e, "IP"),
        MaskingInstruction(b + r"([\w.+-]+@[\w-]+\.[\w.-]+)" + e, "EMAIL"),
        MaskingInstruction(b + r"(0x[a-fA-F0-9]+|[a-fA-F0-9]{16,})" + e, "HEX"),
        MaskingInstruction(b + r"([\-\+]?\d+(\.\d+)?)" + e, "NUM"),
    ]
    c.snapshot_interval_minutes = 10
    c.snapshot_compress_state = True
    path = os.path.join(CFG["data_dir"], "drain3_state.bin")
    return TemplateMiner(FilePersistence(path), c)


def placeholder_info(tmpl):
    """For each placeholder in the template: (mask_name, label_before_it or None)."""
    out = []
    for m in PLACEHOLDER.finditer(tmpl):
        before = tmpl[max(0, m.start() - 30):m.start()]
        lm = LABEL_BEFORE.search(before)
        out.append((m.group(1), lm.group(1).lower() if lm else None))
    return out


def values_in(tmpl, text):
    """What stands in the place of each placeholder, or None if the text does not fit the template.
    Drain3's own extract_parameters() builds a pattern with one ".+?" per placeholder. When such a pattern does not
    fit, a blank at the end of the line is enough, trying all the ways to divide the line can take years. Looking for
    the fixed parts one after another finds the same values and takes one pass."""
    text = " ".join(text.split())
    fixed = re.split(r"<(?:\*|" + "|".join(MASKS) + r")>", " ".join(tmpl.split()))
    if len(fixed) == 1:
        return [] if fixed[0] == text else None
    if not text.startswith(fixed[0]):
        return None
    out, at = [], len(fixed[0])
    for part in fixed[1:-1]:
        end = text.find(part, at + 1)                       # every value has at least one character
        if end < 0:
            return None
        out.append(text[at:end])
        at = end + len(part)
    end = len(text) - len(fixed[-1])
    if end <= at or not text.endswith(fixed[-1]):
        return None
    return out + [text[at:end]]


# --------------------------------------------------------------------------- state
class State:
    def __init__(self):
        self.started = time.time()
        self.last_to = None              # end of last processed window (epoch)
        self.src_cluster = {}            # (source, cluster_id) -> count
        self.vol = {}                    # source -> {"g": [m,v,n], "h": {hour: [m,v,n]}}
        self.params = {}                 # (source, cluster_id, tmpl_hash, idx) -> dict
        self.err_bucket = Counter()      # (source, cluster_id) -> count in current bucket
        self.err_vol = {}                # (source, cluster_id) -> [m,v,n]
        self.templates = {}              # cluster_id -> last known template
        self.first_seen = {}             # source -> epoch first seen (volume history)
        self.vmax = {}                   # source -> slowly decaying max messages per window
        self.silence_start = {}          # source -> epoch when current silence started
        self.silence_alerted = {}        # source -> already alerted for this silence
        self.max_gap = {}                # source -> longest normal pause in minutes
        self.gap_since = {}              # source -> epoch when pause learning started
        self.ip_src = {}                 # address -> {source: last seen}; tells whose logs come from where
        self.cooldown = {}               # key -> epoch of last alert
        self.bucket = Counter()
        self.bucket_start = None
        self.hour_processed = 0
        self.hour_anomalies = 0
        self.last_heartbeat = 0.0


def state_path():
    return os.path.join(CFG["data_dir"], "state.pkl")


def load_state():
    try:
        with open(state_path(), "rb") as f:
            st = pickle.load(f)
    except FileNotFoundError:
        log.info("No saved state - learning from scratch")
        return State()
    log.info("Loaded saved state (started %s)", datetime.fromtimestamp(st.started).isoformat())
    # migration from older versions
    for attr, default in (("err_bucket", Counter()), ("err_vol", {}), ("templates", {}),
                          ("first_seen", {}), ("vmax", {}), ("silence_start", {}),
                          ("silence_alerted", {}), ("max_gap", {}), ("gap_since", {}), ("ip_src", {})):
        if not hasattr(st, attr):
            setattr(st, attr, default)
    # v0.4: start the "highest normal volume" from what was learned so far (mean + 3 sd per hour)
    if not st.vmax:
        for src, vs in st.vol.items():
            hs = [h for h in vs.get("h", {}).values() if h]
            if hs:
                st.vmax[src] = max(m + 3 * math.sqrt(max(v, 0)) for m, v, _ in hs)
                st.first_seen[src] = st.started
        if st.vmax:
            log.info("Migration to v%s: volume maximum initialised for %d sources from learned data",
                     VERSION, len(st.vmax))
    old = [k for k in st.params if len(k) != 4]
    if old:
        for k in old:
            del st.params[k]
        log.info("Migration to v%s: value statistics are now per source - relearning %d positions",
                 VERSION, len(old))
    return st


def save_state(st):
    tmp = state_path() + ".tmp"
    with open(tmp, "wb") as f:
        pickle.dump(st, f)
    os.replace(tmp, state_path())


# --------------------------------------------------------------------------- input
def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Inbox:
    """Logs received since the last look. When it is full the oldest go, and the log says so."""

    def __init__(self):
        self.rows = deque(maxlen=CFG["max_queue"])
        self.dropped = self.bad = 0

    def put(self, msg):
        """msg: a GELF message, or the short form aunox sends: source, message, from, timestamp."""
        if not isinstance(msg, dict):
            self.bad += 1
            return
        def f(name):
            v = msg.get("_" + name)
            return msg.get(name) if v is None else v
        if f("anomaly_detector") or f("aunox_rule") or f("nf_src_address"):     # our own words, and NetFlow
            return
        text = msg.get("message") or msg.get("short_message") or msg.get("full_message")
        source = str(msg.get("source") or msg.get("host") or "unknown")
        if not text or source.lower() in CFG["exclude"]:
            return
        if len(self.rows) == self.rows.maxlen:
            self.dropped += 1
        self.rows.append({"source": source, "message": str(text), "timestamp": msg.get("timestamp"),
                          "from": msg.get("from") or f("aunox_from") or f("gl2_remote_ip")})

    def take(self):
        out = []
        while self.rows:
            out.append(self.rows.popleft())
        return out


class Lines(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            if line.strip():
                try:
                    self.server.inbox.put(json.loads(line))
                except ValueError:
                    self.server.inbox.bad += 1


class LineServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def unpack(data):
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    return zlib.decompress(data) if data[:1] == b"\x78" else data


def udp_loop(sock, inbox):
    """GELF over UDP, whole or in chunks."""
    parts = {}
    while True:
        data, addr = sock.recvfrom(65536)
        try:
            if data[:2] == b"\x1e\x0f" and len(data) > 12:
                key, seq, total = (addr[0], data[2:10]), data[10], data[11]
                now = time.monotonic()
                if len(parts) > 1000:
                    parts = {k: v for k, v in parts.items() if now - v[0] < 5}
                got = parts.setdefault(key, (now, {}))[1]
                got[seq] = data[12:]
                if len(got) < total:
                    continue
                del parts[key]
                data = b"".join(got[i] for i in range(total))
            inbox.put(json.loads(unpack(data)))
        except (ValueError, KeyError, OSError, zlib.error, EOFError):
            inbox.bad += 1


def listen():
    inbox = Inbox()
    srv = LineServer(("0.0.0.0", CFG["listen_port"]), Lines)
    srv.inbox = inbox
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.bind(("0.0.0.0", CFG["listen_port"]))
    threading.Thread(target=udp_loop, args=(sock, inbox), daemon=True).start()
    return inbox


# --------------------------------------------------------------------------- output
def send_gelf(messages):
    if not CFG["gelf_host"] or not messages:
        return
    with socket.create_connection((CFG["gelf_host"], CFG["gelf_port"]), timeout=10) as s:
        for m in messages:
            s.sendall(json.dumps(m, ensure_ascii=False).encode("utf-8") + b"\0")


AUNOX_FIELDS = ("version", "host", "short_message", "_anomaly_detector", "_anomaly_type", "_anomaly_score",
                "_anomaly_learning", "_severity", "_sample_message", "_template", "_param_values", "_source_ip", "_observed",
                "_detector_version", "_phase")


def send_aunox(messages):
    """Best effort: UDP never blocks, and a missing Aurum NOX never disturbs the detector."""
    if not CFG["aunox_host"] or not messages:
        return
    try:
        info = socket.getaddrinfo(CFG["aunox_host"], CFG["aunox_port"], type=socket.SOCK_DGRAM)[0]
        with socket.socket(info[0], socket.SOCK_DGRAM) as s:
            for m in messages:
                small = {k: (m[k][:500] if isinstance(m[k], str) else m[k]) for k in AUNOX_FIELDS if k in m}
                s.sendto(zlib.compress(json.dumps(small, ensure_ascii=False).encode("utf-8")), info[4])
    except OSError as e:
        log.warning("Aurum NOX %s:%s: %s", CFG["aunox_host"], CFG["aunox_port"], e)


def remote_ip(v):
    try:
        a = ipaddress.ip_address(str(v or "").strip())
    except ValueError:
        return None
    return None if a.is_loopback or a.is_unspecified else str(a)


# --------------------------------------------------------------------------- detector
class Detector:
    def __init__(self):
        os.makedirs(CFG["data_dir"], exist_ok=True)
        self.miner = build_miner()
        self.st = load_state()
        self.pending = []
        self.inbox = listen()
        self.up = time.time()
        self.heard = set()               # sources heard since this start; only they can fall silent

    # ---- learning phases
    def phase(self):
        age = time.time() - self.st.started
        if age < CFG["silent_hours"] * 3600:
            return "silent"
        if age < CFG["learning_days"] * 86400:
            return "learning"
        return "active"

    # ---- the address a source's logs come from; none if a relay sends logs of several sources
    def source_ip(self, source):
        week = time.time() - 7 * 86400
        best = None
        for ip, srcs in self.st.ip_src.items():
            live = [s for s, t in srcs.items() if t >= week]
            if live == [source] and (best is None or srcs[source] > best[1]):
                best = (ip, srcs[source])
        return best[0] if best else None

    # ---- report an anomaly
    def report(self, kind, source, score, text, key_extra="", **fields):
        now = time.time()
        key = f"{kind}|{source}|{key_extra}"
        last = self.st.cooldown.get(key)
        if last and now - last < CFG["cooldown_min"] * 60:
            return
        self.st.cooldown[key] = now
        ph = self.phase()
        if ph == "silent":
            return
        msg = {
            "version": "1.1",
            "host": source or "unknown",
            "short_message": text[:1000],
            "_anomaly_detector": DETECTOR_NAME,
            "_anomaly_type": kind,
            "_anomaly_score": round(float(score), 3),
            "_anomaly_learning": "true" if ph == "learning" else "false",
        }
        fields["source_ip"] = self.source_ip(source)
        for k, v in fields.items():
            if v is None:
                continue
            msg["_" + k] = v if isinstance(v, (int, float)) else str(v)[:2000]
        self.pending.append(msg)
        self.st.hour_anomalies += 1

    # ---- process one message
    def process(self, row):
        src = str(row.get("source") or "unknown")
        text = str(row.get("message") or "")[:2000]
        if not text:
            return
        self.heard.add(src)
        self.st.bucket[src] += 1
        self.st.bucket["ALL_SOURCES"] += 1
        self.st.hour_processed += 1

        res = self.miner.add_log_message(text)
        cid = res["cluster_id"]
        tmpl = res["template_mined"]
        old_tmpl = self.st.templates.get(cid)
        self.st.templates[cid] = tmpl
        size = res["cluster_size"]
        pair = (src, cid)
        seen = self.st.src_cluster.get(pair, 0)
        self.st.src_cluster[pair] = seen + 1

        sev, cat, word = severity(text)
        if cat in ("hardware", "error"):
            self.st.err_bucket[pair] += 1

        common = dict(cluster_id=cid, template=tmpl, severity=cat, matched_word=word,
                      sample_message=text[:500], orig_timestamp=row.get("timestamp"))
        if res["change_type"] == "cluster_created":
            self.report("new_template", src, sev, f"New message type on {src} [{cat}]: {text[:300]}",
                        key_extra=str(cid), **common)
            return
        if seen == 0 and size > 1:
            self.report("new_template_for_source", src, max(0.3, sev - 0.1),
                        f"Known message type seen for the first time on {src} [{cat}]: {text[:300]}",
                        key_extra=str(cid), cluster_size=size, **common)

        # all new values in this message -> ONE anomaly
        findings = []
        if res["change_type"] == "cluster_template_changed" and old_tmpl:
            findings += self.check_template_change(old_tmpl, tmpl, text)
        findings += self.check_params(src, cid, tmpl, text)
        if findings:
            best = max(findings, key=lambda f: f["score"])
            parts = []
            for f in findings[:5]:
                lbl = f"{f['label']} " if f["label"] else ""
                parts.append(f"{lbl}'{f['value']}' (usually: {f['known']})")
            more = f" +{len(findings) - 5} more" if len(findings) > 5 else ""
            noun = "value" if len(findings) == 1 else "values"
            values = sorted(f["value"] for f in findings)
            self.report("param_new_value", src, best["score"],
                        f"New {noun} on {src}: " + "; ".join(parts) + more,
                        key_extra=f"{cid}|" + "|".join(values)[:300], cluster_id=cid, template=tmpl,
                        param_count=len(findings), param_kind=best["kind"], param_label=best["label"],
                        param_value=best["value"], param_values=" | ".join(values),
                        param_known=best["known"], severity=best["cat"], matched_word=best["word"],
                        sample_message=text[:500], orig_timestamp=row.get("timestamp"))

    @staticmethod
    def finding(kind, label, value, known):
        vsev, vcat, vword = severity(value)
        score = max(CFG["score_param"], vsev if vcat != "other" else 0)
        return {"kind": kind, "label": label, "value": value, "known": known,
                "score": score, "cat": vcat, "word": vword}

    # ---- a fixed word in a known template got replaced (e.g. "status OK" -> "status FAILED")
    def check_template_change(self, old_tmpl, tmpl, text):
        out = []
        old_t, new_t = old_tmpl.split(), tmpl.split()
        msg_t = self.miner.masker.mask(text).split()
        if not (len(old_t) == len(new_t) == len(msg_t)):
            return out
        for i, (o, n, v) in enumerate(zip(old_t, new_t, msg_t)):
            if n != "<*>" or o == "<*>" or PLACEHOLDER.fullmatch(o):
                continue
            prev = new_t[i - 1] if i > 0 else ""
            label = prev.rstrip("=:/#").lower() if HAS_LETTER.search(prev) and not PLACEHOLDER.fullmatch(prev) else None
            kind = value_kind(v, None, label)
            if kind in (None, "ip"):
                continue
            out.append(self.finding(kind, label, v, o))
        return out

    # ---- identifier values inside a template
    def check_params(self, src, cid, tmpl, text):
        out = []
        params = values_in(tmpl, text)
        if not params:
            return out
        info = placeholder_info(tmpl)
        th = hashlib.md5(tmpl.encode("utf-8")).hexdigest()[:8]
        for i, p in enumerate(params):
            val = p.strip()
            mask, label = info[i]
            kind = value_kind(val, mask, label)
            if kind is None:
                continue                     # plain / hex number without a label -> ignored
            key = (src, cid, th, i)
            ps = self.st.params.get(key)
            if ps is None:
                ps = {"n": 0, "vals": Counter(), "overflow": False}
                self.st.params[key] = ps
            if (ps["n"] >= CFG["param_min_seen"] and not ps["overflow"]
                    and len(ps["vals"]) <= CFG["param_max_distinct"] and val not in ps["vals"]):
                known = ", ".join(v for v, _ in ps["vals"].most_common(5))
                out.append(self.finding(kind, label, val, known))
            ps["n"] += 1
            if not ps["overflow"]:
                ps["vals"][val] += 1
                if len(ps["vals"]) > 200:
                    ps["overflow"] = True
                    ps["vals"] = Counter()
        return out

    # ---- volume
    @staticmethod
    def ew(stat, x, alpha):
        if stat is None:
            return [float(x), 0.0, 1]
        m, v, n = stat
        d = x - m
        return [m + alpha * d, (1 - alpha) * (v + alpha * d * d), n + 1]

    @staticmethod
    def zscore(x, m, v):
        sd = max(math.sqrt(max(v, 0)), math.sqrt(max(m, 1)), 1.0)
        return (x - m) / sd

    def evaluate_volume(self, bucket_start, bucket_end):
        """volume_spike: more than SPIKE_FACTOR x the most ever seen from this source in one window.
        volume_drop: silent longer than SILENCE_GAP_FACTOR x the longest normal pause ever seen
        (and at least SILENCE_MIN_MINUTES). Bursty sources (Windows event logs) stay quiet."""
        st = self.st
        now = bucket_end
        hist_sec = CFG["volume_history_hours"] * 3600
        # not one log from anybody: the feed is down, not every source at once. Nothing is learned from that
        # time, and only one finding tells about it.
        dead = not st.bucket.get("ALL_SOURCES")
        for src in set(st.vol) | set(st.bucket):
            if src != "ALL_SOURCES" and (dead or src not in self.heard):
                st.silence_start[src] = None
                continue
            x = st.bucket.get(src, 0)
            vs = st.vol.setdefault(src, {"g": None, "h": {}})
            first = st.first_seen.setdefault(src, now)
            mature = now - first >= hist_sec

            # ---- spike
            vmax = st.vmax.get(src, 0.0)
            if (mature and vmax > 0 and x >= CFG["volume_min"] and x > CFG["spike_factor"] * vmax):
                self.report("volume_spike", src, 0.85,
                            f"Volume spike on {src}: {x} messages in {CFG['bucket_min']} min "
                            f"(highest normal before: {vmax:.0f})",
                            key_extra="spike", observed=x, normal_max=round(vmax, 1),
                            window_min=CFG["bucket_min"])
            else:
                st.vmax[src] = max(vmax * CFG["vmax_decay"], float(x))

            # ---- silence (first SILENCE_LEARN_HOURS per source: only learn the normal pauses)
            gap_learned = now - st.gap_since.setdefault(src, now) >= CFG["silence_learn_hours"] * 3600
            g = vs["g"]
            active = g is not None and g[0] >= CFG["silence_min_expected"]
            if x == 0:
                if st.silence_start.get(src) is None:
                    st.silence_start[src] = bucket_start
                gap_min = (now - st.silence_start[src]) / 60
                limit = max(CFG["silence_min_minutes"], st.max_gap.get(src, 0.0) * CFG["silence_gap_factor"])
                if gap_learned and active and gap_min >= limit and not st.silence_alerted.get(src):
                    st.silence_alerted[src] = True
                    self.report("volume_drop", src, 0.8,
                                f"Source {src} went silent: no messages for {gap_min:.0f} min "
                                f"(longest normal pause: {st.max_gap.get(src, 0.0):.0f} min)",
                                key_extra=str(int(st.silence_start[src])), silent_min=round(gap_min),
                                normal_max_pause_min=round(st.max_gap.get(src, 0.0)),
                                expected=round(g[0], 1), window_min=CFG["bucket_min"])
            else:
                start = st.silence_start.get(src)
                if start is None and st.silence_alerted.get(src):      # it came back while we were off
                    self.report("volume_restored", src, 0.3, f"Source {src} is sending again", key_extra="restart")
                if start is not None:
                    gap_min = (bucket_start - start) / 60
                    if st.silence_alerted.get(src):
                        self.report("volume_restored", src, 0.3,
                                    f"Source {src} is sending again after {gap_min:.0f} min of silence",
                                    key_extra=str(int(start)), silent_min=round(gap_min))
                    else:
                        st.max_gap[src] = max(st.max_gap.get(src, 0.0), gap_min)
                st.silence_start[src] = None
                st.silence_alerted[src] = False

            vs["g"] = self.ew(vs["g"], x, 0.05)

        if dead:
            self.st.err_bucket = Counter()
            return
        # per known error / hardware message type
        for pair in set(self.st.err_vol) | set(self.st.err_bucket):
            x = self.st.err_bucket.get(pair, 0)
            base = self.st.err_vol.get(pair)
            if base and base[2] >= 12:
                m, v, _ = base
                z = self.zscore(x, m, v)
                if x >= CFG["error_spike_min"] and z >= CFG["volume_z"]:
                    src, cid = pair
                    cl = self.miner.drain.id_to_cluster.get(cid) if hasattr(self.miner.drain, "id_to_cluster") else None
                    tmpl = cl.get_template() if cl else ""
                    sev, cat, word = severity(tmpl)
                    self.report("error_spike", src, max(sev, 0.85),
                                f"Error spike on {src}: {x} x '{tmpl[:200]}' in {CFG['bucket_min']} min (expected ~{m:.1f})",
                                key_extra=str(cid), cluster_id=cid, template=tmpl, severity=cat,
                                matched_word=word, observed=x, expected=round(m, 2), z=round(z, 1),
                                window_min=CFG["bucket_min"])
            self.st.err_vol[pair] = self.ew(base, x, 0.05)
        self.st.err_bucket = Counter()

    # ---- heartbeat
    def heartbeat(self):
        now = time.time()
        if now - self.st.last_heartbeat < 3600:
            if now - self.up > 300:
                return
            hello = True            # just started: aunox may not be up yet, so keep telling it for a while
        else:
            hello = False
        msg = {
            "version": "1.1", "host": DETECTOR_NAME,
            "short_message": f"Detector alive (v{VERSION}): {self.st.hour_processed} messages, "
                             f"{self.st.hour_anomalies} anomalies in the last hour",
            "_anomaly_detector": DETECTOR_NAME, "_anomaly_type": "heartbeat", "_anomaly_score": 0,
            "_anomaly_learning": "false" if self.phase() == "active" else "true",
            "_detector_version": VERSION, "_phase": self.phase(), "_processed": self.st.hour_processed,
            "_anomalies": self.st.hour_anomalies, "_templates": len(self.miner.drain.clusters),
            "_sources": len(self.st.vol),
        }
        if hello:
            send_aunox([msg])
            return
        self.pending.append(msg)
        self.st.last_heartbeat = now
        old = now - 7 * 86400
        self.st.ip_src = {ip: s for ip, s in ((ip, {k: t for k, t in v.items() if t >= old}) for ip, v in self.st.ip_src.items()) if s}
        self.st.hour_processed = 0
        self.st.hour_anomalies = 0

    # ---- one cycle
    def cycle(self):
        to = time.time()
        frm = self.st.last_to or to
        if to - frm > max(180, 3 * CFG["poll"]):       # we were off: that gap says nothing about the sources
            log.info("Not running for %.0f min - silence and volume start over", (to - frm) / 60)
            self.st.bucket, self.st.bucket_start = Counter(), to
            self.st.silence_start = {}
        rows = self.inbox.take()
        if self.inbox.dropped:
            log.warning("%d logs dropped: more arrived than MAX_QUEUE holds", self.inbox.dropped)
            self.inbox.dropped = 0
        for row in rows:                 # first who sends from where, then the messages
            ip = remote_ip(row["from"])
            if ip:
                self.st.ip_src.setdefault(ip, {})[row["source"]] = to
        for row in rows:
            self.process(row)
        self.st.last_to = to

        if self.st.bucket_start is None:
            self.st.bucket_start = frm
        if to - self.st.bucket_start >= CFG["bucket_min"] * 60:
            self.evaluate_volume(self.st.bucket_start, to)
            self.st.bucket = Counter()
            self.st.bucket_start = to

        self.heartbeat()
        self.pending.sort(key=lambda m: -m.get("_anomaly_score", 0))
        out = self.pending[: CFG["max_alerts"]]
        extra = len(self.pending) - len(out)
        if extra > 0:
            out.append({"version": "1.1", "host": DETECTOR_NAME,
                        "short_message": f"Too many anomalies in one cycle - {extra} not sent",
                        "_anomaly_detector": DETECTOR_NAME, "_anomaly_type": "alert_flood",
                        "_anomaly_score": 0.5, "_dropped": extra,
                        "_anomaly_learning": "false" if self.phase() == "active" else "true"})
        send_aunox(out)
        self.pending = []
        try:
            send_gelf(out)
        except OSError as e:             # aunox has them; Graylog gets the next ones
            log.warning("Graylog %s:%s: %s", CFG["gelf_host"], CFG["gelf_port"], e)
        save_state(self.st)
        log.info("Window %s - %s: %d messages, %d sent, phase=%s, templates=%d",
                 iso(frm), iso(to), len(rows), len(out), self.phase(), len(self.miner.drain.clusters))


def main():
    det = Detector()
    det.st.last_heartbeat = 0.0          # say hello right after a start or an upgrade
    running = {"on": True}

    def stop(*_):
        running["on"] = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    log.info("Start v%s: listening on %s (JSON lines over TCP, GELF over UDP), findings to aunox=%s graylog=%s, phase=%s",
             VERSION, CFG["listen_port"], f"{CFG['aunox_host']}:{CFG['aunox_port']}" if CFG["aunox_host"] else "off",
             f"{CFG['gelf_host']}:{CFG['gelf_port']}" if CFG["gelf_host"] else "off", det.phase())
    while running["on"]:
        t0 = time.time()
        faulthandler.dump_traceback_later(600, exit=True)     # a cycle takes seconds; stuck = say where, end, and Docker starts it again
        try:
            det.cycle()
        except Exception as e:  # noqa: BLE001
            log.error("Error in cycle: %s", e)
        faulthandler.cancel_dump_traceback_later()
        while running["on"] and time.time() - t0 < CFG["poll"]:
            time.sleep(1)
    save_state(det.st)
    log.info("Stopped, state saved")


if __name__ == "__main__":
    main()
