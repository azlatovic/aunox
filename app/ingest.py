"""UDP listeners for GELF from Graylog, and the built-in Vector for flows."""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import signal
import time
from pathlib import Path

from .findings import finding_from_message
from .gelf import CHUNK_MAGIC, ChunkBuffer, decode_payload
from .m365 import is_m365, sign_in
from .parse import event_from_message, flow_from_netflow
from .zabbix import problem_from_message

log = logging.getLogger("aunox.ingest")


class GelfUDP(asyncio.DatagramProtocol):
    def __init__(self, app, feed: str, findings_only: bool = False):
        self.app = app
        self.feed = feed
        self.findings_only = findings_only      # the port for the detector beside aunox, not open to the network
        self.chunks = ChunkBuffer()
        self._last_expire = time.monotonic()

    def datagram_received(self, data: bytes, addr) -> None:
        sender = addr[0]
        eng, s = self.app.engine, self.app.settings
        f = eng.feeds[self.feed]
        if self.findings_only:
            found = finding_from_message(decode_payload(data) or {})
            if found:
                eng.findings.add(found, int(time.time()))
            return
        if not s.sender_allowed(sender):
            f.errors += 1
            return
        if data[:2] == CHUNK_MAGIC:
            data = self.chunks.add(sender, data)
            if time.monotonic() - self._last_expire > 5:
                self._last_expire = time.monotonic()
                f.errors += self.chunks.expire()
            if data is None:
                return
        msg = decode_payload(data)
        now = int(time.time())
        if msg is None:
            f.errors += 1
            return
        f.hit(sender, now)
        try:
            if self.feed == "events":
                handle_event(eng, msg, now)
            else:
                fl = flow_from_netflow(msg, s.is_internal, set(s["flows"]["ignore_ports"]), set(s["flows"]["ignore_hosts"]),
                                       int(s["detection"]["probe_max_bytes_per_flow"]), s.broadcasts)
                if fl:
                    eng.add_flow(fl, now)
        except Exception:   # one bad message must never stop the listener
            f.errors += 1
            log.exception("message dropped")


def handle_event(eng, msg: dict, now: int) -> None:
    if "aunox" in (msg.get("_log_source"), msg.get("log_source")):        # our own words, back from Graylog
        return
    found = finding_from_message(msg)
    if found:
        eng.findings.add(found, now)
        return
    problem = problem_from_message(msg)
    if problem:
        eng.hear("zabbix", now)
        eng.findings.add_problem(problem, now)
        return
    if is_m365(msg):
        eng.hear("m365", now)
        x = sign_in(msg, now)
        if x:
            eng.m365.add(x, now)
        return
    ev = event_from_message(msg)
    if ev is None:
        eng.web.add(msg, now)
    if ev:
        if ev.extra.get("system") in ("mssql", "iis", "postgresql"):
            eng.hear(ev.extra["system"], now)
        eng.add_event(ev, now)


# every log goes to the detector as one JSON line; its container name is known only while it runs
DETECTOR_TRANSFORM = """
  logs_detector:
    type: remap
    inputs: [events_allowed]
    drop_on_abort: true
    drop_on_error: true
    source: |
      if exists(._anomaly_detector) || exists(.anomaly_detector) { abort }
      if ._log_source == "m365" || .log_source == "m365" { abort }     # has rules of its own, in aunox and Graylog
      if exists(._zabbix_eventid) || exists(.zabbix_eventid) { abort }   # a problem from Zabbix, not a log
      if ._filebeat_aunox_app == "iis" || .filebeat_aunox_app == "iis" { abort }      # requests of visitors, every one different
      from = ._aunox_from
      if from == null { from = .aunox_from }
      if from == null { from = ._gl2_remote_ip }
      if from == null { from = .gl2_remote_ip }
      text = .message            # Vector's GELF decoder puts short_message there
      if text == null { text = .short_message }
      . = {"source": .host, "message": text, "from": from, "timestamp": .timestamp}
"""
DETECTOR_SINK = """
  detector:
    type: socket
    inputs: [logs_detector]
    mode: tcp
    address: "%s"
    encoding:
      codec: json
    framing:
      method: newline_delimited
    healthcheck: false
    buffer:
      type: memory
      max_events: 20000
      when_full: drop_newest
"""

VECTOR_TEMPLATE = Path(__file__).resolve().parent.parent / "vector" / "vector.yaml.tmpl"


def vector_binary() -> str | None:
    return shutil.which("vector")


def render_vector_config(settings, http_port: int, detector: str = "") -> str:
    """Fill the template with values; Vector does not accept variables in some fields."""
    tpl = VECTOR_TEMPLATE.read_text()
    internal = [str(n["cidr"]) for n in settings["networks"] or []] + ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
    vals = {
        "FLOWS_PORT": str(settings["ports"]["flows"]),
        "EVENTS_PORT": str(settings["ports"]["events"]),
        "EVENTS_URL": f"http://127.0.0.1:{http_port}/ingest/events",
        "SENDERS": "[" + ", ".join(f'"{x}"' for x in settings["senders"] or []) + "]",
        "DETECTOR_TRANSFORM": DETECTOR_TRANSFORM.strip("\n") if detector else "",
        "DETECTOR_SINK": DETECTOR_SINK.strip("\n") % detector if detector else "",
        "INGEST_URL": f"http://127.0.0.1:{http_port}/ingest/flows",
        "INGEST_TOKEN": settings.ingest_token,
        "INTERNAL_CIDRS": "[" + ", ".join(f'"{c}"' for c in dict.fromkeys(internal)) + "]",
        "BROADCASTS": "[" + ", ".join(f'"{b}"' for b in sorted(settings.broadcasts)) + "]",
        "IGNORE_PORTS": "[" + ", ".join(str(int(p)) for p in settings["flows"]["ignore_ports"]) + "]",
        "IGNORE_HOSTS": "[" + ", ".join(f'"{h}"' for h in settings["flows"]["ignore_hosts"]) + "]",
        "BATCH_MS": str(int(settings["flows"]["batch_seconds"]) * 1000),
        "PROBE_MAX": str(int(settings["detection"]["probe_max_bytes_per_flow"])),
        "DATA_DIR": str(Path(os.environ.get("AUNOX_DATA", "/data")) / "vector"),
    }
    for k, v in vals.items():
        tpl = tpl.replace("{{" + k + "}}", v)
    return tpl


class VectorRunner:
    """Runs the bundled Vector as a child process and restarts it if it exits."""

    def __init__(self, app, http_port: int):
        self.app = app
        self.http_port = http_port
        self.proc: asyncio.subprocess.Process | None = None
        self.task: asyncio.Task | None = None
        self.restarts = 0
        self.beside = os.environ.get("AUNOX_DETECTOR", "").strip()     # host:port of the detector's container, if there is one
        self.detector = ""             # the same, while that container can be found
        self._missing = 0

    async def start(self) -> None:
        cfg_dir = Path(os.environ.get("AUNOX_DATA", "/data")) / "vector"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        self.cfg = cfg_dir / "vector.yaml"
        self.text = ""
        await self.look_for_detector()
        self.write()
        self.task = asyncio.create_task(self._loop())
        self.watcher = asyncio.create_task(self._watch())

    def write(self) -> bool:
        text = render_vector_config(self.app.settings, self.http_port,
                                    self.detector if self.app.settings["detector"].get("enabled", True) else "")
        if text == self.text:
            return False
        self.text = text
        self.cfg.write_text(text)
        os.chmod(self.cfg, 0o600)
        return True

    async def look_for_detector(self) -> None:
        """The detector can be added or removed at any time: its name resolves only while its container runs."""
        if not self.beside:
            return
        try:
            await asyncio.get_running_loop().getaddrinfo(self.beside.rsplit(":", 1)[0], None)
            self.detector, self._missing = self.beside, 0
        except OSError:
            self._missing += 1
            if self._missing > 3:              # not on a restart that takes a few seconds
                self.detector = ""

    async def _watch(self) -> None:
        """Settings changed, or the detector came or went: a new config, taken over without a restart."""
        while True:
            await asyncio.sleep(10)
            try:
                await self.look_for_detector()
                if self.write() and self.proc and self.proc.returncode is None:
                    self.proc.send_signal(signal.SIGHUP)
                    log.info("vector config reloaded, detector: %s", self.detector or "none")
            except Exception:
                log.exception("vector config")

    async def _loop(self) -> None:
        while True:
            self.proc = await asyncio.create_subprocess_exec(
                vector_binary() or "vector", "--config", str(self.cfg), "--quiet",
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
            _, err = await self.proc.communicate()
            self.restarts += 1
            log.error("vector exited with %s: %s", self.proc.returncode, (err or b"")[-500:].decode(errors="replace"))
            await asyncio.sleep(min(30, 2 * self.restarts))

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            self.watcher.cancel()
        if self.proc and self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.kill()
