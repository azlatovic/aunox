"""Related connections, as a firewall would call them: FTP opens a new connection on a new port for every file, NFS
clients come back from ever new ports below 1024. NetFlow does not say which connection belongs to which session, so
this works by pairs: two machines with an established FTP or NFS connection between them are expected to have the rest."""
from __future__ import annotations

from dataclasses import replace

from .parse import Flow

KIND = {21: "ftp", 111: "nfs", 2049: "nfs"}
# bytes per flow of a real session. A port that was only probed or opened and closed stays below: a scan of an FTP
# server must not make the scanner its client
MIN_BYTES = {21: 500, 111: 250, 2049: 250}
KEEP = 8 * 86400                # weekly backups too
MAX_PAIRS = 20000


class Related:
    def __init__(self) -> None:
        self.pairs: dict[tuple[str, str, str], list] = {}      # (client, server, kind) -> [last seen, main port]

    def load(self, saved) -> None:
        for k, v in (saved or {}).items():
            c, s, kind = k.split("|")
            self.pairs[(c, s, kind)] = [int(v[0]), int(v[1])]

    def dump(self) -> dict:
        return {"|".join(k): v for k, v in self.pairs.items()}

    def forget(self, now: int) -> None:
        self.pairs = {k: v for k, v in self.pairs.items() if v[0] >= now - KEEP}

    def learn(self, f: Flow, now: int) -> bool:
        """True if this flow shows a pair for the first time."""
        kind = KIND.get(f.port)
        if not kind or f.probes >= f.flows or f.bytes < MIN_BYTES[f.port] * f.flows:
            return False
        key = (f.src, f.dst, kind)
        old = self.pairs.get(key)
        if old:
            old[0], old[1] = now, max(old[1], f.port)
            return False
        if len(self.pairs) >= MAX_PAIRS:
            return False
        self.pairs[key] = [now, f.port]
        return True

    def covers(self, a: str, b: str, port: int) -> bool:
        """Is a connection between these two on this port expected, whichever of them is the server?"""
        kind = "ftp" if port >= 1024 else ("nfs" if port >= 512 else "")
        return bool(kind) and ((a, b, kind) in self.pairs or (b, a, kind) in self.pairs)

    def fold(self, f: Flow) -> Flow:
        """Count a related connection as part of its service. With two high ports, or two low ones, nobody can tell
        from the ports who the server is; the session can."""
        if f.port >= 32768:
            for c, s in ((f.src, f.dst), (f.dst, f.src)):
                p = self.pairs.get((c, s, "ftp"))
                if p:
                    return replace(f, src=c, dst=s, port=p[1])
        elif 512 <= f.port < 1024:       # an answer to an NFS client, taken for a connection to it
            p = self.pairs.get((f.dst, f.src, "nfs"))
            if p:
                return replace(f, src=f.dst, dst=f.src, port=p[1])
        return f
