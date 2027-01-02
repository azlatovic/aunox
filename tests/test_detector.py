import importlib.util
import json
import socket
import time
from pathlib import Path

import pytest

pytest.importorskip("drain3")


@pytest.fixture()
def det(tmp_path, monkeypatch):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    for k, v in {"DATA_DIR": str(tmp_path), "LISTEN_PORT": str(port), "LEARNING_SILENT_HOURS": "0", "LEARNING_DAYS": "0",
                 "SILENCE_LEARN_HOURS": "0", "EXCLUDE_SOURCES": "noisy"}.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location("detector", Path(__file__).parent.parent / "detector" / "detector.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    import sys
    monkeypatch.setitem(sys.modules, "detector", m)
    return m, m.Detector(), port


def test_logs_arrive_both_ways(det):
    m, d, port = det
    with socket.create_connection(("127.0.0.1", port)) as c:                        # from aunox
        c.sendall(b'{"source":"web","message":"hello one","from":"10.0.0.4"}\nnot json\n{"source":"noisy","message":"x"}\n')
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)                             # straight from Graylog, in chunks
    raw = json.dumps({"version": "1.1", "host": "mail", "short_message": "hello two", "_gl2_remote_ip": "10.0.0.5"}).encode()
    parts = [raw[i:i + 40] for i in range(0, len(raw), 40)]
    for i, p in enumerate(parts):
        u.sendto(b"\x1e\x0f" + b"12345678" + bytes([i, len(parts)]) + p, ("127.0.0.1", port))
    u.sendto(json.dumps({"version": "1.1", "host": "a", "short_message": "own", "_anomaly_detector": "x"}).encode(), ("127.0.0.1", port))
    for _ in range(100):
        if len(d.inbox.rows) == 2:
            break
        time.sleep(0.02)
    time.sleep(0.05)
    assert {(r["source"], r["message"], r["from"]) for r in d.inbox.take()} == {("web", "hello one", "10.0.0.4"), ("mail", "hello two", "10.0.0.5")}
    assert d.inbox.bad == 1


def drops(d):
    out = [x["host"] for x in d.pending if x["_anomaly_type"] == "volume_drop"]
    d.pending = []
    return out


def test_only_a_silent_source_is_reported_not_a_dead_feed(det):
    m, d, _ = det
    t, step = 1_700_000_000, 300

    def window(t, **counts):
        for s, n in counts.items():
            d.heard.add(s)
            d.st.bucket[s] += n
            d.st.bucket["ALL_SOURCES"] += n
        d.evaluate_volume(t, t + step)
        d.st.bucket.clear()
    for i in range(30):
        window(t + i * step, web=20, mail=20, db=20)
    t += 30 * step
    for i in range(8):
        window(t + i * step, web=20, db=20)
    assert drops(d) == ["mail"]                             # one source went silent
    t += 8 * step
    for i in range(12):
        window(t + i * step)                                # nobody sends: the feed is down
    assert drops(d) == ["ALL_SOURCES"]
    d.heard.clear()                                         # after a restart, a source must be heard again first
    d.st.silence_start, d.st.silence_alerted = {}, {}
    t += 12 * step
    for i in range(12):
        window(t + i * step, web=20)
    assert drops(d) == []


def test_a_line_that_does_not_fit_is_given_up_at_once(det):
    m, d, _ = det
    tmpl = " ".join("<*>" for _ in range(40)) + " end"
    line = " ".join(f"x{i}" for i in range(40)) + " end"
    t0 = time.time()
    assert len(m.values_in(tmpl, line + "  \n")) == 40                               # Drain3's own pattern never comes back from this
    assert m.values_in(tmpl, line + " more") is None
    assert m.values_in("port=<NUM> from <IP>:<NUM>", "port=22 from 10.0.0.1:5000") == ["22", "10.0.0.1", "5000"]
    assert m.values_in("all well", "all  well ") == [] and m.values_in("a <*>", "a") is None
    for i in range(3):                                                               # the whole way, as the logs come
        for k in range(30):
            d.process({"source": "nas", "message": " ".join(f"{w}{i}{k} {k * i}" for w in "abcdefghijklmnop") + " done ", "timestamp": ""})
    assert time.time() - t0 < 5
