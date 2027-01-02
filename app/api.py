"""HTTP: UI pages, JSON API, live updates (SSE), flow intake from the built-in Vector."""

from __future__ import annotations

import asyncio
import ipaddress
import hashlib
import json
import re
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, packs
from .auth import COOKIE, Sessions, check_password, hash_password, password_error
from .ingest import handle_event
from .m365 import is_node
from .parse import accept, flow_from_batch_item
from .services import FQDN
from .update import Updates
from .zabbix import media_type

UI = Path(__file__).resolve().parent.parent / "ui"
WINDOWS = {30, 60, 480, 1440}
PUBLIC = ("/login", "/api/login", "/api/ping", "/static/", "/i18n/", "/ingest/", "/setup", "/api/setup", "/favicon")


def create_app(state) -> FastAPI:
    """state: object with .settings, .engine, .store (filled at startup by main)."""
    app = FastAPI(title="Aurum NOX", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    sessions = Sessions()
    updates = app.state.updates = Updates()
    app.mount("/static", StaticFiles(directory=UI / "static"), name="static")
    app.mount("/i18n", StaticFiles(directory=UI / "i18n"), name="i18n")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        s = state.settings
        if s.take_password():
            sessions.clear()
        if not s.configured and not path.startswith(("/setup", "/api/setup", "/static/", "/i18n/", "/ingest/", "/api/ping", "/favicon")):
            return RedirectResponse("/setup") if not path.startswith("/api/") else JSONResponse({"error": "setup required"}, 409)
        if s.configured and not path.startswith(PUBLIC) and not sessions.valid(request.cookies.get(COOKIE)):
            return RedirectResponse("/login") if not path.startswith("/api/") else JSONResponse({"error": "login required"}, 401)
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        if path.startswith(("/static/", "/i18n/")):
            resp.headers["Cache-Control"] = "no-cache"          # kept, but asked for each time whether it has changed
        resp.headers["Referrer-Policy"] = "same-origin"
        return resp

    def page(name: str) -> Response:
        """Scripts and styles carry the version in their address: after an update no browser goes on with the old ones."""
        html = re.sub(r'((?:src|href)="/static/[^"?]+)"', rf'\1?v={__version__}"', (UI / name).read_text(encoding="utf-8"))
        return Response(html, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"})

    # ---- pages ----------------------------------------------------------
    @app.get("/")
    async def index():
        return page("index.html")

    @app.get("/host/{ip}")
    async def host_page(ip: str):
        if not is_node(ip):
            _check_ip(ip)
        return page("host.html")

    @app.get("/settings")
    async def settings_page():
        return page("settings.html")

    @app.get("/objects")
    async def objects_page():
        return page("objects.html")

    @app.get("/login")
    async def login_page():
        return page("login.html")

    @app.get("/setup")
    async def setup_page():
        if state.settings.configured:
            return RedirectResponse("/settings")
        return page("setup.html")

    @app.get("/favicon.svg")
    async def favicon():
        return FileResponse(UI / "static" / "favicon.svg")

    # ---- auth -----------------------------------------------------------
    def _session_response(body: dict) -> JSONResponse:
        resp = JSONResponse(body)
        resp.set_cookie(COOKIE, sessions.create(), httponly=True, samesite="strict", max_age=12 * 3600)
        return resp

    @app.post("/api/login")
    async def login(request: Request):
        body = await request.json()
        await asyncio.sleep(0.3)   # slows guessing a little
        if not check_password(str(body.get("password", "")), state.settings["site"]["admin_password"]):
            raise HTTPException(401, "wrong password")
        return _session_response({"ok": True})

    @app.post("/api/logout")
    async def logout(request: Request):
        sessions.drop(request.cookies.get(COOKIE))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE)
        return resp

    @app.post("/api/setup")
    async def setup(request: Request):
        s = state.settings
        if s.configured:
            raise HTTPException(409, "already set up")
        body = await request.json()
        pw = str(body.get("password", ""))
        if why := password_error(pw):
            raise HTTPException(400, why)
        s.data["site"]["name"] = str(body.get("site", "")).strip()[:64]
        s.data["site"]["admin_password"] = hash_password(pw)
        s.save()
        return _session_response({"ok": True})

    @app.post("/api/password")
    async def change_password(request: Request):
        """A new password signs every other browser out."""
        s, body = state.settings, await request.json()
        await asyncio.sleep(0.3)
        if not check_password(str(body.get("current", "")), s["site"]["admin_password"]):
            raise HTTPException(400, "the current password is not correct")
        pw = str(body.get("password", ""))
        if why := password_error(pw):
            raise HTTPException(400, why)
        s.data["site"]["admin_password"] = hash_password(pw)
        s.save()
        sessions.clear()
        return _session_response({"ok": True})

    @app.get("/api/ping")
    async def ping():
        return {"ok": True, "version": __version__}

    # ---- data -----------------------------------------------------------
    @app.get("/api/config")
    async def config():
        s = state.settings
        return {"site": s["site"]["name"], "lang": s["ui"]["lang"], "version": __version__,
                "new_host_minutes": s["ui"]["new_host_minutes"]}

    graph_cache: dict = {}

    @app.middleware("http")
    async def drop_graph_cache(request: Request, call_next):
        if request.method != "GET":      # names, roles, dismissals: show them at once
            graph_cache.clear()
        return await call_next(request)

    @app.get("/api/graph")
    async def graph(window: int = 30, inet: str = "top"):
        if window not in WINDOWS:
            raise HTTPException(400, "window must be one of 30, 60, 480, 1440")
        if inet not in ("top", "net16", "hidden"):
            raise HTTPException(400, "inet must be top, net16 or hidden")
        # several open tabs ask for the same picture: compute it at most every 3 s
        now = time.monotonic()
        hit = graph_cache.get((window, inet))
        if hit and now - hit[0] < 3:
            return hit[1]
        g = state.engine.graph(window, inet=inet)
        graph_cache[(window, inet)] = (now, g)
        return g

    @app.post("/api/routers/{rid}")
    async def set_router(rid: str, request: Request):
        """Right-click on a router: its model, shown under the icon. Empty removes it."""
        if not re.fullmatch(r"[A-Za-z0-9.:_-]{1,64}", rid):
            raise HTTPException(400, "not a router address")
        body = await request.json()
        routers = {k: dict(v) for k, v in (state.settings.data.get("routers") or {}).items()}
        r = routers.get(rid, {})
        if "model" in body:
            r["model"] = " ".join(str(body.get("model", "")).split())[:40]
        if "kind" in body:         # what the device is; empty = worked out from its traffic
            kind = str(body.get("kind") or "")
            if kind not in ("", "router", "hypervisor", "host"):
                raise HTTPException(400, "kind is router, hypervisor or host")
            r["kind"] = kind
        if "same_as" in body:      # this exporter address belongs to another router
            other = str(body.get("same_as") or "")
            if other and (other == rid or other not in state.engine.exporters):
                raise HTTPException(400, "same_as must be another router address")
            r["same_as"] = other
        if "site" in body:         # the company or location it belongs to; null = worked out, "" = none
            r.pop("site", None)
            if body["site"] is not None:
                r["site"] = " ".join(str(body["site"]).split())[:60]
        r = {k: v for k, v in r.items() if v or k == "site"}
        if r:
            routers[rid] = r
        else:
            routers.pop(rid, None)
        state.settings.data["routers"] = routers
        state.settings.save()
        state.engine._vms = (-1, {})          # work out the VMs again now, not at the next minute
        return {"ok": True, "id": rid, **r}

    @app.post("/api/settings/primary")
    async def set_primary(request: Request):
        """The network drawn in the middle; empty = automatic (the one with the monitoring tools)."""
        body = await request.json()
        g = str(body.get("group") or "")
        if g and g != "net":
            try:
                g = str(ipaddress.ip_network(g, strict=False))
            except ValueError:
                raise HTTPException(400, "not a network")
        state.settings.data["ui"]["primary"] = g
        state.settings.save()
        return {"ok": True, "primary": g}

    @app.post("/api/hosts/{ip}")
    async def set_host(ip: str, request: Request):
        """Right-click actions: fixed name, role, ignore its traffic. Only the keys sent are changed."""
        _check_ip(ip)
        body = await request.json()
        d = state.settings.data
        if "name" in body:
            name = str(body.get("name") or "").strip()[:64]
            hosts = dict(d.get("hosts") or {})
            if name:
                hosts[ip] = name
            else:
                hosts.pop(ip, None)
            d["hosts"] = hosts
            h = state.engine.hosts.get(ip)
            if h and not name and h.get("name_src") == "config":
                h["name"], h["name_src"] = "", ""
        if "role" in body:
            role = str(body.get("role") or "")
            if role not in ("", "monitoring", "router", "scanner"):
                raise HTTPException(400, "role is monitoring, router, scanner or empty")
            roles = dict(d.get("roles") or {})
            if role:
                roles[ip] = role
            else:
                roles.pop(ip, None)
            d["roles"] = roles
        if "runs_on" in body:      # place a VM on a hypervisor by hand; null = automatic again, "" = on none
            ro = body.get("runs_on")
            vms = dict(d.get("vms") or {})
            if ro is None:
                vms.pop(ip, None)
            else:
                ro = str(ro)
                if ro:
                    _check_ip(ro)
                vms[ip] = ro
            d["vms"] = vms
            state.engine._vms = (-1, {})
        if "hypervisor" in body:   # any host can be a hypervisor, also one that sends no NetFlow
            routers = {k: dict(v) for k, v in (d.get("routers") or {}).items()}
            r = routers.get(ip, {})
            r["kind"] = "hypervisor" if body.get("hypervisor") else ""
            r = {k: v for k, v in r.items() if v}
            if r:
                routers[ip] = r
            else:
                routers.pop(ip, None)
            d["routers"] = routers
            state.engine._vms = (-1, {})
        if "ignore" in body:
            ign = [x for x in d["flows"]["ignore_hosts"] if x != ip]
            if body.get("ignore"):
                ign.append(ip)
            d["flows"]["ignore_hosts"] = ign
        state.settings.save()
        dismissed = 0
        if body.get("role") in ("monitoring", "router", "scanner"):
            dismissed = state.engine.dismiss_obsolete(int(time.time()))
        if body.get("dismiss"):
            dismissed += state.engine.dismiss_source(ip)
        if body.get("dismiss_findings"):
            dismissed += state.engine.findings.dismiss(int(time.time()), ip=ip)
        normal = 0
        if body.get("normal"):
            normal = state.engine.baseline.confirm_host(ip, int(time.time()))
            state.engine.baseline.flush(int(time.time()))
        return {"ok": True, "ip": ip, "name": (d.get("hosts") or {}).get(ip, ""), "role": state.settings.role(ip),
                "ignored": ip in d["flows"]["ignore_hosts"], "dismissed": dismissed, "normal": normal}

    @app.post("/api/normal")
    async def all_normal(request: Request):
        """Right-click on "Unusual": all new behaviour seen so far is normal, in every network. `hosts` are the ones
        whose log findings were on the screen; they are dismissed."""
        body = await request.json()
        now, hosts = int(time.time()), body.get("hosts") or []
        try:
            until = min(now, int(body.get("until") or now))
        except (TypeError, ValueError):
            raise HTTPException(400, "until is a time in seconds")
        if not isinstance(hosts, list) or len(hosts) > 5000:
            raise HTTPException(400, "hosts is a list of addresses")
        n = state.engine.baseline.confirm_all(now, until)
        state.engine.baseline.flush(now)
        return {"ok": True, "normal": n, "dismissed": sum(state.engine.findings.dismiss(now, ip=str(ip)) for ip in hosts)}

    @app.get("/api/learned/{ip}")
    async def learned(ip: str, q: str = ""):
        _check_ip(ip)
        return state.engine.learned(ip, q[:100])

    @app.post("/api/learned")
    async def mark_learned(request: Request):
        """One piece of behaviour is normal, or is not."""
        body = await request.json()
        try:
            k = (str(body["src"]), str(body["dst"]), int(body["port"]))
        except (KeyError, TypeError, ValueError):
            raise HTTPException(400, "src, dst and port")
        if body.get("regular"):                    # a regular contact to the Internet, kept apart
            now = int(time.time())
            if not state.engine.regular.mark(k, bool(body.get("normal"))):
                raise HTTPException(404, "forgotten since")
            if body.get("normal"):
                state.engine.findings.end_regular(k, now)
            return {"ok": True}
        if not state.engine.baseline.mark(k, bool(body.get("normal"))):
            raise HTTPException(404, "not learned, or forgotten since")
        state.engine.baseline.flush(int(time.time()))
        return {"ok": True}

    @app.get("/api/host/{ip}")
    async def host(ip: str, window: int = 480):
        if not is_node(ip):
            _check_ip(ip)
        if window not in WINDOWS:
            raise HTTPException(400, "window must be one of 30, 60, 480, 1440")
        return state.engine.host(ip, window)

    @app.get("/api/health")
    async def health():
        h = state.engine.health()
        h["vector_restarts"] = getattr(state.vector, "restarts", 0) if getattr(state, "vector", None) else 0
        return h

    @app.get("/api/stream")
    async def stream(request: Request):
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        state.engine.listeners.add(q)

        async def gen():
            try:
                yield "retry: 3000\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        msg = await asyncio.wait_for(q.get(), 15)
                        yield f"data: {json.dumps(msg)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                state.engine.listeners.discard(q)

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ---- settings -------------------------------------------------------
    @app.get("/api/settings")
    async def get_settings():
        s = state.settings
        return {"site": s["site"]["name"], "lang": s["ui"]["lang"], "networks": s["networks"], "hosts": s["hosts"],
                "web": {"login_paths": s["web"]["login_paths"], "proposals": state.engine.web.proposals(), "clear": sorted(state.engine.web.clear)},
                "detector": {**state.engine.findings.status(), "beside": bool(getattr(getattr(state, "vector", None), "detector", ""))}, "log_sources": s.data.get("log_sources") or {},
                "tenants": state.engine.m365.view(), "sites": s.sites(),
                "outputs": {**s["outputs"], "graylog": {k: v for k, v in s["outputs"]["graylog"].items() if k != "key"}},      # the key stays here
                "links": s["links"],
                "outputs_state": state.engine.outputs.view() if state.engine.outputs else {},
                "roles": s["roles"], "ignore_hosts": s["flows"]["ignore_hosts"],
                "senders": s["senders"], "ports": s["ports"], "detection": s["detection"], "archives": s["archives"],
                "proposed_networks": state.engine.proposed_networks(), "flow_engine": state.engine.engine_name,
                "routers": s.data.get("routers") or {}, "vms": s.data.get("vms") or {},
                "services": state.engine.services.view() if state.engine.services else [], "services_dns": s.data.get("services_dns") or "",
                "exporters": {k: v.get("flows", 0) for k, v in state.engine.exporters.items()},
                "exporter_kind": {k: state.engine.device_kind(k)[0] for k in state.engine.exporters}}

    @app.post("/api/settings/networks")
    async def set_networks(request: Request):
        body = await request.json()
        nets = []
        for n in body.get("networks", []):
            try:
                cidr = str(ipaddress.ip_network(str(n["cidr"]), strict=False))
            except (ValueError, KeyError):
                raise HTTPException(400, f"not a network: {n}")
            net = {"cidr": cidr, "name": str(n.get("name", "")).strip()[:40]}
            if n.get("site") is not None:
                net["site"] = str(n["site"]).strip()[:40]
            if n.get("hidden"):
                net["hidden"] = True     # still counted and watched, just not drawn
            nets.append(net)
        state.settings.data["networks"] = nets
        state.settings.save()
        return {"ok": True, "networks": nets}

    @app.post("/api/settings/services")
    async def set_services(request: Request):
        """Services shown by name on the graph."""
        body = await request.json()
        out, seen = [], set()
        for it in body.get("services", []):
            name = str(it.get("name", "")).strip().rstrip(".").lower()
            if not name:
                continue
            if not FQDN.fullmatch(name):
                raise HTTPException(400, f"not a full DNS name: {name[:80]}")
            if name not in seen:
                seen.add(name)
                try:
                    ports = sorted({int(p) for p in it.get("ports") or [] if 0 < int(p) < 65536})[:20]
                    skip = [str(ipaddress.ip_address(str(a))) for a in it.get("skip") or []][:50]
                except (ValueError, TypeError):
                    raise HTTPException(400, f"ports are numbers, like 443: {name}")
                out.append({"name": name, "label": " ".join(str(it.get("label", "")).split())[:40], "ports": ports, "skip": skip})
        dns = str(body.get("dns", "")).strip()
        if dns:
            _check_ip(dns)
        dns_changed = dns != str(state.settings.data.get("services_dns") or "")
        state.settings.data["services"] = out[:200]
        state.settings.data["services_dns"] = dns
        state.settings.save()
        if state.engine.services:
            state.engine.services.changed(dns_changed)
        return {"ok": True}

    @app.post("/api/findings/{fid}/dismiss")
    async def dismiss_finding(fid: int):
        return {"ok": True, "dismissed": state.engine.findings.dismiss(int(time.time()), fid=fid)}

    @app.post("/api/settings/log-sources")
    async def set_log_sources(request: Request):
        """Link a source name in the logs to a host; an empty address goes back to automatic."""
        body = await request.json()
        links = {}
        for name, ip in list((body.get("links") or {}).items())[:1000]:
            name, ip = str(name).strip().lower()[:120], str(ip or "").strip()
            if name and ip:
                _check_ip(ip)
                links[name] = ip
        state.settings.data["log_sources"] = links
        state.settings.save()
        state.engine.findings._ips.clear()
        return {"ok": True}

    @app.post("/api/settings/tenants")
    async def set_tenants(request: Request):
        """Which site a Microsoft 365 tenant belongs to; empty goes back to the site of the same name."""
        body = await request.json()
        known = state.engine.m365.tenants
        links = {t: str(v).strip()[:40] for t, v in (body.get("links") or {}).items() if t in known and str(v or "").strip()}
        state.settings.data["tenants"] = links
        state.settings.save()
        return {"ok": True}

    @app.post("/api/settings/tenant-place")
    async def set_tenant_place(request: Request):
        """A learned sign-in address that is not ours: forgotten, and not learned again until taken back."""
        body = await request.json()
        tid, p = str(body.get("tenant") or ""), str(body.get("place") or "")
        try:
            ipaddress.ip_network(p)
        except ValueError:
            raise HTTPException(400, "not an address")
        if tid not in state.engine.m365.tenants:
            raise HTTPException(400, "unknown tenant")
        state.engine.m365.set_ours(tid, p, bool(body.get("ours")))
        state.engine.m365.save(int(time.time()))
        return {"ok": True}

    @app.post("/api/settings/detector")
    async def set_detector(request: Request):
        """Switch the detector's findings on or off here; the detector itself runs elsewhere and is not touched."""
        body = await request.json()
        state.settings.data["detector"]["enabled"] = bool(body.get("enabled"))
        state.settings.save()
        return {"ok": True}

    @app.get("/api/update")
    async def get_update():
        on = bool(state.settings["updates"]["check"])
        if on:
            await asyncio.to_thread(updates.check)
        return {**updates.view(), "check": on}

    @app.post("/api/update")
    async def start_update():
        if why := updates.ask():
            raise HTTPException(409, why)
        return {"ok": True}

    @app.post("/api/settings/web")
    async def set_web(request: Request):
        """Pages of web applications that take logins."""
        body = await request.json()
        out = list(dict.fromkeys(str(p).strip()[:200] for p in (body.get("login_paths") or []) if str(p).strip()))
        if len(out) > 300 or any(not re.fullmatch(r"/[^\s*]*\*?", p) or p == "/*" for p in out):
            raise HTTPException(400, "each line is a page that begins with /, for example /account/login")
        state.settings.data["web"]["login_paths"] = out
        state.settings.save()
        return {"ok": True}

    @app.post("/api/settings/updates")
    async def set_updates(request: Request):
        state.settings.data["updates"]["check"] = bool((await request.json()).get("check"))
        state.settings.save()
        return {"ok": True}

    @app.post("/api/settings/links")
    async def set_links(request: Request):
        body = await request.json()
        out = {k: str(body.get(k) or "").strip()[:300] for k in ("aunox", "netflow", "cloudlogs")}
        if not all(re.fullmatch(r"[A-Za-z0-9.:_-]*", out[k]) for k in ("aunox", "netflow")):
            raise HTTPException(400, "aunox and Graylog: type a name or an address, without http:// and port")
        if out["cloudlogs"] and not re.fullmatch(r"https?://[A-Za-z0-9.\[\]:_-]+(/[^\s\"'<>]*)?", out["cloudlogs"]):
            raise HTTPException(400, "cloudlogs2gelf: the address starts with https://")
        state.settings.data["links"] = out
        state.settings.save()
        return {"ok": True}

    @app.post("/api/settings/outputs")
    async def set_outputs(request: Request):
        body = await request.json()
        g, w = body.get("graylog") or {}, body.get("webhook") or {}
        try:
            was = state.settings["outputs"]["graylog"]
            to = g["mail_to"] if "mail_to" in g else was.get("mail_to") or []
            to = [x for x in re.split(r"[\s,;]+", to if isinstance(to, str) else " ".join(map(str, to))) if x]
            out = {"graylog": {"enabled": bool(g.get("enabled")), "host": str(g.get("host", "")).strip()[:253], "port": int(g.get("port") or 12203),
                               "key": was.get("key", ""), "key_rev": was.get("key_rev", 0), "pack_hash": was.get("pack_hash", ""), "pack_rev": was.get("pack_rev", 0),
                               "mail_to": to, "mail_rev": int(was.get("mail_rev") or 0) + (to != (was.get("mail_to") or [])),
                               "url": str(request.base_url).rstrip("/"),        # as the administrator reached it: for links in alarms
                               "protocol": g.get("protocol") if g.get("protocol") in ("tcp", "udp") else "http", "min_level": int(g.get("min_level", 2))},
                   "webhook": {"enabled": bool(w.get("enabled")), "url": str(w.get("url", "")).strip()[:2000], "min_level": int(w.get("min_level", 3))}}
        except (TypeError, ValueError):
            raise HTTPException(400, "port and level are numbers")
        if not 0 < out["graylog"]["port"] < 65536 or not all(1 <= o["min_level"] <= 4 for o in out.values()):
            raise HTTPException(400, "port 1-65535, level 1-4")
        if len(to) > 20 or not all(re.fullmatch(r"[A-Za-z0-9.!#$%&*+/=?^_`|~-]+@[A-Za-z0-9.-]+", x) and len(x) < 255 for x in to):
            raise HTTPException(400, "Mail: addresses like name@example.com, with a comma between them")
        if out["graylog"]["enabled"] and not re.fullmatch(r"[A-Za-z0-9.:_-]+", out["graylog"]["host"]):
            raise HTTPException(400, "Graylog: type a name or an address")
        if (out["webhook"]["enabled"] or out["webhook"]["url"]) and not re.fullmatch(r"https?://[^\s/]+\S*", out["webhook"]["url"]):
            raise HTTPException(400, "Webhook: the address starts with http:// or https://")
        state.settings.data["outputs"] = out
        if out["graylog"]["enabled"] and out["graylog"]["protocol"] == "http" and not out["graylog"]["key"]:
            _new_key()
        state.settings.save()
        if state.engine.outputs:
            state.engine.outputs.retry_now()
        return {"ok": True}

    def _new_key() -> None:
        g = state.settings.data["outputs"]["graylog"]
        g["key"], g["key_rev"] = packs.new_key(), int(g.get("key_rev") or 0) + 1

    @app.post("/api/settings/outputs/graylog/key")
    async def new_key():
        """Graylog refuses alarms until the new content pack is installed; meanwhile they wait."""
        _new_key()
        state.settings.save()
        return {"ok": True}

    @app.post("/api/settings/outputs/{name}/test")
    async def test_output(name: str):
        outs = state.engine.outputs
        if name not in ("graylog", "webhook") or not outs:
            raise HTTPException(404, "no such output")
        if not state.settings["outputs"][name]["enabled"]:
            raise HTTPException(400, "switch it on and save first")
        try:
            await asyncio.to_thread(outs.test, name)
        except Exception:
            raise HTTPException(502, "not delivered: " + (outs.state[name]["error"] or "error"))
        return {"ok": True}

    @app.post("/api/settings/senders")
    async def set_senders(request: Request):
        body = await request.json()
        out = []
        for ip in body.get("senders", []):
            _check_ip(str(ip))
            out.append(str(ip))
        state.settings.data["senders"] = out
        state.settings.save()
        return {"ok": True, "senders": out}

    @app.post("/api/settings/hosts")
    async def set_hosts(request: Request):
        body = await request.json()
        names = {}
        for ip, name in (body.get("hosts") or {}).items():
            _check_ip(ip)
            if str(name).strip():
                names[ip] = str(name).strip()[:64]
        state.settings.data["hosts"] = names
        state.settings.save()
        return {"ok": True, "hosts": names}

    @app.get("/api/zabbix-media-type")
    async def zabbix_media():
        """For Zabbix: its problems go to the input that also takes the alarms of aunox, with the same key."""
        g = state.settings.data["outputs"]["graylog"]
        if not g["enabled"] or g["protocol"] != "http" or not g.get("key"):
            raise HTTPException(400, "enter the address of the Graylog with logs and install pack 2 first")
        if g["host"] == "graylog":
            raise HTTPException(400, "the Graylog installed with aunox takes alarms only from aunox itself")
        host = f"[{g['host']}]" if ":" in g["host"] else g["host"]
        return Response(media_type(f"http://{host}:{g['port']}/gelf", packs.KEY_HEADER, g["key"]), media_type="application/yaml",
                        headers={"Content-Disposition": 'attachment; filename="aunox-zabbix-media-type.yaml"', "Cache-Control": "no-store"})

    @app.get("/api/contentpack/{role}")
    async def contentpack(role: str, request: Request, host: str = "", port: int = 0):
        s = state.settings
        host = host or (request.url.hostname or "127.0.0.1")
        if role == "flows":
            pack = packs.flows_pack(host, port or int(s["ports"]["flows"]))
        elif role == "events":
            pack = packs.events_pack(host, port or int(s["ports"]["events"]))
        elif role == "alarms":
            g = state.settings.data["outputs"]["graylog"]
            if not g.get("key"):
                _new_key()
                state.settings.save()
            pack = packs.alarms_pack(g["key"], int(g["key_rev"]), int(g["port"]))
        elif role == "logs":
            g = state.settings.data["outputs"]["graylog"]
            if not g["enabled"] or g["protocol"] != "http":
                raise HTTPException(400, "enter the address of this Graylog and save first")
            pack = packs.logs_pack(host, port or int(s["ports"]["events"]), g["key"], int(g["port"]), g.get("mail_to") or [])
            digest = hashlib.sha256(json.dumps(pack, sort_keys=True).encode()).hexdigest()[:16]
            if digest != g.get("pack_hash"):
                g.update(pack_hash=digest, pack_rev=int(g.get("pack_rev") or 0) + 1)
                state.settings.save()
            pack["rev"] = g["pack_rev"]
        elif role == "applications":
            pack = packs.apps_pack()
        elif role == "mail":
            g = state.settings["outputs"]["graylog"]
            if not g.get("mail_to"):
                raise HTTPException(400, "enter who gets the mail and save first")
            pack = packs.mail_pack(g["mail_to"], int(g.get("mail_rev") or 0))
        else:
            raise HTTPException(404, "role is flows, logs, applications, events, alarms or mail")
        return Response(json.dumps(pack, indent=2), media_type="application/json",
                        headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="aunox-{role}.json"'})

    # ---- flows from the built-in Vector ---------------------------------
    @app.post("/ingest/flows")
    async def ingest_flows(request: Request):
        client = request.client.host if request.client else ""
        if client not in ("127.0.0.1", "::1") or request.headers.get("X-Aunox-Token") != state.settings.ingest_token:
            raise HTTPException(403, "forbidden")
        items = await request.json()
        if isinstance(items, dict):
            items = [items]
        s, eng = state.settings, state.engine
        now = int(time.time())
        ip_, ports, hosts = s.is_internal, set(s["flows"]["ignore_ports"]), set(s["flows"]["ignore_hosts"])
        n = 0
        for it in items:
            f = flow_from_batch_item(it)
            if f and accept(f, ip_, ports, hosts, s.broadcasts):
                eng.add_flow(f, now)
                n += f.flows
        eng.feeds["flows"].hit("vector", now, n)
        return {"ok": True, "accepted": n}

    @app.post("/ingest/events")
    async def ingest_events(request: Request):
        """From the built-in Vector: messages for aunox, and how many logs came from whom."""
        client = request.client.host if request.client else ""
        if client not in ("127.0.0.1", "::1") or request.headers.get("X-Aunox-Token") != state.settings.ingest_token:
            raise HTTPException(403, "forbidden")
        items = await request.json()
        eng, now = state.engine, int(time.time())
        for it in items if isinstance(items, list) else [items]:
            if "n" in it and "peer" in it:
                eng.feeds["events"].hit(str(it["peer"]), now, int(it["n"]))
                continue
            try:
                handle_event(eng, it, now)
            except Exception:            # one bad message must not lose the batch
                eng.feeds["events"].errors += 1
        return {"ok": True}

    return app


def _check_ip(ip: str) -> None:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, "not an IP address")
