"""Start Aurum NOX: HTTP, two UDP listeners (or the built-in Vector for flows), a 1 s clock."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import time
from contextlib import asynccontextmanager

import uvicorn

from . import __version__
from .api import create_app
from .config import CONFIG_FILE, DATA_DIR, Settings
from .engine import Engine
from .ingest import GelfUDP, VectorRunner, vector_binary
from .outputs import Outputs
from .rdns import Resolver
from .services import Services
from .store import Store

log = logging.getLogger("aunox")


class State:
    settings: Settings
    store: Store
    engine: Engine
    vector: VectorRunner | None = None


def build(state: State):
    @asynccontextmanager
    async def lifespan(app):
        s = state.settings
        loop = asyncio.get_running_loop()
        transports = []
        # findings of a detector beside aunox (Docker's inner network; this port is not published)
        t, _ = await loop.create_datagram_endpoint(lambda: GelfUDP(state, "events", findings_only=True), local_addr=("0.0.0.0", int(s["ports"]["findings"])))
        transports.append(t)
        engine_cfg = s["flows"]["engine"]
        use_vector = engine_cfg == "vector" or (engine_cfg == "auto" and vector_binary())
        if use_vector:
            state.vector = VectorRunner(state, int(s["ports"]["http"]))
            await state.vector.start()
            state.engine.engine_name = "vector"
        else:
            t, _ = await loop.create_datagram_endpoint(lambda: GelfUDP(state, "events"), local_addr=("0.0.0.0", int(s["ports"]["events"])))
            transports.append(t)
            t, _ = await loop.create_datagram_endpoint(lambda: GelfUDP(state, "flows"), local_addr=("0.0.0.0", int(s["ports"]["flows"])))
            transports.append(t)
            state.engine.engine_name = "python"
        log.info("aunox %s: events udp/%s, flows udp/%s via %s, data %s", __version__, s["ports"]["events"], s["ports"]["flows"],
                 state.engine.engine_name, DATA_DIR)

        async def clock():
            while True:
                try:
                    state.engine.tick(int(time.time()))
                except Exception:
                    log.exception("tick failed")
                await asyncio.sleep(1)

        task = asyncio.create_task(clock())
        state.engine.outputs.start()
        svc_task = asyncio.create_task(state.engine.services.run())
        rdns_task = asyncio.create_task(state.engine.rdns.run()) if state.engine.rdns else None
        try:
            yield
        finally:
            task.cancel()
            svc_task.cancel()
            if rdns_task:
                rdns_task.cancel()
            for tr in transports:
                tr.close()
            if state.vector:
                await state.vector.stop()
            state.engine.shutdown()

    app = create_app(state)
    app.router.lifespan_context = lifespan
    return app


def serve() -> None:
    logging.basicConfig(level=os.environ.get("AUNOX_LOG", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    state = State()
    state.settings = Settings(CONFIG_FILE)
    a = state.settings["archives"]
    state.store = Store(DATA_DIR / "aunox.db", a, state.settings.is_internal)
    state.engine = Engine(state.settings, state.store)
    state.engine.rdns = Resolver(state.store.db, state.settings)
    state.engine.services = Services(state.store, state.settings)
    state.engine.outputs = Outputs(state.settings, state.store, state.engine.status)
    app = build(state)
    uvicorn.run(app, host="0.0.0.0", port=int(state.settings["ports"]["http"]), log_level="warning",
                proxy_headers=False, server_header=False)


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="aunox", description="Aurum NOX: live network and attack view from Graylog")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("serve", help="run the server (default)")
    pk = sub.add_parser("pack", help="print a Graylog content pack")
    pk.add_argument("role", choices=["flows", "events"])
    pk.add_argument("--host", default="127.0.0.1")
    pk.add_argument("--port", type=int, default=0)
    sub.add_parser("reset-password", help="clear the admin password; the setup page asks for a new one")
    sub.add_parser("version")
    args = p.parse_args(argv)
    if args.cmd in (None, "serve"):
        serve()
    elif args.cmd == "pack":
        import json
        from . import packs
        pack = packs.flows_pack(args.host, args.port or 12202) if args.role == "flows" else packs.events_pack(args.host, args.port or 12201)
        print(json.dumps(pack, indent=2))
    elif args.cmd == "reset-password":
        s = Settings(CONFIG_FILE)
        s.data["site"]["admin_password"] = ""
        s.save()
        print("Admin password cleared. Open the web page to set a new one.")
    elif args.cmd == "version":
        print(__version__)


if __name__ == "__main__":
    main(sys.argv[1:])
