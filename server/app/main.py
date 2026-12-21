"""ServerStats web app."""

import asyncio
import hashlib
import hmac
import json
import logging
import math
import re
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import config as cfg
from .notify import Notifier
from .pingmon import Item, PingMonitor
from .schema import normalize, normalize_scan
from .ssh_poller import AGENT_SCRIPT, SSHPoller, load_or_create_key
from .store import ABN_KINDS, ABN_SEVERITIES, MAX_CLOCK_OFFSET, Store, clock_offset

VERSION = "1.16.0"
STATIC = Path(__file__).parent / "static"
INSTALL_SH = AGENT_SCRIPT.parent / "install.sh"
INSTALL_PS1 = AGENT_SCRIPT.parent / "install.ps1"
INSTALL_TERMUX = AGENT_SCRIPT.parent / "install-termux.sh"
MAX_INGEST_BYTES = 4 * 1024 * 1024
# Reports an agent may send in one go after the server was away (also announced to agents).
MAX_BACKFILL = 500
# Invalid readings a single report may be told off for in the log, so a broken
# agent can't fill the log with one line per GPS fix.
MAX_LOGGED_ISSUES = 5
# The biggest GPS track a /track request may return (a map can't draw more; the
# exports ask for this many and say so if a range holds even more).
MAX_TRACK_FIXES = 100000

# The agent this server hands out: agents update to it when you ask them to.
_agent_code = AGENT_SCRIPT.read_bytes()
AGENT_SHA256 = hashlib.sha256(_agent_code).hexdigest()
AGENT_VERSION = re.search(rb'^VERSION = "([0-9.]+)"', _agent_code, re.M).group(1).decode()
# State-changing UI requests must carry this header. Browsers won't send a
# custom header cross-site without a CORS preflight (which we never allow), so
# another site can't trigger updates through a signed-in user's browser.
ACTION_HEADER = "X-ServerStats-Action"
MAX_UPDATE_OFFERS = 3
MAX_ENROLLED = 1000
LOAD_CACHE_SECONDS = 300
# "Delete history older than ...": the only choices the prune endpoint accepts.
PRUNE_OPTIONS = {30: "1 month", 90: "3 months", 180: "6 months", 365: "1 year", 730: "2 years", 1095: "3 years"}


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _load_join_key(rotate: bool = False) -> str:
    """The shared key agents use to join; generated once, kept in /data."""
    path = cfg.DATA_DIR / "join_key"
    if not rotate and path.exists():
        key = path.read_text().strip()
        if len(key) >= 32:
            return key
    key = secrets.token_urlsafe(32)
    path.write_text(key + "\n")
    path.chmod(0o600)
    return key


def all_hosts(app) -> list[cfg.Host]:
    """Hosts from config.yaml, then hosts that joined with the join key."""
    conf = app.state.conf
    names = {h.name for h in conf.hosts}
    enrolled = [
        cfg.Host(name=name, mode="agent", enrolled=True, token_hash=token_hash)
        for name, token_hash in app.state.store.enrolled_hosts()
        if name not in names  # config.yaml wins on a clash
    ]
    return conf.hosts + enrolled


def _version_tuple(v: str | None) -> tuple:
    try:
        return tuple(int(x) for x in (v or "").split("."))
    except ValueError:
        return ()

# Paths that must stay reachable without the SSO session. Agents use a
# per-host bearer token instead. Mirror these in Authentik's
# "Unauthenticated Paths". Exact matches only, so path tricks like
# /api/agent/../hosts can't widen the exemption.
PUBLIC_PATHS = frozenset({
    "/api/ingest",
    "/api/enroll",
    "/api/agent/serverstats_agent.py",
    "/api/agent/install.sh",
    "/api/agent/install.ps1",
    "/api/agent/install-termux.sh",
    "/healthz",
})

# Read-only GET endpoints that also accept the API token (settings.api_token) as
# "Authorization: Bearer <token>", for scripts and MCP servers that don't come
# through Authentik. Exact matches only, and nothing here can change anything.
READ_TOKEN_PATHS = frozenset({
    "/api/abnormalities",
})


def _api_token_ok(request: Request, settings: cfg.Settings) -> bool:
    if not settings.api_token or request.method not in ("GET", "HEAD") or request.url.path not in READ_TOKEN_PATHS:
        return False
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return scheme.lower() == "bearer" and hmac.compare_digest(token.strip().encode(), settings.api_token.encode())


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("serverstats")
logging.getLogger("asyncssh").setLevel(logging.WARNING)


@asynccontextmanager
async def lifespan(app: FastAPI):
    conf = cfg.load()
    log.info("config: %s", cfg.config_path())
    store = Store(cfg.DATA_DIR / "serverstats.db")
    key = load_or_create_key(conf.settings.ssh_key)
    poller = SSHPoller(conf.hosts, store, key, conf.settings.max_procs)

    app.state.conf = conf
    app.state.store = store
    notifier = app.state.notifier = Notifier(conf.notifications.rocketchat)
    store.on_sample = notifier.sample
    pingmon = app.state.pingmon = PingMonitor(conf.ping, store, notifier)
    if notifier.enabled:
        log.info("Rocket.Chat notifications are on (out-of-memory kills)")
    # host -> times the update was offered; it's offered on each report until
    # the agent runs the new version, at most MAX_UPDATE_OFFERS times.
    app.state.update_pending = {}
    app.state.public_key = key.export_public_key("openssh").decode().strip()
    app.state.join_key = _load_join_key() if conf.settings.enrollment else None
    poller.start()

    async def maintenance():
        # Roll samples up into the 5-minute/hourly tiers; drop what they now cover.
        while True:
            try:
                store.rollup()
                store.compact({h.name for h in all_hosts(app)})
                store.scan_expire(time.time())
            except Exception:
                log.exception("history maintenance failed")
            await asyncio.sleep(300)

    async def ping_loop():
        # A host that stopped reporting gets pinged: stopped agent, or stopped machine?
        while True:
            try:
                now = time.time()
                items = []
                for h in all_hosts(app):
                    st = store.state(h.name)
                    target, trusted = _ping_target(h, st)
                    items.append(Item(h.name, _status(h, st, conf.settings, now), target, trusted, st.received_at))
                await pingmon.check(items, now)
            except Exception:
                log.exception("ping check failed")
            await asyncio.sleep(5)

    pruner = asyncio.create_task(maintenance())
    pinger = asyncio.create_task(ping_loop()) if conf.ping.enabled else None
    log.info("loaded %d host(s) from config (%d agent, %d ssh), %d joined with the join key",
             len(conf.hosts), sum(h.mode == "agent" for h in conf.hosts),
             sum(h.mode == "ssh" for h in conf.hosts), len(store.enrolled_hosts()))
    yield
    pruner.cancel()
    if pinger:
        pinger.cancel()
    await poller.stop()


app = FastAPI(title="ServerStats", version=VERSION, lifespan=lifespan, docs_url=None, redoc_url=None)


@app.middleware("http")
async def auth_and_headers(request: Request, call_next):
    settings = request.app.state.conf.settings
    path = request.url.path
    if (
        settings.require_auth_header
        and path not in PUBLIC_PATHS
        and not request.headers.get(settings.auth_header)
        and not _api_token_ok(request, settings)
    ):
        return PlainTextResponse(
            f"Unauthorized: missing {settings.auth_header} header. Access ServerStats through your "
            "Authentik-protected URL, or set settings.require_auth_header: false for local testing.",
            status_code=401,
        )
    response = await call_next(request)
    if path == "/":
        # Never cache the page: it names the current app.js/style.css versions.
        response.headers["Cache-Control"] = "no-store"
    elif path.startswith("/static/"):
        # Revalidate on every load so an update never leaves a stale UI.
        response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    # The one thing the page may load from elsewhere, and only when the operator
    # has configured it: map tiles behind an Android host's GPS track, and the
    # optional satellite layer beside it. Each origin is named here explicitly,
    # nothing else is widened, and with no tiles configured the policy is exactly
    # what it always was.
    origins = []
    for url in (settings.map_tiles, settings.map_satellite):
        origin = cfg.tile_origin(url)
        if origin and origin not in origins:
            origins.append(origin)
    tiles = " ".join(origins)
    # Tile servers commonly refuse requests that carry no Referer at all -- the
    # OpenStreetMap ones serve a "blocked" tile for it -- so a strict same-origin
    # policy makes every tile fail. With tiles configured, send the bare origin
    # cross-origin (scheme://host, never the path or query, so a host name under
    # /hosts/<name> is not leaked), and nothing at all when they are off. The CSP
    # above means a tile host is the only place a cross-origin request can go.
    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin" if tiles else "same-origin"
    )
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:%s; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        % ((" " + tiles) if tiles else "")
    )
    return response


# -- helpers ---------------------------------------------------------------

def _status(host: cfg.Host, st, settings: cfg.Settings, now: float) -> str:
    limit = settings.stale_after
    if host.mode == "ssh":
        limit = max(limit, host.interval * 3)
    elif st.data and st.data.get("interval"):
        limit = max(limit, st.data["interval"] * 3)
    if st.received_at is None:
        return "error" if st.error else "pending"
    if now - st.received_at > limit:
        return "error" if st.error else "offline"
    return "online"


def _ping_target(host: cfg.Host, st) -> tuple[str | None, bool]:
    """What to ping for a host that stopped reporting, and whether the admin chose it.

    A name the host reported about itself isn't trusted: it's only pinged if it
    resolves to a Tailscale address.
    """
    if host.ping_host:
        return host.ping_host, True
    if host.mode == "ssh" and host.address:
        return host.address, True
    name = (st.data or {}).get("hostname")
    return (name, False) if isinstance(name, str) and name else (None, False)


def _summary(request: Request, host: cfg.Host, with_processes: bool = False, phone: dict | None = None,
             attention: int | None = None) -> dict:
    conf = request.app.state.conf
    st = request.app.state.store.state(host.name)
    now = time.time()
    data = st.data or {}
    # Per-process and per-container data is only sent for the host detail view.
    # The GPS fixes in the report go the same way: the map reads them from
    # /track, where the whole stored track is, not just the last few seconds'.
    # The abnormalities section is raw material: the card reads what the server made of it.
    out = {k: v for k, v in data.items() if k not in ("processes", "docker", "location", "abnormal")}
    out["abnormal_attention"] = (attention if attention is not None
                                 else request.app.state.store.abnormalities(host.name, now)["attention"])
    loc = data.get("location") or {}
    if data.get("platform") == "android":
        out["location"] = {k: loc.get(k) for k in ("error", "throttled", "dropped")}
        # Last fix, battery and signal come from the tables, so a backlog that
        # lands hours later moves them; the live report alone wouldn't.
        out["phone"] = phone if phone is not None else request.app.state.store.phone_summary(host.name).get(host.name, {})
    out.update(
        name=host.name,
        mode=host.mode,
        description=host.description,
        target=f"{host.user}@{host.address}:{host.port}" if host.mode == "ssh" else None,
        status=_status(host, st, conf.settings, now),
        last_seen=st.received_at,
        # Only surface errors that are newer than the last good sample.
        error=st.error if st.error and (st.received_at is None or st.error_at > st.received_at) else None,
        host_key=st.host_key,
        enrolled=host.enrolled,
        server_time=now,
        update_pending=host.name in request.app.state.update_pending,
        ping=request.app.state.pingmon.info(host.name),
        docker_pref=request.app.state.store.docker_pref(host.name),
        gpu_pref=request.app.state.store.gpu_pref(host.name),
        update_available=host.mode == "agent" and bool(data)
        and _version_tuple(data.get("agent_version")) < _version_tuple(AGENT_VERSION),
    )
    if with_processes:
        out["processes"] = data.get("processes") or []
        out["docker"] = data.get("docker")
    return out


def _host_or_404(request: Request, name: str) -> cfg.Host:
    host = next((h for h in all_hosts(request.app) if h.name == name), None)
    if host is None:
        raise HTTPException(404, "unknown host")
    return host


# -- UI API ----------------------------------------------------------------

@app.get("/api/meta")
async def meta(request: Request):
    settings = request.app.state.conf.settings
    return {
        "version": VERSION,
        "user": request.headers.get(settings.auth_header),
        "ssh_public_key": request.app.state.public_key,
        "stale_after": settings.stale_after,
        "prune_options": [{"days": d, "label": label} for d, label in PRUNE_OPTIONS.items()],
        "agent_version": AGENT_VERSION,
        "join_key": request.app.state.join_key,
        # Empty unless the operator configured tiles (see settings.map_tiles).
        "map_tiles": settings.map_tiles,
        "map_attribution": settings.map_attribution,
        "map_satellite": settings.map_satellite,
        "map_satellite_attribution": settings.map_satellite_attribution,
    }


@app.get("/api/hosts")
async def list_hosts(request: Request):
    # One query for every phone, rather than three per host in the loop.
    phones = request.app.state.store.phone_summary()
    attention = request.app.state.store.abnormal_attention()
    return [_summary(request, h, phone=phones.get(h.name, {}), attention=attention.get(h.name, 0))
            for h in all_hosts(request.app)]


@app.get("/api/hosts/{name}")
async def get_host(request: Request, name: str):
    return _summary(request, _host_or_404(request, name), with_processes=True)


@app.get("/api/hosts/{name}/history")
async def get_history(request: Request, name: str, hours: float = 1.0,
                      start: float | None = None, end: float | None = None):
    """The last `hours`, or [start, end) for a zoomed-in chart (at least a minute)."""
    host = _host_or_404(request, name)
    if (start is None) != (end is None):
        raise HTTPException(400, "give both start and end, or neither")
    if start is not None and not (60 <= end - start <= 100 * 365 * 86400):
        raise HTTPException(400, "end must be between a minute and 100 years after start")
    return request.app.state.store.history(host.name, hours, start=start, end=end)


# -- Android hosts: the GPS track, and the phone's own history ----------------
#
# GPS fixes, battery and cellular readings are never averaged into the history
# tiers, so they have their own endpoints. The track can be downloaded as GPX
# (for a mapping tool) or CSV (for a spreadsheet) over any range.

def _range(request: Request, hours: float, start: float | None, end: float | None) -> tuple[float, float]:
    """[start, end) from an explicit window or the last `hours`."""
    if (start is None) != (end is None):
        raise HTTPException(400, "give both start and end, or neither")
    if start is not None:
        if not 1 <= end - start <= 100 * 365 * 86400:
            raise HTTPException(400, "end must be between a second and 100 years after start")
        return start, end
    if not 0 < hours <= 100 * 365 * 24:
        raise HTTPException(400, "hours must be positive")
    now = time.time() + 1
    return now - hours * 3600, now


def _track(request: Request, name: str, hours: float, start, end, limit: int) -> tuple[cfg.Host, dict]:
    host = _host_or_404(request, name)
    t0, t1 = _range(request, hours, start, end)
    return host, request.app.state.store.track(host.name, t0, t1, limit)


@app.get("/api/hosts/{name}/track")
async def get_track(request: Request, name: str, hours: float = 24.0, start: float | None = None,
                    end: float | None = None, limit: int = 5000):
    """The GPS track over a range: every fix, evenly thinned if the range holds
    more than `limit` of them (`total` and `stride` say by how much)."""
    return _track(request, name, hours, start, end, min(max(limit, 2), MAX_TRACK_FIXES))[1]


@app.get("/api/hosts/{name}/phone-history")
async def get_phone_history(request: Request, name: str, hours: float = 24.0,
                            start: float | None = None, end: float | None = None):
    """Battery percentage and temperature, and cellular signal, for the charts."""
    host = _host_or_404(request, name)
    t0, t1 = _range(request, hours, start, end)
    return request.app.state.store.phone_history(host.name, t0, t1)


def _gpx_text(name: str, track: dict) -> str:
    """The track as GPX 1.1. Times are on the server's clock (the phone's is
    corrected against it); the fix's own time and accuracy ride along as
    extensions so nothing measured is dropped on the way out."""
    esc = lambda v: str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % round(t % 1 * 1000)
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<gpx version="1.1" creator="ServerStats %s" xmlns="http://www.topografix.com/GPX/1/1"'
           ' xmlns:serverstats="https://github.com/jt13890/serverstats/gpx/1">' % esc(VERSION),
           "  <metadata><name>%s</name><time>%s</time></metadata>" % (esc(name), iso(time.time())),
           "  <trk><name>%s</name><trkseg>" % esc(name)]
    for f in track["fixes"]:
        out.append('    <trkpt lat="%.7f" lon="%.7f">' % (f["lat"], f["lon"]))
        if f["alt"] is not None:
            out.append("      <ele>%.2f</ele>" % f["alt"])
        out.append("      <time>%s</time>" % iso(f["ts"]))
        if f["accuracy"] is not None:
            # No GPX element means "metres of horizontal accuracy"; hdop is the
            # closest standard field readers understand, so send both.
            out.append("      <hdop>%.1f</hdop>" % f["accuracy"])
        extra = [("accuracy", f["accuracy"]), ("vertical_accuracy", f["vacc"]), ("bearing", f["bearing"]),
                 ("speed", f["speed"]), ("provider", f["provider"]), ("device_time", f["fix_time"])]
        extra = [(k, v) for k, v in extra if v not in (None, "")]
        if extra:
            out.append("      <extensions>" + "".join(
                "<serverstats:%s>%s</serverstats:%s>" % (k, esc(v), k) for k, v in extra) + "</extensions>")
        out.append("    </trkpt>")
    out += ["  </trkseg></trk>", "</gpx>", ""]
    return "\n".join(out)


def _csv_text(track: dict) -> str:
    """The track as CSV: the corrected time, and beside it the times the phone
    itself gave, so the file says both what we believe and what it reported."""
    def cell(v):
        if v is None:
            return ""
        if isinstance(v, (int, float)):
            return "%.10g" % v
        text = str(v)
        return '"%s"' % text.replace('"', '""') if any(c in text for c in ',"\n\r') else text

    secs = lambda t: "" if t is None else "%.3f" % t
    rows = ["time,iso_time,device_fix_time,device_report_time,latitude,longitude,altitude_m,"
            "accuracy_m,vertical_accuracy_m,bearing_deg,speed_mps,provider"]
    for f in track["fixes"]:
        rows.append(",".join([secs(f["ts"]), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(f["ts"])),
                              secs(f["fix_time"]), secs(f["device_ts"]),
                              "%.7f" % f["lat"], "%.7f" % f["lon"]]
                             + [cell(f[k]) for k in ("alt", "accuracy", "vacc", "bearing", "speed", "provider")]))
    return "\n".join(rows) + "\n"


def _download_name(name: str, track: dict, ext: str) -> str:
    stamp = time.strftime("%Y%m%d-%H%M", time.gmtime(track["first"] or time.time()))
    safe = re.sub(r"[^A-Za-z0-9._-]", "-", name)[:64]
    return "%s-track-%s.%s" % (safe, stamp, ext)


@app.get("/api/hosts/{name}/track.gpx")
async def get_track_gpx(request: Request, name: str, hours: float = 24.0,
                        start: float | None = None, end: float | None = None):
    host, track = _track(request, name, hours, start, end, MAX_TRACK_FIXES)
    return PlainTextResponse(
        _gpx_text(host.name, track), media_type="application/gpx+xml",
        headers={"Content-Disposition": 'attachment; filename="%s"' % _download_name(host.name, track, "gpx")})


@app.get("/api/hosts/{name}/track.csv")
async def get_track_csv(request: Request, name: str, hours: float = 24.0,
                        start: float | None = None, end: float | None = None):
    host, track = _track(request, name, hours, start, end, MAX_TRACK_FIXES)
    return PlainTextResponse(
        _csv_text(track), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="%s"' % _download_name(host.name, track, "csv")})


@app.get("/api/hosts/{name}/load")
async def get_load(request: Request, name: str):
    """The past week's load per 5 minutes, its 1% high and busiest times."""
    host = _host_or_404(request, name)
    return request.app.state.store.load_week(host.name)


@app.get("/api/hosts/{name}/moment")
async def get_moment(request: Request, name: str, t: float, span: float = 300):
    """Stats averaged over [t, t+span), plus top processes, stacks and disks
    at the busiest recorded moment in it (null if none was recorded)."""
    host = _host_or_404(request, name)
    return request.app.state.store.moment(host.name, t, span)


@app.get("/api/trends")
async def get_trends(request: Request):
    """Last hour of CPU/memory/disk/storage, plus the 3-day load and 7-day 1% high, for every host."""
    known = {h.name for h in all_hosts(request.app)}
    trends = request.app.state.store.trends()
    trends["hosts"] = {k: v for k, v in trends["hosts"].items() if k in known}
    # Days of data move slowly, so recompute the load scores every few minutes.
    now = time.monotonic()
    cached = getattr(request.app.state, "load_cache", None)
    if cached is None or now - cached[0] > LOAD_CACHE_SECONDS:
        cached = (now, request.app.state.store.load_scores())
        request.app.state.load_cache = cached
    scores = cached[1]
    trends["load"] = {"window_hours": scores["window_hours"], "peak_days": scores["peak_days"],
                      "hosts": {k: v for k, v in scores["hosts"].items() if k in known}}
    return trends


@app.get("/api/fleet-load")
async def get_fleet_load(request: Request, hours: float = 24.0):
    """Overall load over time for every host (the overview graph), and which hosts it shows by default."""
    store = request.app.state.store
    names = sorted((h.name for h in all_hosts(request.app)), key=lambda n: (n.lower(), n))
    data = store.fleet_load(hours)
    data["hosts"] = {k: v for k, v in data["hosts"].items() if k in names}
    prefs = store.graph_prefs()
    data["names"] = names
    data["default"] = [n for n in names if prefs.get(n, True)]
    return data


@app.post("/api/fleet-graph")
async def set_fleet_graph(request: Request):
    """Choose which hosts the overview's load graph shows by default (everything else starts hidden there)."""
    _require_action_header(request)
    known = [h.name for h in all_hosts(request.app)]
    try:
        shown = (await request.json())["hosts"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, 'expected {"hosts": ["name", ...]}')
    if not isinstance(shown, list) or not all(isinstance(n, str) for n in shown):
        raise HTTPException(400, 'expected {"hosts": ["name", ...]}')
    unknown = sorted(set(shown) - set(known))
    if unknown:
        raise HTTPException(400, f"unknown host(s): {', '.join(unknown[:5])}")
    request.app.state.store.set_graph_hosts(set(shown), known)
    return {"ok": True, "default": [n for n in known if n in set(shown)]}


def _require_action_header(request: Request) -> None:
    if request.headers.get(ACTION_HEADER) != "1":
        raise HTTPException(403, f"missing {ACTION_HEADER} header")


def _request_update(request: Request, host: cfg.Host) -> str | None:
    """Queue an update; returns why it can't be done, or None."""
    data = request.app.state.store.state(host.name).data or {}
    if host.mode != "agent":
        return "SSH hosts run the collector installed on them; rerun the installer there to update it"
    if not data:
        return "this agent hasn't reported yet"
    if _version_tuple(data.get("agent_version")) >= _version_tuple(AGENT_VERSION):
        return "already up to date"
    if data.get("update_failed") == AGENT_VERSION:
        return f"{AGENT_VERSION} failed to start on this host before; check its log, then rerun the installer to retry"
    if not data.get("updates"):
        return "this agent doesn't accept remote updates (installed with --no-updates, or older than 1.2.0); rerun the installer on it"
    request.app.state.update_pending[host.name] = 0
    return None


@app.post("/api/hosts/{name}/update")
async def update_host(request: Request, name: str):
    _require_action_header(request)
    reason = _request_update(request, _host_or_404(request, name))
    if reason:
        raise HTTPException(409, reason)
    return {"ok": True, "pending": True}


@app.post("/api/hosts/{name}/docker")
async def set_docker(request: Request, name: str):
    """Turn Docker stats on or off for an agent host; applied on its next report."""
    _require_action_header(request)
    host = _host_or_404(request, name)
    if host.mode != "agent":
        raise HTTPException(409, "SSH hosts report Docker when the installer was run with --docker")
    try:
        enabled = (await request.json())["enabled"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, 'expected {"enabled": true|false}')
    if not isinstance(enabled, bool):
        raise HTTPException(400, 'expected {"enabled": true|false}')
    request.app.state.store.set_docker_pref(host.name, enabled)
    return {"ok": True, "enabled": enabled}


@app.get("/api/hosts/{name}/abnormalities")
async def get_abnormalities(request: Request, name: str):
    """What's wrong or odd on a host: repeated journal errors, failed units, link drops, low battery."""
    host = _host_or_404(request, name)
    out = request.app.state.store.abnormalities(host.name)
    out["kinds"] = list(ABN_KINDS)
    return out


ABN_STATUSES = ("attention", "current", "all")


@app.get("/api/abnormalities")
async def list_abnormalities(request: Request, status: str = "attention", host: str | None = None,
                             kind: str | None = None, min_severity: str | None = None,
                             hours: float | None = None, limit: int = 200):
    """Abnormalities across every host (or one), worst first. Also open to the read-only API token.

    status: "attention" (default) is what the hosts' badges count: current, notable, not muted
    and not dismissed. "current" adds muted, dismissed and one-off journal errors that are still
    the case. "all" adds resolved items too (kept for 30 days).
    """
    if status not in ABN_STATUSES:
        raise HTTPException(400, f"status must be one of {', '.join(ABN_STATUSES)}")
    if kind is not None and kind not in ABN_KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(ABN_KINDS)}")
    if min_severity is not None and min_severity not in ABN_SEVERITIES:
        raise HTTPException(400, f"min_severity must be one of {', '.join(ABN_SEVERITIES)}")
    if hours is not None and not (math.isfinite(hours) and hours > 0):
        raise HTTPException(400, "hours must be a positive number")
    if not 1 <= limit <= 1000:
        raise HTTPException(400, "limit must be between 1 and 1000")
    known = [h.name for h in all_hosts(request.app)]
    if host is not None:
        if host not in known:
            raise HTTPException(404, "unknown host")
        known = [host]
    now = time.time()
    items = request.app.state.store.all_abnormalities(known, now)
    rank = {s: i for i, s in enumerate(ABN_SEVERITIES)}
    floor = rank[min_severity] if min_severity else 0
    since = now - hours * 3600 if hours else None
    picked = [i for i in items
              if (status == "all" or i["active"])
              and (status != "attention" or i["attention"])
              and (kind is None or i["kind"] == kind)
              and rank.get(i["severity"], 0) >= floor
              and (since is None or i["last_seen"] >= since)]
    picked.sort(key=lambda i: (not i["attention"], not i["active"], -rank.get(i["severity"], 0), -i["last_seen"]))
    attention: dict[str, int] = {}
    for i in items:
        if i["attention"]:
            attention[i["host"]] = attention.get(i["host"], 0) + 1
    return {"generated": now, "status": status, "total": len(picked), "items": picked[:limit],
            "attention": attention, "hosts_checked": len(known), "kinds": list(ABN_KINDS),
            "severities": list(ABN_SEVERITIES)}


@app.post("/api/hosts/{name}/abnormal-mute")
async def set_abnormal_mute(request: Request, name: str):
    """Mute (or unmute) one kind of abnormality for a host, e.g. battery on a laptop with no battery.

    Muted things are still recorded and listed, so nothing is lost; they just stop
    counting towards the host's warning badge.
    """
    _require_action_header(request)
    host = _host_or_404(request, name)
    try:
        body = await request.json()
        kind, muted = body["kind"], body["muted"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, 'expected {"kind": "battery", "muted": true|false}')
    if kind not in ABN_KINDS or not isinstance(muted, bool):
        raise HTTPException(400, f'kind must be one of {", ".join(ABN_KINDS)}, and muted true or false')
    request.app.state.store.set_abnormal_mute(host.name, kind, muted)
    return {"ok": True, "kind": kind, "muted": muted}


@app.post("/api/hosts/{name}/abnormal-dismiss")
async def dismiss_abnormal(request: Request, name: str):
    """Hide a warning for 24 hours (it comes back if it is still happening), or restore it early.

    Body: {"kind": "units", "key": "backup.service"} for one warning, or {"all": true} for every
    current one. Add "restore": true to bring them back. Unlike muting a kind, this is temporary
    and per warning.
    """
    _require_action_header(request)
    host = _host_or_404(request, name)
    try:
        body = await request.json()
        restore = body.get("restore", False)
        everything = body.get("all", False)
        kind, key = (None, None) if everything else (body["kind"], body["key"])
    except (ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(400, 'expected {"kind": "units", "key": "x.service"} or {"all": true}')
    if not isinstance(restore, bool) or not isinstance(everything, bool) or (
            not everything and (kind not in ABN_KINDS or not isinstance(key, str))):
        raise HTTPException(400, 'kind must be one of %s with a key, or all: true' % ", ".join(ABN_KINDS))
    changed = request.app.state.store.dismiss_abnormal(host.name, kind, key, restore)
    if not everything and not changed:
        raise HTTPException(404, "no such warning")
    return {"ok": True, "changed": changed, "restored": restore}


@app.post("/api/hosts/{name}/gpu")
async def set_gpu(request: Request, name: str):
    """Turn GPU stats on or off for a Windows agent host; applied on its next report."""
    _require_action_header(request)
    host = _host_or_404(request, name)
    if host.mode != "agent":
        raise HTTPException(409, "GPU stats come from the Windows push agent")
    try:
        enabled = (await request.json())["enabled"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, 'expected {"enabled": true|false}')
    if not isinstance(enabled, bool):
        raise HTTPException(400, 'expected {"enabled": true|false}')
    request.app.state.store.set_gpu_pref(host.name, enabled)
    return {"ok": True, "enabled": enabled}


# -- disk scans: on demand, one at a time per host, every run kept ---------------
#
# The agent does the walking (see "disk scan" in the agent). The dashboard
# asks here; the request goes out in the reply to the agent's next report, and
# the result comes back through /api/ingest like any other report.

SCAN_MIN_AGENT = "1.8.0"
MAX_SCAN_PATH = 1024
_ABS_PATH = re.compile(r"^(/|[A-Za-z]:[\\/])")


def _scan_unavailable(request: Request, host: cfg.Host) -> str | None:
    """Why this host can't be scanned right now, or None."""
    if host.mode != "agent":
        return "disk scans need the push agent; SSH hosts only run a fixed read-only probe"
    st = request.app.state.store.state(host.name)
    if not st.data:
        return "this agent hasn't reported yet"
    if _version_tuple(st.data.get("agent_version")) < _version_tuple(SCAN_MIN_AGENT):
        return f"this agent is too old to scan disks (needs {SCAN_MIN_AGENT}); update it first"
    return None


@app.get("/api/hosts/{name}/scans")
def list_scans(request: Request, name: str):
    host = _host_or_404(request, name)
    return {"scans": request.app.state.store.scan_list(host.name, time.time()),
            "unavailable": _scan_unavailable(request, host)}


@app.post("/api/hosts/{name}/scans")
async def start_scan(request: Request, name: str):
    """Ask a host's agent to scan a folder. Runs only when asked; nothing is scheduled."""
    _require_action_header(request)
    host = _host_or_404(request, name)
    reason = _scan_unavailable(request, host)
    if reason:
        raise HTTPException(409, reason)
    st = request.app.state.store.state(host.name)
    now = time.time()
    if _status(host, st, request.app.state.conf.settings, now) != "online":
        raise HTTPException(409, "this host is offline; a scan starts when its agent next reports")
    try:
        body = await request.json()
        path, cross_fs = body["path"], body.get("cross_fs", False)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(400, 'expected {"path": "/", "cross_fs": false}')
    if (not isinstance(path, str) or not isinstance(cross_fs, bool) or not 0 < len(path) <= MAX_SCAN_PATH
            or not _ABS_PATH.match(path) or any(ord(c) < 32 for c in path)):
        raise HTTPException(400, "path must be an absolute folder path such as / or C:\\")
    sid, why = request.app.state.store.scan_request(
        host.name, path, cross_fs, request.headers.get(request.app.state.conf.settings.auth_header), now)
    if sid is None:
        raise HTTPException(409, why)
    log.info("disk scan %d of %s on %s requested", sid, path, host.name)
    return {"ok": True, "id": sid}


@app.get("/api/hosts/{name}/scans/{sid}")
def get_scan(request: Request, name: str, sid: int):
    host = _host_or_404(request, name)
    scan = request.app.state.store.scan_get(host.name, sid, time.time())
    if scan is None:
        raise HTTPException(404, "unknown scan")
    return scan


@app.post("/api/hosts/{name}/scans/{sid}/cancel")
async def cancel_scan(request: Request, name: str, sid: int):
    _require_action_header(request)
    host = _host_or_404(request, name)
    if not request.app.state.store.scan_cancel(host.name, sid, time.time()):
        raise HTTPException(409, "that scan isn't running")
    return {"ok": True}


@app.post("/api/hosts/{name}/scans/{sid}/delete")
async def delete_scan(request: Request, name: str, sid: int):
    _require_action_header(request)
    host = _host_or_404(request, name)
    if not request.app.state.store.scan_delete(host.name, sid):
        raise HTTPException(409, "that scan doesn't exist or is still running; cancel it first")
    return {"ok": True}


@app.post("/api/update-agents")
async def update_all(request: Request):
    """Queue updates for every outdated agent that accepts them."""
    _require_action_header(request)
    queued, skipped = [], {}
    for host in all_hosts(request.app):
        if host.mode != "agent":
            continue
        reason = _request_update(request, host)
        if reason is None:
            queued.append(host.name)
        elif reason != "already up to date":
            skipped[host.name] = reason
    return {"queued": queued, "skipped": skipped}


# -- agent endpoints (bypass SSO, token-authenticated) ---------------------

def _host_for_token(request: Request, token: str) -> cfg.Host | None:
    match = None
    hashed = _token_hash(token)
    for h in all_hosts(request.app):
        # Compare against every token so timing doesn't reveal which exist.
        if h.token and hmac.compare_digest(h.token.encode(), token.encode()):
            match = h
        if h.token_hash and hmac.compare_digest(h.token_hash, hashed):
            match = h
    return match


@app.post("/api/enroll")
async def enroll(request: Request):
    """An agent joins: join key in, its own name and token out."""
    try:
        body = json.loads(await request.body() or b"{}")
    except ValueError:
        raise HTTPException(400, "invalid JSON")
    join_key = request.app.state.join_key
    key = str(body.get("key") or "")
    if not join_key or not key or not hmac.compare_digest(key.encode(), join_key.encode()):
        await asyncio.sleep(0.5)  # slow down guessing
        raise HTTPException(401, "invalid join key (or enrollment is turned off)")
    name = str(body.get("name") or "").strip()
    if not cfg.NAME_RE.match(name):
        raise HTTPException(400, "name must be 1-64 letters, digits, '.', '_' or '-'")
    if any(h.name == name for h in all_hosts(request.app)):
        raise HTTPException(409, f"a host named {name!r} already exists; pick another name with --name, "
                                 "or remove the old one in the dashboard")
    if len(request.app.state.store.enrolled_hosts()) >= MAX_ENROLLED:
        raise HTTPException(429, "too many enrolled hosts")
    token = secrets.token_hex(32)
    if not request.app.state.store.enroll(name, _token_hash(token), str(body.get("hostname") or "")[:253]):
        raise HTTPException(409, f"a host named {name!r} already exists")
    log.info("host %s joined", name)
    return {"name": name, "token": token}


@app.post("/api/join-key/rotate")
async def rotate_join_key(request: Request):
    """New join key; hosts that already joined keep working."""
    _require_action_header(request)
    if not request.app.state.conf.settings.enrollment:
        raise HTTPException(409, "enrollment is turned off in config.yaml")
    request.app.state.join_key = _load_join_key(rotate=True)
    return {"join_key": request.app.state.join_key}


def _prune_args(request: Request, days, host) -> tuple[int, str | None]:
    if not isinstance(days, int) or isinstance(days, bool) or days not in PRUNE_OPTIONS:
        raise HTTPException(400, f"days must be one of {sorted(PRUNE_OPTIONS)}")
    if host is not None:
        host = _host_or_404(request, str(host)).name
    return days, host


@app.get("/api/prune")
async def prune_preview(request: Request, days: int, host: str | None = None):
    """How much history a prune would delete, with the phone readings counted
    separately: they're only deleted when the prune asks for them."""
    days, host = _prune_args(request, days, host)
    return request.app.state.store.prune_preview(days, host)


@app.post("/api/prune")
async def prune(request: Request):
    """Delete history older than one of PRUNE_OPTIONS, for all hosts or one.

    GPS fixes, battery and cellular readings stay unless `phone` is true: they
    are never rolled up, so this is the only thing that can lose them.
    """
    _require_action_header(request)
    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(400, "expected a JSON body") from None
    if not isinstance(body, dict):
        raise HTTPException(400, "expected a JSON object")
    days, host = _prune_args(request, body.get("days"), body.get("host"))
    phone = body.get("phone", False)
    if not isinstance(phone, bool):
        raise HTTPException(400, 'phone must be true or false')
    result = await asyncio.to_thread(request.app.state.store.prune_older_than, days, host, phone)
    request.app.state.load_cache = None  # the load scores may have lost data
    log.info("pruned history older than %s%s: %d rows%s, %d bytes freed", PRUNE_OPTIONS[days],
             f" for {host}" if host else "", result["rows"],
             f" ({result['phone_rows']} GPS/battery/cellular)" if phone else " (phone readings kept)",
             result["freed"])
    return result


@app.post("/api/hosts/{name}/remove")
async def remove_host(request: Request, name: str):
    """Remove a host that joined with the join key, with all its data."""
    _require_action_header(request)
    host = _host_or_404(request, name)
    if not host.enrolled:
        raise HTTPException(409, "this host is defined in config.yaml; remove it there")
    request.app.state.store.remove_host(host.name)
    request.app.state.update_pending.pop(host.name, None)
    return {"ok": True}


@app.post("/api/hosts/{name}/rename")
async def rename_host(request: Request, name: str):
    """Rename a host that joined with the join key; its token, history and settings stay."""
    _require_action_header(request)
    host = _host_or_404(request, name)
    if not host.enrolled:
        raise HTTPException(409, "this host is defined in config.yaml; rename it there")
    try:
        new = str((await request.json())["name"]).strip()
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, 'expected {"name": "<new name>"}')
    if not cfg.NAME_RE.match(new):
        raise HTTPException(400, "name must be 1-64 letters, digits, '.', '_' or '-'")
    if new == host.name:
        return {"ok": True, "name": new}
    if any(h.name == new for h in all_hosts(request.app)) or not request.app.state.store.rename_host(host.name, new):
        raise HTTPException(409, f"a host named {new!r} already exists")
    app_state = request.app.state
    if host.name in app_state.update_pending:
        app_state.update_pending[new] = app_state.update_pending.pop(host.name)
    app_state.pingmon.tracks.pop(host.name, None)
    app_state.load_cache = None
    log.info("host %s renamed to %s", host.name, new)
    return {"ok": True, "name": new}


def _log_issues(host: str, what: str, issues: list) -> None:
    """Say what a host sent that we wouldn't store, without letting it fill the log."""
    if not issues:
        return
    log.warning("%s: %d invalid reading(s) in %s, not stored: %s%s", host, len(issues), what,
                "; ".join(issues[:MAX_LOGGED_ISSUES]),
                " (and %d more)" % (len(issues) - MAX_LOGGED_ISSUES) if len(issues) > MAX_LOGGED_ISSUES else "")


def _ingest_backfill(request: Request, host: cfg.Host, data: dict) -> dict:
    """Reports an agent kept while the server was unreachable.

    History fills in the charts' gap; the phone sections (GPS, battery,
    cellular) are stored by their own record IDs, so a resend after a lost
    reply never doubles a fix. Readings that don't pass validation are dropped
    with a reason in the log, but the batch is still acknowledged: a report the
    server will never accept must not sit at the head of the agent's backlog
    forever, blocking everything behind it.
    """
    items = data["backfill"]
    if not isinstance(items, list) or len(items) > MAX_BACKFILL:
        raise HTTPException(400, "backfill must be a list of at most %d reports" % MAX_BACKFILL)
    now = time.time()
    # The agent's clock is off by this much: history goes in at the corrected
    # time, while each reading keeps the time the device itself gave it.
    offset = clock_offset(now, data.get("sent_at") if isinstance(data.get("sent_at"), (int, float))
                          and not isinstance(data.get("sent_at"), bool) else None)
    samples, issues = [], []
    for item in items:
        if not isinstance(item, dict):
            issues.append("a buffered report wasn't an object")
            continue
        samples.append(normalize(item, 0, issues))
    stored, skipped, phone = request.app.state.store.record_backfill(host.name, samples, now, ts_offset=offset)
    skipped += len(items) - len(samples)
    _log_issues(host.name, "buffered reports", issues)
    if any(phone.values()):
        log.info("%s: backfilled %d GPS fix(es), %d battery and %d cellular reading(s)",
                 host.name, phone["fixes"], phone["battery"], phone["cellular"])
    return {"ok": True, "host": host.name, "stored": stored, "skipped": skipped,
            "phone": phone, "rejected": len(issues)}


def _scan_id(v) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not 0 < v < 1 << 62:
        raise HTTPException(400, "invalid scan id")
    return v


def _ingest_scan_progress(request: Request, host: cfg.Host, info) -> dict:
    if not isinstance(info, dict):
        raise HTTPException(400, "unexpected scan progress")
    sid = _scan_id(info.get("id"))
    clean = {"files": _count(info.get("files")), "dirs": _count(info.get("dirs")), "bytes": _count(info.get("bytes")),
             "unreadable": _count(info.get("unreadable")), "current": str(info.get("current") or "")[:300]}
    keep_going = request.app.state.store.scan_progress(host.name, sid, clean, time.time())
    return {"ok": True, "cancel": not keep_going}


def _count(v) -> int:
    return min(max(int(v), 0), 1 << 62) if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else 0


def _ingest_scan_result(request: Request, host: cfg.Host, payload) -> dict:
    if not isinstance(payload, dict):
        raise HTTPException(400, "unexpected scan result")
    sid = _scan_id(payload.get("id"))
    store = request.app.state.store
    now = time.time()
    if payload.get("cancelled") is True:
        stored = store.scan_finish(host.name, sid, now, cancelled=True)
    elif payload.get("result") is not None:
        try:
            result = normalize_scan(payload["result"])
        except (ValueError, TypeError, RecursionError) as e:
            stored = store.scan_finish(host.name, sid, now, error=f"the agent sent a result that couldn't be read ({e})")
        else:
            stored = store.scan_finish(host.name, sid, now, result=result)
            log.info("disk scan %d of %s on %s stored: %d files, %d bytes", sid, result["path"], host.name,
                     result["files"], result["alloc"])
    else:
        stored = store.scan_finish(host.name, sid, now, error=str(payload.get("error") or "the scan failed")[:300])
    return {"ok": True, "stored": stored}


@app.post("/api/ingest")
async def ingest(request: Request):
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
    host = _host_for_token(request, token) if token else None
    if host is None:
        await asyncio.sleep(0.5)  # slow down token guessing a little
        raise HTTPException(401, "invalid token")

    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_INGEST_BYTES:
            raise HTTPException(413, "payload too large")
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):  # RecursionError: absurdly nested JSON
        raise HTTPException(400, "invalid JSON")
    if not isinstance(data, dict):
        raise HTTPException(400, "unexpected payload")

    if "backfill" in data:
        return _ingest_backfill(request, host, data)
    if "scan_progress" in data:
        return _ingest_scan_progress(request, host, data["scan_progress"])
    if "scan_result" in data:
        return _ingest_scan_result(request, host, data["scan_result"])
    issues: list = []
    sample = normalize(data, request.app.state.conf.settings.max_procs, issues)
    request.app.state.store.record(host.name, sample)
    _log_issues(host.name, "its report", issues)
    reply = {"ok": True, "host": host.name, "backfill": MAX_BACKFILL}  # tells agents they may buffer
    if issues:
        reply["rejected"] = len(issues)
    settings = {}
    for key, pref in (("docker", request.app.state.store.docker_pref(host.name)),
                      ("gpu", request.app.state.store.gpu_pref(host.name))):
        if pref is not None:
            settings[key] = pref
    if settings:
        reply["settings"] = settings
    if host.mode == "agent" and _version_tuple(sample["agent_version"]) >= _version_tuple(SCAN_MIN_AGENT):
        offer = request.app.state.store.scan_offer(host.name, time.time())
        if offer:
            reply["scan"] = offer
    pending = request.app.state.update_pending
    if host.name in pending:
        done = _version_tuple(sample["agent_version"]) >= _version_tuple(AGENT_VERSION)
        failed = sample["update_failed"] == AGENT_VERSION  # agent won't retry it anyway
        if done or failed or not sample["updates"] or pending[host.name] >= MAX_UPDATE_OFFERS:
            pending.pop(host.name)  # done, not possible, or not taking (see update_failed)
        else:
            pending[host.name] += 1
            reply["update"] = {"version": AGENT_VERSION, "sha256": AGENT_SHA256}
    return reply


@app.get("/api/agent/serverstats_agent.py")
async def agent_script():
    return FileResponse(AGENT_SCRIPT, media_type="text/x-python", filename="serverstats_agent.py")


@app.get("/api/agent/install.sh")
async def agent_installer():
    return FileResponse(INSTALL_SH, media_type="text/x-shellscript", filename="install.sh")


@app.get("/api/agent/install.ps1")
async def agent_installer_windows():
    return FileResponse(INSTALL_PS1, media_type="text/plain; charset=utf-8", filename="install.ps1")


@app.get("/api/agent/install-termux.sh")
async def agent_installer_termux():
    return FileResponse(INSTALL_TERMUX, media_type="text/x-shellscript", filename="install-termux.sh")


@app.get("/healthz")
async def healthz():
    return {"ok": True}


# -- static UI -------------------------------------------------------------

def _index_html() -> str:
    """index.html with the script and stylesheet URLs tagged with a hash of
    their contents, so browsers (and any cache in between) pick up a new
    release instead of running a stale app.js against the new server."""
    html = (STATIC / "index.html").read_text()
    for name in ("app.js", "scan.js", "style.css"):
        digest = hashlib.sha256((STATIC / name).read_bytes()).hexdigest()[:12]
        html = html.replace(f'"/static/{name}"', f'"/static/{name}?v={digest}"')
    return html


INDEX_HTML = _index_html()


@app.get("/")
async def index():
    return HTMLResponse(INDEX_HTML)


app.mount("/static", StaticFiles(directory=STATIC), name="static")
