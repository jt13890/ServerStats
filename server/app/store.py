"""Latest-sample cache plus SQLite history of host-level metrics.

History is kept forever, in tiers so years of it stay small:

  history      every sample (~15s)       kept RAW_DAYS, then only as averages
  history_5m   5-minute averages         kept M5_DAYS, then only as averages
  history_1h   1-hour averages           kept until pruned from the dashboard

A background job rolls samples up into the coarser tiers; queries pick the
coarsest tier that still has enough detail for the requested range and fill
in the not-yet-rolled-up recent part from the finer tiers. Nothing is
deleted outright unless someone prunes it (Store.prune_older_than) or
removes the host.

Phone readings (Android hosts) are kept apart, in PHONE_TABLES:

  gps_fixes            every GPS fix, ~5 s apart
  battery_readings     battery percentage, charge state and temperature
  cellular_readings    network type, operator and signal

They are never averaged and never rolled up: a GPS track is a record of where
the phone was, and an average of two positions is a place it never went. The
only thing that deletes them is an explicit prune that asks for it
(prune_older_than(..., phone=True)), or removing the host. Each row carries
the agent's record ID as part of its primary key, so a report that is sent
twice - a reply lost on the way, a resend from the backlog - stores it once.
"""

import hashlib
import json
import logging
import math
import sqlite3
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path

# Filesystem usage changes slowly; record it at most this often per host.
STORAGE_SAMPLE_SECONDS = 300
RAW_DAYS = 3
M5_DAYS = 90
DAY = 86400
# Disk scans (see Store.scan_request): saved until deleted, but bounded so they can't fill the disk.
MAX_SCANS_PER_HOST = 500
SCAN_PICKUP_SECONDS = 600     # an agent has this long to start a requested scan
SCAN_SILENCE_SECONDS = 600    # a running scan that reports nothing for this long is given up on
SCAN_MAX_SECONDS = 3 * 3600

# Host-level metrics tracked over time (all nullable REAL columns).
METRICS = (
    "cpu", "mem", "swap", "load1", "load5", "load15", "rx", "tx",
    "disk_util", "disk_read", "disk_write", "storage", "procs", "threads", "temp",
    "gpu", "gpu_mem",
)
# Percentages are clamped when averaged, so bad values that older agents
# stored can't blow up the charts.
PERCENT_METRICS = {"cpu", "mem", "swap", "disk_util", "storage", "gpu", "gpu_mem"}
# Components of a host's overall load score (see load_of).
# Storage isn't part of it: a full disk has its own meter, and it's not load.
LOAD_PARTS = ("cpu", "mem", "disk_util")
LOAD_HOURS = RAW_DAYS * 24  # the "Load · 3d" average
PEAK_DAYS = 7               # the "1% high" and the load peaks section
SLOT = 300                  # load is scored per 5-minute slot
# What was running at the busiest moment of each slot, for explaining peaks.
# After SNAPSHOT_DAYS only the busiest one of each hour is kept.
SNAPSHOT_DAYS = 30
SNAPSHOT_PROCS = 6          # top processes by CPU, and again by memory
SNAPSHOT_STACKS = 6
SNAPSHOT_DISKS = 3


def _avg(m: str) -> str:
    return f"AVG(MIN(MAX({m}, 0), 100))" if m in PERCENT_METRICS else f"AVG({m})"


# Tiers from finest to coarsest: (table, resolution seconds, rollup marker).
# Every table holding a host's rolled-up history (column `host`, timestamp `ts`).
HOST_TABLES = ("history", "history_5m", "history_1h", "storage_history", "storage_1h", "load_snapshots")
# Phone readings: same two columns, but never averaged, never rolled up and
# never pruned unless a prune explicitly asks for them (see the module docstring).
PHONE_TABLES = ("gps_fixes", "battery_readings", "cellular_readings")
# Everything keyed by host name: what removing or renaming a host has to cover.
ALL_HOST_TABLES = HOST_TABLES + PHONE_TABLES
# Rough bytes per row, for telling someone how much space a prune would free
# before they confirm it. Measured on a filled database, rounded up.
PHONE_ROW_BYTES = {"gps_fixes": 112, "battery_readings": 88, "cellular_readings": 120}
# A phone's clock can be off; its timestamps are shifted onto the server's, but
# never by more than this (the same limit the backfill endpoint uses).
MAX_CLOCK_OFFSET = 86400

# Abnormalities (see Store._record_abnormal). Each kind can be muted per host: muted
# ones are still recorded and listed, but don't count towards the host's warning badge.
ABN_KINDS = ("journal", "units", "network", "battery")
ABN_SEVERITIES = ("info", "warning", "error", "critical")   # least to most serious
ABN_JOURNAL_WINDOW = 3600     # a journal error counts as current for this long after it was last seen
ABN_JOURNAL_REPEATS = 3       # seen this many times, it's a repeated error rather than a one-off
ABN_BATTERY_LOW = 20          # percent, while discharging
ABN_BATTERY_CRITICAL = 10
ABN_DISMISS_HOURS = 24        # how long "Dismiss" hides a warning before it comes back if it is still happening
ABN_KEEP_DAYS = 30            # resolved items and old journal errors are forgotten after this
ABN_ACCESS_KEY = "!access"    # the journal row that says the agent can't read the journal

TIERS = (("history", 0, None), ("history_5m", 300, "m5"), ("history_1h", 3600, "h1"))
log = logging.getLogger("serverstats")

STORAGE_TIERS = (("storage_history", STORAGE_SAMPLE_SECONDS, None), ("storage_1h", 3600, "s1h"))


@dataclass
class HostState:
    data: dict | None = None
    received_at: float | None = None
    error: str | None = None
    error_at: float | None = None
    host_key: str | None = None  # SSH host key fingerprint seen on last connect


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def clock_offset(now: float, device_now: float | None) -> float:
    """How far to shift a device's timestamps to put them on the server's clock.

    0.0 when the device sent no time of its own, or claims one more than a day
    out: a wildly wrong clock is more likely a broken clock than a real one, and
    shifting by it would scatter a phone's history across the chart.
    """
    if device_now is None or abs(now - device_now) >= MAX_CLOCK_OFFSET:
        return 0.0
    return now - device_now


def _phone_rid(kind: str, rid, *parts) -> str:
    """A record's own ID, which is what stops it being stored twice.

    Agents send one with every record. Where one is missing (a hand-written
    payload, an agent from before this existed) we derive a stable one from the
    reading itself, so a resend still lands on the same row instead of doubling it.
    """
    if rid:
        return str(rid)
    seed = "|".join("" if p is None else repr(p) for p in parts)
    return kind + ":" + hashlib.sha256(seed.encode()).hexdigest()[:24]


def hottest_temp(data: dict) -> float | None:
    """The temperature worth charting for a host: its hottest CPU sensor, else the hottest of any."""
    temps = [t for t in data.get("temps") or [] if isinstance(t, dict) and _num(t.get("temp")) is not None]
    cpu = [t for t in temps if t.get("kind") == "cpu"]
    return max((t["temp"] for t in cpu or temps), default=None)


def gpu_metrics(data: dict) -> tuple[float | None, float | None]:
    """(busiest GPU's busy %, fullest GPU's dedicated-memory %) from a sample; None when GPU stats are off."""
    adapters = [a for a in (data.get("gpu") or {}).get("adapters") or [] if isinstance(a, dict)]
    busy = [a["util"] for a in adapters if _num(a.get("util")) is not None]
    mem = [100.0 * a["mem_used"] / a["mem_total"] for a in adapters
           if _num(a.get("mem_used")) is not None and _num(a.get("mem_total")) and a["mem_total"] > 0]
    return max(busy, default=None), max(mem, default=None)


def metrics_from_sample(data: dict) -> dict:
    """Pick the host-level numbers we keep history for out of a sample."""
    cpu, mem, net, dio, tasks = (data.get(k) or {} for k in ("cpu", "memory", "net", "disk_io", "tasks"))
    load = (data.get("load") or []) + [None] * 3
    swap_total = _num(mem.get("swap_total")) or 0
    gpu, gpu_mem = gpu_metrics(data)
    disks = [d.get("percent") for d in data.get("disks") or [] if isinstance(d, dict)]
    return {
        "cpu": _num(cpu.get("percent")),
        "mem": _num(mem.get("percent")),
        # No swap configured -> no swap series, rather than a flat 0% line.
        "swap": 100.0 * (_num(mem.get("swap_used")) or 0) / swap_total if swap_total else None,
        "load1": _num(load[0]), "load5": _num(load[1]), "load15": _num(load[2]),
        "rx": _num(net.get("rx_rate")), "tx": _num(net.get("tx_rate")),
        "disk_util": _num(dio.get("util")),
        "disk_read": _num(dio.get("read_rate")), "disk_write": _num(dio.get("write_rate")),
        "storage": max((p for p in disks if _num(p) is not None), default=None),
        "procs": _num(tasks.get("total")), "threads": _num(tasks.get("threads")),
        "temp": hottest_temp(data),
        "gpu": gpu, "gpu_mem": gpu_mem,
    }


def load_of(u: dict) -> tuple[float, dict]:
    """Overall load (0-100) from component percentages, and each one's share.

    Sandpiper's "volume" (Wood et al., NSDI 2007) combines resources as
    V = 1/((1-cpu)(1-mem)(1-disk)): it grows the more heavily any resource
    is used, and faster still when several are. As a percentage that's
    load = 100 * (1 - 1/V) = 100 * (1 - (1-cpu)(1-mem)(1-disk)), which
    reads 100% exactly when something is maxed out.

    Each resource's share is its factor in V, -ln(1-u), as a fraction of
    ln V. Like queueing delay it grows sharply the closer a resource is to
    full, yet a quieter one still gets a visible share. The shares add up
    to the load.
    """
    vals = {k: min(max(v, 0.0), 100.0) for k, v in u.items() if k in LOAD_PARTS and _num(v) is not None}
    if not vals:
        return 0.0, {}
    free = math.prod(1 - v / 100 for v in vals.values())
    load = 100 * (1 - free)
    # 99.9% stands in for 100% so a maxed-out resource has a finite weight.
    weight = {k: 0.0 - math.log(1 - min(v, 99.9) / 100) for k, v in vals.items()}  # (0.0 - avoids -0.0)
    total = sum(weight.values())
    return load, {k: (load * w / total if total > 0 else 0.0) for k, w in weight.items()}


def _group_stacks(containers: list) -> list:
    """Docker containers summed per compose project (standalone ones alone)."""
    stacks: dict[str, dict] = {}
    for c in containers:
        if not isinstance(c, dict):
            continue
        name = c.get("project") or c.get("name") or "?"
        st = stacks.setdefault(name, {"name": name, "stack": bool(c.get("project")), "containers": 0,
                                      "cpu": 0.0, "mem": 0.0, "mem_percent": 0.0, "read_rate": 0.0, "write_rate": 0.0})
        st["containers"] += 1
        for k in ("cpu", "mem", "mem_percent", "read_rate", "write_rate"):
            st[k] += _num(c.get(k)) or 0.0
    return list(stacks.values())


def peak_snapshot(data: dict, values: dict, load: float, parts: dict) -> dict:
    """The few things worth keeping about one moment, to explain a load peak."""
    procs = [p for p in data.get("processes") or [] if isinstance(p, dict)]
    keep: dict[int, dict] = {}
    for key in ("cpu", "mem"):
        for p in sorted(procs, key=lambda p: _num(p.get(key)) or 0, reverse=True)[:SNAPSHOT_PROCS]:
            keep[p.get("pid")] = {k: p.get(k) for k in ("pid", "name", "user", "cpu", "mem", "rss")} | {
                "cmd": str(p.get("cmd") or "")[:160]}
    dk = data.get("docker") or {}
    stacks = sorted(_group_stacks(dk.get("containers") or []), key=lambda s: s["cpu"] + s["mem_percent"], reverse=True)
    dio = data.get("disk_io") or {}
    disks = sorted((d for d in dio.get("devices") or [] if isinstance(d, dict)),
                   key=lambda d: _num(d.get("util")) or 0, reverse=True)[:SNAPSHOT_DISKS]
    return {
        "load": round(load, 1),
        "parts": {k: round(v, 1) for k, v in parts.items()},
        "values": {k: (round(v, 1) if v is not None else None) for k, v in values.items()},
        "ncpu": (data.get("cpu") or {}).get("count"),
        "mem_total": (data.get("memory") or {}).get("total"),
        "processes": list(keep.values()),
        "stacks": [{k: (round(v, 2) if isinstance(v, float) else v) for k, v in st.items()}
                   for st in stacks[:SNAPSHOT_STACKS]] if dk.get("containers") else None,
        "disks": [{k: d.get(k) for k in ("label", "util", "read_rate", "write_rate")} for d in disks],
    }


class Store:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        cols = ", ".join(f"{m} REAL" for m in METRICS)
        self._db.executescript(
            f"""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS history (host TEXT NOT NULL, ts REAL NOT NULL, {cols});
            CREATE INDEX IF NOT EXISTS history_host_ts ON history(host, ts);
            CREATE INDEX IF NOT EXISTS history_ts ON history(ts);
            CREATE TABLE IF NOT EXISTS history_5m (host TEXT NOT NULL, ts REAL NOT NULL, {cols},
                                                   PRIMARY KEY (host, ts));
            CREATE TABLE IF NOT EXISTS history_1h (host TEXT NOT NULL, ts REAL NOT NULL, {cols},
                                                   PRIMARY KEY (host, ts));
            CREATE TABLE IF NOT EXISTS storage_history (
                host TEXT NOT NULL, ts REAL NOT NULL, mount TEXT NOT NULL,
                used REAL NOT NULL, total REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS storage_host_ts ON storage_history(host, ts);
            CREATE INDEX IF NOT EXISTS storage_ts ON storage_history(ts);
            CREATE TABLE IF NOT EXISTS storage_1h (
                host TEXT NOT NULL, ts REAL NOT NULL, mount TEXT NOT NULL,
                used REAL NOT NULL, total REAL NOT NULL,
                PRIMARY KEY (host, ts, mount)
            );
            CREATE TABLE IF NOT EXISTS latest (
                host TEXT PRIMARY KEY, received_at REAL NOT NULL, data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS host_prefs (name TEXT PRIMARY KEY, docker INTEGER, gpu INTEGER, graph INTEGER);
            CREATE TABLE IF NOT EXISTS load_snapshots (
                host TEXT NOT NULL, slot INTEGER NOT NULL, ts REAL NOT NULL,
                load REAL NOT NULL, data BLOB NOT NULL,
                PRIMARY KEY (host, slot)
            );
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, path TEXT NOT NULL,
                cross_fs INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, requested REAL NOT NULL,
                requested_by TEXT, started REAL, finished REAL, updated REAL NOT NULL,
                alloc INTEGER, apparent INTEGER, files INTEGER, dirs INTEGER, unreadable INTEGER,
                fs_used INTEGER, fs_total INTEGER, error TEXT, progress TEXT, data BLOB
            );
            CREATE INDEX IF NOT EXISTS scans_host ON scans (host, id);
            CREATE TABLE IF NOT EXISTS enrolled (
                name TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,
                hostname TEXT, created REAL NOT NULL
            );
            -- Phone readings. `ts` is on the server's clock (the agent's is
            -- corrected against it); `device_ts` and `fix_time` are what the
            -- phone itself said, kept exactly as sent and never overwritten.
            CREATE TABLE IF NOT EXISTS gps_fixes (
                host TEXT NOT NULL, rid TEXT NOT NULL, ts REAL NOT NULL,
                device_ts REAL, fix_time REAL,
                lat REAL NOT NULL, lon REAL NOT NULL, alt REAL, accuracy REAL, vacc REAL,
                bearing REAL, speed REAL, provider TEXT,
                PRIMARY KEY (host, rid)
            );
            CREATE INDEX IF NOT EXISTS gps_host_ts ON gps_fixes (host, ts);
            CREATE TABLE IF NOT EXISTS battery_readings (
                host TEXT NOT NULL, rid TEXT NOT NULL, ts REAL NOT NULL, device_ts REAL,
                percent REAL NOT NULL, status TEXT, plugged TEXT, health TEXT,
                temp REAL, current REAL,
                PRIMARY KEY (host, rid)
            );
            CREATE INDEX IF NOT EXISTS battery_host_ts ON battery_readings (host, ts);
            CREATE TABLE IF NOT EXISTS cellular_readings (
                host TEXT NOT NULL, rid TEXT NOT NULL, ts REAL NOT NULL, device_ts REAL,
                type TEXT, operator TEXT, network TEXT, roaming INTEGER,
                dbm REAL, level REAL, rsrp REAL, rsrq REAL, sinr REAL,
                PRIMARY KEY (host, rid)
            );
            CREATE INDEX IF NOT EXISTS cellular_host_ts ON cellular_readings (host, ts);
            -- Things that are wrong or odd on a host: one row per thing, with how often
            -- and when. `active` is whether it's still the case (a failed unit that was
            -- fixed, a battery that's charged again). Journal errors are current by recency.
            CREATE TABLE IF NOT EXISTS abnormalities (
                host TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL,
                title TEXT NOT NULL, detail TEXT, count INTEGER NOT NULL DEFAULT 1,
                first_seen REAL NOT NULL, last_seen REAL NOT NULL, active INTEGER NOT NULL DEFAULT 1,
                dismissed_until REAL,
                PRIMARY KEY (host, kind, key)
            );
            CREATE TABLE IF NOT EXISTS abnormal_mutes (
                host TEXT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY (host, kind)
            );
            """
        )
        # Databases from earlier versions lack some metric columns.
        for table in ("history", "history_5m", "history_1h"):  # the roll-ups carry the same columns
            existing = {row[1] for row in self._db.execute(f"PRAGMA table_info({table})")}
            for m in METRICS:
                if m not in existing:
                    self._db.execute(f"ALTER TABLE {table} ADD COLUMN {m} REAL")
        pref_cols = {row[1] for row in self._db.execute("PRAGMA table_info(host_prefs)")}
        for col in ("gpu", "graph"):
            if col not in pref_cols:
                self._db.execute(f"ALTER TABLE host_prefs ADD COLUMN {col} INTEGER")
        if "dismissed_until" not in {row[1] for row in self._db.execute("PRAGMA table_info(abnormalities)")}:
            self._db.execute("ALTER TABLE abnormalities ADD COLUMN dismissed_until REAL")
        self._db.commit()

        self.states: dict[str, HostState] = {}
        # Called with (host, previous report or None, new report) after each live report is stored.
        self.on_sample = None
        self._storage_last: dict[str, float] = {}
        self._snapshot_best: dict[str, tuple[int, float]] = {}  # host -> (slot, load) already stored
        for host, received_at, data in self._db.execute("SELECT host, received_at, data FROM latest"):
            self.states[host] = HostState(data=json.loads(data), received_at=received_at)

    def state(self, host: str) -> HostState:
        return self.states.setdefault(host, HostState())

    # -- writes -------------------------------------------------------------

    def record(self, host: str, data: dict, now: float | None = None) -> None:
        now = time.time() if now is None else now
        st = self.state(host)
        prev = st.data
        st.data, st.received_at, st.error, st.error_at = data, now, None, None
        m = metrics_from_sample(data)
        with self._lock, self._db:
            self._db.execute(
                f"INSERT INTO history (host, ts, {', '.join(METRICS)}) VALUES (?, ?, {', '.join('?' * len(METRICS))})",
                (host, now, *(m[k] for k in METRICS)),
            )
            if now - self._storage_last.get(host, 0) >= STORAGE_SAMPLE_SECONDS:
                self._storage_last[host] = now
                self._db.executemany(
                    "INSERT INTO storage_history (host, ts, mount, used, total) VALUES (?,?,?,?,?)",
                    [
                        (host, now, str(d.get("mount")), float(d.get("used") or 0), float(d.get("total") or 0))
                        for d in (data.get("disks") or [])[:32]
                        if isinstance(d, dict) and d.get("total")
                    ],
                )
            self._record_snapshot(host, data, m, now)
            # Phone readings carry their own times (GPS fixes are 5 s apart, this
            # report is one of every 15 s), so they're placed by them, shifted onto
            # the server's clock - not all stamped with the moment the report arrived.
            self._record_phone(host, data, clock_offset(now, data.get("collected_at")), now)
            try:
                self._record_abnormal(host, prev, data, now)
            except Exception:  # a problem noting abnormalities must never lose the report itself
                log.exception("recording abnormalities for %s failed", host)
            self._db.execute(
                "INSERT OR REPLACE INTO latest (host, received_at, data) VALUES (?,?,?)",
                (host, now, json.dumps(data, separators=(",", ":"))),
            )
        if self.on_sample is not None:
            try:
                self.on_sample(host, prev, data)
            except Exception:
                log.exception("sample hook failed")

    # -- which hosts the overview's fleet load graph shows by default ---------

    def graph_prefs(self) -> dict[str, bool]:
        """host -> whether the fleet load graph shows it by default. Hosts never chosen aren't listed (shown)."""
        with self._lock:
            return {n: bool(g) for n, g in self._db.execute("SELECT name, graph FROM host_prefs WHERE graph IS NOT NULL")}

    def set_graph_hosts(self, shown: set[str], known: list[str]) -> None:
        """Make exactly `shown` the default for the graph; every other known host is hidden by default."""
        with self._lock, self._db:
            for name in known:
                self._db.execute("INSERT INTO host_prefs (name, graph) VALUES (?, ?) "
                                 "ON CONFLICT(name) DO UPDATE SET graph = excluded.graph", (name, int(name in shown)))

    # -- phone readings: stored once each, never averaged ---------------------

    def _record_phone(self, host: str, data: dict, offset: float, now: float) -> dict:
        """Store a report's GPS, battery and cellular readings (caller holds the lock).

        `offset` puts the phone's timestamps on the server's clock. What the
        phone said is kept alongside, untouched: for a fix that is both when it
        collected the fix (device_ts) and when the receiver got it (fix_time).
        Every row is keyed by the agent's record ID, so sending a report twice
        stores each reading once. A reading that carries no time of its own is
        filed at `now`. Returns how many rows each kind added.
        """
        out = {"fixes": 0, "battery": 0, "cellular": 0}
        loc = data.get("location")
        for f in (loc or {}).get("fixes") or []:
            device_ts = f.get("fix_time") if f.get("fix_time") is not None else f["t"]
            rid = _phone_rid("g", f.get("id"), device_ts, f["lat"], f["lon"])
            cur = self._db.execute(
                """INSERT OR IGNORE INTO gps_fixes
                       (host, rid, ts, device_ts, fix_time, lat, lon, alt, accuracy, vacc, bearing, speed, provider)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (host, rid, device_ts + offset, f["t"], f.get("fix_time"), f["lat"], f["lon"], f.get("alt"),
                 f.get("accuracy"), f.get("vacc"), f.get("bearing"), f.get("speed"), f.get("provider") or None))
            out["fixes"] += cur.rowcount if cur.rowcount > 0 else 0
        b = data.get("battery")
        if b:
            device_ts = b.get("t")
            rid = _phone_rid("b", b.get("id"), device_ts, b["percent"], b.get("temp"))
            cur = self._db.execute(
                """INSERT OR IGNORE INTO battery_readings
                       (host, rid, ts, device_ts, percent, status, plugged, health, temp, current)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (host, rid, device_ts + offset if device_ts is not None else now, device_ts, b["percent"],
                 b.get("status") or None, b.get("plugged") or None, b.get("health") or None,
                 b.get("temp"), b.get("current")))
            out["battery"] += cur.rowcount if cur.rowcount > 0 else 0
        c = data.get("cellular")
        if c:
            device_ts = c.get("t")
            rid = _phone_rid("c", c.get("id"), device_ts, c.get("dbm"), c.get("type"))
            cur = self._db.execute(
                """INSERT OR IGNORE INTO cellular_readings
                       (host, rid, ts, device_ts, type, operator, network, roaming, dbm, level, rsrp, rsrq, sinr)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (host, rid, device_ts + offset if device_ts is not None else now, device_ts,
                 c.get("type") or None, c.get("operator") or None, c.get("network") or None, int(c.get("roaming") or 0),
                 c.get("dbm"), c.get("level"), c.get("rsrp"), c.get("rsrq"), c.get("sinr")))
            out["cellular"] += cur.rowcount if cur.rowcount > 0 else 0
        return out

    # -- abnormalities: what's wrong or odd on a host --------------------------

    def _abn_event(self, host: str, kind: str, key: str, severity: str, title: str, detail: str,
                   count: int, first: float, last: float) -> None:
        """Add `count` occurrences of something that keeps happening (journal errors, link changes)."""
        self._db.execute(
            """INSERT INTO abnormalities (host, kind, key, severity, title, detail, count, first_seen, last_seen, active)
               VALUES (?,?,?,?,?,?,?,?,?,1)
               ON CONFLICT(host, kind, key) DO UPDATE SET
                 severity = excluded.severity, title = excluded.title, detail = excluded.detail,
                 count = count + excluded.count, first_seen = MIN(first_seen, excluded.first_seen),
                 last_seen = MAX(last_seen, excluded.last_seen), active = 1""",
            (host, kind, key, severity, title[:200], detail[:400], count, first, last))

    def _abn_state(self, host: str, kind: str, found: dict[str, tuple[str, str, str]], now: float) -> None:
        """Say which things of a kind are the case right now: key -> (severity, title, detail).

        Things that were the case before and aren't now are marked resolved (kept, so the
        card can say it happened). One that comes back starts a new episode.
        """
        for key, (severity, title, detail) in found.items():
            self._db.execute(
                """INSERT INTO abnormalities (host, kind, key, severity, title, detail, count, first_seen, last_seen, active)
                   VALUES (?,?,?,?,?,?,1,?,?,1)
                   ON CONFLICT(host, kind, key) DO UPDATE SET
                     severity = excluded.severity, title = excluded.title, detail = excluded.detail,
                     count = CASE WHEN active = 1 THEN count + 1 ELSE 1 END,
                     first_seen = CASE WHEN active = 1 THEN first_seen ELSE excluded.first_seen END,
                     last_seen = excluded.last_seen, active = 1""",
                (host, kind, key, severity, title[:200], detail[:400], now, now))
        keep = list(found)
        self._db.execute(
            f"UPDATE abnormalities SET active = 0 WHERE host = ? AND kind = ? AND active = 1"
            f"{' AND key NOT IN (%s)' % ','.join('?' * len(keep)) if keep else ''}",
            (host, kind, *keep))

    def _record_abnormal(self, host: str, prev: dict | None, data: dict, now: float) -> None:
        """Turn what an agent noticed into abnormalities (caller holds the lock).

        Agents send facts, and the decisions are made here: a link that changed state
        since the last report, a battery that is discharging and low, a unit that has
        failed, a message that keeps turning up in the journal. Steady conditions that
        are normal on plenty of machines (a spare network port with no cable, a laptop
        with no battery) are not abnormalities.
        """
        cur = data.get("abnormal") or {}
        old = (prev or {}).get("abnormal") or {}

        # Network links: the kernel's carrier-change counter catches a link that dropped and
        # came back between two reports. Without one, a different state is a change.
        if cur.get("net") is not None:
            before = {x["iface"]: x for x in old.get("net") or []}
            for x in cur["net"]:
                p = before.get(x["iface"])
                if p is None:
                    continue  # first time we see this port: just a starting point
                if x["changes"] is not None and p.get("changes") is not None:
                    delta = x["changes"] - p["changes"] if x["changes"] >= p["changes"] else x["changes"]  # reboot
                else:
                    delta = 1 if x["state"] != p.get("state") else 0
                if delta <= 0:
                    continue
                down = x["state"] in ("down", "lowerlayerdown", "notpresent")
                self._abn_event(
                    host, "network", x["iface"], "warning",
                    f"{x['iface']}: network link {'is down' if down else 'dropped and came back'}",
                    f"The link changed state {delta} time{'' if delta == 1 else 's'} since the previous report"
                    f" and is now {x['state']}.", delta, now, now)
                if not down:
                    self._db.execute("UPDATE abnormalities SET active = 0 WHERE host = ? AND kind = 'network' AND key = ?",
                                     (host, x["iface"]))
            # A link that was marked down and is up again is resolved, whether or not we saw it change.
            up = [x["iface"] for x in cur["net"] if x["state"] == "up"]
            if up:
                self._db.execute(
                    f"UPDATE abnormalities SET active = 0 WHERE host = ? AND kind = 'network' "
                    f"AND key IN ({','.join('?' * len(up))})", (host, *up))

        # Batteries: low while discharging. A phone's battery comes in its own section.
        batteries = cur.get("batteries")
        phone = data.get("battery")
        if batteries is not None or phone:
            low: dict[str, tuple[str, str, str]] = {}
            readings = [(b["name"], b["percent"], b["status"]) for b in batteries or []]
            if phone and phone.get("percent") is not None:
                readings.append(("phone", phone["percent"], phone.get("status") or ""))
            for name, pct, status in readings:
                if pct <= ABN_BATTERY_LOW and status.lower() == "discharging":
                    critical = pct <= ABN_BATTERY_CRITICAL
                    low[name] = ("critical" if critical else "warning",
                                 f"Battery {name} is {'critically ' if critical else ''}low ({pct:.0f}%)",
                                 f"{pct:.0f}% and discharging.")
            self._abn_state(host, "battery", low, now)

        # Failed systemd units.
        if cur.get("failed_units") is not None:
            self._abn_state(host, "units", {
                u["unit"]: ("error", f"{u['unit']} has failed", u["desc"] or "A systemd unit is in the failed state.")
                for u in cur["failed_units"]}, now)

        # Journal errors, grouped by unit and message by the agent; counted here.
        journal = cur.get("journal")
        if journal is not None:
            if journal["available"]:
                self._db.execute("UPDATE abnormalities SET active = 0 WHERE host = ? AND kind = 'journal' AND key = ?",
                                 (host, ABN_ACCESS_KEY))
            else:
                self._abn_state(host, "journal", {ABN_ACCESS_KEY: (
                    "info", "Can't read the system journal",
                    "The agent isn't allowed to read it, so journal errors aren't shown. Rerun the installer on "
                    "this host (it adds the agent to the systemd-journal group).")}, now)
            for g in journal["groups"]:
                last = min(g["last"] or now, now)
                self._abn_event(host, "journal", f"{g['unit']}|{g['sig']}"[:300],
                                "critical" if g["prio"] <= 2 else "error", g["unit"], g["msg"],
                                g["count"], min(g["first"] or last, last), last)

    def abnormalities(self, host: str, now: float | None = None) -> dict:
        """Everything abnormal on a host, newest first, with what's muted.

        `active` is whether it's the case now. `repeated` marks journal errors seen
        often enough to matter; a one-off error is listed but doesn't raise the badge.
        `attention` is how many active, unmuted, undismissed, notable items there are: the
        number the dashboard shows next to the host. A dismissed item is hidden for a while
        (`dismissed_until`), not forgotten: when that passes it counts again if it is still happening.
        """
        now = time.time() if now is None else now
        with self._lock:
            rows = self._db.execute(
                "SELECT kind, key, severity, title, detail, count, first_seen, last_seen, active, dismissed_until "
                "FROM abnormalities WHERE host = ? ORDER BY last_seen DESC", (host,)).fetchall()
            muted = {r[0] for r in self._db.execute("SELECT kind FROM abnormal_mutes WHERE host = ?", (host,))}
        items, attention = [], 0
        for kind, key, severity, title, detail, count, first, last, active, dismissed_until in rows:
            is_access = kind == "journal" and key == ABN_ACCESS_KEY
            dismissed = bool(dismissed_until) and dismissed_until > now   # snoozed; comes back by itself
            current = bool(active) and (kind != "journal" or is_access or now - last < ABN_JOURNAL_WINDOW)
            repeated = kind == "journal" and not is_access and count >= ABN_JOURNAL_REPEATS
            notable = kind != "journal" or is_access or repeated
            if kind == "journal" and not is_access and not repeated:
                severity = "info"
            counts = bool(current and notable and kind not in muted and not dismissed and severity != "info")
            items.append({"kind": kind, "key": key, "severity": severity, "title": title, "detail": detail,
                          "count": count, "first_seen": first, "last_seen": last, "active": current,
                          "repeated": repeated, "muted": kind in muted,
                          "dismissed_until": dismissed_until if dismissed else None, "attention": counts})
            if counts:
                attention += 1
        return {"items": items, "muted": sorted(muted), "attention": attention}

    def abnormal_attention(self, now: float | None = None) -> dict[str, int]:
        """host -> how many unmuted, active, notable abnormalities, for the overview."""
        now = time.time() if now is None else now
        with self._lock:
            hosts = [r[0] for r in self._db.execute("SELECT DISTINCT host FROM abnormalities")]
        return {h: n for h in hosts if (n := self.abnormalities(h, now)["attention"])}

    def all_abnormalities(self, hosts: list[str], now: float | None = None) -> list[dict]:
        """Every abnormality on these hosts, each item tagged with its host (see abnormalities())."""
        now = time.time() if now is None else now
        with self._lock:
            have = {r[0] for r in self._db.execute("SELECT DISTINCT host FROM abnormalities")}
        out = []
        for h in hosts:
            if h in have:
                out += [{"host": h, **i} for i in self.abnormalities(h, now)["items"]]
        return out

    def dismiss_abnormal(self, host: str, kind: str | None, key: str | None, restore: bool = False,
                         now: float | None = None) -> int:
        """Hide a warning for ABN_DISMISS_HOURS (or bring it back early, with restore).

        With no kind and key, every warning that is current right now is dismissed (or, with
        restore, every dismissed one comes back). Returns how many rows changed.
        """
        now = time.time() if now is None else now
        until = None if restore else now + ABN_DISMISS_HOURS * 3600
        with self._lock, self._db:
            if kind is None:
                if restore:
                    cur = self._db.execute("UPDATE abnormalities SET dismissed_until = NULL "
                                           "WHERE host = ? AND dismissed_until IS NOT NULL", (host,))
                else:
                    cur = self._db.execute("UPDATE abnormalities SET dismissed_until = ? WHERE host = ? AND active = 1 "
                                           "AND (dismissed_until IS NULL OR dismissed_until < ?)", (until, host, now))
            else:
                cur = self._db.execute("UPDATE abnormalities SET dismissed_until = ? WHERE host = ? AND kind = ? AND key = ?",
                                       (until, host, kind, key))
            return cur.rowcount

    def set_abnormal_mute(self, host: str, kind: str, muted: bool) -> None:
        """Mute or unmute a kind of abnormality for one host. Muted ones are still recorded."""
        with self._lock, self._db:
            if muted:
                self._db.execute("INSERT OR IGNORE INTO abnormal_mutes (host, kind) VALUES (?, ?)", (host, kind))
            else:
                self._db.execute("DELETE FROM abnormal_mutes WHERE host = ? AND kind = ?", (host, kind))

    def _record_snapshot(self, host: str, data: dict, m: dict, now: float) -> None:
        """Keep the busiest moment of each 5-minute slot (caller holds the lock)."""
        values = {k: m.get(k) for k in LOAD_PARTS}
        load, parts = load_of(values)
        slot = int(now // SLOT)
        best = self._snapshot_best.get(host)
        if best is not None and best[0] == slot and best[1] >= load:
            return
        if best is None or best[0] != slot:
            row = self._db.execute("SELECT load FROM load_snapshots WHERE host = ? AND slot = ?", (host, slot)).fetchone()
            if row is not None and row[0] >= load:
                self._snapshot_best[host] = (slot, row[0])
                return
        self._snapshot_best[host] = (slot, load)
        blob = zlib.compress(json.dumps(peak_snapshot(data, values, load, parts), separators=(",", ":")).encode())
        self._db.execute("INSERT OR REPLACE INTO load_snapshots (host, slot, ts, load, data) VALUES (?,?,?,?,?)",
                         (host, slot, now, load, blob))

    def record_backfill(self, host: str, samples: list, now: float | None = None,
                        ts_offset: float | None = None) -> tuple[int, int, dict]:
        """Keep history an agent saved while the server was away: (stored, skipped).

        It never touches the host's latest sample (buffered data must not make
        the host look online) and keeps no load snapshots (the agent doesn't
        send a process list). Re-sending is harmless: samples too close to an
        existing row are skipped, as are ones from the future or too old to be
        safely placed before the roll-up.

        `ts_offset` is how far the agent's clock is behind the server's (see
        clock_offset): history rows are filed by the corrected time, while what
        the device itself said is kept as it was sent.

        Phone readings in these reports (GPS, battery, cellular) are stored by
        their own record IDs, not by that time gap: fixes 5 s apart are closer
        together than any reporting interval, so the gap rule would throw away
        most of a track. `stored` and `skipped` count history rows, as they
        always have; `phone` counts the readings kept beside them.
        """
        now = time.time() if now is None else now
        offset = ts_offset or 0.0   # how far the agent's clock is off (see clock_offset)
        oldest = now - (RAW_DAYS - 1) * DAY
        stored = skipped = 0
        phone = {"fixes": 0, "battery": 0, "cellular": 0}
        done: list[float] = []  # timestamps of the history rows written
        done_storage: list[float] = []
        with self._lock, self._db:
            for data in samples:
                # The track is the point of buffering on a phone, so its readings
                # are kept even where the history row beside them is a duplicate,
                # or too old for the tier it would belong to.
                for k, n in self._record_phone(host, data, offset, now).items():
                    phone[k] += n
                raw = data.get("collected_at")
                ts = None if raw is None else raw + offset
                if ts is None or ts > now or ts < oldest:
                    skipped += 1
                    continue
                gap = max((data.get("interval") or 15.0) / 2, 0.5)
                if self._db.execute("SELECT 1 FROM history WHERE host = ? AND ts > ? AND ts < ? LIMIT 1",
                                    (host, ts - gap, ts + gap)).fetchone():
                    skipped += 1
                    continue
                m = metrics_from_sample(data)
                self._db.execute(
                    f"INSERT INTO history (host, ts, {', '.join(METRICS)}) VALUES (?, ?, {', '.join('?' * len(METRICS))})",
                    (host, ts, *(m[k] for k in METRICS)),
                )
                if not self._db.execute("SELECT 1 FROM storage_history WHERE host = ? AND ts > ? AND ts < ? LIMIT 1",
                                        (host, ts - STORAGE_SAMPLE_SECONDS, ts + STORAGE_SAMPLE_SECONDS)).fetchone():
                    self._db.executemany(
                        "INSERT INTO storage_history (host, ts, mount, used, total) VALUES (?,?,?,?,?)",
                        [(host, ts, str(d.get("mount")), float(d.get("used") or 0), float(d.get("total") or 0))
                         for d in (data.get("disks") or [])[:32] if isinstance(d, dict) and d.get("total")],
                    )
                    done_storage.append(ts)
                done.append(ts)
                stored += 1
            self._reroll(host, done, done_storage)
        return stored, skipped, phone

    def _reroll(self, host: str, times: list[float], storage_times: list[float]) -> None:
        """Redo the roll-ups that already passed over `times`.

        Charts over a day or more read raw rows only for the part not rolled up yet; for older
        periods they read the 5-minute and hourly averages. A row written behind the roll-up's
        mark (buffered history) would never reach those tiers, so its periods are averaged
        again from the finer tier, exactly as rollup() does. Periods the roll-up hasn't reached
        yet are left for it."""
        avgs = ", ".join(_avg(m) for m in METRICS)
        cols = ", ".join(METRICS)
        m5, h1, s1h = self._mark("m5"), self._mark("h1"), self._mark("s1h")
        slots = {int(t // 300) * 300 for t in times}
        for slot in sorted(x for x in slots if x + 300 <= m5):
            self._db.execute(
                f"""INSERT OR REPLACE INTO history_5m (host, ts, {cols})
                    SELECT host, ?, {avgs} FROM history WHERE host = ? AND ts >= ? AND ts < ? GROUP BY host""",
                (slot, host, slot, slot + 300))
        for hour in sorted({x // 3600 * 3600 for x in slots if x + 300 <= m5}):
            if hour + 3600 <= h1:
                self._db.execute(
                    f"""INSERT OR REPLACE INTO history_1h (host, ts, {cols})
                        SELECT host, ?, {avgs} FROM history_5m WHERE host = ? AND ts >= ? AND ts < ? GROUP BY host""",
                    (hour, host, hour, hour + 3600))
        for hour in sorted({int(t // 3600) * 3600 for t in storage_times}):
            if hour + 3600 <= s1h:
                self._db.execute(
                    """INSERT OR REPLACE INTO storage_1h (host, ts, mount, used, total)
                        SELECT host, ?, mount, AVG(used), AVG(total) FROM storage_history
                        WHERE host = ? AND ts >= ? AND ts < ? GROUP BY host, mount""",
                    (hour, host, hour, hour + 3600))

    def record_error(self, host: str, error: str) -> None:
        st = self.state(host)
        st.error, st.error_at = error, time.time()

    # -- hosts that joined with the join key ---------------------------------

    def enrolled_hosts(self) -> list[tuple[str, str]]:
        with self._lock:
            return self._db.execute("SELECT name, token_hash FROM enrolled ORDER BY created").fetchall()

    def enroll(self, name: str, token_hash: str, hostname: str) -> bool:
        """Register a host; False if the name is already taken."""
        with self._lock, self._db:
            try:
                self._db.execute(
                    "INSERT INTO enrolled (name, token_hash, hostname, created) VALUES (?,?,?,?)",
                    (name, token_hash, hostname, time.time()),
                )
            except sqlite3.IntegrityError:
                return False
        return True

    def docker_pref(self, name: str) -> bool | None:
        """Docker on/off chosen in the dashboard; None = the agent's install-time default."""
        with self._lock:
            row = self._db.execute("SELECT docker FROM host_prefs WHERE name = ?", (name,)).fetchone()
        return None if row is None or row[0] is None else bool(row[0])

    def set_docker_pref(self, name: str, enabled: bool) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT INTO host_prefs (name, docker) VALUES (?, ?) "
                             "ON CONFLICT(name) DO UPDATE SET docker = excluded.docker", (name, int(enabled)))

    def gpu_pref(self, name: str) -> bool | None:
        """GPU stats on/off chosen in the dashboard; None = the agent's install-time default."""
        with self._lock:
            row = self._db.execute("SELECT gpu FROM host_prefs WHERE name = ?", (name,)).fetchone()
        return None if row is None or row[0] is None else bool(row[0])

    def set_gpu_pref(self, name: str, enabled: bool) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT INTO host_prefs (name, gpu) VALUES (?, ?) "
                             "ON CONFLICT(name) DO UPDATE SET gpu = excluded.gpu", (name, int(enabled)))

    # -- disk scans ------------------------------------------------------------
    #
    # Every run is kept until someone deletes it (prune leaves scans alone).
    # A run is requested from the dashboard (pending), handed to the agent on
    # its next report (running), and ends done, failed or cancelled.

    SCAN_COLUMNS = ("id, host, path, cross_fs, status, requested, requested_by, started, finished, updated, "
                    "alloc, apparent, files, dirs, unreadable, fs_used, fs_total, error, progress")

    def _scan_row(self, row) -> dict:
        keys = [k.strip() for k in self.SCAN_COLUMNS.split(",")]
        d = dict(zip(keys, row))
        d["cross_fs"] = bool(d["cross_fs"])
        d["progress"] = json.loads(d["progress"]) if d["progress"] else None
        return d

    def scan_request(self, host: str, path: str, cross_fs: bool, by: str | None, now: float) -> tuple[int | None, str | None]:
        """Queue a scan; returns (id, None), or (None, why not)."""
        with self._lock, self._db:
            self._expire_scans(now)
            if self._db.execute("SELECT 1 FROM scans WHERE host = ? AND status IN ('pending', 'running')",
                                (host,)).fetchone():
                return None, "a scan of this host is already in progress"
            (have,) = self._db.execute("SELECT COUNT(*) FROM scans WHERE host = ?", (host,)).fetchone()
            if have >= MAX_SCANS_PER_HOST:
                return None, f"this host already has {have} saved scans; delete some old ones first"
            cur = self._db.execute(
                "INSERT INTO scans (host, path, cross_fs, status, requested, requested_by, updated) "
                "VALUES (?, ?, ?, 'pending', ?, ?, ?)", (host, path, int(cross_fs), now, (by or "")[:128] or None, now))
            return cur.lastrowid, None

    def scan_offer(self, host: str, now: float) -> dict | None:
        """The scan to hand the agent in its reply, if one is waiting for it.

        Offered on every report until the agent says it has started, so a
        reply lost on the way doesn't strand the request.
        """
        with self._lock:
            row = self._db.execute(
                "SELECT id, path, cross_fs FROM scans WHERE host = ? AND status IN ('pending', 'running') "
                "AND started IS NULL ORDER BY id LIMIT 1", (host,)).fetchone()
            if row is None:
                return None
            with self._db:
                self._db.execute("UPDATE scans SET status = 'running', updated = ? WHERE id = ?", (now, row[0]))
            return {"id": row[0], "path": row[1], "cross_fs": bool(row[2])}

    def scan_progress(self, host: str, sid: int, info: dict, now: float) -> bool:
        """Record a progress report; False tells the agent to stop (cancelled, or nobody wants it)."""
        with self._lock, self._db:
            row = self._db.execute("SELECT status FROM scans WHERE id = ? AND host = ?", (sid, host)).fetchone()
            if row is None or row[0] not in ("pending", "running"):
                return False
            self._db.execute("UPDATE scans SET status = 'running', started = COALESCE(started, ?), updated = ?, "
                             "progress = ? WHERE id = ?", (now, now, json.dumps(info), sid))
            return True

    def scan_finish(self, host: str, sid: int, now: float, result: dict | None = None,
                    error: str | None = None, cancelled: bool = False) -> bool:
        """Store what the agent sent back. False if that scan isn't waiting for a result."""
        with self._lock, self._db:
            row = self._db.execute("SELECT status FROM scans WHERE id = ? AND host = ?", (sid, host)).fetchone()
            if row is None or row[0] not in ("pending", "running"):
                return False
            if result is not None:
                fs = result["fs"] or {}
                blob = zlib.compress(json.dumps(result, separators=(",", ":")).encode(), 6)
                self._db.execute(
                    "UPDATE scans SET status = 'done', finished = ?, updated = ?, started = COALESCE(started, ?), "
                    "progress = NULL, alloc = ?, apparent = ?, files = ?, dirs = ?, unreadable = ?, fs_used = ?, "
                    "fs_total = ?, data = ? WHERE id = ?",
                    (now, now, now, result["alloc"], result["apparent"], result["files"], result["dirs"],
                     result["unreadable"], fs.get("used"), fs.get("total"), blob, sid))
            else:
                self._db.execute("UPDATE scans SET status = ?, finished = ?, updated = ?, progress = NULL, error = ? "
                                 "WHERE id = ?", ("cancelled" if cancelled else "failed", now, now,
                                                  None if cancelled else (error or "the scan failed")[:300], sid))
            return True

    def scan_cancel(self, host: str, sid: int, now: float) -> bool:
        with self._lock, self._db:
            cur = self._db.execute(
                "UPDATE scans SET status = 'cancelled', finished = ?, updated = ?, progress = NULL "
                "WHERE id = ? AND host = ? AND status IN ('pending', 'running')", (now, now, sid, host))
            return cur.rowcount > 0

    def scan_delete(self, host: str, sid: int) -> bool:
        """Delete a finished scan. A scan still in progress has to be cancelled first."""
        with self._lock, self._db:
            cur = self._db.execute("DELETE FROM scans WHERE id = ? AND host = ? AND status NOT IN ('pending', 'running')",
                                   (sid, host))
            return cur.rowcount > 0

    def scan_list(self, host: str, now: float) -> list[dict]:
        with self._lock:
            with self._db:
                self._expire_scans(now)
            rows = self._db.execute(f"SELECT {self.SCAN_COLUMNS} FROM scans WHERE host = ? ORDER BY id DESC", (host,))
            return [self._scan_row(r) for r in rows.fetchall()]

    def scan_get(self, host: str, sid: int, now: float) -> dict | None:
        """One scan: its summary, and for a finished one the full result."""
        with self._lock:
            with self._db:
                self._expire_scans(now)
            row = self._db.execute(f"SELECT {self.SCAN_COLUMNS}, data FROM scans WHERE id = ? AND host = ?",
                                   (sid, host)).fetchone()
        if row is None:
            return None
        out = self._scan_row(row[:-1])
        out["result"] = json.loads(zlib.decompress(row[-1])) if row[-1] else None
        return out

    def scan_expire(self, now: float) -> None:
        with self._lock, self._db:
            self._expire_scans(now)

    def _expire_scans(self, now: float) -> None:
        """Give up on scans nobody is working on (agent gone, stopped, or never got the request)."""
        for sid, started, updated, requested in self._db.execute(
                "SELECT id, started, updated, requested FROM scans WHERE status IN ('pending', 'running')").fetchall():
            if started is None and now - requested > SCAN_PICKUP_SECONDS:
                why = "the agent didn't pick up the request; is it online and up to date?"
            elif started is not None and now - updated > SCAN_SILENCE_SECONDS:
                why = "the agent stopped reporting progress"
            elif started is not None and now - started > SCAN_MAX_SECONDS:
                why = "the scan ran longer than the limit"
            else:
                continue
            self._db.execute("UPDATE scans SET status = 'failed', finished = ?, updated = ?, progress = NULL, error = ? "
                             "WHERE id = ?", (now, now, why, sid))

    def remove_host(self, name: str) -> None:
        """Forget an enrolled host and all of its data."""
        with self._lock, self._db:
            self._db.execute("DELETE FROM host_prefs WHERE name = ?", (name,))
            self._db.execute("DELETE FROM scans WHERE host = ?", (name,))
            for table in ("abnormalities", "abnormal_mutes"):
                self._db.execute(f"DELETE FROM {table} WHERE host = ?", (name,))
            self._db.execute("DELETE FROM meta WHERE key = ?", (f"offline:{name}",))
            for table in ("enrolled", "latest", *ALL_HOST_TABLES):
                self._db.execute(f"DELETE FROM {table} WHERE {'name' if table == 'enrolled' else 'host'} = ?", (name,))
        self.states.pop(name, None)

    def rename_host(self, old: str, new: str) -> bool:
        """Rename an enrolled host, keeping its token, history and settings.

        False if `new` is already used by an enrolled host. Every table keyed by
        the host's name is updated in one transaction.
        """
        with self._lock, self._db:
            try:
                self._db.execute("UPDATE enrolled SET name = ? WHERE name = ?", (new, old))
            except sqlite3.IntegrityError:
                return False
            # A stale row under the new name (e.g. from a host removed earlier) would clash.
            for table in ("host_prefs",):
                self._db.execute(f"DELETE FROM {table} WHERE name = ?", (new,))
                self._db.execute(f"UPDATE {table} SET name = ? WHERE name = ?", (new, old))
            self._db.execute("DELETE FROM scans WHERE host = ?", (new,))
            self._db.execute("UPDATE scans SET host = ? WHERE host = ?", (new, old))
            for table in ("abnormalities", "abnormal_mutes"):  # settings and findings go with the host
                self._db.execute(f"DELETE FROM {table} WHERE host = ?", (new,))
                self._db.execute(f"UPDATE {table} SET host = ? WHERE host = ?", (new, old))
            self._db.execute("DELETE FROM meta WHERE key = ?", (f"offline:{new}",))
            self._db.execute("UPDATE meta SET key = ? WHERE key = ?", (f"offline:{new}", f"offline:{old}"))
            for table in ("latest", *ALL_HOST_TABLES):
                self._db.execute(f"DELETE FROM {table} WHERE host = ?", (new,))
                self._db.execute(f"UPDATE {table} SET host = ? WHERE host = ?", (new, old))
        state = self.states.pop(old, None)
        self.states.pop(new, None)
        if state is not None:
            self.states[new] = state
        if old in self._storage_last:
            self._storage_last[new] = self._storage_last.pop(old)
        self._snapshot_best.pop(new, None)
        if old in self._snapshot_best:
            self._snapshot_best[new] = self._snapshot_best.pop(old)
        return True

    # -- rollups, compaction and pruning ------------------------------------

    def flag(self, key: str) -> float | None:
        """A small persistent marker (e.g. "offline:HOST" -> when it was raised), or None."""
        with self._lock:
            row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_flag(self, key: str, value: float) -> None:
        with self._lock, self._db:
            self._set_mark(key, value)

    def clear_flag(self, key: str) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM meta WHERE key = ?", (key,))

    def _mark(self, key: str) -> float:
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else 0.0

    def _set_mark(self, key: str, value: float) -> None:
        self._db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))

    def rollup(self, now: float | None = None) -> None:
        """Average finished periods into the coarser tiers. Safe to re-run."""
        now = time.time() if now is None else now
        avgs = ", ".join(_avg(m) for m in METRICS)
        with self._lock, self._db:
            until = now
            for (src, _, _), (dst, res, key) in zip(TIERS, TIERS[1:]):
                start, end = self._mark(key), (until // res) * res
                if end > start:
                    self._db.execute(
                        f"""INSERT OR REPLACE INTO {dst} (host, ts, {', '.join(METRICS)})
                            SELECT host, CAST(ts / {res} AS INTEGER) * {res}, {avgs}
                            FROM {src} WHERE ts >= ? AND ts < ? GROUP BY 1, 2""",
                        (start, end),
                    )
                    self._set_mark(key, end)
                # The next tier can only include what this one has finished.
                until = self._mark(key)

            (src, _, _), (dst, res, key) = STORAGE_TIERS
            start, end = self._mark(key), (now // res) * res
            if end > start:
                self._db.execute(
                    f"""INSERT OR REPLACE INTO {dst} (host, ts, mount, used, total)
                        SELECT host, CAST(ts / {res} AS INTEGER) * {res}, mount, AVG(used), AVG(total)
                        FROM {src} WHERE ts >= ? AND ts < ? GROUP BY 1, 2, 3""",
                    (start, end),
                )
                self._set_mark(key, end)

    def compact(self, known_hosts: set[str], now: float | None = None) -> None:
        """Drop fine-grained rows that the coarser tiers now cover, and data
        for hosts removed from the config. Hourly history is kept forever."""
        now = time.time() if now is None else now
        with self._lock, self._db:
            # Never drop fine-grained rows that haven't been rolled up yet.
            cutoffs = {
                "history": min(now - RAW_DAYS * DAY, self._mark("m5")),
                "history_5m": min(now - M5_DAYS * DAY, self._mark("h1")),
                "storage_history": min(now - M5_DAYS * DAY, self._mark("s1h")),
            }
            for table, cutoff in cutoffs.items():
                self._db.execute(f"DELETE FROM {table} WHERE ts < ?", (cutoff,))
            # Peak snapshots: past SNAPSHOT_DAYS, keep only each hour's busiest.
            per_hour = 3600 // SLOT
            start = self._mark("snap1h")
            end = ((now - SNAPSHOT_DAYS * DAY) // 3600) * 3600
            if end > start:
                self._db.execute(
                    f"""DELETE FROM load_snapshots AS a WHERE ts >= ? AND ts < ? AND EXISTS (
                            SELECT 1 FROM load_snapshots AS b
                            WHERE b.host = a.host AND b.slot / {per_hour} = a.slot / {per_hour} AND b.slot != a.slot
                              AND (b.load > a.load OR (b.load = a.load AND b.slot < a.slot)))""",
                    (start, end),
                )
                self._set_mark("snap1h", end)
            # Drop data for hosts that were removed from the config.
            for (host,) in self._db.execute("SELECT DISTINCT host FROM latest").fetchall():
                if host not in known_hosts:
                    for table in ("latest", *ALL_HOST_TABLES):
                        self._db.execute(f"DELETE FROM {table} WHERE host = ?", (host,))
                    self.states.pop(host, None)
            for (host,) in self._db.execute("SELECT DISTINCT host FROM scans").fetchall():
                if host not in known_hosts:
                    self._db.execute("DELETE FROM scans WHERE host = ?", (host,))
            # Abnormalities: forget resolved ones and old journal errors after a while, and
            # everything (including mutes) for hosts that are gone.
            self._db.execute("DELETE FROM abnormalities WHERE last_seen < ? AND (active = 0 OR kind = 'journal')",
                             (now - ABN_KEEP_DAYS * DAY,))
            for table in ("abnormalities", "abnormal_mutes"):
                for (host,) in self._db.execute(f"SELECT DISTINCT host FROM {table}").fetchall():
                    if host not in known_hosts:
                        self._db.execute(f"DELETE FROM {table} WHERE host = ?", (host,))

    def prune_preview(self, days: float, host: str | None = None) -> dict:
        """What prune_older_than(days, host) would delete.

        `phone` is counted separately, because pruning leaves GPS fixes, battery
        and cellular readings alone unless it is asked for them (see `phone=True`).
        """
        cutoff = time.time() - days * DAY
        where = "ts < ?" + (" AND host = ?" if host else "")
        params = (cutoff, host) if host else (cutoff,)
        rows, oldest, hosts = 0, None, set()
        phone = {"rows": 0, "bytes": 0, "oldest": None, "tables": {}}
        with self._lock:
            for table in ALL_HOST_TABLES:
                n, lo = self._db.execute(f"SELECT COUNT(*), MIN(ts) FROM {table} WHERE {where}", params).fetchone()
                if table in PHONE_TABLES:
                    phone["rows"] += n
                    phone["bytes"] += n * PHONE_ROW_BYTES[table]
                    phone["tables"][table] = n
                    if lo is not None and (phone["oldest"] is None or lo < phone["oldest"]):
                        phone["oldest"] = lo
                else:
                    rows += n
                    if lo is not None and (oldest is None or lo < oldest):
                        oldest = lo
                hosts.update(h for (h,) in self._db.execute(f"SELECT DISTINCT host FROM {table} WHERE {where}", params))
        return {"cutoff": cutoff, "rows": rows, "oldest": oldest, "hosts": sorted(hosts), "phone": phone}

    def prune_older_than(self, days: float, host: str | None = None, phone: bool = False) -> dict:
        """Delete all history older than `days` (for one host, or all), then
        give the space back to the filesystem.

        GPS fixes, battery and cellular readings are only touched with
        `phone=True`: they are never rolled up, so a prune is the one thing that
        can lose them, and that has to be asked for.
        """
        cutoff = time.time() - days * DAY
        where = "ts < ?" + (" AND host = ?" if host else "")
        params = (cutoff, host) if host else (cutoff,)
        tables = ALL_HOST_TABLES if phone else HOST_TABLES
        with self._lock:
            before = self._db_bytes()
            with self._db:
                counts = {t: self._db.execute(f"DELETE FROM {t} WHERE {where}", params).rowcount for t in tables}
            rows = sum(counts.values())
            if rows:
                self._db.execute("VACUUM")
            after = self._db_bytes()
        return {"cutoff": cutoff, "rows": rows, "freed": max(before - after, 0), "phone": phone,
                "phone_rows": sum(counts.get(t, 0) for t in PHONE_TABLES)}

    def _db_bytes(self) -> int:
        pages = self._db.execute("PRAGMA page_count").fetchone()[0]
        return pages * self._db.execute("PRAGMA page_size").fetchone()[0]

    # -- reads --------------------------------------------------------------

    def _union(self, tiers, bucket: float, host: str, since: float, columns: str):
        """SQL + params selecting `columns` for one host from the coarsest tier
        whose resolution fits `bucket`, plus finer tiers for the recent part
        that hasn't been rolled up yet, plus coarser tiers for anything older
        than that tier still keeps (e.g. zooming into a day long ago: raw
        samples are gone, the 5-minute or hourly averages are what's left)."""
        usable = [t for t in tiers if t[1] <= bucket] or [tiers[0]]
        parts, params, lo = [], [], since
        for table, _, key in reversed(usable):  # coarsest first
            hi = self._mark(key) if key else None
            if hi is not None and hi <= lo:
                continue
            cond = "ts >= ?" + (" AND ts < ?" if hi is not None else "")
            parts.append(f"SELECT ts, {columns} FROM {table} WHERE host = ? AND {cond}")
            params += [host, lo] + ([hi] if hi is not None else [])
            if hi is not None:
                lo = hi
        # Older than the chosen tier keeps: fill in from the coarser ones.
        oldest = lambda table: self._db.execute(f"SELECT MIN(ts) FROM {table} WHERE host = ?", (host,)).fetchone()[0]
        upper = oldest(usable[-1][0])
        for table, _, _ in tiers[len(usable):]:
            if upper is not None and upper <= since:
                break
            parts.append(f"SELECT ts, {columns} FROM {table} WHERE host = ? AND ts >= ?"
                         + (" AND ts < ?" if upper is not None else ""))
            params += [host, since] + ([upper] if upper is not None else [])
            here = oldest(table)
            if here is not None:
                upper = here if upper is None else min(upper, here)
        return " UNION ALL ".join(parts), params

    def history(self, host: str, hours: float, points: int = 240,
                start: float | None = None, end: float | None = None) -> dict:
        """About `points` averaged points over the last `hours`, or over
        [start, end) when given (a zoomed-in chart)."""
        if start is not None and end is not None:
            since, until = start, end
        else:
            hours = min(max(hours, 0.1), 100 * 365 * 24)
            until = time.time() + 1
            since = until - 1 - hours * 3600
        bucket = max((until - since) / points, 1)
        sbucket = max(bucket, STORAGE_SAMPLE_SECONDS)
        with self._lock:
            union, params = self._union(TIERS, bucket, host, since, ", ".join(METRICS))
            rows = self._db.execute(
                f"""SELECT CAST(ts / ? AS INTEGER) * ? AS t, {', '.join(_avg(m) for m in METRICS)}
                    FROM ({union}) WHERE ts < ? GROUP BY 1 ORDER BY 1""",
                (bucket, bucket, *params, until),
            ).fetchall()
            union, params = self._union(STORAGE_TIERS, sbucket, host, since - sbucket, "mount, used, total")
            srows = self._db.execute(
                f"""SELECT CAST(ts / ? AS INTEGER) * ? AS t, mount, AVG(used), AVG(total)
                    FROM ({union}) WHERE ts < ? GROUP BY 1, 2 ORDER BY 1""",
                (sbucket, sbucket, *params, until),
            ).fetchall()
        keys = ("t", *METRICS)
        metrics = [{k: (round(v, 2) if isinstance(v, float) else v) for k, v in zip(keys, row)} for row in rows]
        storage: dict[str, list] = {}
        for t, mount, used, total in srows:
            storage.setdefault(mount, []).append({"t": t, "used": used, "total": total})
        return {"bucket": bucket, "metrics": metrics, "storage": storage}

    def _load_slots(self, since: float, host: str | None = None) -> dict[str, list]:
        """Per-host, per-5-minute-slot load since `since`: {host: [(t, load, parts, values)]}.

        Rolled-up 5-minute averages cover what's older than the last rollup;
        raw samples, averaged per slot the same way, cover the rest.
        """
        cols = ", ".join(_avg(k) for k in LOAD_PARTS)
        where = " AND host = ?" if host else ""
        with self._lock:
            mark = max(self._mark("m5"), since)
            rows = self._db.execute(
                f"""SELECT host, CAST(ts / {SLOT} AS INTEGER) AS s, {', '.join(LOAD_PARTS)}
                        FROM history_5m WHERE ts >= ? AND ts < ?{where}
                    UNION ALL
                    SELECT host, CAST(ts / {SLOT} AS INTEGER) AS s, {cols}
                        FROM history WHERE ts >= ?{where} GROUP BY 1, 2
                    ORDER BY 1, 2""",
                (since, mark, *([host] if host else []), mark, *([host] if host else [])),
            ).fetchall()
        out: dict[str, list] = {}
        for h, slot, *vals in rows:
            u = dict(zip(LOAD_PARTS, vals))
            if all(v is None for v in u.values()):
                continue
            load, parts = load_of(u)
            out.setdefault(h, []).append((slot * SLOT, load, parts, u))
        return out

    @staticmethod
    def _one_percent_high(slots: list) -> dict:
        """The busiest 1% of slots (at least one), averaged."""
        k = max(1, math.ceil(len(slots) * 0.01))
        top = sorted(slots, key=lambda s: s[1], reverse=True)[:k]
        return {
            "load": round(sum(s[1] for s in top) / k, 1),
            "parts": {p: round(sum(s[2].get(p, 0.0) for s in top) / k, 1) for p in LOAD_PARTS},
            "slots": k,
            "hours": round(len(slots) * SLOT / 3600, 1),
        }

    def load_scores(self, hours: float = LOAD_HOURS, peak_days: float = PEAK_DAYS) -> dict:
        """Each host's overall load: the average over `hours` (all slots with
        data, each scored with load_of), and the 1% high over `peak_days`."""
        now = time.time()
        since = now - hours * 3600
        hosts = {}
        for host, slots in self._load_slots(now - max(hours * 3600, peak_days * DAY)).items():
            recent = [s for s in slots if s[0] >= since - SLOT]
            score = {"high1": self._one_percent_high([s for s in slots if s[0] >= now - peak_days * DAY - SLOT])}
            if recent:
                n = len(recent)
                avg = {}
                for k in LOAD_PARTS:
                    seen = [s[3][k] for s in recent if s[3].get(k) is not None]
                    avg[k] = round(sum(seen) / len(seen), 1) if seen else None
                score.update({
                    "load": round(sum(s[1] for s in recent) / n, 1),
                    "parts": {k: round(sum(s[2].get(k, 0.0) for s in recent) / n, 1) for k in LOAD_PARTS},
                    "avg": avg,
                    "hours": round(n * SLOT / 3600, 1),
                })
            hosts[host] = score
        return {"window_hours": hours, "peak_days": peak_days, "hosts": hosts}

    def fleet_load(self, hours: float, points: int = 240) -> dict:
        """Every host's overall load over the last `hours`, about `points` averaged points each.

        Scored per 5-minute slot exactly like the Load meters and the load peaks chart
        (see load_of), then averaged into wider buckets for long ranges.
        """
        hours = min(max(hours, 1.0), 30 * 24.0)
        bucket = max(hours * 3600 / points, SLOT)
        hosts = {}
        for host, slots in self._load_slots(time.time() - hours * 3600).items():
            acc: dict[float, list] = {}
            for t, load, _parts, _values in slots:
                a = acc.setdefault(int(t // bucket) * bucket, [0.0, 0])
                a[0] += load
                a[1] += 1
            ts = sorted(acc)
            hosts[host] = {"t": ts, "load": [round(acc[t][0] / acc[t][1], 1) for t in ts]}
        return {"hours": hours, "bucket": bucket, "hosts": hosts}

    def load_week(self, host: str, days: float = PEAK_DAYS, peaks: int = 5) -> dict:
        """One host's load per 5-minute slot, its 1% high, and its busiest
        separate times (at least 3 hours apart), for the load peaks section."""
        slots = self._load_slots(time.time() - days * DAY, host).get(host, [])
        chosen: list = []
        for s in sorted(slots, key=lambda s: s[1], reverse=True):
            if len(chosen) >= peaks or s[1] <= 0:
                break
            if all(abs(s[0] - c[0]) >= 3 * 3600 for c in chosen):
                chosen.append(s)
        r1 = lambda v: round(v, 1) if v is not None else None
        return {
            "days": days,
            "slot": SLOT,
            # Columns rather than rows: a week is ~2000 slots.
            "t": [s[0] for s in slots],
            "load": [r1(s[1]) for s in slots],
            "parts": {k: [r1(s[2].get(k, 0.0)) for s in slots] for k in LOAD_PARTS},
            "values": {k: [r1(s[3].get(k)) for s in slots] for k in LOAD_PARTS},
            "high1": self._one_percent_high(slots) if slots else None,
            "peaks": [{"t": s[0], "load": r1(s[1])} for s in chosen],
        }

    def load_moment(self, host: str, t: float, span: float = SLOT) -> dict | None:
        """What was running at the busiest recorded moment within [t, t+span)
        (for spans under 5 minutes: within the 5 minutes at t)."""
        first = int(t // SLOT)
        last = max(first, math.ceil((t + span) / SLOT) - 1)
        with self._lock:
            row = self._db.execute(
                """SELECT ts, data FROM load_snapshots WHERE host = ? AND slot >= ? AND slot <= ?
                   ORDER BY load DESC LIMIT 1""", (host, first, last),
            ).fetchone()
        if row is None:
            return None
        snap = json.loads(zlib.decompress(row[1]))
        # Re-score from the stored values, so moments saved under an older
        # load formula read the same as everything else.
        load, parts = load_of(snap.get("values") or {})
        snap.update(load=round(load, 1), parts={k: round(v, 1) for k, v in parts.items()})
        return {"ts": row[0], **snap}

    def moment(self, host: str, t: float, span: float) -> dict:
        """Everything known about [t, t+span): average stats (from the same
        tiers the charts use), storage per mount, the load they add up to,
        and what was running at the busiest recorded moment."""
        span = min(max(span, 1.0), 400 * DAY)
        r = lambda v: round(v, 2) if isinstance(v, float) else v
        with self._lock:
            union, params = self._union(TIERS, span, host, t, ", ".join(METRICS))
            row = self._db.execute(
                f"SELECT COUNT(*), {', '.join(_avg(m) for m in METRICS)} FROM ({union}) WHERE ts < ?",
                (*params, t + span),
            ).fetchone()
            if not row[0]:
                # Only coarser averages are left for this time (e.g. 5-minute
                # rows for a 1-minute point): use the one that covers t.
                union, params = self._union(TIERS, span, host, t - 3600, ", ".join(METRICS))
                row = self._db.execute(
                    f"""SELECT COUNT(*), {', '.join(_avg(m) for m in METRICS)} FROM (
                            SELECT * FROM ({union}) WHERE ts <= ? ORDER BY ts DESC LIMIT 1)""",
                    (*params, t),
                ).fetchone()
            sspan = max(span, STORAGE_SAMPLE_SECONDS)
            union, params = self._union(STORAGE_TIERS, sspan, host, t - STORAGE_SAMPLE_SECONDS, "mount, used, total")
            mounts = self._db.execute(
                f"SELECT mount, AVG(used), AVG(total) FROM ({union}) WHERE ts < ? GROUP BY mount ORDER BY mount",
                (*params, t + sspan),
            ).fetchall()
        stats = dict(zip(METRICS, map(r, row[1:]))) if row[0] else None
        load = None
        if stats:
            value, parts = load_of({k: stats.get(k) for k in LOAD_PARTS})
            load = {"load": round(value, 1), "parts": {k: round(v, 1) for k, v in parts.items()},
                    "values": {k: stats.get(k) for k in LOAD_PARTS}}
        return {
            "t": t, "span": span, "stats": stats, "load": load,
            "storage": [{"mount": m, "used": u, "total": tot} for m, u, tot in mounts],
            "snapshot": self.load_moment(host, t, span),
        }

    # -- phone readings: reads --------------------------------------------------

    FIX_COLUMNS = ("ts", "device_ts", "fix_time", "lat", "lon", "alt", "accuracy", "vacc",
                   "bearing", "speed", "provider")

    def track(self, host: str, start: float, end: float, limit: int = 5000) -> dict:
        """GPS fixes in [start, end), oldest first.

        Every fix is kept, but a map can't draw a week of 5-second fixes, so a
        longer range comes back evenly thinned - `total` says how many there
        are and `stride` how many of them each returned fix stands for. The
        newest fix in the range is always included, so "last fix" is exact.
        Exports (GPX, CSV) pass a limit high enough to take the lot.
        """
        cols = ", ".join(self.FIX_COLUMNS)
        with self._lock:
            total, lo, hi = self._db.execute(
                "SELECT COUNT(*), MIN(ts), MAX(ts) FROM gps_fixes WHERE host = ? AND ts >= ? AND ts < ?",
                (host, start, end)).fetchone()
            limit = max(int(limit), 2)
            stride = 1 if total <= limit else -(-total // limit)
            if stride == 1:
                rows = self._db.execute(
                    f"SELECT {cols} FROM gps_fixes WHERE host = ? AND ts >= ? AND ts < ? ORDER BY ts LIMIT ?",
                    (host, start, end, limit)).fetchall()
            else:
                rows = self._db.execute(
                    f"""SELECT {cols} FROM (
                            SELECT {cols}, ROW_NUMBER() OVER (ORDER BY ts) AS n
                            FROM gps_fixes WHERE host = ? AND ts >= ? AND ts < ?)
                        WHERE n % ? = 1 OR ts = ? ORDER BY ts""",
                    (host, start, end, stride, hi)).fetchall()
        return {
            "fixes": [dict(zip(self.FIX_COLUMNS, r)) for r in rows],
            "total": total, "stride": stride, "first": lo, "last": hi,
            "start": start, "end": end,
        }

    def phone_history(self, host: str, start: float, end: float, points: int = 240) -> dict:
        """Battery percentage and temperature, and cellular signal, averaged per
        bucket for the charts. The rows themselves are never averaged away."""
        bucket = max((end - start) / max(points, 1), 1)
        with self._lock:
            battery = self._db.execute(
                """SELECT CAST(ts / ? AS INTEGER) * ? AS t, AVG(percent), AVG(temp),
                          MAX(CASE WHEN status IN ('CHARGING', 'FULL') THEN 1 ELSE 0 END)
                   FROM battery_readings WHERE host = ? AND ts >= ? AND ts < ? GROUP BY 1 ORDER BY 1""",
                (bucket, bucket, host, start, end)).fetchall()
            signal = self._db.execute(
                """SELECT CAST(ts / ? AS INTEGER) * ? AS t, AVG(dbm), AVG(level), AVG(sinr)
                   FROM cellular_readings WHERE host = ? AND ts >= ? AND ts < ? GROUP BY 1 ORDER BY 1""",
                (bucket, bucket, host, start, end)).fetchall()
        return {
            "bucket": bucket,
            "battery": [{"t": t, "percent": pct, "temp": temp, "charging": bool(chg)}
                        for t, pct, temp, chg in battery],
            "signal": [{"t": t, "dbm": dbm, "level": lvl, "sinr": sinr} for t, dbm, lvl, sinr in signal],
        }

    def phone_summary(self, host: str | None = None) -> dict:
        """Per host: its last GPS fix, battery and cellular reading, for the
        overview cards and tiles. Comes from the tables, not the live sample, so
        a backlog that arrives hours later moves "last fix" with it."""
        where = " AND host = ?" if host else ""
        args = (host,) if host else ()
        out: dict[str, dict] = {}
        with self._lock:
            for ts, h, lat, lon, acc in self._db.execute(
                    f"""SELECT MAX(ts), host, lat, lon, accuracy FROM gps_fixes
                        WHERE 1 = 1{where} GROUP BY host""", args):
                if ts is not None:
                    out.setdefault(h, {})["fix"] = {"t": ts, "lat": lat, "lon": lon, "accuracy": acc}
            for ts, h, pct, status, temp in self._db.execute(
                    f"""SELECT MAX(ts), host, percent, status, temp FROM battery_readings
                        WHERE 1 = 1{where} GROUP BY host""", args):
                if ts is not None:
                    out.setdefault(h, {})["battery"] = {"t": ts, "percent": pct, "status": status, "temp": temp}
            for ts, h, dbm, level, kind in self._db.execute(
                    f"""SELECT MAX(ts), host, dbm, level, type FROM cellular_readings
                        WHERE 1 = 1{where} GROUP BY host""", args):
                if ts is not None:
                    out.setdefault(h, {})["cellular"] = {"t": ts, "dbm": dbm, "level": level, "type": kind}
        return out

    def trends(self, hours: float = 1.0, points: int = 60) -> dict:
        """Recent CPU/memory/disk/storage/temperature for every host (overview sparklines)."""
        bucket = max(hours * 3600 / points, 1)
        since = time.time() - hours * 3600
        keys = ("cpu", "mem", "disk_util", "storage", "temp")
        with self._lock:
            rows = self._db.execute(
                f"""SELECT host, CAST(ts / ? AS INTEGER) * ? AS t, {', '.join(_avg(k) for k in keys)}
                    FROM history WHERE ts >= ? GROUP BY 1, 2 ORDER BY 1, 2""",
                (bucket, bucket, since),
            ).fetchall()
        hosts: dict[str, dict] = {}
        for host, t, *vals in rows:
            h = hosts.setdefault(host, {"t": [], **{k: [] for k in keys}})
            h["t"].append(t)
            for k, v in zip(keys, vals):
                h[k].append(round(v, 1) if v is not None else None)
        return {"bucket": bucket, "hosts": hosts}
