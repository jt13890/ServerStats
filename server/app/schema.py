"""Normalizes collector payloads.

Samples come from monitored hosts, so they're untrusted: a compromised or
buggy host must not be able to break the dashboard for everyone else by
sending unexpected types or huge values. Everything is rebuilt here from
known fields with coerced types and bounded sizes.
"""

import math

MAX_DISKS = 64
MAX_DEVICES = 64
MAX_CONTAINERS = 500
MAX_VOLUMES = 1000
MAX_GPUS = 16
MAX_TEMPS = 64
TEMP_KINDS = {"cpu", "gpu", "disk", "board", "battery", "other"}
MAX_CORES = 64
# Phone sections (Android hosts). Counts are capped per request so one report
# can't flood the never-rolled-up tables.
MAX_FIXES = 400       # GPS fixes in one report (5 s apart, so ~33 minutes' worth)
MAX_CELLS = 16        # neighbouring cells beside the serving one
MAX_MISSING = 24      # names of readings Android wouldn't let the agent take
PLATFORMS = ("linux", "windows", "android")


def _num(v, default=0.0):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return default
    return v


def _int(v, default=0):
    return int(_num(v, default))


def _str(v, limit=128):
    if v is None:
        return ""
    return (v if isinstance(v, str) else str(v))[:limit]


def _dict(v):
    return v if isinstance(v, dict) else {}


def _list(v):
    return v if isinstance(v, list) else []


def _opt(v):
    """A number, or None when the host couldn't measure it."""
    return _num(v, None)


def _docker(v, ncpu=1):
    if not isinstance(v, dict):
        return None
    if v.get("error"):
        return {"error": _str(v.get("error"), 300)}
    containers = []
    for c in _list(v.get("containers"))[:MAX_CONTAINERS]:
        if not isinstance(c, dict):
            continue
        containers.append({
            "id": _str(c.get("id"), 12),
            "name": _str(c.get("name")),
            "project": _str(c.get("project")) or None,
            "service": _str(c.get("service")) or None,
            "image": _str(c.get("image"), 256),
            "status": _str(c.get("status"), 64),
            **{k: _opt(c.get(k)) for k in ("cpu", "mem", "mem_percent", "read_rate", "write_rate", "rx_rate", "tx_rate", "disk")},
        })
        c2 = containers[-1]
        if c2["cpu"] is not None:
            c2["cpu"] = min(max(c2["cpu"], 0.0), 100.0 * ncpu)
        if c2["mem_percent"] is not None:
            c2["mem_percent"] = min(max(c2["mem_percent"], 0.0), 100.0)
    volumes = None
    if isinstance(v.get("volumes"), list):
        volumes = [
            {
                "name": _str(x.get("name"), 256),
                "project": _str(x.get("project")) or None,
                "container": _str(x.get("container")) or None,
                "size": _num(x.get("size")),
            }
            for x in v["volumes"][:MAX_VOLUMES]
            if isinstance(x, dict)
        ]
    return {"containers": containers, "volumes": volumes, "disk_at": _opt(v.get("disk_at"))}


def _gpu(v):
    """GPU stats from a Windows agent: None when off, {"error"} or {"adapters"}."""
    if not isinstance(v, dict):
        return None
    if v.get("error"):
        return {"error": _str(v.get("error"), 300)}
    adapters = []
    for a in _list(v.get("adapters"))[:MAX_GPUS]:
        if not isinstance(a, dict):
            continue
        adapters.append({
            "name": _str(a.get("name"), 128) or "GPU",
            "util": min(max(_num(a.get("util")), 0.0), 100.0),
            "engine": _str(a.get("engine"), 32),
            "mem_used": _num(a.get("mem_used")),
            "mem_total": _opt(a.get("mem_total")),
            "shared_used": _opt(a.get("shared_used")),
            "temp": _temp(a.get("temp")),
        })
    return {"adapters": adapters}


def _temp(v):
    """A temperature in degrees C, or None when it's missing or not a believable reading."""
    t = _opt(v)
    return t if t is not None and -100 < t < 300 else None


def _temps(v):
    """Sensors from the agent: CPU, GPU, drive and board temperatures."""
    out = []
    for t in _list(v)[:MAX_TEMPS]:
        if not isinstance(t, dict) or _temp(t.get("temp")) is None:
            continue
        out.append({
            "name": _str(t.get("name"), 64) or "sensor",
            "chip": _str(t.get("chip"), 32),
            "kind": t.get("kind") if t.get("kind") in TEMP_KINDS else "other",
            "temp": _temp(t.get("temp")),
            "high": _temp(t.get("high")),
            "crit": _temp(t.get("crit")),
        })
    return out


def _ctl(v):
    """What an agent can do about an optional section (Docker, GPU), so the dashboard can offer the toggle."""
    if not isinstance(v, dict):
        return None
    return {k: v.get(k) is True for k in ("present", "available", "enabled")}


def _counter(v):
    """A count that only goes up (OOM kills since boot), or None when the host doesn't report it."""
    n = _opt(v)
    return int(n) if n is not None and 0 <= n < 2 ** 53 else None


def _pct(v, top=100.0):
    """A percentage clamped to 0..top (older agents could report absurd CPU%)."""
    return min(max(_num(v), 0.0), top)


def _bounded(v, lo, hi):
    """A number inside [lo, hi], or None (missing, or out of range: a reading we won't store)."""
    n = _opt(v)
    return n if n is not None and lo <= n <= hi else None


def _rid(v):
    """A buffered record's own ID, used to store it at most once. None when the agent sent none."""
    if not isinstance(v, str) or not 1 <= len(v) <= 64:
        return None
    return v if all(c.isalnum() or c in "-_:." for c in v) else None


# -- phone sections (Android hosts) -------------------------------------------
#
# These three are kept forever in their own tables, so they are validated the
# hardest: every number bounded, every string capped, every count capped, and
# a record that doesn't pass is dropped with its reason rather than stored.

def _cores(v):
    """Per-core clock: the Android load proxy (current frequency as a % of the core's maximum)."""
    if not isinstance(v, dict):
        return None
    cores = []
    for c in _list(v.get("cores"))[:MAX_CORES]:
        if not isinstance(c, dict):
            continue
        cur, top = _bounded(c.get("cur"), 0, 1e11), _bounded(c.get("max"), 1, 1e11)
        if cur is None or top is None:
            continue
        cores.append({"id": _int(c.get("id")), "cur": cur, "max": top,
                      "percent": _pct(100.0 * cur / top)})
    if not cores:
        return None
    return {"cores": cores, "moving": v.get("moving") is True}


def _fix(f, issues):
    """One GPS fix. Returns None (with a reason) unless it has a usable position."""
    if not isinstance(f, dict):
        issues.append("a GPS fix wasn't an object")
        return None
    lat, lon = _bounded(f.get("lat"), -90, 90), _bounded(f.get("lon"), -180, 180)
    if lat is None or lon is None:
        issues.append("a GPS fix had no latitude/longitude inside -90..90 / -180..180")
        return None
    t = _bounded(f.get("t"), 0, 4e9)
    if t is None:
        issues.append("a GPS fix had no usable timestamp")
        return None
    return {
        "id": _rid(f.get("id")),
        "t": t,                                      # when the agent collected it (device clock)
        "fix_time": _bounded(f.get("fix_time"), 0, 4e9),  # when the receiver got the fix
        "lat": lat,
        "lon": lon,
        "alt": _bounded(f.get("alt"), -1000, 30000),
        "accuracy": _bounded(f.get("accuracy"), 0, 1e6),
        "vacc": _bounded(f.get("vacc"), 0, 1e6),
        "bearing": _bounded(f.get("bearing"), 0, 360),
        "speed": _bounded(f.get("speed"), 0, 10000),
        "provider": _str(f.get("provider"), 32),
    }


def _location(v, issues):
    """GPS fixes from an Android agent's own sampling loop."""
    if not isinstance(v, dict):
        return None
    raw = _list(v.get("fixes"))
    if len(raw) > MAX_FIXES:
        issues.append("a report carried %d GPS fixes; only the first %d were kept" % (len(raw), MAX_FIXES))
    fixes = [f for f in (_fix(x, issues) for x in raw[:MAX_FIXES]) if f is not None]
    return {
        "fixes": fixes,
        "error": _str(v.get("error"), 300) or None,
        "throttled": v.get("throttled") is True,
        "dropped": max(_int(v.get("dropped")), 0),
    }


def _battery(v, issues):
    """Battery from termux-battery-status: percentage, charging state, health, temperature, current."""
    if not isinstance(v, dict):
        return None
    pct = _bounded(v.get("percent"), 0, 100)
    if pct is None:
        issues.append("a battery reading had no percentage inside 0..100")
        return None
    return {
        "id": _rid(v.get("id")),
        "t": _bounded(v.get("t"), 0, 4e9),
        "percent": pct,
        "status": _str(v.get("status"), 32),
        "plugged": _str(v.get("plugged"), 32),
        "health": _str(v.get("health"), 32),
        "temp": _temp(v.get("temp")),
        "current": _bounded(v.get("current"), -1e7, 1e7),  # microamps, negative while discharging
    }


def _cellular(v, issues):
    """The serving cell and its signal, with neighbouring cells when the API reports them."""
    if not isinstance(v, dict):
        return None
    cells = []
    for c in _list(v.get("cells"))[:MAX_CELLS]:
        if not isinstance(c, dict):
            continue
        cells.append({"type": _str(c.get("type"), 16), "dbm": _bounded(c.get("dbm"), -200, 50),
                      "level": _bounded(c.get("level"), 0, 4), "registered": c.get("registered") is True})
    out = {
        "id": _rid(v.get("id")),
        "t": _bounded(v.get("t"), 0, 4e9),
        "type": _str(v.get("type"), 24),            # lte, gsm, wcdma, nr...
        "operator": _str(v.get("operator"), 64),
        "network": _str(v.get("network"), 32),      # what the device calls the data connection
        "roaming": v.get("roaming") is True,
        # Whatever the API gives: LTE reports RSRP/RSRQ/SINR, older radios only dBm and a 0-4 level.
        "dbm": _bounded(v.get("dbm"), -200, 50),
        "level": _bounded(v.get("level"), 0, 4),
        "rsrp": _bounded(v.get("rsrp"), -200, 0),
        "rsrq": _bounded(v.get("rsrq"), -50, 10),
        "sinr": _bounded(v.get("sinr"), -40, 60),
        "cells": cells,
    }
    if out["dbm"] is None and out["rsrp"] is not None:
        out["dbm"] = out["rsrp"]  # LTE's RSRP is the signal strength worth charting
    if out["dbm"] is None and out["level"] is None and not out["type"] and not out["operator"]:
        issues.append("a cellular reading had neither a signal nor a network")
        return None
    return out


def _wifi(v):
    if not isinstance(v, dict):
        return None
    return {
        "ssid": _str(v.get("ssid"), 64),
        "bssid": _str(v.get("bssid"), 32),
        "rssi": _bounded(v.get("rssi"), -200, 50),
        "frequency": _bounded(v.get("frequency"), 0, 1e5),
        "link_speed": _bounded(v.get("link_speed"), 0, 1e6),
        "ip": _str(v.get("ip"), 64),
    }


MAX_ABN_NET = 32
MAX_ABN_BATTERIES = 8
MAX_ABN_UNITS = 40
MAX_ABN_GROUPS = 40


def _abn_group(g):
    if not isinstance(g, dict):
        return None
    unit, sig = _str(g.get("unit"), 128), _str(g.get("sig"), 160)
    count = _counter(g.get("count"))
    if not unit or not sig or not count:
        return None
    return {"unit": unit, "sig": sig, "msg": _str(g.get("msg"), 300) or sig, "count": min(count, 1_000_000),
            "first": _bounded(g.get("first"), 0, 4e9), "last": _bounded(g.get("last"), 0, 4e9),
            "prio": int(_bounded(g.get("prio"), 0, 7) or 3)}


def _abnormal(v):
    """What the agent noticed about network links, batteries, failed units and journal errors.

    Each part is None when the agent couldn't look at it (no systemd, no battery
    directory), which is not the same as an empty list ("looked, found nothing").
    """
    if not isinstance(v, dict):
        return None
    net = batteries = units = journal = None
    if isinstance(v.get("net"), list):
        net = [{"iface": _str(x.get("iface"), 32), "state": _str(x.get("state"), 16).lower(),
                "changes": _counter(x.get("changes"))}
               for x in v["net"][:MAX_ABN_NET] if isinstance(x, dict) and x.get("iface")]
    if isinstance(v.get("batteries"), list):
        batteries = [{"name": _str(x.get("name"), 32), "percent": _bounded(x.get("percent"), 0, 100),
                      "status": _str(x.get("status"), 32)}
                     for x in v["batteries"][:MAX_ABN_BATTERIES]
                     if isinstance(x, dict) and x.get("name") and _bounded(x.get("percent"), 0, 100) is not None]
    if isinstance(v.get("failed_units"), list):
        units = [{"unit": _str(x.get("unit"), 128), "desc": _str(x.get("desc"), 200)}
                 for x in v["failed_units"][:MAX_ABN_UNITS] if isinstance(x, dict) and x.get("unit")]
    j = v.get("journal")
    if isinstance(j, dict):
        journal = {"available": j.get("available") is True,
                   "groups": [g for g in map(_abn_group, _list(j.get("groups"))[:MAX_ABN_GROUPS]) if g]}
    return {"net": net, "batteries": batteries, "failed_units": units, "journal": journal}


def _android(v):
    """What the phone could and couldn't read, so the dashboard can say so instead of showing zeros."""
    if not isinstance(v, dict):
        return None
    return {
        "api": _bounded(v.get("api"), 1, 1000),
        "device": _str(v.get("device"), 64),
        "missing": [_str(x, 32) for x in _list(v.get("missing"))[:MAX_MISSING]],
        "notes": [_str(x, 200) for x in _list(v.get("notes"))[:10]],
    }


def normalize(d: dict, max_procs: int, issues: list | None = None) -> dict:
    if issues is None:
        issues = []
    cpu, mem, net, tasks, dio = (_dict(d.get(k)) for k in ("cpu", "memory", "net", "tasks", "disk_io"))
    ncpu = max(_int(cpu.get("count"), 1), 1)
    # A host with no load average at all (Android can't read /proc/loadavg) sends
    # none, and gets none: a flat zero line would read as an idle machine.
    load = None if d.get("load") is None else [_num(x) for x in _list(d.get("load"))[:3]] + [0.0] * 3

    disks = []
    for x in _list(d.get("disks"))[:MAX_DISKS]:
        if not isinstance(x, dict):
            continue
        total, used = _num(x.get("total")), _num(x.get("used"))
        disks.append({
            "mount": _str(x.get("mount"), 256),
            "device": _str(x.get("device"), 256),
            "fs": _str(x.get("fs"), 32),
            "total": total,
            "used": used,
            "free": _num(x.get("free"), max(total - used, 0)),
            "percent": _pct(x.get("percent")),
        })

    devices = []
    for x in _list(dio.get("devices"))[:MAX_DEVICES]:
        if not isinstance(x, dict):
            continue
        name = _str(x.get("name"), 64)
        devices.append({
            "name": name,
            "label": _str(x.get("label"), 128) or name,
            "virtual": bool(x.get("virtual")),
            "read_rate": _num(x.get("read_rate")),
            "write_rate": _num(x.get("write_rate")),
            "util": _pct(x.get("util")),
        })

    processes = []
    for p in _list(d.get("processes"))[: max(max_procs, 1)]:
        if not isinstance(p, dict):
            continue
        processes.append({
            "pid": _int(p.get("pid")),
            "ppid": _int(p.get("ppid")),
            "name": _str(p.get("name"), 64),
            "state": _str(p.get("state"), 4),
            "user": _str(p.get("user"), 64),
            "cpu": _pct(p.get("cpu"), 100.0 * ncpu),  # 100% == one core
            "mem": _pct(p.get("mem")),
            "rss": _num(p.get("rss")),
            "threads": _int(p.get("threads")),
            "started": _num(p.get("started")),
            "cmd": _str(p.get("cmd"), 512),
        })

    interval = _num(d.get("interval"), None)
    return {
        "agent_version": _str(d.get("agent_version"), 32),
        "updates": d.get("updates") is True,  # agent accepts remote updates
        "update_failed": _str(d.get("update_failed"), 32) or None,  # version that failed to start
        # Reporting interval (agents only), clamped so a host can't claim to
        # stay "online" for days after it stops reporting.
        "interval": min(max(interval, 1.0), 3600.0) if interval is not None else None,
        "collected_at": _num(d.get("collected_at"), None),
        "hostname": _str(d.get("hostname"), 253),
        # Windows has no load average, so the UI leaves it out there.
        "platform": d["platform"] if d.get("platform") in PLATFORMS else "linux",
        "os": _str(d.get("os")),
        "kernel": _str(d.get("kernel")),
        "arch": _str(d.get("arch"), 32),
        "uptime": _num(d.get("uptime"), None),
        "oom_kills": _counter(d.get("oom_kills")),
        # percent is None where the host can't measure it at all: Android 8 blocks
        # /proc/stat, so a phone reports its clock proxy (see cpu_clock) instead.
        "cpu": {"count": ncpu, "percent": None if cpu.get("percent") is None else _pct(cpu.get("percent")),
                "online": _bounded(cpu.get("online"), 0, MAX_CORES),
                # CPU of the processes the agent can see, where that's all it can see.
                "visible_percent": _bounded(cpu.get("visible_percent"), 0, 100.0 * ncpu)},
        "load": None if load is None else load[:3],
        "memory": {**{k: _num(mem.get(k)) for k in ("total", "available", "used", "swap_total", "swap_used")},
                   "percent": _pct(mem.get("percent"))},
        "disks": disks,
        # Empty, not zero, when the host can't measure disk I/O at all: Android
        # denies /proc/diskstats, and an idle-looking disk would be a lie.
        "disk_io": {
            "read_rate": _opt(dio.get("read_rate")),
            "write_rate": _opt(dio.get("write_rate")),
            "util": None if dio.get("util") is None else _pct(dio.get("util")),
            "devices": devices,
        },
        "net": {"rx_rate": _num(net.get("rx_rate")), "tx_rate": _num(net.get("tx_rate"))},
        "tasks": {k: _int(tasks.get(k)) for k in ("total", "running", "sleeping", "zombie", "threads")},
        "docker": _docker(d.get("docker"), ncpu),
        # What the agent can do about Docker, so the dashboard can offer the toggle.
        "docker_ctl": _ctl(d.get("docker_ctl")),
        "temps": _temps(d.get("temps")),
        "abnormal": _abnormal(d.get("abnormal")),
        "cpu_clock": _cores(d.get("cpu_clock")),
        "location": _location(d.get("location"), issues),
        "battery": _battery(d.get("battery"), issues),
        "cellular": _cellular(d.get("cellular"), issues),
        "wifi": _wifi(d.get("wifi")),
        "android": _android(d.get("android")),
        "gpu": _gpu(d.get("gpu")),
        "gpu_ctl": _ctl(d.get("gpu_ctl")),
        "processes": processes,
    }


# -- disk scans ----------------------------------------------------------------
#
# A finished scan is a folder tree plus the largest files and per-extension
# totals. It comes from the host (untrusted), so it is rebuilt here from known
# fields with every number, string, count and depth bounded.

SCAN_MAX_NODES = 20000
SCAN_MAX_DEPTH = 64
SCAN_MAX_FILES = 1000
SCAN_MAX_EXTS = 201
SCAN_MAX_EXAMPLES = 100
BIG = 1 << 62


def _text(v, limit):
    """A string that is valid UTF-8 and at most `limit` characters."""
    if not isinstance(v, str):
        return ""
    return v[:limit].encode("utf-8", "replace").decode("utf-8")


def _size(v):
    return min(max(_int(v), 0), BIG)


def _scan_node(raw, depth):
    t = raw.get("t")
    if t not in ("d", "f", "o"):
        return None
    node = {"t": t, "s": _size(raw.get("s")), "a": _size(raw.get("a")), "f": _size(raw.get("f"))}
    if t != "o":
        node["n"] = _text(raw.get("n"), 255) or "?"
    if t == "o":
        node["k"] = _size(raw.get("k"))
    if t == "f":
        node["m"] = min(max(_int(raw.get("m")), 0), 1 << 40)
    return node


def _scan_tree(raw):
    """Rebuild the tree iteratively (so deep input can't exhaust the stack)."""
    if not isinstance(raw, dict) or raw.get("t") != "d":
        raise ValueError("the scan has no folder tree")
    root = _scan_node(raw, 0)
    count = 1
    todo = [(raw, root, 0)]
    while todo:
        src, dst, depth = todo.pop()
        kids = src.get("c")
        if not isinstance(kids, list) or dst["t"] != "d" or depth >= SCAN_MAX_DEPTH:
            continue
        out = []
        for k in kids:
            if count >= SCAN_MAX_NODES:
                break
            if not isinstance(k, dict):
                continue
            node = _scan_node(k, depth + 1)
            if node is None:
                continue
            count += 1
            out.append(node)
            if node["t"] == "d":
                todo.append((k, node, depth + 1))
        out.sort(key=lambda n: n["s"], reverse=True)
        if out:
            dst["c"] = out
    return root


def normalize_scan(raw) -> dict:
    """Validate a finished scan from an agent; raises ValueError if it isn't one."""
    if not isinstance(raw, dict):
        raise ValueError("unexpected scan result")
    fs = raw.get("fs")
    out = {
        "path": _text(raw.get("path"), 1024),
        "started": _opt(raw.get("started")),
        "finished": _opt(raw.get("finished")),
        "cross_fs": raw.get("cross_fs") is True,
        "windows": raw.get("windows") is True,
        "root": raw.get("root") if isinstance(raw.get("root"), bool) else None,  # None: not known (Windows, older agent)
        "alloc": _size(raw.get("alloc")),
        "apparent": _size(raw.get("apparent")),
        "files": _size(raw.get("files")),
        "dirs": _size(raw.get("dirs")),
        "links": _size(raw.get("links")),
        "unreadable": _size(raw.get("unreadable")),
        "unreadable_paths": [_text(p, 1024) for p in _list(raw.get("unreadable_paths"))[:SCAN_MAX_EXAMPLES]],
        "skipped_mounts": [_text(p, 1024) for p in _list(raw.get("skipped_mounts"))[:SCAN_MAX_EXAMPLES]],
        "notes": [_text(n, 300) for n in _list(raw.get("notes"))[:10]],
        "truncated": _text(raw.get("truncated"), 200) or None,
        "keep_min": _size(raw.get("keep_min")),
        "fs": {k: _size(fs.get(k)) for k in ("total", "used", "free")} if isinstance(fs, dict) else None,
        "tree": _scan_tree(raw.get("tree")),
        "exts": [],
        "top": [],
    }
    for row in _list(raw.get("exts"))[:SCAN_MAX_EXTS]:
        if isinstance(row, list) and len(row) >= 4:
            out["exts"].append([_text(row[0], 32), _size(row[1]), _size(row[2]), _size(row[3])])
    for row in _list(raw.get("top"))[:SCAN_MAX_FILES]:
        if isinstance(row, list) and len(row) >= 4:
            out["top"].append([_text(row[0], 4096), _size(row[1]), _size(row[2]), min(max(_int(row[3]), 0), 1 << 40)])
    return out
