#!/usr/bin/env python3
"""ServerStats agent / collector.

Reads host and per-process statistics straight from /proc (or, on Windows,
from the Win32 APIs through ctypes). Standard library only, Python 3.6+, so it
runs on pretty much any Linux box or Windows machine. Windows hosts use agent
mode only (see install.ps1).

Modes:
  --once       Collect a single sample and print it as JSON to stdout.
               This is what the server runs over SSH in "ssh" mode.
  (default)    Agent mode: collect every --interval seconds and POST the
               sample to <url>/api/ingest with a bearer token.

Agent settings can come from flags or environment variables:
  SERVERSTATS_URL, SERVERSTATS_TOKEN, SERVERSTATS_INTERVAL,
  SERVERSTATS_CA_FILE, SERVERSTATS_MAX_PROCS
(or from a KEY=VALUE file given with --env-file).
On Windows, SERVERSTATS_GPU=1 starts with GPU stats on (the dashboard can toggle them).

Docker containers are reported too when this account can read the Docker
socket (i.e. is in the docker group); set SERVERSTATS_DOCKER=0 to turn that off.
"""

import argparse
import collections
import hashlib
import heapq
import http.client
import json
import os
import platform
import re
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

IS_WINDOWS = sys.platform == "win32"
if not IS_WINDOWS:
    import pwd

VERSION = "1.10.0"

if IS_WINDOWS:
    CLK_TCK = 10000000  # Windows process times are 100 ns FILETIME ticks
    PAGE_SIZE = 4096
else:
    CLK_TCK = os.sysconf("SC_CLK_TCK")
    PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")

# Filesystems worth reporting. Network filesystems are deliberately left out:
# statvfs() on a dead NFS/CIFS mount can hang the collector.
REAL_FS = {
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "exfat",
    "ntfs", "ntfs3", "jfs", "reiserfs", "bcachefs",
}


# -- Windows ---------------------------------------------------------------------
#
# Windows hosts use the same agent, with the same standard library only: the
# numbers come straight from Win32 APIs through ctypes instead of /proc.
# Agent (push) mode only: there is no SSH pull mode for Windows, no Docker
# section, and no remote updates (rerun install.ps1 to update).

_EPOCH_DIFF = 116444736000000000  # 100 ns ticks between 1601-01-01 and 1970-01-01


def _filetime_to_unix(ticks):
    """A Windows FILETIME (100 ns ticks since 1601) as Unix seconds."""
    return int((ticks - _EPOCH_DIFF) / 10000000) if ticks else 0


def _win_os_name(product, build, display=""):
    """'Windows 11 Pro 24H2' from the registry values.

    ProductName still says "Windows 10" on Windows 11 (Microsoft never
    changed it); builds from 22000 on are Windows 11.
    """
    name = product or "Windows"
    try:
        if int(build) >= 22000:
            name = name.replace("Windows 10", "Windows 11")
    except (TypeError, ValueError):
        pass
    return ("%s %s" % (name, display)).strip() if display else name


def _win_parse_pagefiles(raw, page_size):
    """(total, used) bytes from NtQuerySystemInformation(SystemPageFileInformation).

    The buffer is a chain of entries, each starting NextEntryOffset,
    TotalSize, TotalInUse (all 32-bit, sizes in pages).
    """
    total = used = offset = 0
    while offset + 12 <= len(raw):
        nxt, size, inuse = struct.unpack_from("<III", raw, offset)
        total += size
        used += inuse
        if not nxt:
            break
        offset += nxt
    return total * page_size, used * page_size


def _win_parse_processes(raw, base, ptr=8):
    """pid -> counters, from a SystemProcessInformation buffer (NtQuerySystemInformation
    class 5, the same call Task Manager uses).

    It carries every process's CPU time, working set, thread count, start time,
    parent and name without opening any of them, so a standard user gets the
    same numbers as an administrator. `base` is the address the buffer was
    read into (name pointers point inside it); `ptr` is the pointer size of
    the reading process.
    """
    if ptr == 8:
        o_name, o_pid, o_ppid, o_ws, fmt = 64, 80, 88, 144, "<Q"
    else:
        o_name, o_pid, o_ppid, o_ws, fmt = 60, 68, 72, 104, "<I"
    procs = {}
    offset = 0
    while offset + o_ws + ptr <= len(raw):
        nxt, threads = struct.unpack_from("<II", raw, offset)
        create, user, kern = struct.unpack_from("<qqq", raw, offset + 32)  # CreateTime, UserTime, KernelTime
        nlen = struct.unpack_from("<H", raw, offset + 56)[0]
        nbuf = struct.unpack_from(fmt, raw, offset + o_name)[0]
        pid = struct.unpack_from(fmt, raw, offset + o_pid)[0]
        ppid = struct.unpack_from(fmt, raw, offset + o_ppid)[0]
        ws = struct.unpack_from(fmt, raw, offset + o_ws)[0]
        name = ""
        start = nbuf - base
        if nlen and start >= 0 and start + nlen <= len(raw):
            name = raw[start:start + nlen].decode("utf-16-le", "replace")
        if pid:  # 0 is the System Idle Process: its "CPU" is the idle time
            procs[pid] = {"name": name, "state": "S", "ppid": ppid, "ticks": user + kern, "threads": threads,
                          "starttime": create, "started": _filetime_to_unix(create), "rss": ws,
                          "uid": "", "cmd": ""}
        if not nxt:
            break
        offset += nxt
    return procs


# GPU counters name each instance after the adapter's LUID. Per-process engine
# instances look like pid_123_luid_0x00000000_0x0000F3A5_phys_0_eng_0_engtype_3D,
# adapter memory ones like luid_0x00000000_0x0000F3A5_phys_0.
_GPU_ENGINE = re.compile(r"luid_(0x[0-9a-f]+_0x[0-9a-f]+)_phys_(\d+)_eng_(\d+)_engtype_(.+)$", re.I)
_GPU_MEM = re.compile(r"luid_(0x[0-9a-f]+_0x[0-9a-f]+)_phys_(\d+)$", re.I)


def _gpu_aggregate(engines, dedicated, shared, adapters):
    """One entry per GPU from the raw counter instances.

    engines / dedicated / shared are lists of (instance name, value);
    adapters are {"luid", "name", "mem_total"} from DXGI (empty if that
    failed: the GPUs are then named from the counters).

    Busy is what Task Manager shows: the processes using one engine are added
    up, and the GPU is as busy as its busiest engine (3D, Compute, VideoEncode...).
    """
    busy, ded, shr = {}, {}, {}
    for name, v in engines:
        m = _GPU_ENGINE.search(name)
        if m:
            engines_of = busy.setdefault(m.group(1).lower(), {})
            key = (m.group(2), m.group(3), re.sub(r"#\d+$", "", m.group(4)))
            engines_of[key] = engines_of.get(key, 0.0) + max(v, 0.0)
    for items, into in ((dedicated, ded), (shared, shr)):
        for name, v in items:
            m = _GPU_MEM.search(name)
            if m:
                into[m.group(1).lower()] = into.get(m.group(1).lower(), 0.0) + max(v, 0.0)
    known = [dict(a) for a in adapters]
    if not known:
        known = [{"luid": luid, "name": "GPU %d" % i, "mem_total": 0}
                 for i, luid in enumerate(sorted(set(busy) | set(ded) | set(shr)))]
    out = []
    for a in known:
        luid = a["luid"].lower()
        top = max(busy.get(luid, {}).items(), key=lambda kv: kv[1], default=None)
        util = min(top[1], 100.0) if top else 0.0
        out.append({
            "name": a["name"],
            "util": round(util, 1),
            "engine": top[0][2] if top and util >= 1 else "",  # what is keeping it busy
            "mem_used": ded.get(luid, 0.0),
            "mem_total": a.get("mem_total") or None,
            "shared_used": shr.get(luid),
        })
    return out


# -- Android / Termux ----------------------------------------------------------
#
# A phone reports like any other host, minus what Android won't let an
# unprivileged app read, plus what only a phone has: where it is, how full its
# battery is, how warm it is and how good its signal is.
#
# Android 8 (API 27) blocks parts of /proc that the Linux collector relies on:
# /proc/stat (so there is no real overall CPU %), /proc/loadavg, /proc/uptime
# and /proc/diskstats. What is readable differs by Android version, vendor and
# SELinux policy, so nothing here is assumed: every source is probed once at
# startup and only what actually read is reported. A reading we can't take is
# left out, never sent as a zero - a zero is a measurement, and a wrong one is
# worse than a gap.
#
# The phone-only readings come from Termux:API, which talks to the Termux:API
# app over a socket. Any of its commands can hang or answer
# {"API_ERROR": ...}, so each one runs with a timeout and its failure is "no
# reading" rather than a crash. Android also allows only one location request
# at a time, so GPS runs on a thread of its own (see _LocationLoop) and the
# other readings on a second one, which keeps a slow or wedged Termux:API call
# from holding up reporting.

TERMUX_TIMEOUT = 10.0            # seconds for a Termux:API call
TERMUX_LOCATION_TIMEOUT = 40.0   # a cold GPS fix legitimately takes tens of seconds
GPS_INTERVAL = 5.0               # seconds between fix attempts (a warm fix takes 3-9 s)
GPS_QUEUE = 4000                 # fixes held while waiting for the next report
# Android 8 throttles a background app's location to one fix every 10 minutes
# unless com.termux.api is in location_background_throttle_package_whitelist
# (see install-termux.sh). Fixes this far apart mean the throttle is on.
GPS_THROTTLE_GAP = 540.0
# Termux:API commands, by what they are for.
TERMUX_LOCATION = ("termux-location", "-p", "gps", "-r", "once")
TERMUX_BATTERY = ("termux-battery-status",)
TERMUX_CELLINFO = ("termux-telephony-cellinfo",)
TERMUX_DEVICEINFO = ("termux-telephony-deviceinfo",)
TERMUX_WIFI = ("termux-wifi-connectioninfo",)
# Only one Termux:API location request may be in flight at a time.
_LOCATION_CALL = threading.Lock()


def _detect_android():
    """True on Android (in Termux). SERVERSTATS_ANDROID=0/1 overrides, for tests."""
    forced = os.environ.get("SERVERSTATS_ANDROID")
    if forced in ("0", "1"):
        return forced == "1"
    if IS_WINDOWS or not sys.platform.startswith("linux"):
        return False
    # Set for every process on Android, Termux's included.
    return bool(os.environ.get("ANDROID_ROOT") and os.environ.get("ANDROID_DATA"))


def _readable(path):
    """Whether this process can actually read `path` (Android denies plenty of /proc)."""
    try:
        with open(path, "rb") as f:
            f.read(1)
    except OSError:
        return False
    return True


def _rid():
    """A record's own ID. The server stores each reading once, keyed by this, so
    a report sent twice - a reply lost on the way, a resend from the backlog -
    never puts the same GPS fix on the map twice."""
    return os.urandom(8).hex()


def _termux(args, timeout=TERMUX_TIMEOUT):
    """Run a Termux:API command; returns (parsed JSON, error text).

    One of the two is always None. Nothing raises: a Termux:API call that
    hangs, is denied, or answers {"API_ERROR": ...} is a missing reading.
    The command gets its own process group so a timeout kills the helper
    processes it started as well, not just the wrapper script.
    """
    try:
        proc = subprocess.Popen(list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                stdin=subprocess.DEVNULL, start_new_session=True)
    except OSError as e:
        return None, "%s: %s" % (args[0], e)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.communicate(timeout=5)
        except Exception:
            pass
        return None, "%s timed out after %gs" % (args[0], timeout)
    except Exception as e:
        return None, "%s failed: %s" % (args[0], e)
    text = (out or b"").decode("utf-8", "replace").strip()
    if proc.returncode != 0 and not text:
        why = (err or b"").decode("utf-8", "replace").strip().splitlines()
        return None, "%s exited %s%s" % (args[0], proc.returncode, (": " + why[0][:120]) if why else "")
    if not text:
        return None, "%s returned nothing" % args[0]
    try:
        data = json.loads(text)
    except ValueError:
        return None, "%s returned something that isn't JSON" % args[0]
    if isinstance(data, dict) and "API_ERROR" in data:
        return None, "%s: %s" % (args[0], str(data["API_ERROR"])[:120])
    return data, None


def _have(cmd):
    """Whether a Termux:API command is installed (the `termux-api` package)."""
    for d in (os.environ.get("PATH") or "").split(os.pathsep):
        if d and os.access(os.path.join(d, cmd), os.X_OK):
            return True
    return False


def _opt_num(v, lo=None, hi=None):
    """A finite number from Termux:API output, or None. Values outside [lo, hi]
    are None too: several of these fields are "unknown" sentinels on old
    radios (speed 0 with no fix, dBm as 2147483647, temperature as -1)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        if v != v or v in (float("inf"), float("-inf")):
            return None
    except (TypeError, ValueError):
        return None
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        return None
    return float(v)


# -- what Android lets us read -------------------------------------------------

def _cpu_online():
    """(cores online, their ids) from /sys/devices/system/cpu/online, e.g. "0-3"."""
    ids = []
    try:
        spec = _read("/sys/devices/system/cpu/online").strip()
    except OSError:
        return None, []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                lo, hi = (int(x) for x in part.split("-", 1))
                ids += list(range(lo, hi + 1))
            else:
                ids.append(int(part))
        except ValueError:
            return None, []
    return len(ids), ids


# Thermal zones on a phone are a mixed bag: whole degrees, thousandths of a
# degree, and things that aren't temperatures at all. The J3 (Android 8.1)
# has 19 of them: tsens_tz_sensor0..9 (the SoC, whole degrees), case_therm,
# xo_therm and pa_therm0 (whole degrees), battery=22700 and pm8937_tz=31614
# (thousandths), ac=0 (a charger flag) and mpp2_div1=18092 (a raw ADC
# reading on no documented scale). So each zone is classified by name, and
# the ones that aren't temperatures are left out rather than guessed at.
_ZONE_KINDS = (
    ("cpu", (r"tsens", r"cpu", r"apc", r"cluster", r"krait", r"a\d+[_-]?cpu")),
    ("gpu", (r"gpu", r"kgsl")),
    ("battery", (r"batt",)),
    ("board", (r"case[_-]?therm", r"xo[_-]?therm", r"pa[_-]?therm", r"quiet[_-]?therm", r"skin",
               r"ambient", r"pm\d+", r"pmi\d+", r"msm[_-]?therm", r"emmc[_-]?therm", r"board")),
    ("other", (r"modem", r"mdm", r"wlan", r"rfboard", r"camera", r"flash", r"lcd", r"backlight")),
)
# Zones that are not temperatures, whatever they read: charger and supply
# flags, and raw ADC channels whose scale isn't documented anywhere.
_ZONE_SKIP = (r"^ac$", r"^usb$", r"^dc$", r"^dcin$", r"^wireless$", r"^charger", r"[_-]?charger$",
              r"^mpp", r"div\d", r"^adc", r"^vbat", r"^current", r"^voltage", r"^.*_uv$")


def _zone_kind(name):
    """What a thermal zone measures, or None when it isn't a temperature."""
    n = name.strip().lower()
    if not n or any(re.search(p, n) for p in _ZONE_SKIP):
        return None
    for kind, patterns in _ZONE_KINDS:
        if any(re.search(p, n) for p in patterns):
            return kind
    return None  # an unknown zone could be measuring anything; don't guess


def _zone_temp(raw):
    """A thermal zone's value as degrees C, or None if it isn't a believable one.

    Units are per zone and undocumented: on the J3 the SoC sensors report whole
    degrees (34) while the battery and PMIC report thousandths (22700). Over
    1000 means thousandths; a phone sensor never really reads 1000 C.
    """
    try:
        value = float(int(raw))
    except (TypeError, ValueError):
        return None
    if abs(value) > 1000:
        value = value / 1000.0
    if value == 0:
        return None  # how a zone with nothing attached reads, as in hwmon
    return round(value, 1) if -30.0 < value < 150.0 else None


def _android_thermal_temps(root="/sys/class/thermal"):
    """Readable thermal zones, named by their own `type` file, units converted.

    Zones whose name says they aren't temperatures, and zones whose value isn't
    a believable one, are left out: a charger flag of 0 charted as 0 C, or a raw
    ADC count as 18 C, is worse than no reading.
    """
    sensors = []
    try:
        dirs = sorted(os.listdir(root), key=lambda d: (len(d), d))
    except OSError:
        return sensors
    for d in dirs:
        if not d.startswith("thermal_zone"):
            continue
        try:
            raw = _read(os.path.join(root, d, "temp")).strip()
        except OSError:
            continue
        try:
            name = _read(os.path.join(root, d, "type")).strip()
        except OSError:
            name = d
        kind = _zone_kind(name)
        temp = _zone_temp(raw)
        if kind is None or temp is None:
            continue
        sensors.append({"name": name, "chip": "thermal", "kind": kind, "temp": temp,
                        "high": None, "crit": None})
    return sensors


def _android_disks():
    """Space on the filesystems a Termux process can measure: its own home and,
    where it's readable, shared storage. Mounts that turn out to be the same
    filesystem are reported once."""
    prefix = os.environ.get("PREFIX") or "/data/data/com.termux/files/usr"
    home = os.environ.get("HOME") or os.path.join(os.path.dirname(prefix), "home")
    candidates = [(home, "Termux home"), ("/sdcard", "Shared storage"),
                  ("/storage/emulated/0", "Shared storage"), ("/data", "Data")]
    disks, seen = [], set()
    for mount, label in candidates:
        try:
            dev = os.stat(mount).st_dev
            st = os.statvfs(mount)
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize
        if not total or dev in seen:
            continue
        seen.add(dev)
        free = st.f_bavail * st.f_frsize
        used = total - st.f_bfree * st.f_frsize
        disks.append({"mount": mount, "device": label, "fs": "",
                      "total": total, "used": used, "free": free,
                      "percent": round(100.0 * used / (used + free), 1) if used + free else 0.0})
    return disks


# -- the phone's own readings --------------------------------------------------

def _battery_reading():
    """Battery percentage, charge state, health, temperature and current."""
    data, err = _termux(TERMUX_BATTERY)
    if not isinstance(data, dict):
        return None, err or "termux-battery-status gave no battery status"
    pct = _opt_num(data.get("percentage"), 0, 100)
    if pct is None:
        return None, "termux-battery-status reported no percentage"
    status = str(data.get("status") or "")[:32]
    return {
        "id": _rid(),
        "t": time.time(),
        "percent": pct,
        "status": status,
        "plugged": str(data.get("plugged") or "")[:32],
        "health": str(data.get("health") or "")[:32],
        # Celsius already; -1 and the like are how some devices say "no sensor".
        "temp": _opt_num(data.get("temperature"), -30, 150),
        # Microamps, negative while discharging. Some devices report nonsense here.
        "current": _opt_num(data.get("current"), -1e7, 1e7),
    }, None


# How the serving cell's signal is reported differs by radio generation: LTE
# gives RSRP/RSRQ and a signal-to-noise ratio, older ones only a dBm and a
# 0-4 level. Whatever is there is sent; what isn't is left out.
_CELL_SIGNAL = (("dbm", ("dbm",), -200.0, 50.0), ("level", ("level",), 0.0, 4.0),
                ("rsrp", ("rsrp",), -200.0, 0.0), ("rsrq", ("rsrq",), -50.0, 10.0))


def _cell_signal(cell):
    """The signal numbers a cell record actually carries."""
    out = {}
    for key, names, lo, hi in _CELL_SIGNAL:
        for name in names:
            v = _opt_num(cell.get(name), lo, hi)
            if v is not None:
                out[key] = v
                break
    for name in ("rssnr", "sinr", "ss_sinr"):
        v = _opt_num(cell.get(name), -400.0, 600.0)
        if v is None:
            continue
        # Some radios report the signal-to-noise ratio in tenths of a dB.
        if abs(v) > 60:
            v = round(v / 10.0, 1)
        if -40.0 <= v <= 60.0:
            out["sinr"] = v
            break
    return out


def _cellular_reading():
    """The serving cell and its signal, plus what the device calls the network."""
    cells, cell_err = _termux(TERMUX_CELLINFO)
    info, info_err = _termux(TERMUX_DEVICEINFO)
    if not isinstance(cells, list):
        cells = []
    if not isinstance(info, dict):
        info = {}
    serving = next((c for c in cells if isinstance(c, dict) and c.get("registered") is True),
                   next((c for c in cells if isinstance(c, dict)), None))
    out = {
        "id": _rid(),
        "t": time.time(),
        "type": str((serving or {}).get("type") or "")[:24],
        "operator": str(info.get("network_operator_name") or "")[:64],
        "network": str(info.get("network_type") or "")[:32],
        "roaming": info.get("network_roaming") is True,
        "cells": [{"type": str(c.get("type") or "")[:16], "dbm": _opt_num(c.get("dbm"), -200, 50),
                   "level": _opt_num(c.get("level"), 0, 4), "registered": c.get("registered") is True}
                  for c in cells[:16] if isinstance(c, dict)],
    }
    out.update(_cell_signal(serving or {}))
    if not out["type"] and not out["operator"] and "dbm" not in out and "rsrp" not in out:
        return None, cell_err or info_err or "no cellular information"
    return out, None


def _wifi_reading():
    """Wi-Fi connection info, when the phone is on Wi-Fi (cheap, so always asked)."""
    data, err = _termux(TERMUX_WIFI)
    if not isinstance(data, dict):
        return None, err
    ssid = str(data.get("ssid") or "").strip('"')
    if not ssid or ssid == "<unknown ssid>":
        return None, None  # not connected: not an error
    return {
        "ssid": ssid[:64],
        "bssid": str(data.get("bssid") or "")[:32],
        "rssi": _opt_num(data.get("rssi"), -200, 50),
        "frequency": _opt_num(data.get("frequency"), 0, 1e5),
        "link_speed": _opt_num(data.get("link_speed_mbps"), 0, 1e6),
        "ip": str(data.get("ip") or "")[:64],
    }, None


def _parse_fix(data, taken_at):
    """One GPS fix from termux-location's JSON.

    The fix's own time comes from `elapsedMs`, how long ago the receiver got
    it; a fix can be seconds older than the call that returned it.
    """
    if not isinstance(data, dict):
        return None
    lat = _opt_num(data.get("latitude"), -90, 90)
    lon = _opt_num(data.get("longitude"), -180, 180)
    if lat is None or lon is None:
        return None
    age = _opt_num(data.get("elapsedMs"), 0, 7 * 86400 * 1000)
    return {
        "id": _rid(),
        "t": taken_at,
        "fix_time": round(taken_at - (age or 0.0) / 1000.0, 3),
        "lat": lat,
        "lon": lon,
        "alt": _opt_num(data.get("altitude"), -1000, 30000),
        "accuracy": _opt_num(data.get("accuracy"), 0, 1e6),
        "vacc": _opt_num(data.get("vertical_accuracy"), 0, 1e6),
        "bearing": _opt_num(data.get("bearing"), 0, 360),
        "speed": _opt_num(data.get("speed"), 0, 10000),
        "provider": str(data.get("provider") or "gps")[:32],
    }


def _one_fix():
    """Take a single GPS fix, with a timeout. Returns (fix, error)."""
    with _LOCATION_CALL:  # Android allows one location request at a time
        data, err = _termux(TERMUX_LOCATION, TERMUX_LOCATION_TIMEOUT)
    if err:
        return None, err
    fix = _parse_fix(data, time.time())
    return (fix, None) if fix else (None, "termux-location returned no position")


class _LocationLoop(object):
    """GPS on a thread of its own, asking for one fix at a time.

    `termux-location -p gps -r updates` is not used on purpose: on Android 8
    it writes a JSON array that never closes and yields about one fix per
    30-second session, and it has no interval option. A loop of `-r once`
    calls gives a fix every 3-9 s once the receiver is warm.

    Fixes queue up until the reporting loop collects them, so the track keeps
    its own 5-second cadence whatever the reporting interval is, and an outage
    doesn't stop it: the fixes ride out in the buffered reports.
    """

    def __init__(self, interval=GPS_INTERVAL, queue=GPS_QUEUE):
        self.interval = max(float(interval), 1.0)
        self.fixes = collections.deque(maxlen=max(int(queue), 10))
        self.lock = threading.Lock()
        self.dropped = 0          # fixes lost because nothing collected them
        self.error = None         # why the last attempt found nothing
        self.throttled = False    # fixes arriving ~10 minutes apart (see GPS_THROTTLE_GAP)
        self.taken = 0
        self.failed = 0
        self._last_fix_at = None
        self._slow_gaps = 0
        self._said_throttled = False
        self._said_failing = False
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="serverstats-gps")
            self._thread.daemon = True
            self._thread.start()

    def stop(self):
        self._stop.set()

    def _run(self):
        while not self._stop.is_set():
            started = time.monotonic()
            fix, err = _one_fix()
            with self.lock:
                if fix is not None:
                    if len(self.fixes) == self.fixes.maxlen:
                        self.dropped += 1
                    self.fixes.append(fix)
                    self.taken += 1
                    self.error = None
                    self._note_gap(fix["fix_time"])
                else:
                    self.failed += 1
                    self.error = err
            if fix is None:
                self._maybe_warn_failing(err)
            elif self._said_failing:
                self._said_failing = False
                print("GPS fixes are coming through again", flush=True)
            self._stop.wait(max(self.interval - (time.monotonic() - started), 0.2))

    def _note_gap(self, at):
        """Spot Android's background location throttle: one fix every 10 minutes."""
        gap = None if self._last_fix_at is None else at - self._last_fix_at
        self._last_fix_at = at
        if gap is None:
            return
        if gap >= GPS_THROTTLE_GAP:
            self._slow_gaps += 1
        else:
            self._slow_gaps = 0
            self.throttled = False
            self._said_throttled = False
        if self._slow_gaps >= 2:
            self.throttled = True
            if not self._said_throttled:
                self._said_throttled = True
                print("GPS fixes are %d minutes apart: Android is throttling background location. "
                      "Put com.termux.api in location_background_throttle_package_whitelist "
                      "(see install-termux.sh) and restart the agent." % round(gap / 60.0),
                      file=sys.stderr, flush=True)

    def _maybe_warn_failing(self, err):
        """Say once that GPS stopped working, not once per attempt."""
        if self._said_failing or self.failed < 5:
            return
        self._said_failing = True
        print("no GPS fix in the last %d attempts: %s" % (self.failed, err or "no position"),
              file=sys.stderr, flush=True)

    def collect(self):
        """Take the fixes gathered since the last report (and empty the queue)."""
        with self.lock:
            fixes = list(self.fixes)
            self.fixes.clear()
            out = {"fixes": fixes, "error": self.error, "throttled": self.throttled,
                   "dropped": self.dropped}
            self.dropped = 0
        return out


class _Android(object):
    """What this phone can report, probed once, plus the two sampling threads.

    `missing` is what Android wouldn't let us read, and goes to the server so
    the dashboard can say "this host has no overall CPU %" instead of drawing a
    zero.
    """

    def __init__(self):
        self.ok = {}
        self.missing = []
        self.notes = []
        self.api = None
        self.device = ""
        self.cores = []        # (id, current-frequency path, maximum frequency)
        self.first_freq = {}   # the first frequency seen per core, to tell whether the clock moves
        self.moving = False
        self.boot_wall = None  # when the phone booted, on the wall clock
        self.location = None
        self._info = {"battery": None, "cellular": None, "wifi": None, "error": None}
        self._info_lock = threading.Lock()
        self._info_thread = None
        self._info_stop = threading.Event()
        self._info_every = 15.0
        self._probed = False

    # -- probing ---------------------------------------------------------------

    def probe(self):
        """Find out what's readable. Safe to call again; only the first does work."""
        if self._probed:
            return self
        self._probed = True
        self.ok["cpu_stat"] = self._probe_cpu_stat()
        self.ok["loadavg"] = self._probe_loadavg()
        self.ok["meminfo"] = _readable("/proc/meminfo")
        self.ok["netdev"] = _readable("/proc/net/dev")
        self.ok["diskstats"] = _readable("/proc/diskstats")
        self.ok["uptime"] = self._probe_uptime()
        self.cores = self._probe_cpufreq()
        self.ok["cpu_clock"] = bool(self.cores)
        self.ok["thermal"] = bool(_android_thermal_temps())
        self.ok["termux_api"] = _have("termux-battery-status")
        # SERVERSTATS_GPS=0 (the installer's --no-gps) means don't ask for a
        # position at all, however capable the phone is.
        self.ok["location"] = (_have("termux-location") and self.ok["termux_api"]
                               and os.environ.get("SERVERSTATS_GPS") != "0")
        self.api, self.device = self._probe_device()
        for key, what in (("cpu_stat", "cpu"), ("loadavg", "load"), ("uptime", "uptime"),
                          ("diskstats", "disk_io"), ("meminfo", "memory"), ("netdev", "net"),
                          ("cpu_clock", "cpu_clock"), ("thermal", "thermal"),
                          ("termux_api", "termux_api"), ("location", "location")):
            if not self.ok.get(key):
                self.missing.append(what)
        if not self.ok["cpu_stat"]:
            self.notes.append("Android blocks /proc/stat here, so there is no overall CPU %; "
                              "the per-core clock and the visible processes' CPU are what's left.")
        if not self.ok["termux_api"]:
            self.notes.append("Termux:API isn't installed, so there is no GPS, battery or signal. "
                              "Install the Termux:API app and the termux-api package.")
        return self

    def _probe_cpu_stat(self):
        try:
            text = _read("/proc/stat")
        except OSError:
            return False
        return any(line.startswith("cpu") and line[3:4].isdigit() for line in text.splitlines())

    def _probe_loadavg(self):
        try:
            os.getloadavg()
        except (OSError, AttributeError):
            return False
        return True

    def _probe_uptime(self):
        """Uptime without /proc/uptime: CLOCK_BOOTTIME, else our own start time.

        /proc/self/stat is always readable (it's us), and field 22 is when this
        process started, in ticks since boot. Read at startup that gives the
        moment the phone booted, which is all uptime needs afterwards.
        """
        if hasattr(time, "CLOCK_BOOTTIME"):
            try:
                time.clock_gettime(time.CLOCK_BOOTTIME)
                return True
            except (OSError, AttributeError):
                pass
        try:
            fields = _read("/proc/self/stat").rpartition(")")[2].split()
            since_boot = int(fields[19]) / float(CLK_TCK)
        except (OSError, ValueError, IndexError, ZeroDivisionError):
            return False
        if not 0 <= since_boot < 50 * 365 * 86400:
            return False
        self.boot_wall = time.time() - since_boot
        return True

    def _probe_cpufreq(self):
        """Per-core (id, current-frequency file, maximum frequency), for the clock proxy."""
        cores = []
        base = "/sys/devices/system/cpu"
        try:
            names = sorted(d for d in os.listdir(base) if re.match(r"^cpu\d+$", d))
        except OSError:
            return cores
        for name in names:
            cur = os.path.join(base, name, "cpufreq", "scaling_cur_freq")
            if not _readable(cur):
                continue
            top = None
            for f in ("cpuinfo_max_freq", "scaling_max_freq"):
                try:
                    top = int(_read(os.path.join(base, name, "cpufreq", f)).strip())
                    break
                except (OSError, ValueError):
                    continue
            if not top or top <= 0:
                continue
            cores.append((int(name[3:]), cur, top))
        return cores

    def _probe_device(self):
        """Android version and model, from getprop when it's there."""
        api, model = None, ""
        try:
            out = subprocess.run(["getprop"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 timeout=10).stdout.decode("utf-8", "replace")
        except Exception:
            return api, model
        for key, value in re.findall(r"^\[([^\]]+)\]: \[([^\]]*)\]$", out, re.M):
            if key == "ro.build.version.sdk":
                try:
                    api = int(value)
                except ValueError:
                    pass
            elif key == "ro.product.model" and not model:
                model = value[:64]
        return api, model

    # -- what to report --------------------------------------------------------

    def uptime(self):
        if hasattr(time, "CLOCK_BOOTTIME"):
            try:
                return time.clock_gettime(time.CLOCK_BOOTTIME)
            except (OSError, AttributeError):
                pass
        if self.boot_wall is not None:
            return max(time.time() - self.boot_wall, 0.0)
        return None

    def boot_time(self):
        """When the phone booted, for working out when a process started."""
        if self.boot_wall is not None:
            return self.boot_wall
        up = self.uptime()
        return time.time() - up if up is not None else 0.0

    def cpu_clock(self):
        """Each core's current frequency as a share of its maximum.

        This is a load proxy, not utilisation: the governor decides it, and on
        some phones it sits at the maximum whatever the phone is doing. So the
        reading carries `moving`, which only turns true once a core's clock has
        actually changed since the agent started - the dashboard hides a clock
        that never moves rather than show a meaningless constant 100%.
        """
        out = []
        for cid, path, top in self.cores:
            try:
                cur = int(_read(path).strip())
            except (OSError, ValueError):
                continue
            if cur <= 0:
                continue  # an offline core reports 0 on some phones
            if self.first_freq.setdefault(cid, cur) != cur:
                self.moving = True
            out.append({"id": cid, "cur": cur, "max": top})
        if not out:
            return None
        return {"cores": out, "moving": self.moving}

    def temps(self):
        """Battery temperature from Termux:API, plus the readable thermal zones."""
        sensors = _android_thermal_temps()
        battery = self.battery()
        if battery and battery.get("temp") is not None:
            # Preferred over the battery thermal zone, which is the same sensor
            # read through a less reliable path.
            sensors = [s for s in sensors if s["kind"] != "battery"]
            sensors.insert(0, {"name": "Battery", "chip": "battery", "kind": "battery",
                               "temp": battery["temp"], "high": None, "crit": None})
        return sensors[:64]

    # -- the slow readings, on their own thread --------------------------------

    def start(self, interval, gps_interval=GPS_INTERVAL):
        """Start the GPS and phone-info threads (agent mode)."""
        self.probe()
        self._info_every = max(float(interval), 5.0)
        if not self.ok.get("termux_api"):
            return
        if self.ok.get("location") and self.location is None:
            self.location = _LocationLoop(gps_interval)
            self.location.start()
        if self._info_thread is None:
            self._info_thread = threading.Thread(target=self._info_run, name="serverstats-phone")
            self._info_thread.daemon = True
            self._info_thread.start()

    def stop(self):
        self._info_stop.set()
        if self.location is not None:
            self.location.stop()

    def _info_run(self):
        """Battery, cellular and Wi-Fi, sampled off the reporting loop.

        Each call can take seconds, and three of them in a row could outlast a
        15-second reporting interval, so they happen here and the reporting
        loop reads whatever the latest values are.
        """
        while not self._info_stop.is_set():
            started = time.monotonic()
            self.sample_info()
            self._info_stop.wait(max(self._info_every - (time.monotonic() - started), 1.0))

    def sample_info(self):
        """Take one round of battery, cellular and Wi-Fi readings."""
        battery, berr = _battery_reading()
        cellular, cerr = _cellular_reading()
        wifi, _ = _wifi_reading()
        with self._info_lock:
            if battery is not None:
                self._info["battery"] = battery
            if cellular is not None:
                self._info["cellular"] = cellular
            self._info["wifi"] = wifi
            self._info["error"] = berr or cerr

    def info_running(self):
        """Whether the sampling thread is running (agent mode), rather than --once."""
        return self._info_thread is not None

    def latest(self, key):
        """The most recent reading of `key`, or None.

        Readings are not consumed: if the sampling thread is slower than the
        reporting loop the same record goes out twice, and the server, which
        keys them by their record ID, stores it once.
        """
        with self._info_lock:
            return self._info.get(key)

    def battery(self):
        return self.latest("battery")

    def report(self):
        """The phone-only sections of one report."""
        out = {}
        for key in ("battery", "cellular", "wifi"):
            value = self.latest(key)
            if value:
                out[key] = value
        if self.location is not None:
            out["location"] = self.location.collect()
        clock = self.cpu_clock()
        if clock is not None:
            out["cpu_clock"] = clock
        out["android"] = {"api": self.api, "device": self.device,
                          "missing": list(self.missing), "notes": list(self.notes)}
        return out

    def startup_line(self):
        """One line saying what this phone will and won't report."""
        have = [k for k in ("location", "termux_api", "cpu_clock", "thermal") if self.ok.get(k)]
        return "Android %s%s: reporting %s; not available: %s" % (
            self.api or "?", " (%s)" % self.device if self.device else "",
            ", ".join(have) or "host stats only", ", ".join(self.missing) or "nothing")


_ANDROID = _Android()
IS_ANDROID = _detect_android()


# -- Temperatures ---------------------------------------------------------------------
#
# Every sensor is {"name", "chip", "kind", "temp", "high", "crit"} in degrees C, with
# kind one of cpu / gpu / disk / board / other. Linux reads sysfs (hwmon, the files
# lm-sensors reads too), which anyone can read. Windows has no sensor access for a
# standard user beyond the ACPI thermal zones and, for NVIDIA GPUs, NVML (see _win_temps).

_TEMP_KINDS = (
    ("cpu", {"coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "x86_pkg_temp", "bcm2835_thermal",
             "soc_thermal", "cputemp", "scpi_sensors", "armada_thermal", "sun8i_thermal", "rockchip_thermal"}, ()),
    ("gpu", {"amdgpu", "radeon", "nouveau", "nvidia", "i915", "xe"}, ()),
    ("disk", {"nvme", "drivetemp"}, ()),
    ("board", {"acpitz", "thinkpad", "dell_smm", "applesmc", "cros_ec"},
     ("pch_", "nct", "it87", "w83", "asus", "lm7", "f71", "sch5", "ite_")),
)


def _temp_kind(chip, label=""):
    c = chip.lower()
    base = re.sub(r"(_\d+)+$", "", c)  # hwmon numbers duplicate chips: acpitz_0, iwlwifi_1_3
    for kind, names, prefixes in _TEMP_KINDS:
        if c in names or base in names or (prefixes and c.startswith(prefixes)):
            return kind
    if label.lower().startswith(("core ", "package", "tctl", "tdie", "tccd", "cpu")):
        return "cpu"
    return "other"


def _millideg(path):
    """A sysfs temperature file (thousandths of a degree) as degrees C; None if unreadable or absurd."""
    try:
        t = int(_read(path).strip()) / 1000.0
    except (OSError, ValueError):
        return None
    return round(t, 1) if -40 < t < 150 else None


def _threshold(path):
    t = _millideg(path)
    return t if t and t > 0 else None


def _hwmon_temps(root="/sys/class/hwmon"):
    """Sensors from /sys/class/hwmon: CPUs, NVMe and SATA drives, GPUs, boards, Wi-Fi...

    A CPU's individual cores are folded into one "hottest core" entry so a
    64-core machine doesn't list 64 rows.
    """
    sensors = []
    try:
        dirs = sorted(os.listdir(root), key=lambda d: (len(d), d))
    except OSError:
        return sensors
    for d in dirs:
        base = os.path.join(root, d)
        try:
            chip = _read(os.path.join(base, "name")).strip() or d
            files = os.listdir(base)
        except OSError:
            continue
        nums = sorted(int(m.group(1)) for m in (re.match(r"temp(\d+)_input$", f) for f in files) if m)
        if not nums:
            continue
        model = ""
        if _temp_kind(chip) == "disk":  # which drive: NVMe and SATA expose their model next to the sensor
            try:
                model = " ".join(_read(os.path.join(base, "device", "model")).split())
            except OSError:
                pass
        cores = []
        for n in nums:
            t = _millideg(os.path.join(base, "temp%d_input" % n))
            if not t:  # unreadable, or 0: how boards (ThinkPads, say) report a sensor with nothing attached
                continue
            try:
                label = _read(os.path.join(base, "temp%d_label" % n)).strip()
            except OSError:
                label = ""
            sensor = {"chip": chip, "kind": _temp_kind(chip, label), "temp": t,
                      "high": _threshold(os.path.join(base, "temp%d_max" % n)),
                      "crit": _threshold(os.path.join(base, "temp%d_crit" % n))}
            if model:
                sensor["name"] = model if label in ("", "Composite") else "%s \u00b7 %s" % (model, label)
            else:
                sensor["name"] = label or (chip if len(nums) == 1 else "%s temp%d" % (chip, n))
            if sensor["kind"] == "cpu" and re.match(r"core \d+$", label.lower()):
                cores.append(sensor)
            else:
                sensors.append(sensor)
        if cores:
            hottest = max(cores, key=lambda c: c["temp"])
            hottest["name"] = "Cores (hottest of %d)" % len(cores) if len(cores) > 1 else hottest["name"]
            sensors.append(hottest)
    return sensors


def _thermal_zone_temps(root="/sys/class/thermal"):
    """Fallback for boards without hwmon sensors (most single-board computers have a CPU zone)."""
    sensors = []
    try:
        dirs = sorted(os.listdir(root), key=lambda d: (len(d), d))
    except OSError:
        return sensors
    for d in dirs:
        if not d.startswith("thermal_zone"):
            continue
        t = _millideg(os.path.join(root, d, "temp"))
        if not t:
            continue
        try:
            kind_name = _read(os.path.join(root, d, "type")).strip() or d
        except OSError:
            kind_name = d
        sensors.append({"name": kind_name, "chip": "thermal", "kind": _temp_kind(kind_name), "temp": t,
                        "high": None, "crit": None})
    return sensors


def _win_zone_sensors(items):
    """ACPI thermal zones from (instance, tenths of a kelvin) counter values."""
    sensors = []
    for name, tenths in items:
        t = round(tenths / 10.0 - 273.15, 1)
        if not -40 < t < 150:
            continue
        zone = name.lstrip("\\")
        if zone.upper().startswith("_TZ."):
            zone = zone[4:]
        sensors.append({"name": "ACPI thermal zone " + zone, "chip": "acpi", "kind": "board", "temp": t,
                        "high": None, "crit": None})
    return sensors


def _gpu_attach_temps(adapters, temps):
    """Give each GPU its temperature, from (name, degrees C) pairs: matched by name,
    then NVIDIA GPUs in order. Adapters without one get None."""
    left = list(temps)
    for a in adapters:
        for i, (name, t) in enumerate(left):
            if name.strip().lower() == a["name"].strip().lower():
                a["temp"] = t
                del left[i]
                break
    for a in adapters:
        if "temp" not in a and left and "nvidia" in a["name"].lower():
            a["temp"] = left.pop(0)[1]
    for a in adapters:
        a.setdefault("temp", None)


def _temps():
    """The host's temperature sensors; never raises, empty when it has none (VMs, containers)."""
    try:
        if IS_WINDOWS:
            sensors = _win_temps()
        elif IS_ANDROID:
            # A phone has no hwmon; its zones have mixed units and some aren't
            # temperatures at all, so they go through their own reader.
            sensors = _ANDROID.temps()
        else:
            sensors = _hwmon_temps() or _thermal_zone_temps()
    except Exception:
        return []
    return sensors[:64]


class _LogFile(object):
    """File-like object for stdout/stderr that keeps the log from growing
    forever: at `limit` bytes it moves the log to <path>.1 and starts over.
    Windows services have no journal, so the installer points the agent here."""

    def __init__(self, path, limit=1024 * 1024):
        self.path = path
        self.limit = limit

    def write(self, text):
        try:
            if os.path.getsize(self.path) > self.limit:
                os.replace(self.path, self.path + ".1")
        except OSError:
            pass
        try:
            with open(self.path, "a", encoding="utf-8", errors="replace") as f:
                f.write(text)
        except OSError:
            pass
        return len(text)

    def flush(self):
        pass

    def isatty(self):
        return False


if IS_WINDOWS:
    import ctypes
    import winreg
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")
    _iphlp = ctypes.WinDLL("iphlpapi")
    _advapi = ctypes.WinDLL("advapi32", use_last_error=True)

    _INVALID_HANDLE = ctypes.c_void_p(-1).value
    _H = wintypes.HANDLE
    _byref = ctypes.byref

    _k32.SetErrorMode.argtypes = [wintypes.UINT]
    _k32.GetTickCount64.restype = ctypes.c_ulonglong
    _k32.OpenProcess.restype = _H
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.CloseHandle.argtypes = [_H]
    _k32.QueryFullProcessImageNameW.argtypes = [_H, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    _k32.CreateFileW.restype = _H
    _k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                 wintypes.DWORD, wintypes.DWORD, _H]
    _k32.DeviceIoControl.argtypes = [_H, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                     wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    _advapi.OpenProcessToken.argtypes = [_H, wintypes.DWORD, ctypes.POINTER(_H)]
    _advapi.GetTokenInformation.argtypes = [_H, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                            ctypes.POINTER(wintypes.DWORD)]
    _advapi.GetLengthSid.argtypes = [ctypes.c_void_p]
    _advapi.LookupAccountSidW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p, wintypes.LPWSTR,
                                          ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR,
                                          ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
    _ntdll.NtQuerySystemInformation.restype = ctypes.c_long
    _ntdll.NtQuerySystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
                                                ctypes.POINTER(wintypes.ULONG)]

    # Never pop up "no disk in drive" style dialogs from a service.
    _k32.SetErrorMode(0x0001 | 0x8000)

    class _MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

    class _DISK_PERFORMANCE(ctypes.Structure):
        _fields_ = [("BytesRead", ctypes.c_longlong), ("BytesWritten", ctypes.c_longlong),
                    ("ReadTime", ctypes.c_longlong), ("WriteTime", ctypes.c_longlong),
                    ("IdleTime", ctypes.c_longlong), ("ReadCount", wintypes.DWORD),
                    ("WriteCount", wintypes.DWORD), ("QueueDepth", wintypes.DWORD),
                    ("SplitCount", wintypes.DWORD), ("QueryTime", ctypes.c_longlong),
                    ("StorageDeviceNumber", wintypes.DWORD), ("StorageManagerName", ctypes.c_wchar * 8)]

    class _MIB_IF_ROW2(ctypes.Structure):
        _fields_ = [("InterfaceLuid", ctypes.c_ulonglong), ("InterfaceIndex", wintypes.ULONG),
                    ("InterfaceGuid", ctypes.c_ubyte * 16), ("Alias", ctypes.c_wchar * 257),
                    ("Description", ctypes.c_wchar * 257), ("PhysicalAddressLength", wintypes.ULONG),
                    ("PhysicalAddress", ctypes.c_ubyte * 32), ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
                    ("Mtu", wintypes.ULONG), ("Type", wintypes.ULONG), ("TunnelType", wintypes.ULONG),
                    ("MediaType", wintypes.ULONG), ("PhysicalMediumType", wintypes.ULONG),
                    ("AccessType", wintypes.ULONG), ("DirectionType", wintypes.ULONG),
                    ("InterfaceAndOperStatusFlags", ctypes.c_ubyte), ("OperStatus", wintypes.ULONG),
                    ("AdminStatus", wintypes.ULONG), ("MediaConnectState", wintypes.ULONG),
                    ("NetworkGuid", ctypes.c_ubyte * 16), ("ConnectionType", wintypes.ULONG),
                    ("TransmitLinkSpeed", ctypes.c_ulonglong), ("ReceiveLinkSpeed", ctypes.c_ulonglong),
                    ("InOctets", ctypes.c_ulonglong), ("InUcastPkts", ctypes.c_ulonglong),
                    ("InNUcastPkts", ctypes.c_ulonglong), ("InDiscards", ctypes.c_ulonglong),
                    ("InErrors", ctypes.c_ulonglong), ("InUnknownProtos", ctypes.c_ulonglong),
                    ("InUcastOctets", ctypes.c_ulonglong), ("InMulticastOctets", ctypes.c_ulonglong),
                    ("InBroadcastOctets", ctypes.c_ulonglong), ("OutOctets", ctypes.c_ulonglong),
                    ("OutUcastPkts", ctypes.c_ulonglong), ("OutNUcastPkts", ctypes.c_ulonglong),
                    ("OutDiscards", ctypes.c_ulonglong), ("OutErrors", ctypes.c_ulonglong),
                    ("OutUcastOctets", ctypes.c_ulonglong), ("OutMulticastOctets", ctypes.c_ulonglong),
                    ("OutBroadcastOctets", ctypes.c_ulonglong), ("OutQLen", ctypes.c_ulonglong)]

    class _MIB_IF_TABLE2(ctypes.Structure):
        _fields_ = [("NumEntries", wintypes.ULONG), ("Table", _MIB_IF_ROW2 * 1)]

    def _ft(ft):
        return (ft.dwHighDateTime << 32) | ft.dwLowDateTime

    def _win_uptime():
        return _k32.GetTickCount64() / 1000.0

    def _win_cpu_times():
        """One aggregate "cpu0" of (busy, idle, iowait) in 100 ns ticks."""
        idle, kern, user = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        if not _k32.GetSystemTimes(_byref(idle), _byref(kern), _byref(user)):
            raise OSError("GetSystemTimes failed")
        i, k, u = _ft(idle), _ft(kern), _ft(user)
        # Kernel time includes the idle time.
        return {"cpu0": (max(k - i, 0) + u, i, 0)}, int(time.time() - _win_uptime())

    def _win_meminfo():
        st = _MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(st)
        if not _k32.GlobalMemoryStatusEx(_byref(st)):
            raise OSError("GlobalMemoryStatusEx failed")
        total, avail = st.ullTotalPhys, st.ullAvailPhys
        swap_total = swap_used = 0
        size = 4096
        for _ in range(4):
            buf = ctypes.create_string_buffer(size)
            need = wintypes.ULONG(0)
            status = _ntdll.NtQuerySystemInformation(0x12, buf, size, _byref(need))  # SystemPageFileInformation
            if status & 0xFFFFFFFF == 0xC0000004:  # STATUS_INFO_LENGTH_MISMATCH: grow and retry
                size = max(need.value, size * 2)
                continue
            if status >= 0:
                swap_total, swap_used = _win_parse_pagefiles(buf.raw[:max(need.value, 12)], PAGE_SIZE)
            break
        return {
            "total": total,
            "available": avail,
            "used": total - avail,
            "percent": round(100.0 * (total - avail) / total, 1) if total else 0.0,
            "swap_total": swap_total,
            "swap_used": min(swap_used, swap_total),
        }

    def _win_disks():
        disks = []
        buf = ctypes.create_unicode_buffer(1024)
        n = _k32.GetLogicalDriveStringsW(1024, buf)
        if not n or n > 1024:
            return disks
        for root in buf[:n].split("\0"):
            if not root or _k32.GetDriveTypeW(root) != 3:  # fixed disks only: no optical, network or removable
                continue
            avail, total, free = ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong()
            if not _k32.GetDiskFreeSpaceExW(root, _byref(avail), _byref(total), _byref(free)) or not total.value:
                continue  # e.g. a locked BitLocker volume
            fs = ctypes.create_unicode_buffer(64)
            if not _k32.GetVolumeInformationW(root, None, 0, None, None, None, fs, 64):
                fs.value = ""
            used = total.value - free.value
            disks.append({
                "mount": root,
                "device": root.rstrip("\\"),
                "fs": fs.value.lower(),
                "total": total.value,
                "used": used,
                "free": avail.value,
                "percent": round(100.0 * used / (used + avail.value), 1) if used + avail.value else 0.0,
            })
        return disks

    def _win_diskstats():
        """PhysicalDriveN -> (bytes read, bytes written, ms spent busy), cumulative.

        Busy time is the time the drive wasn't idle, like Task Manager's "Active
        time": the wall clock minus the drive's cumulative idle time.
        """
        out = {}
        for n in range(16):
            h = _k32.CreateFileW("\\\\.\\PhysicalDrive%d" % n, 0, 3, None, 3, 0, None)
            if h in (None, _INVALID_HANDLE):
                continue
            try:
                perf = _DISK_PERFORMANCE()
                got = wintypes.DWORD(0)
                if _k32.DeviceIoControl(h, 0x70020, None, 0, _byref(perf), ctypes.sizeof(perf), _byref(got), None):
                    out["PhysicalDrive%d" % n] = (
                        perf.BytesRead, perf.BytesWritten, max(perf.QueryTime - perf.IdleTime, 0) // 10000)
            finally:
                _k32.CloseHandle(h)
        return out

    def _win_net_bytes():
        table = ctypes.c_void_p()
        if _iphlp.GetIfTable2(_byref(table)) != 0 or not table.value:
            return 0, 0
        try:
            hdr = _MIB_IF_TABLE2.from_address(table.value)
            first = table.value + _MIB_IF_TABLE2.Table.offset
            rows = (_MIB_IF_ROW2 * hdr.NumEntries).from_address(first)
            ours, everything = [0, 0], [0, 0]
            for r in rows:
                if r.Type == 24:  # software loopback
                    continue
                everything[0] += r.InOctets
                everything[1] += r.OutOctets
                if r.InterfaceAndOperStatusFlags & 1:  # a real adapter: virtual switches and tunnels just
                    ours[0] += r.InOctets              # carry traffic that also crosses one
                    ours[1] += r.OutOctets
            return tuple(ours) if any(ours) else tuple(everything)
        finally:
            _iphlp.FreeMibTable(table)

    _win_sid_names = {}

    def _win_proc_user(handle):
        tok = _H()
        if not _advapi.OpenProcessToken(handle, 0x0008, _byref(tok)):  # TOKEN_QUERY
            return ""
        try:
            need = wintypes.DWORD(0)
            _advapi.GetTokenInformation(tok, 1, None, 0, _byref(need))  # TokenUser
            if not need.value:
                return ""
            buf = ctypes.create_string_buffer(need.value)
            if not _advapi.GetTokenInformation(tok, 1, buf, need.value, _byref(need)):
                return ""
            sid = ctypes.c_void_p.from_buffer(buf).value  # TOKEN_USER starts with the SID pointer
            key = ctypes.string_at(sid, _advapi.GetLengthSid(sid))
            if key not in _win_sid_names:
                name, dom = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
                nlen, dlen, use = wintypes.DWORD(256), wintypes.DWORD(256), wintypes.DWORD(0)
                ok = _advapi.LookupAccountSidW(None, sid, name, _byref(nlen), dom, _byref(dlen), _byref(use))
                _win_sid_names[key] = name.value if ok else ""
            return _win_sid_names[key]
        finally:
            _k32.CloseHandle(tok)

    _win_extra = {}  # (pid, start) -> (user, image path), looked up once per process

    def _win_proc_details(pid):
        """(user, image path) of a process, blank when this account may not open it
        (other users' and protected processes, for a standard user)."""
        h = _k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return "", ""
        try:
            path, size = ctypes.create_unicode_buffer(1024), wintypes.DWORD(1024)
            ok = _k32.QueryFullProcessImageNameW(h, 0, path, _byref(size))
            return _win_proc_user(h), (path.value if ok else "")
        finally:
            _k32.CloseHandle(h)

    def _win_proc_snapshot():
        size = 1 << 20
        for _ in range(6):
            buf = ctypes.create_string_buffer(size)
            need = wintypes.ULONG(0)
            status = _ntdll.NtQuerySystemInformation(5, buf, size, _byref(need))  # SystemProcessInformation
            if status & 0xFFFFFFFF == 0xC0000004:  # STATUS_INFO_LENGTH_MISMATCH: grow and retry
                size = max(need.value + 65536, size * 2)
                continue
            if status < 0:
                raise OSError("cannot list processes (NTSTATUS 0x%08X)" % (status & 0xFFFFFFFF))
            break
        else:
            raise OSError("the process list kept growing")
        procs = _win_parse_processes(buf.raw[:need.value or size], ctypes.addressof(buf), ctypes.sizeof(ctypes.c_void_p))
        seen = {}
        for pid, p in procs.items():
            key = (pid, p["starttime"])
            if key not in _win_extra:
                _win_extra[key] = _win_proc_details(pid)
            seen[key] = _win_extra[key]
            p["uid"], p["cmd"] = seen[key]
        _win_extra.clear()
        _win_extra.update(seen)
        return procs

    class _GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16), ("Data3", ctypes.c_uint16),
                    ("Data4", ctypes.c_ubyte * 8)]

    class _DXGI_ADAPTER_DESC1(ctypes.Structure):
        _fields_ = [("Description", ctypes.c_wchar * 128), ("VendorId", ctypes.c_uint32),
                    ("DeviceId", ctypes.c_uint32), ("SubSysId", ctypes.c_uint32), ("Revision", ctypes.c_uint32),
                    ("DedicatedVideoMemory", ctypes.c_size_t), ("DedicatedSystemMemory", ctypes.c_size_t),
                    ("SharedSystemMemory", ctypes.c_size_t), ("LuidLow", ctypes.c_uint32),
                    ("LuidHigh", ctypes.c_int32), ("Flags", ctypes.c_uint32)]

    class _PDH_ITEM(ctypes.Structure):  # PDH_FMT_COUNTERVALUE_ITEM_W with a double value
        _fields_ = [("szName", ctypes.c_wchar_p), ("CStatus", ctypes.c_uint32), ("value", ctypes.c_double)]

    _pdh = ctypes.WinDLL("pdh")
    _pdh.PdhOpenQueryW.restype = ctypes.c_long
    _pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
    _pdh.PdhAddEnglishCounterW.restype = ctypes.c_long
    _pdh.PdhAddEnglishCounterW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_size_t,
                                           ctypes.POINTER(ctypes.c_void_p)]
    _pdh.PdhCollectQueryData.restype = ctypes.c_long
    _pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
    _pdh.PdhGetFormattedCounterArrayW.restype = ctypes.c_long
    _pdh.PdhGetFormattedCounterArrayW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                                  ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    _pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]

    _gpu_adapters = []
    _gpu_adapters_done = []

    def _win_gpu_adapters():
        """Hardware GPUs from DXGI: [{"luid", "name", "mem_total"}], looked up once.

        DXGI needs no special rights, and its LUIDs are what the performance
        counters name their instances after. Software adapters (the "Microsoft
        Basic Render Driver") are left out.
        """
        if _gpu_adapters_done:
            return _gpu_adapters
        _gpu_adapters_done.append(True)
        try:
            import uuid
            dxgi = ctypes.WinDLL("dxgi")
            dxgi.CreateDXGIFactory1.restype = ctypes.c_long
            dxgi.CreateDXGIFactory1.argtypes = [ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p)]
            iid = _GUID.from_buffer_copy(uuid.UUID("770aae78-f26f-4dba-a829-253c83d1b387").bytes_le)  # IDXGIFactory1
            factory = ctypes.c_void_p()
            if dxgi.CreateDXGIFactory1(_byref(iid), _byref(factory)) < 0:
                return _gpu_adapters

            def call(obj, index, argtypes, *args):  # COM method number `index` of `obj`
                vtable = ctypes.cast(ctypes.cast(obj, ctypes.POINTER(ctypes.c_void_p))[0], ctypes.POINTER(ctypes.c_void_p))
                return ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, *argtypes)(vtable[index])(obj, *args)

            try:
                for i in range(16):
                    adapter = ctypes.c_void_p()
                    if call(factory.value, 12, [ctypes.c_uint, ctypes.POINTER(ctypes.c_void_p)],  # EnumAdapters1
                            i, _byref(adapter)) < 0:
                        break
                    try:
                        desc = _DXGI_ADAPTER_DESC1()
                        if call(adapter.value, 10, [ctypes.POINTER(_DXGI_ADAPTER_DESC1)], _byref(desc)) >= 0 \
                                and not desc.Flags & 2:  # DXGI_ADAPTER_FLAG_SOFTWARE
                            _gpu_adapters.append({
                                "luid": "0x%08x_0x%08x" % (desc.LuidHigh & 0xFFFFFFFF, desc.LuidLow),
                                "name": desc.Description.strip() or "GPU",
                                "mem_total": desc.DedicatedVideoMemory,
                            })
                    finally:
                        call(adapter.value, 2, [])  # Release
            finally:
                call(factory.value, 2, [])
        except Exception:
            pass
        return _gpu_adapters

    def _pdh_array(handle):
        """[(instance name, value)] of a wildcard counter, as doubles; [] when it has no values yet."""
        size, count = wintypes.DWORD(0), wintypes.DWORD(0)
        status = _pdh.PdhGetFormattedCounterArrayW(handle, 0x200, _byref(size), _byref(count), None)  # PDH_FMT_DOUBLE
        if status & 0xFFFFFFFF != 0x800007D2:  # PDH_MORE_DATA: anything else means no values yet
            return []
        buf = ctypes.create_string_buffer(size.value)
        if _pdh.PdhGetFormattedCounterArrayW(handle, 0x200, _byref(size), _byref(count), buf) != 0:
            return []
        items = (_PDH_ITEM * count.value).from_buffer(buf)
        return [(it.szName, it.value) for it in items if it.CStatus in (0, 1) and it.szName]

    class _WinGpuReader(object):
        """The GPU performance counters (Windows 10 1709+): per-engine busy time and
        adapter memory, for every vendor, readable without administrator rights."""

        PATHS = (("engine", "\\GPU Engine(*)\\Utilization Percentage"),
                 ("dedicated", "\\GPU Adapter Memory(*)\\Dedicated Usage"),
                 ("shared", "\\GPU Adapter Memory(*)\\Shared Usage"))

        def __init__(self):
            self.adapters = _win_gpu_adapters()
            self.query = ctypes.c_void_p()
            status = _pdh.PdhOpenQueryW(None, 0, _byref(self.query))
            if status != 0:
                raise OSError("cannot open a performance counter query (PDH 0x%08X)" % (status & 0xFFFFFFFF))
            self.counters = {}
            for key, counter_path in self.PATHS:
                handle = ctypes.c_void_p()
                status = _pdh.PdhAddEnglishCounterW(self.query, counter_path, 0, _byref(handle))
                if status != 0:
                    self.close()
                    raise OSError("this Windows has no GPU performance counters (it needs Windows 10 1709 or "
                                  "newer and a WDDM 2.0 driver); PDH 0x%08X" % (status & 0xFFFFFFFF))
                self.counters[key] = handle

        def collect(self):
            _pdh.PdhCollectQueryData(self.query)

        def read(self, key):
            return _pdh_array(self.counters[key])

        def report(self):
            return _gpu_aggregate(self.read("engine"), self.read("dedicated"), self.read("shared"), self.adapters)

        def close(self):
            if self.query:
                _pdh.PdhCloseQuery(self.query)
                self.query = ctypes.c_void_p()

    _thermal = {"reader": None, "failed": False}

    def _win_thermal_zones():
        """ACPI thermal zones from the "Thermal Zone Information" counters (readable by any user).

        These are what the firmware chooses to expose: on laptops usually a real
        CPU-area temperature, on many desktops a fixed or unrelated value, and on
        VMs nothing. CPU package and core temperatures need a kernel driver, so
        they aren't available without administrator rights.
        """
        if _thermal["failed"]:
            return []
        try:
            if _thermal["reader"] is None:
                query, handle = ctypes.c_void_p(), ctypes.c_void_p()
                if _pdh.PdhOpenQueryW(None, 0, _byref(query)) != 0:
                    raise OSError("no performance counters")
                if _pdh.PdhAddEnglishCounterW(query, "\\Thermal Zone Information(*)\\High Precision Temperature",
                                              0, _byref(handle)) != 0:
                    _pdh.PdhCloseQuery(query)
                    raise OSError("no thermal zone counters")
                _thermal["reader"] = (query, handle)
            query, handle = _thermal["reader"]
            _pdh.PdhCollectQueryData(query)
            return _win_zone_sensors(_pdh_array(handle))
        except Exception:
            _thermal["failed"] = True  # this Windows doesn't have them: don't ask again
            return []

    _nvml = {"tried": False, "lib": None, "devices": []}

    def _win_nvidia_temps():
        """[(name, degrees C)] for NVIDIA GPUs, through NVML (nvml.dll ships with the driver; no
        administrator rights needed). Nothing on machines without an NVIDIA driver."""
        st = _nvml
        if not st["tried"]:
            st["tried"] = True
            lib = None
            for candidate in ("nvml.dll", os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                                                       "NVIDIA Corporation", "NVSMI", "nvml.dll")):
                try:
                    lib = ctypes.WinDLL(candidate)
                    break
                except OSError:
                    continue
            try:
                if lib is not None and lib.nvmlInit_v2() == 0:
                    count = ctypes.c_uint(0)
                    lib.nvmlDeviceGetCount_v2(_byref(count))
                    for i in range(min(count.value, 16)):
                        dev = ctypes.c_void_p()
                        if lib.nvmlDeviceGetHandleByIndex_v2(i, _byref(dev)) != 0:
                            continue
                        name = ctypes.create_string_buffer(96)
                        lib.nvmlDeviceGetName(dev, name, 96)
                        st["devices"].append((dev, name.value.decode("utf-8", "replace")))
                    st["lib"] = lib
            except Exception:
                st["devices"] = []
        out = []
        for dev, name in st["devices"]:
            t = ctypes.c_uint(0)
            if st["lib"].nvmlDeviceGetTemperature(dev, 0, _byref(t)) == 0:  # NVML_TEMPERATURE_GPU
                out.append((name, float(t.value)))
        return out

    def _win_temps():
        sensors = _win_thermal_zones()
        for name, t in _win_nvidia_temps():
            sensors.append({"name": name, "chip": "nvidia", "kind": "gpu", "temp": t, "high": None, "crit": None})
        return sensors

    def _win_os_info():
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                def val(name):
                    try:
                        return str(winreg.QueryValueEx(k, name)[0])
                    except OSError:
                        return ""
                return _win_os_name(val("ProductName"), val("CurrentBuildNumber"),
                                    val("DisplayVersion") or val("ReleaseId"))
        except OSError:
            return "Windows"


def _read(path):
    with open(path, "r", errors="replace") as f:
        return f.read()


def _cpu_times():
    """Per-CPU jiffies keyed "cpu0", "cpu1"..., plus boot time.

    Each CPU is (busy, idle, iowait). Per CPU rather than the "cpu" summary
    line: phones and other devices that take cores offline to save power drop
    those cores from the summary, so its counters can jump backwards between
    two readings.
    """
    if IS_WINDOWS:
        return _win_cpu_times()
    if IS_ANDROID and not _ANDROID.probe().ok.get("cpu_stat"):
        # Android 8 denies /proc/stat: no busy/idle counters at all, and no
        # btime either, so the boot time comes from the agent's own start time.
        return {}, _ANDROID.boot_time()
    cpus = {}
    btime = 0
    for line in _read("/proc/stat").splitlines():
        if line.startswith("cpu") and line[3:4].isdigit():
            name, *fields = line.split()
            vals = [int(v) for v in fields]
            vals += [0] * (8 - len(vals))
            # user nice system idle iowait irq softirq steal (guest is already in user)
            busy = vals[0] + vals[1] + vals[2] + vals[5] + vals[6] + vals[7]
            cpus[name] = (busy, vals[3], vals[4])
        elif line.startswith("btime "):
            btime = int(line.split()[1])
    return cpus, btime


def _cpu_percent(before, after):
    """Busy % across the CPUs online in both readings (0-100)."""
    busy = total = 0
    for name, (b1, i1, w1) in after.items():
        if name not in before:
            continue  # core came online in between
        b0, i0, w0 = before[name]
        db, di = b1 - b0, i1 - i0
        if db < 0 or di < 0:
            continue  # core went offline and came back: its counters restarted
        # iowait is the one counter some kernels let run backwards; ignore that.
        dw = max(w1 - w0, 0)
        busy += db
        total += db + di + dw
    return round(min(100.0 * busy / total, 100.0), 1) if total else 0.0


def _net_bytes(path="/proc/net/dev"):
    if IS_WINDOWS:
        return _win_net_bytes()
    rx = tx = 0
    try:
        lines = _read(path).splitlines()[2:]
    except OSError:
        return 0, 0
    for line in lines:
        name, _, data = line.partition(":")
        name = name.strip()
        if name == "lo" or name.startswith(("veth", "docker", "br-", "virbr")):
            continue
        fields = data.split()
        if len(fields) >= 9:
            rx += int(fields[0])
            tx += int(fields[8])
    return rx, tx


# Block devices that never represent real disk activity.
SKIP_BLOCK = ("loop", "ram", "zram", "fd", "sr", "nbd")


def _diskstats():
    """Map whole block device -> (bytes read, bytes written, ms spent doing I/O)."""
    if IS_WINDOWS:
        return _win_diskstats()
    try:
        whole = set(os.listdir("/sys/block"))
    except OSError:
        whole = None
    out = {}
    try:
        lines = _read("/proc/diskstats").splitlines()
    except OSError:
        return out
    for line in lines:
        f = line.split()
        if len(f) < 14:
            continue
        name = f[2]
        if name.startswith(SKIP_BLOCK) or (whole is not None and name not in whole):
            continue  # pseudo device or a partition (partitions aren't in /sys/block)
        # diskstats sectors are always 512 bytes regardless of the device.
        out[name] = (int(f[5]) * 512, int(f[9]) * 512, int(f[12]))
    return out


def _block_label(name):
    """Human name for device-mapper / md devices (e.g. dm-0 -> vg-root)."""
    if IS_WINDOWS:
        return name.replace("PhysicalDrive", "Disk ")
    try:
        return _read("/sys/block/%s/dm/name" % name).strip() or name
    except OSError:
        return name


def _disk_io(before, after, elapsed):
    devices = []
    for name, (r1, w1, io1) in sorted(after.items()):
        prev = before.get(name)
        if prev is None or (r1 == 0 and w1 == 0 and io1 == 0):
            continue  # new or never-used device
        devices.append({
            "name": name,
            "label": _block_label(name),
            # dm/md sit on top of physical disks; exclude them from totals so
            # the same I/O isn't counted twice.
            "virtual": name.startswith(("dm-", "md")),
            "read_rate": max(r1 - prev[0], 0) / elapsed,
            "write_rate": max(w1 - prev[1], 0) / elapsed,
            "util": round(min(100.0, 100.0 * max(io1 - prev[2], 0) / (elapsed * 1000)), 1),
        })
    physical = [d for d in devices if not d["virtual"]] or devices
    return {
        "read_rate": sum(d["read_rate"] for d in physical),
        "write_rate": sum(d["write_rate"] for d in physical),
        "util": max([d["util"] for d in physical] or [0.0]),
        "devices": devices,
    }


def _proc_snapshot():
    """Map pid -> raw per-process counters from /proc/<pid>/stat."""
    if IS_WINDOWS:
        return _win_proc_snapshot()
    procs = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            stat = _read("/proc/%s/stat" % entry)
            uid = os.stat("/proc/%s" % entry).st_uid
        except OSError:
            continue  # process exited mid-scan
        # comm is wrapped in parens and may itself contain spaces or parens.
        lp, rp = stat.find("("), stat.rfind(")")
        comm = stat[lp + 1:rp]
        rest = stat[rp + 2:].split()
        try:
            procs[int(entry)] = {
                "name": comm,
                "state": rest[0],
                "ppid": int(rest[1]),
                "ticks": int(rest[11]) + int(rest[12]),  # utime + stime
                "threads": int(rest[17]),
                "starttime": int(rest[19]),
                "rss": int(rest[21]) * PAGE_SIZE,
                "uid": uid,
            }
        except (IndexError, ValueError):
            continue
    return procs


def _cmdline(pid, fallback):
    try:
        raw = _read("/proc/%d/cmdline" % pid)
    except OSError:
        raw = ""
    cmd = raw.replace("\x00", " ").strip()
    if not cmd:
        return "[%s]" % fallback  # kernel thread
    return cmd[:512]


def _meminfo():
    if IS_WINDOWS:
        return _win_meminfo()
    info = {}
    for line in _read("/proc/meminfo").splitlines():
        key, _, val = line.partition(":")
        parts = val.split()
        if parts:
            info[key] = int(parts[0]) * 1024
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    swap_total = info.get("SwapTotal", 0)
    swap_used = swap_total - info.get("SwapFree", 0)
    return {
        "total": total,
        "available": avail,
        "used": total - avail,
        "percent": round(100.0 * (total - avail) / total, 1) if total else 0.0,
        "swap_total": swap_total,
        "swap_used": swap_used,
    }


def _oom_kills():
    """Processes the kernel has killed for lack of memory since boot (a counter), or None where unknown."""
    if IS_WINDOWS:
        return None
    try:
        for line in _read("/proc/vmstat").splitlines():
            if line.startswith("oom_kill "):
                return max(int(line.split()[1]), 0)
    except (OSError, ValueError, IndexError):
        pass
    return None


def _disks():
    if IS_WINDOWS:
        return _win_disks()
    if IS_ANDROID:
        # /proc/mounts lists dozens of Android mounts, and statvfs on several of
        # them fails or blocks; only the ones a Termux process can measure.
        return _android_disks()
    disks, seen = [], set()
    try:
        mounts = _read("/proc/mounts").splitlines()
    except OSError:
        return disks
    for line in mounts:
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mount, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
        if fstype not in REAL_FS or dev in seen:
            continue
        seen.add(dev)
        try:
            st = os.statvfs(mount)
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize
        if total == 0:
            continue
        free = st.f_bavail * st.f_frsize
        used = total - st.f_bfree * st.f_frsize
        disks.append({
            "mount": mount,
            "device": dev,
            "fs": fstype,
            "total": total,
            "used": used,
            "free": free,
            "percent": round(100.0 * used / (used + free), 1) if used + free else 0.0,
        })
    return disks


def _uptime():
    if IS_WINDOWS:
        return _win_uptime()
    if IS_ANDROID:
        # /proc/uptime is denied on Android 8; CLOCK_BOOTTIME, or the agent's
        # own start time against the boot clock, stands in (None if neither works).
        return _ANDROID.probe().uptime()
    return float(_read("/proc/uptime").split()[0])


def _loadavg():
    """Load averages: () on Windows, which has no such thing, and None on a
    phone that won't let us read /proc/loadavg - there the dashboard leaves the
    load average out rather than drawing a flat zero."""
    if IS_WINDOWS:
        return ()
    if IS_ANDROID and not _ANDROID.probe().ok.get("loadavg"):
        return None
    try:
        return os.getloadavg()
    except OSError:
        return None if IS_ANDROID else ()


def _kernel():
    return platform.version() if IS_WINDOWS else platform.release()


def _os_name():
    if IS_WINDOWS:
        return _win_os_info()
    try:
        for line in _read("/etc/os-release").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.system()


_user_cache = {}


def _user(uid):
    if isinstance(uid, str):  # Windows reports account names, not numeric ids
        return uid
    if uid not in _user_cache:
        try:
            _user_cache[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            _user_cache[uid] = str(uid)
    return _user_cache[uid]


# -- Docker (optional) ---------------------------------------------------------
#
# Grouping containers into compose stacks needs their labels, which only the
# Docker API has. Reading it is opt-in (this account must be in the docker
# group) and only these fixed, read-only GET requests are ever sent. Resource
# usage itself comes from the containers' cgroups, not from Docker.

DOCKER_SOCK = os.environ.get("SERVERSTATS_DOCKER_SOCK", "/var/run/docker.sock")
CGROUP_ROOT = os.environ.get("SERVERSTATS_CGROUP_ROOT", "/sys/fs/cgroup")
DOCKER_DISK_EVERY = 900  # seconds between (slow) disk usage scans
_CONTAINER_ID = re.compile(r"^[0-9a-f]{64}$")


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        http.client.HTTPConnection.__init__(self, "localhost", timeout=timeout)
        self._path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def _docker_get(path, timeout=5):
    conn = _UnixHTTPConnection(DOCKER_SOCK, timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read(64 * 1024 * 1024)
        if resp.status != 200:
            raise OSError("Docker API returned HTTP %d for %s" % (resp.status, path))
        return json.loads(body.decode("utf-8", "replace"))
    finally:
        conn.close()


def _kv_file(path):
    out = {}
    for line in _read(path).splitlines():
        parts = line.split()
        if len(parts) == 2:
            out[parts[0]] = int(parts[1])
    return out


def _cgroup_counters(pid):
    """(cpu ns, memory bytes, bytes read, bytes written) for a process's cgroup."""
    v2, v1 = None, {}
    for line in _read("/proc/%d/cgroup" % pid).splitlines():
        hid, ctrls, path = line.split(":", 2)
        if hid == "0" and not ctrls:
            v2 = os.path.join(CGROUP_ROOT, path.lstrip("/"))
        for c in ctrls.split(","):
            if c:
                v1[c] = path.lstrip("/")

    if v2 and os.path.exists(os.path.join(v2, "cpu.stat")):  # cgroup v2
        cpu = _kv_file(os.path.join(v2, "cpu.stat")).get("usage_usec", 0) * 1000
        try:
            mem = int(_read(os.path.join(v2, "memory.current")))
            # Like `docker stats`: don't count reclaimable page cache.
            mem = max(mem - _kv_file(os.path.join(v2, "memory.stat")).get("inactive_file", 0), 0)
        except OSError:
            mem = None  # memory controller disabled (e.g. Raspberry Pi OS default)
        rd = wr = 0
        try:
            for line in _read(os.path.join(v2, "io.stat")).splitlines():
                for field in line.split()[1:]:
                    k, _, v = field.partition("=")
                    if k == "rbytes":
                        rd += int(v)
                    elif k == "wbytes":
                        wr += int(v)
        except OSError:
            pass
        return cpu, mem, rd, wr

    def v1_dir(controller, *mounts):  # cgroup v1: each controller has its own tree
        for m in mounts:
            d = os.path.join(CGROUP_ROOT, m, v1.get(controller, ""))
            if os.path.isdir(d):
                return d
        raise OSError("no %s cgroup for pid %d" % (controller, pid))

    cpu = int(_read(os.path.join(v1_dir("cpuacct", "cpuacct", "cpu,cpuacct", "cpuacct,cpu"), "cpuacct.usage")))
    try:
        mdir = v1_dir("memory", "memory")
        mem = int(_read(os.path.join(mdir, "memory.usage_in_bytes")))
        mem = max(mem - _kv_file(os.path.join(mdir, "memory.stat")).get("total_inactive_file", 0), 0)
    except OSError:
        mem = None  # memory controller disabled
    rd = wr = 0
    try:
        for line in _read(os.path.join(v1_dir("blkio", "blkio"), "blkio.throttle.io_service_bytes")).splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[1] == "Read":
                rd += int(parts[2])
            elif len(parts) == 3 and parts[1] == "Write":
                wr += int(parts[2])
    except OSError:
        pass
    return cpu, mem, rd, wr


class _DockerReader(object):
    """Reads the Docker API directly. Used by the Docker helper service, by SSH
    mode, and by agents that were given the docker group (older --docker installs)."""

    def __init__(self):
        self.pids = {}  # container id -> (pid, host networking?)
        self.disk = None
        self._disk_thread = None

    def listing(self):
        """Running containers with just what the agent needs. Raises OSError
        (incl. FileNotFoundError / PermissionError) if Docker can't be read."""
        listed = _docker_get("/containers/json")
        out = []
        for c in listed if isinstance(listed, list) else []:
            cid = c.get("Id", "")
            if not _CONTAINER_ID.match(cid):
                continue
            if cid not in self.pids:
                try:
                    info = _docker_get("/containers/%s/json" % cid)
                except (OSError, ValueError):
                    continue
                host_net = (info.get("HostConfig") or {}).get("NetworkMode") == "host"
                self.pids[cid] = (int((info.get("State") or {}).get("Pid") or 0), host_net)
            pid, host_net = self.pids[cid]
            labels = c.get("Labels") or {}
            out.append({
                "id": cid,
                "name": ((c.get("Names") or ["/?"])[0]).lstrip("/"),
                # Only the compose labels: other labels can hold secrets.
                "project": labels.get("com.docker.compose.project"),
                "service": labels.get("com.docker.compose.service"),
                "image": c.get("Image"),
                "status": c.get("Status"),
                "pid": pid,
                "host_net": host_net,
                "volumes": [m.get("Name") for m in c.get("Mounts") or [] if m.get("Type") == "volume"],
            })
        live = set(c["id"] for c in out)
        for cid in list(self.pids):
            if cid not in live:
                del self.pids[cid]
        self.refresh_disk_in_background()
        return {"containers": out, "disk": self.disk}

    def refresh_disk_in_background(self):
        """Disk usage (`docker system df`) can take a while; poll it off-thread."""
        def loop():
            while True:
                try:
                    df = _docker_get("/system/df", timeout=300)
                    self.disk = {
                        "at": time.time(),
                        "containers": {c.get("Id"): c.get("SizeRw") or 0 for c in df.get("Containers") or []},
                        "volumes": [
                            {
                                "name": v.get("Name"),
                                "project": (v.get("Labels") or {}).get("com.docker.compose.project"),
                                "size": max((v.get("UsageData") or {}).get("Size") or 0, 0),
                            }
                            for v in df.get("Volumes") or []
                        ],
                    }
                except Exception:
                    pass
                time.sleep(DOCKER_DISK_EVERY)

        if self._disk_thread is None:
            self._disk_thread = threading.Thread(target=loop, name="docker-df", daemon=True)
            self._disk_thread.start()


# -- Docker helper service -----------------------------------------------------
#
# Lets the agent see containers without Docker access of its own: the installer
# runs this as a separate service (installed, root-owned code only; never a
# remote update) whose user is in the docker group. It answers each connection
# on its socket with the fixed listing above and nothing else. The socket is
# readable only by the agent's group.

DOCKER_HELPER_SOCK = os.environ.get("SERVERSTATS_DOCKER_HELPER", "/run/serverstats-docker/docker.sock")


def serve_docker_helper(path):
    reader = _DockerReader()
    try:
        os.unlink(path)
    except OSError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    os.chmod(path, 0o660)  # owner (this service) and its group (the agent) only
    server.listen(8)
    print("serverstats docker helper %s listening on %s" % (VERSION, path), flush=True)
    while True:
        conn, _ = server.accept()
        try:
            conn.settimeout(30)
            try:
                reply = reader.listing()
            except PermissionError:
                reply = {"error": "the Docker helper can't read the Docker socket (is its user in the docker group?)"}
            except (FileNotFoundError, ConnectionRefusedError):
                reply = {"error": "Docker isn't running"}
            except (OSError, ValueError) as e:
                reply = {"error": "Docker API error: %s" % e}
            conn.sendall(json.dumps(reply, separators=(",", ":")).encode())
        except OSError:
            pass
        finally:
            conn.close()


def _helper_listing():
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(30)
    try:
        sock.connect(DOCKER_HELPER_SOCK)
        chunks, size = [], 0
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > 32 * 1024 * 1024:
                raise ValueError("Docker helper reply too large")
            chunks.append(chunk)
    finally:
        sock.close()
    reply = json.loads(b"".join(chunks).decode("utf-8", "replace"))
    if not isinstance(reply, dict):
        raise ValueError("unexpected reply from the Docker helper")
    return reply


class _Docker(object):
    """The agent's view of Docker: on/off (the dashboard decides), and counters."""

    def __init__(self):
        self.override = None  # set from the dashboard via the server's replies
        self.direct = _DockerReader()

    def enabled(self):
        if IS_WINDOWS:
            return False
        if self.override is not None:
            return self.override
        return os.environ.get("SERVERSTATS_DOCKER", "1") != "0"

    def status(self):
        """Lets the dashboard offer the right Docker controls for this host (none on Windows)."""
        if IS_WINDOWS:
            return None
        present = os.path.exists(DOCKER_SOCK)
        helper = os.path.exists(DOCKER_HELPER_SOCK)
        direct = present and os.access(DOCKER_SOCK, os.R_OK | os.W_OK)
        return {"present": present or helper, "available": helper or direct, "enabled": self.enabled()}

    def snapshot(self):
        """Raw per-container counters, None if off or no Docker, or an error."""
        if not self.enabled():
            return None
        try:
            if os.path.exists(DOCKER_HELPER_SOCK):
                listing = _helper_listing()
            else:
                listing = self.direct.listing()
        except (FileNotFoundError, ConnectionRefusedError):
            if os.path.exists(DOCKER_HELPER_SOCK):
                return {"error": "The ServerStats Docker helper isn't running on this host."}
            return None  # Docker not installed / not running
        except PermissionError:
            return {"error": "The agent can't read Docker yet. Rerun the installer on this host once "
                             "(it sets up read-only Docker access), then turn Docker on in the dashboard."}
        except (OSError, ValueError) as e:
            return {"error": "Docker error: %s" % e}
        if listing.get("error"):
            return {"error": str(listing["error"])}

        containers = {}
        for c in listing.get("containers") or []:
            cid = str(c.get("id", ""))
            if not _CONTAINER_ID.match(cid):
                continue
            pid = c.get("pid") if isinstance(c.get("pid"), int) else 0
            try:
                counters = _cgroup_counters(pid) if pid else None
                net = None if c.get("host_net") or not pid else _net_bytes("/proc/%d/net/dev" % pid)
            except (OSError, ValueError):
                counters = net = None
            containers[cid] = {
                "name": c.get("name"),
                "project": c.get("project"),
                "service": c.get("service"),
                "image": c.get("image"),
                "status": c.get("status"),
                "counters": counters,
                "net": net,
                "volumes": [v for v in c.get("volumes") or [] if isinstance(v, str)],
            }
        return {"containers": containers, "disk": listing.get("disk")}


_DOCKER = _Docker()


class _Gpu(object):
    """GPU stats: Windows only, and off until turned on (install with -Gpu, or use the
    dashboard). Reading them needs no administrator rights."""

    def __init__(self):
        self.override = None  # set from the dashboard via the server's replies
        self._reader = None
        self._error = None
        self._retry_at = 0.0

    def enabled(self):
        if not IS_WINDOWS:
            return False
        if self.override is not None:
            return self.override
        return os.environ.get("SERVERSTATS_GPU", "0") == "1"

    def status(self):
        """Lets the dashboard offer the GPU card and toggle: None except on Windows hosts with a GPU."""
        if not IS_WINDOWS:
            return None
        return {"present": bool(_win_gpu_adapters()), "available": True, "enabled": self.enabled()}

    def close(self):
        if self._reader is not None:
            self._reader.close()
            self._reader = None

    def _fail(self, e):
        self.close()
        self._error = str(e) or e.__class__.__name__
        self._retry_at = time.monotonic() + 300  # try again in five minutes

    def snapshot(self):
        """Called with every sample: keeps the rate counters ticking, or lets go of them when off."""
        if not self.enabled():
            self.close()
            return
        try:
            if self._reader is None:
                if time.monotonic() < self._retry_at:
                    return
                self._reader = _WinGpuReader()
                self._error = None
                self._reader.collect()
                time.sleep(0.5)  # a rate needs two readings
            self._reader.collect()
        except Exception as e:
            self._fail(e)

    def report(self):
        """None when off, {"error"} when the counters can't be read, else {"adapters"}."""
        if not self.enabled():
            return None
        if self._reader is None:
            return {"error": self._error or "GPU counters are starting"}
        try:
            return {"adapters": self._reader.report()}
        except Exception as e:
            self._fail(e)
            return {"error": self._error}


_GPU = _Gpu()


def _docker_delta(before, after, elapsed, mem_total):
    if after is None or "error" in after:
        return after
    prev = (before or {}).get("containers") or {}
    disk = after.get("disk") or {}
    out = []
    for cid, c in after["containers"].items():
        p = prev.get(cid) or {}
        cur, old = c["counters"], p.get("counters")
        entry = {
            "id": cid[:12], "name": c["name"], "project": c["project"], "service": c["service"],
            "image": c["image"], "status": c["status"],
            "cpu": None, "mem": None, "mem_percent": None,
            "read_rate": None, "write_rate": None, "rx_rate": None, "tx_rate": None,
            "disk": (disk.get("containers") or {}).get(cid),
        }
        if cur and cur[1] is not None:
            entry["mem"] = cur[1]
            entry["mem_percent"] = round(100.0 * cur[1] / mem_total, 2) if mem_total else None
        if cur and old:
            entry["cpu"] = round(100.0 * max(cur[0] - old[0], 0) / (elapsed * 1e9), 2)  # 100% = one core
            entry["read_rate"] = max(cur[2] - old[2], 0) / elapsed
            entry["write_rate"] = max(cur[3] - old[3], 0) / elapsed
        if c["net"] and p.get("net"):
            entry["rx_rate"] = max(c["net"][0] - p["net"][0], 0) / elapsed
            entry["tx_rate"] = max(c["net"][1] - p["net"][1], 0) / elapsed
        out.append(entry)
    out.sort(key=lambda e: ((e["project"] or ""), e["name"]))
    # Anonymous volumes carry no compose label; attribute them to the stack
    # (or standalone container) that mounts them.
    owner = {}
    for c in after["containers"].values():
        for v in c["volumes"]:
            owner.setdefault(v, (c["project"], None if c["project"] else c["name"]))
    volumes = None
    if disk.get("volumes") is not None:
        volumes = []
        for v in disk["volumes"]:
            project, container = (v["project"], None) if v["project"] else owner.get(v["name"], (None, None))
            volumes.append(dict(v, project=project, container=container))
    return {"containers": out, "volumes": volumes, "disk_at": disk.get("at")}


# -- abnormalities ---------------------------------------------------------------
#
# Things that are wrong or odd on a host, which the dashboard lists on the host's
# Abnormalities card: network links that dropped, a battery running low, failed
# systemd units, and errors that keep showing up in the journal. The agent only
# reports raw facts; the server decides what counts as abnormal (and what the
# person has muted). Counters (link changes) are sent as they are, so a link that
# dropped and came back between two reports still shows. Linux only.

ABN_LOOK_EVERY = 60       # seconds between journalctl / systemctl runs
ABN_MAX_ENTRIES = 1000    # journal entries read per look
ABN_MAX_GROUPS = 40       # distinct (unit, message) groups reported per look
ABN_RUN_TIMEOUT = 15
_ABN_NUMBERS = re.compile(r"0x[0-9a-fA-F]+|\b[0-9a-fA-F]{8,}\b|\d+")


def _abn_run(cmd):
    """(returncode, stdout, stderr) of a short command, or None where it can't run."""
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                             env=dict(os.environ, LC_ALL="C", SYSTEMD_COLORS="0", SYSTEMD_PAGER=""))
    except OSError:
        return None
    try:
        out, err = p.communicate(timeout=ABN_RUN_TIMEOUT)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return None
    return p.returncode, out or "", err or ""


def _abn_text(path):
    try:
        return _read(path).strip()
    except OSError:
        return ""


def _abn_net():
    """Physical network interfaces: operstate and the kernel's count of carrier changes."""
    root = "/sys/class/net"
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return None
    out = []
    for name in names:
        d = os.path.join(root, name)
        if not os.path.exists(os.path.join(d, "device")):  # bridges, veth, tunnels and lo have none
            continue
        changes = _abn_text(os.path.join(d, "carrier_changes"))
        if not changes.isdigit():
            up, down = _abn_text(os.path.join(d, "carrier_up_count")), _abn_text(os.path.join(d, "carrier_down_count"))
            changes = str(int(up) + int(down)) if up.isdigit() and down.isdigit() else ""
        out.append({"iface": name, "state": _abn_text(os.path.join(d, "operstate")) or "unknown",
                    "changes": int(changes) if changes.isdigit() else None})
        if len(out) >= 32:
            break
    return out


def _abn_batteries():
    """The machine's own batteries (not a wireless mouse's): charge and what it's doing."""
    root = "/sys/class/power_supply"
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return None
    out = []
    for name in names:
        d = os.path.join(root, name)
        if _abn_text(os.path.join(d, "type")) != "Battery" or _abn_text(os.path.join(d, "scope")) == "Device":
            continue
        cap = _abn_text(os.path.join(d, "capacity"))
        if cap.isdigit():
            out.append({"name": name, "percent": min(int(cap), 100), "status": _abn_text(os.path.join(d, "status"))})
        if len(out) >= 8:
            break
    return out


def _abn_failed_units():
    """Failed systemd units, or None where systemd isn't there to ask."""
    res = _abn_run(["systemctl", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"])
    if res is None or res[0] != 0:
        return None
    units = []
    for line in res[1].splitlines():
        parts = line.split(None, 4)
        if parts and "." in parts[0]:
            units.append({"unit": parts[0], "desc": parts[4] if len(parts) > 4 else ""})
    return units[:40]


def _abn_signature(message):
    """A message with its numbers, addresses and ids blanked, so repeats of it group together."""
    return _ABN_NUMBERS.sub("#", message.strip())[:160]


def _abn_journal(since):
    """Journal errors since `since`, grouped by unit and message.

    Returns {"available": bool, "groups": [...]}, or None when there is no journalctl.
    "available" is False when this user can't read the system journal (it needs to be
    in the systemd-journal group; the installer sets that up).
    """
    res = _abn_run(["journalctl", "-p", "err", "-o", "json", "--no-pager", "-q",
                    "--since", "@%d" % since, "-n", str(ABN_MAX_ENTRIES)])
    if res is None:
        return None
    rc, out, err = res
    if rc != 0 or "not seeing messages from other users" in err:
        return {"available": False, "groups": []}
    groups = collections.OrderedDict()
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        msg = e.get("MESSAGE")
        if not isinstance(e, dict) or not isinstance(msg, str):
            continue
        unit = e.get("_SYSTEMD_UNIT") or e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or "unknown"
        if e.get("_TRANSPORT") == "kernel":
            unit = "kernel"
        sig = _abn_signature(msg)
        try:
            t = int(e.get("__REALTIME_TIMESTAMP")) / 1e6
        except (TypeError, ValueError):
            t = time.time()
        try:
            prio = int(e.get("PRIORITY"))
        except (TypeError, ValueError):
            prio = 3
        g = groups.get((unit, sig))
        if g is None:
            if len(groups) >= ABN_MAX_GROUPS:
                continue
            groups[(unit, sig)] = {"unit": unit, "sig": sig, "msg": msg[:300], "count": 1,
                                   "first": t, "last": t, "prio": prio}
        else:
            g["count"] += 1
            g["first"], g["last"], g["prio"] = min(g["first"], t), max(g["last"], t), min(g["prio"], prio)
    return {"available": True, "groups": list(groups.values())}


class _Abnormal(object):
    """Collects the abnormalities section of a report.

    Network links and batteries are cheap sysfs reads, taken every report. Failed
    units and the journal run a program, so they're looked at once a minute. The
    journal is event data: what a look finds goes out in exactly one report, and the
    server adds it up. That only makes sense for a long-running agent, so SSH
    `--once` samples (which would report the same errors again on every poll) leave
    the journal out; `follow_journal` is switched on by agent mode.
    """

    def __init__(self):
        self.follow_journal = False
        self._at = 0.0
        self._since = None
        self._failed = None
        self._journal = None

    def report(self):
        if IS_WINDOWS or IS_ANDROID:
            return None
        now = time.time()
        if now - self._at >= ABN_LOOK_EVERY:
            self._failed = _abn_failed_units()
            if self.follow_journal:
                since = self._since if self._since is not None else now - 120
                self._journal = _abn_journal(int(since))
                if self._journal is not None and self._journal.get("available"):
                    self._since = now   # only move on once the journal was actually read
            self._at = now
        out = {"net": _abn_net(), "batteries": _abn_batteries(), "failed_units": self._failed}
        if self._journal is not None:
            out["journal"] = self._journal
            # What was found is sent once; an unreadable journal keeps being reported as such.
            self._journal = None if self._journal.get("available") else self._journal
        return out


_ABNORMAL = _Abnormal()


def _snapshot():
    cpus, btime = _cpu_times()
    return {
        "t": time.monotonic(),
        "cpu": cpus,
        "btime": btime,
        "procs": _proc_snapshot(),
        "net": _net_bytes(),
        "io": _diskstats(),
        "docker": _DOCKER.snapshot(),
        "gpu": _GPU.snapshot(),
    }


def collect(sample_seconds=1.0, max_procs=500, prev=None):
    """Compute stats as deltas between two snapshots.

    With `prev` (agent mode) rates are averaged over the whole time since the
    previous report; without it we sample for `sample_seconds`.
    Returns (sample, snapshot) - pass the snapshot back in next time.
    """
    if prev is None:
        prev = _snapshot()
        time.sleep(sample_seconds)
    cur = _snapshot()

    t0, t1 = prev["t"], cur["t"]
    procs0, procs1 = prev["procs"], cur["procs"]
    (rx0, tx0), (rx1, tx1) = prev["net"], cur["net"]
    io0, io1 = prev["io"], cur["io"]
    docker0, docker1 = prev["docker"], cur["docker"]
    cpu0, cpu1 = prev["cpu"], cur["cpu"]
    btime = cur["btime"]

    elapsed = max(t1 - t0, 1e-6)
    ncpu = os.cpu_count() or 1
    mem = _meminfo()

    processes = []
    states = {}
    threads = 0
    for pid, p in procs1.items():
        prev = procs0.get(pid)
        dticks = p["ticks"] - prev["ticks"] if prev and prev["starttime"] == p["starttime"] else 0
        state = p["state"]
        if IS_WINDOWS:  # no per-process state there: "running" = used CPU since the last report
            state = "R" if dticks > 0 else "S"
        states[state] = states.get(state, 0) + 1
        threads += p["threads"]
        processes.append({
            "pid": pid,
            "ppid": p["ppid"],
            "name": p["name"],
            "state": state,
            "uid": p["uid"],
            # top-style: 100% == one full core
            # Against the clock, like top (100% == one full core); independent
            # of /proc/stat, so offline cores can't distort it.
            "cpu": round(min(100.0 * max(dticks, 0) / (elapsed * CLK_TCK), 100.0 * ncpu), 1),
            "rss": p["rss"],
            "mem": round(100.0 * p["rss"] / mem["total"], 1) if mem["total"] else 0.0,
            "threads": p["threads"],
            "started": p.get("started") or int(btime + p["starttime"] / CLK_TCK),
        })

    processes.sort(key=lambda p: (p["cpu"], p["rss"]), reverse=True)
    if max_procs and max_procs > 0:
        processes = processes[:max_procs]
    for p in processes:
        p["user"] = _user(p.pop("uid"))
        p["cmd"] = procs1[p["pid"]].get("cmd") or (p["name"] if IS_WINDOWS else _cmdline(p["pid"], p["name"]))

    load = _loadavg()
    temps = _temps()
    gpu = _GPU.report()
    if gpu and gpu.get("adapters"):
        _gpu_attach_temps(gpu["adapters"], [(t["name"], t["temp"]) for t in temps if t["chip"] == "nvidia"])
    # Android blocks /proc/stat, so there is no overall CPU % to report: it goes
    # out as null, not 0, so the dashboard leaves it out instead of showing an
    # idle phone. What's left is the per-core clock (a load proxy) and the CPU of
    # the processes the agent can see, which on a phone is only Termux's own.
    have_cpu = not IS_ANDROID or _ANDROID.probe().ok.get("cpu_stat")
    cpu = {"count": ncpu, "percent": _cpu_percent(cpu0, cpu1) if have_cpu else None}
    if IS_ANDROID:
        online, _ids = _cpu_online()
        cpu["online"] = online
        cpu["visible_percent"] = round(min(sum(p["cpu"] for p in processes), 100.0 * ncpu), 1)
    if IS_ANDROID and not _ANDROID.probe().ok.get("diskstats"):
        # Android 8 denies /proc/diskstats: disk I/O is unknown here, which is
        # not the same as idle, so it goes out as null rather than 0.
        disk_io = {"read_rate": None, "write_rate": None, "util": None, "devices": []}
    else:
        disk_io = _disk_io(io0, io1, elapsed)
    out = {
        "agent_version": VERSION,
        "collected_at": time.time(),
        "hostname": socket.gethostname(),
        "platform": "android" if IS_ANDROID else ("windows" if IS_WINDOWS else "linux"),
        "os": _os_name(),
        "kernel": _kernel(),
        "arch": platform.machine(),
        "uptime": _uptime(),
        "cpu": cpu,
        "load": None if load is None else [round(x, 2) for x in load],
        "memory": mem,
        "oom_kills": _oom_kills(),
        "disks": _disks(),
        "disk_io": disk_io,
        "docker": _docker_delta(docker0, docker1, elapsed, mem["total"]),
        "docker_ctl": _DOCKER.status(),
        "gpu": gpu,
        "gpu_ctl": _GPU.status(),
        "temps": temps,
        "abnormal": _ABNORMAL.report(),
        "net": {
            "rx_rate": max(rx1 - rx0, 0) / elapsed,
            "tx_rate": max(tx1 - tx0, 0) / elapsed,
        },
        "tasks": {
            "total": len(procs1),
            "running": states.get("R", 0),
            "sleeping": states.get("S", 0) + states.get("I", 0),
            "zombie": states.get("Z", 0),
            "threads": threads,
        },
        "processes": processes,
    }
    return _android_sections(out), cur


def _android_sections(sample):
    """Add the phone-only sections to a report (GPS, battery, cellular, Wi-Fi,
    the CPU clock, and what Android wouldn't let us read).

    In agent mode the sampling threads have these ready. Without them (--once,
    or the first report before they have answered) the readings are taken
    inline instead, so a single sample still shows what the phone reports -
    even though that makes --once take as long as a cold GPS fix.
    """
    if not IS_ANDROID:
        return sample
    live = _ANDROID.probe().info_running()
    if not live:
        _ANDROID.sample_info()
    sample.update(_ANDROID.report())
    if not live and _ANDROID.ok.get("location"):
        fix, err = _one_fix()
        sample["location"] = {"fixes": [fix] if fix else [], "error": err,
                              "throttled": False, "dropped": 0}
    return sample


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Treat redirects as errors: never resend the token elsewhere, and don't
    mistake an SSO login page for a successful report."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code,
            "redirected to %s - is /api/ingest excluded from your SSO proxy?" % newurl.split("?")[0],
            headers, fp,
        )


def _post(opener, url, token, payload, timeout=15):
    """Send one report; returns the server's JSON reply (a dict, maybe empty)."""
    body = json.dumps(payload, separators=(",", ":")).encode()
    req = urllib.request.Request(
        url.rstrip("/") + "/api/ingest",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
            "User-Agent": "serverstats-agent/" + VERSION,
        },
    )
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(65536)
    try:
        reply = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return {}
    return reply if isinstance(reply, dict) else {}


# -- disk scan -----------------------------------------------------------------
#
# "Where did my disk space go?" Click Scan on a host's page and the server answers
# that host's next report with {"scan": {"id", "path", "cross_fs"}}. The agent then
# walks that folder in a background thread, at low priority, and posts what it
# found back to /api/ingest (so there is no new endpoint to let past your SSO
# proxy). Nothing is scanned unless someone asks, and the agent only reads
# names, sizes and dates: never file contents. It runs as the agent's own
# unprivileged user, so folders that user can't open are counted and reported
# as unreadable rather than skipped silently. Where install.sh has set up the
# root scan helper (below), the agent asks that to do the walking instead, so
# nothing on the disk is out of reach; the agent itself stays unprivileged.
#
# What comes back is small enough to keep forever: a tree holding only the
# folders and files of 256 KiB or more (smaller ones are folded into a
# "smaller items" entry per folder), the largest files, and totals per
# extension. Sizes are space on disk (allocated blocks), like WizTree's
# "Allocated"; Windows has no block count here, so it is the size rounded up to
# 4 KiB clusters.

SCAN_KEEP_MIN = 256 * 1024         # smaller files and folders are folded into their parent
SCAN_MAX_NODES = 12000             # nodes in the reported tree
SCAN_MAX_DEPTH = 48                # deeper levels are folded into their folder
SCAN_MAX_BYTES = 3 * 1024 * 1024   # whole result; the server accepts 4 MiB
SCAN_TOP_FILES = 1000
SCAN_MAX_EXTS = 200
SCAN_MAX_SECONDS = 2 * 3600
SCAN_PROGRESS_SECONDS = 5
SCAN_EXAMPLES = 100                # unreadable folders / skipped mounts named in the result
# Inhibitors: a scan must never be the thing that hurts the host it is measuring.
SCAN_LIVE_NODES = 50000            # finished nodes held while walking; above this the cut-off rises
SCAN_MAX_WALK_DEPTH = 200          # every open folder holds a file descriptor
SCAN_MAX_HARDLINKS = 200000        # hard-linked files remembered so each is counted once
SCAN_MAX_RSS = 192 * 1024 * 1024   # memory growth a scan may cause before it sheds detail
SCAN_LOAD_FACTOR = 2.0             # pause while the 1-minute load is above this many times the CPU count
SCAN_MAX_PAUSE = 900               # seconds a scan may spend paused for load in total
_REPARSE_POINT = 0x400             # Windows junctions, mount points, cloud placeholders...


def _human(n):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return "%d %s" % (n, unit)
        n //= 1024


def _clean(s):
    """A name that is valid UTF-8 (file names can hold bytes that aren't)."""
    return s.encode("utf-8", "replace").decode("utf-8")


def _rss():
    """This process's resident memory in bytes, or None where it can't be read."""
    try:
        if IS_WINDOWS:
            import ctypes
            from ctypes import wintypes

            class _Counters(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
                    (n, ctypes.c_size_t) for n in ("peak_ws", "ws", "q1", "q2", "q3", "q4", "pagefile", "peak_pagefile")]

            kernel = ctypes.windll.kernel32
            kernel.GetCurrentProcess.restype = wintypes.HANDLE
            kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Counters), wintypes.DWORD]
            counters = _Counters()
            counters.cb = ctypes.sizeof(counters)
            if kernel.K32GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
                return counters.ws
            return None
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except Exception:
        return None


def _host_busy():
    """True while the machine is much busier than the scan should add to (Linux only)."""
    try:
        return os.getloadavg()[0] > (os.cpu_count() or 1) * SCAN_LOAD_FACTOR
    except (AttributeError, OSError):
        return False


class _Frame(object):
    """One folder being walked."""

    __slots__ = ("name", "path", "it", "alloc", "apparent", "files", "big", "kids",
                 "sub_alloc", "sub_apparent", "sub_files", "small_alloc", "small_apparent",
                 "small_files", "small_dirs")

    def __init__(self, name, path, it):
        self.name, self.path, self.it = name, path, it
        self.alloc = self.apparent = self.files = 0              # files directly in this folder
        self.big = []                                            # (alloc, apparent, name, mtime) worth naming
        self.kids = []                                           # finished subfolder nodes worth keeping
        self.sub_alloc = self.sub_apparent = self.sub_files = 0  # everything in subfolders
        self.small_alloc = self.small_apparent = self.small_files = self.small_dirs = 0  # folded subfolders


class _Cancelled(Exception):
    pass


class _Scan(object):
    def __init__(self, path, cross_fs, stop, progress=None):
        self.path, self.cross_fs, self.stop, self.progress = path, cross_fs, stop, progress
        self.files = self.dirs = self.links = self.unreadable = self.too_deep = 0
        self.alloc = self.apparent = 0
        self.unreadable_paths, self.skipped_mounts = [], []
        self.top = []        # min-heap of (alloc, apparent, path, mtime)
        self.exts = {}       # extension -> [alloc, apparent, files]
        self.seen = set()    # (device, inode) of hard-linked files already counted
        self.current = path
        self.truncated = None
        self.keep_min = SCAN_KEEP_MIN  # rises when the walk holds too much (see _compact)
        self.live = 0                  # finished nodes currently held
        self.notes = []
        self.paused = 0.0
        self.rss0 = _rss()
        self.shed_at = 0               # entry count at the last compaction

    # -- walking ---------------------------------------------------------------

    def run(self):
        root_stat = os.lstat(self.path)
        if not stat.S_ISDIR(root_stat.st_mode):
            raise ValueError("not a folder: %s" % self.path)
        self.root_dev = root_stat.st_dev
        deadline = time.monotonic() + SCAN_MAX_SECONDS
        root = _Frame(_clean(self.path), self.path, os.scandir(self.path))
        stack = [root]
        result = None
        n = 0
        while stack:
            n += 1
            if n % 256 == 0:
                if self.stop.is_set():
                    raise _Cancelled()
                if time.monotonic() > deadline:
                    self.truncated = "stopped after %d hours; the totals are partial" % (SCAN_MAX_SECONDS // 3600)
                    break
                time.sleep(0.002)  # be gentle on the disk
                if self.live > SCAN_LIVE_NODES:
                    self._compact(stack)
                if n % 2048 == 0:
                    self._check_memory(stack, n)
                    self._wait_while_busy()
                    if self.progress is not None:
                        self.progress(self)
            frame = stack[-1]
            try:
                entry = next(frame.it)
            except StopIteration:
                result = self._finish(stack)
                continue
            except OSError:
                self._unreadable(frame.path)
                result = self._finish(stack)
                continue
            self._visit(entry, frame, stack)
        while stack:  # stopped early: close what is open so the partial result is whole
            result = self._finish(stack)
        return result

    def _unreadable(self, path):
        self.unreadable += 1
        if len(self.unreadable_paths) < SCAN_EXAMPLES:
            self.unreadable_paths.append(_clean(path))

    def _visit(self, entry, frame, stack):
        try:
            if entry.is_symlink():
                self.links += 1
                return
            is_dir = entry.is_dir(follow_symlinks=False)
            st = entry.stat(follow_symlinks=False)
        except OSError:
            self._unreadable(entry.path)
            return
        if is_dir:
            if IS_WINDOWS:
                if getattr(st, "st_file_attributes", 0) & _REPARSE_POINT:
                    self.links += 1  # junctions and mount points: never followed
                    return
            elif not self.cross_fs and st.st_dev != self.root_dev:
                if len(self.skipped_mounts) < SCAN_EXAMPLES:
                    self.skipped_mounts.append(_clean(entry.path))
                return
            if len(stack) >= SCAN_MAX_WALK_DEPTH:
                self.too_deep += 1  # not entered: every open folder holds a file descriptor
                return
            try:
                it = os.scandir(entry.path)
            except OSError:
                self._unreadable(entry.path)
                return
            self.dirs += 1
            self.current = entry.path
            stack.append(_Frame(_clean(entry.name), entry.path, it))
            return
        if not stat.S_ISREG(st.st_mode):
            return
        if not IS_WINDOWS and st.st_nlink > 1:
            key = (st.st_dev, st.st_ino)
            if key in self.seen:
                return  # another name for a file already counted
            if len(self.seen) < SCAN_MAX_HARDLINKS:
                self.seen.add(key)
            else:
                self._note("more than %d hard-linked files: some may be counted more than once" % SCAN_MAX_HARDLINKS)
        apparent = st.st_size
        blocks = getattr(st, "st_blocks", None)
        alloc = blocks * 512 if blocks is not None else ((apparent + 4095) // 4096) * 4096
        self.files += 1
        self.alloc += alloc
        self.apparent += apparent
        frame.alloc += alloc
        frame.apparent += apparent
        frame.files += 1
        mtime = int(st.st_mtime)
        if alloc >= self.keep_min:
            frame.big.append((alloc, apparent, entry.name, mtime))
            if len(frame.big) > 64:
                frame.big.sort(reverse=True)
                del frame.big[32:]
        if len(self.top) < SCAN_TOP_FILES:
            heapq.heappush(self.top, (alloc, apparent, entry.path, mtime))
        elif alloc > self.top[0][0]:
            heapq.heapreplace(self.top, (alloc, apparent, entry.path, mtime))
        ext = os.path.splitext(entry.name)[1].lower()[:24] or "(none)"
        row = self.exts.get(ext)
        if row is None:
            row = self.exts.get("(other)") if len(self.exts) >= 20000 else None
            if row is None:
                row = self.exts[ext] = [0, 0, 0]
        row[0] += alloc
        row[1] += apparent
        row[2] += 1

    def _finish(self, stack):
        """Close the innermost folder: build its node and hand its totals to its parent."""
        frame = stack.pop()
        try:
            frame.it.close()
        except Exception:
            pass
        kept = sorted((b for b in frame.big if b[0] >= self.keep_min), reverse=True)[:32]
        kept_alloc = sum(k[0] for k in kept)
        kept_apparent = sum(k[1] for k in kept)
        alloc = frame.alloc + frame.sub_alloc
        apparent = frame.apparent + frame.sub_apparent
        files = frame.files + frame.sub_files
        kids = list(frame.kids) + [
            {"n": _clean(name), "t": "f", "s": a, "a": p, "f": 1, "m": m} for a, p, name, m in kept]
        folded = frame.files - len(kept) + frame.small_dirs
        other_files = frame.files - len(kept) + frame.small_files
        if folded > 0 or other_files > 0:
            kids.append({"t": "o", "s": frame.alloc - kept_alloc + frame.small_alloc,
                         "a": frame.apparent - kept_apparent + frame.small_apparent,
                         "f": other_files, "k": folded})
        kids.sort(key=lambda k: k["s"], reverse=True)
        node = {"n": frame.name, "t": "d", "s": alloc, "a": apparent, "f": files}
        if len(kids) > 1 or (kids and kids[0]["t"] != "o"):
            node["c"] = kids
        if not stack:
            return node
        parent = stack[-1]
        parent.sub_alloc += alloc
        parent.sub_apparent += apparent
        parent.sub_files += files
        self.live += len(kids)
        if alloc >= self.keep_min:
            parent.kids.append(node)
        else:
            parent.small_alloc += alloc
            parent.small_apparent += apparent
            parent.small_files += files
            parent.small_dirs += 1
        return node

    # -- inhibitors ------------------------------------------------------------------

    def _note(self, text):
        if text not in self.notes:
            self.notes.append(text)

    def _compact(self, stack):
        """Hold less: raise the size below which finished folders are folded away, and apply it to
        everything already held. Totals stay exact; only the detail shown gets coarser."""
        while True:
            self.keep_min *= 2
            live = 0
            for frame in stack:
                keep = []
                for kid in frame.kids:
                    if kid["s"] < self.keep_min:
                        frame.small_alloc += kid["s"]
                        frame.small_apparent += kid["a"]
                        frame.small_files += kid["f"]
                        frame.small_dirs += 1
                    else:
                        _shrink_tree(kid, self.keep_min)
                        keep.append(kid)
                frame.kids = keep
                frame.big = [b for b in frame.big if b[0] >= self.keep_min]
                live += len(frame.big) + sum(_count_nodes(k) for k in keep)
            self.live = live
            if live <= SCAN_LIVE_NODES // 2 or self.keep_min >= 1 << 40:
                break

    def _check_memory(self, stack, n):
        rss = _rss()
        if rss is None or self.rss0 is None:
            return
        grown = rss - self.rss0
        if grown > SCAN_MAX_RSS * 1.5:
            raise MemoryError("stopped: the scan was using %d MiB of memory, over its %d MiB limit"
                              % (grown // 1048576, SCAN_MAX_RSS // 1048576))
        if grown > SCAN_MAX_RSS and n - self.shed_at > 20000:
            self.shed_at = n
            self._compact(stack)

    def _wait_while_busy(self):
        """Hold off while the host is under heavy load, up to SCAN_MAX_PAUSE seconds in all."""
        while self.paused < SCAN_MAX_PAUSE and _host_busy():
            if self.stop.wait(1.0):
                raise _Cancelled()
            self.paused += 1.0
            if self.progress is not None:
                self.progress(self)

    # -- the result ------------------------------------------------------------------

    def _usage(self):
        try:
            if IS_WINDOWS:
                import shutil
                total, used, free = shutil.disk_usage(self.path)
            else:
                v = os.statvfs(self.path)
                total, free = v.f_blocks * v.f_frsize, v.f_bavail * v.f_frsize
                used = (v.f_blocks - v.f_bfree) * v.f_frsize
            return {"total": total, "used": used, "free": free}
        except Exception:
            return None

    def result(self, tree, started, finished):
        exts = sorted(self.exts.items(), key=lambda kv: kv[1][0], reverse=True)
        keep, rest = exts[:SCAN_MAX_EXTS], exts[SCAN_MAX_EXTS:]
        rows = [[_clean(k), v[0], v[1], v[2]] for k, v in keep]
        if rest:
            rows.append(["(other)", sum(v[0] for _, v in rest), sum(v[1] for _, v in rest), sum(v[2] for _, v in rest)])
        notes = list(self.notes)
        if self.keep_min > SCAN_KEEP_MIN:
            notes.append("this filesystem is very large: items under %s were folded away to keep the agent's memory low"
                         % _human(self.keep_min))
        if self.paused >= 1:
            notes.append("paused for %d s in total while the host was busy" % self.paused)
        if self.too_deep:
            notes.append("%d folder%s nested more than %d levels deep %s not entered"
                         % (self.too_deep, "" if self.too_deep == 1 else "s", SCAN_MAX_WALK_DEPTH,
                            "was" if self.too_deep == 1 else "were"))
        out = {
            "path": _clean(self.path), "started": started, "finished": finished,
            "cross_fs": self.cross_fs, "windows": IS_WINDOWS,
            "alloc": self.alloc, "apparent": self.apparent, "files": self.files, "dirs": self.dirs + 1,
            "links": self.links, "unreadable": self.unreadable,
            "unreadable_paths": self.unreadable_paths, "skipped_mounts": self.skipped_mounts,
            "truncated": self.truncated, "notes": notes, "fs": self._usage(), "root": _is_root(),
            "tree": tree, "exts": rows,
            "top": [[_clean(p), a, ap, m] for a, ap, p, m in sorted(self.top, reverse=True)],
        }
        _fit_scan(out, self.keep_min)
        return out


def _count_nodes(root):
    n, todo = 0, [root]
    while todo:
        node = todo.pop()
        n += 1
        todo.extend(node.get("c") or ())
    return n


def _shrink_tree(root, threshold):
    """Fold nodes smaller than `threshold` (and anything deeper than SCAN_MAX_DEPTH) into "smaller items"."""
    todo = [(root, 0)]
    while todo:
        node, depth = todo.pop()
        kids = node.get("c")
        if not kids:
            continue
        if depth >= SCAN_MAX_DEPTH:
            del node["c"]
            continue
        keep, other = [], None
        for k in kids:
            if k["t"] != "o" and k["s"] >= threshold:
                keep.append(k)
                continue
            if other is None:
                other = {"t": "o", "s": 0, "a": 0, "f": 0, "k": 0}
            other["s"] += k["s"]
            other["a"] += k["a"]
            other["f"] += k["f"]
            other["k"] += k.get("k", 1) if k["t"] == "o" else 1
        if other is not None:
            keep.append(other)
        if len(keep) == 1 and keep[0]["t"] == "o":
            del node["c"]  # nothing worth showing below here
            continue
        node["c"] = keep
        todo.extend((k, depth + 1) for k in keep if k["t"] == "d")


def _fit_scan(result, threshold=SCAN_KEEP_MIN):
    """Raise the size below which things are folded away until the result is small enough."""
    _shrink_tree(result["tree"], threshold)  # also applies the depth limit
    while True:
        size = len(json.dumps(result, separators=(",", ":")))
        if _count_nodes(result["tree"]) <= SCAN_MAX_NODES and size <= SCAN_MAX_BYTES:
            break
        threshold *= 2
        if threshold > 1 << 50:
            result["top"] = result["top"][:100]
            result["unreadable_paths"] = result["skipped_mounts"] = []
            break
        _shrink_tree(result["tree"], threshold)
    result["keep_min"] = threshold


class _Scanner(object):
    """Runs at most one scan at a time, in a background thread."""

    def __init__(self):
        self.thread = None
        self.stop = threading.Event()
        self.current = None  # id of the scan in progress

    def maybe_start(self, opener, url, token, req):
        """Start the scan the server asked for, unless one is already running."""
        sid, path = req.get("id"), req.get("path")
        if not isinstance(sid, int) or isinstance(sid, bool) or not isinstance(path, str) or not path:
            return
        if sid == self.current or (self.thread is not None and self.thread.is_alive()):
            return  # the server offers it on every report until it hears we're running
        self.stop = threading.Event()
        self.current = sid
        self.thread = threading.Thread(
            target=self._run, name="disk-scan", daemon=True,
            args=(opener, url, token, sid, path, req.get("cross_fs") is True, self.stop))
        self.thread.start()

    def _run(self, opener, url, token, sid, path, cross_fs, stop):
        started = time.time()
        print("disk scan %d of %s started" % (sid, path), flush=True)
        try:
            os.nice(10)  # on Linux this lowers just this thread's priority
        except (AttributeError, OSError):
            pass
        last = [time.monotonic()]

        def post_progress(info, force=False):
            now = time.monotonic()
            if not force and now - last[0] < SCAN_PROGRESS_SECONDS:
                return
            last[0] = now
            try:
                reply = _post(opener, url, token, {"scan_progress": dict(_progress_info(info), id=sid)})
                if reply.get("cancel"):
                    stop.set()
            except Exception:
                pass  # the server being briefly away doesn't stop a scan

        payload = {"id": sid}
        try:
            if not os.path.isabs(path):
                raise ValueError("the path must be absolute")
            post_progress({"current": path}, force=True)  # tells the server we're on it, so it stops offering the request
            via = _scan_via_helper(path, cross_fs, stop, post_progress)
            if via is None:  # no root helper on this host: scan as the agent's own user
                scan = _Scan(path, cross_fs, stop, lambda s, force=False: post_progress(_scan_info(s), force))
                tree = scan.run()
                payload["result"] = scan.result(tree, started, time.time())
            elif via[0] == "result":
                payload["result"] = via[1]
            elif via[0] == "cancelled":
                payload["cancelled"] = True
            else:
                payload["error"] = via[1]
        except _Cancelled:
            payload["cancelled"] = True
        except Exception as e:
            payload["error"] = _clean("%s: %s" % (type(e).__name__, e))[:300]
        for attempt in range(4):
            try:
                _post(opener, url, token, {"scan_result": payload}, timeout=120)
                break
            except urllib.error.HTTPError as e:
                print("server rejected the scan: HTTP %d %s" % (e.code, e.reason), file=sys.stderr, flush=True)
                if not _transient(e.code):
                    break
            except Exception as e:
                print("couldn't send the scan: %s" % e, file=sys.stderr, flush=True)
            time.sleep(5 * (attempt + 1))
        print("disk scan %d finished%s" % (sid, " (cancelled)" if payload.get("cancelled") else
                                         " with an error" if payload.get("error") else ""), flush=True)


def _scan_info(scan):
    return {"files": scan.files, "dirs": scan.dirs, "bytes": scan.alloc,
            "unreadable": scan.unreadable, "current": scan.current}


def _progress_info(info):
    """A progress report with only plain numbers and a short string, whoever produced it."""
    def num(v):
        return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0
    return {"files": num(info.get("files")), "dirs": num(info.get("dirs")), "bytes": num(info.get("bytes")),
            "unreadable": num(info.get("unreadable")), "current": _clean(str(info.get("current") or ""))[:300]}


# -- the root scan helper ------------------------------------------------------
#
# A scan can only count what its user can open, and the agent is deliberately
# unprivileged. So install.sh also sets up this small second service. It runs
# the *installed* code (never a remote update) as root, with only the
# capability to read directories and files it doesn't own (not to write or
# change anything), no network, and a read-only view of the filesystem. It does
# one thing: on request, it walks a folder, reading names, sizes and dates. It
# never opens a file. The agent talks to it over a Unix socket that only the
# agent's group can reach, much like the Docker helper below. If no helper is
# installed, the agent scans as itself.
#
# Protocol: the client sends one JSON line {"v": 1, "path": "/", "cross_fs": false}.
# The helper answers with JSON lines: any number of {"progress": {...}}, then
# one {"result": {...}}, {"cancelled": true} or {"error": "..."}. Closing the
# connection cancels the scan. One scan runs at a time.

SCAN_HELPER_SOCK = os.environ.get("SERVERSTATS_SCAN_HELPER", "/run/serverstats-scan/scan.sock")
SCAN_HELPER_PROTOCOL = 1
SCAN_HELPER_MAX_REPLY = 8 * 1024 * 1024
SCAN_HELPER_PROGRESS_SECONDS = 2
SCAN_HELPER_SILENCE = 120  # seconds without a word from the helper before the agent gives up on it


def _is_root():
    """True when this process runs as root; None where that doesn't apply (Windows)."""
    try:
        return os.geteuid() == 0
    except AttributeError:
        return None


def _scan_request_error(req):
    """Why a request to the helper isn't acceptable, or None."""
    if not isinstance(req, dict) or req.get("v") != SCAN_HELPER_PROTOCOL:
        return "unsupported request: this helper speaks protocol %d (re-run the installer to update it)" % SCAN_HELPER_PROTOCOL
    path = req.get("path")
    if not isinstance(path, str) or not 0 < len(path) <= 1024 or not os.path.isabs(path) \
            or any(ord(c) < 32 for c in path):
        return "the path must be an absolute folder path"
    if not isinstance(req.get("cross_fs"), bool):
        return "cross_fs must be true or false"
    return None


class _ScanHelper(object):
    def __init__(self, path):
        self.path = path
        self.server = None
        self.busy = threading.Lock()

    def bind(self):
        try:
            os.unlink(self.path)
        except OSError:
            pass
        old = os.umask(0o117)  # created as 0660 from the start: the agent's group and nobody else
        try:
            self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.server.bind(self.path)
        finally:
            os.umask(old)
        os.chmod(self.path, 0o660)
        self.server.listen(4)

    def serve_forever(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return  # closed
            threading.Thread(target=self._handle, args=(conn,), name="scan-client", daemon=True).start()

    def close(self):
        try:
            self.server.close()
            os.unlink(self.path)
        except OSError:
            pass

    @staticmethod
    def _send(conn, obj):
        conn.sendall(json.dumps(obj, separators=(",", ":")).encode() + b"\n")

    def _handle(self, conn):
        try:
            conn.settimeout(10)
            line = b""
            while b"\n" not in line:
                if len(line) >= 4096:
                    self._send(conn, {"error": "request too long"})
                    return
                chunk = conn.recv(4096 - len(line))
                if not chunk:
                    return
                line += chunk
            try:
                req = json.loads(line.split(b"\n", 1)[0].decode("utf-8"))
            except ValueError:
                self._send(conn, {"error": "unreadable request"})
                return
            why = _scan_request_error(req)
            if why:
                self._send(conn, {"error": why})
                return
            if not self.busy.acquire(False):
                self._send(conn, {"error": "another scan is already running on this host"})
                return
            try:
                conn.settimeout(None)
                self._scan(conn, req["path"], req["cross_fs"])
            finally:
                self.busy.release()
        except OSError:
            pass
        finally:
            try:
                conn.shutdown(socket.SHUT_RDWR)  # also wakes the thread waiting for a cancel
            except OSError:
                pass
            conn.close()

    def _scan(self, conn, path, cross_fs):
        stop = threading.Event()

        def watch():  # the client hanging up cancels the scan
            try:
                conn.recv(1)
            except OSError:
                pass
            stop.set()

        threading.Thread(target=watch, name="scan-watch", daemon=True).start()
        last = [0.0]

        def progress(scan, force=False):
            now = time.monotonic()
            if not force and now - last[0] < SCAN_HELPER_PROGRESS_SECONDS:
                return
            last[0] = now
            try:
                self._send(conn, {"progress": _scan_info(scan)})
            except OSError:
                stop.set()

        try:
            os.nice(10)
        except (AttributeError, OSError):
            pass
        try:
            started = time.time()
            scan = _Scan(path, cross_fs, stop, progress)
            progress(scan, force=True)
            tree = scan.run()
            reply = {"result": scan.result(tree, started, time.time())}
        except _Cancelled:
            reply = {"cancelled": True}
        except Exception as e:
            reply = {"error": _clean("%s: %s" % (type(e).__name__, e))[:300]}
        try:
            conn.settimeout(120)
            self._send(conn, reply)
        except OSError:
            pass


def serve_scan_helper(path):
    helper = _ScanHelper(path)
    helper.bind()
    print("serverstats scan helper %s listening on %s (running as uid %s)" % (VERSION, path, os.geteuid()), flush=True)
    helper.serve_forever()


def _scan_via_helper(path, cross_fs, stop, on_progress):
    """Have the root scan helper scan `path`.

    Returns ("result", dict), ("cancelled", None) or ("error", message), or None
    when there is no helper this agent can reach (the caller then scans itself).
    """
    if IS_WINDOWS or not os.path.exists(SCAN_HELPER_SOCK):
        return None
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(5)
        try:
            sock.connect(SCAN_HELPER_SOCK)
        except OSError:
            return None  # not running, or not for us (no permission)
        sock.sendall(json.dumps({"v": SCAN_HELPER_PROTOCOL, "path": path, "cross_fs": cross_fs}).encode() + b"\n")
        sock.settimeout(1.0)
        buf, quiet = bytearray(), time.monotonic()
        while True:
            if stop.is_set():
                return ("cancelled", None)
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                if time.monotonic() - quiet > SCAN_HELPER_SILENCE:
                    return ("error", "the scan helper stopped responding")
                continue
            if not chunk:
                return ("error", "the scan helper closed the connection without a result")
            quiet = time.monotonic()
            buf += chunk
            if len(buf) > SCAN_HELPER_MAX_REPLY:
                return ("error", "the scan helper's reply was too large")
            while True:
                nl = buf.find(b"\n")
                if nl < 0:
                    break
                line = bytes(buf[:nl])
                del buf[:nl + 1]
                try:
                    msg = json.loads(line.decode("utf-8", "replace"))
                except ValueError:
                    return ("error", "the scan helper sent a reply that couldn't be read")
                if not isinstance(msg, dict):
                    return ("error", "the scan helper sent an unexpected reply")
                if isinstance(msg.get("progress"), dict):
                    on_progress(msg["progress"])
                elif isinstance(msg.get("result"), dict):
                    return ("result", msg["result"])
                elif msg.get("cancelled") is True:
                    return ("cancelled", None)
                elif "error" in msg:
                    return ("error", _clean(str(msg["error"]))[:300])
    except OSError as e:
        return ("error", _clean("couldn't talk to the scan helper: %s" % e)[:300])
    finally:
        sock.close()


_SCANNER = _Scanner()


# -- remote updates ------------------------------------------------------------
#
# When you click "Update agent" in the UI, the server answers the next report
# with {"update": {"version", "sha256"}}. The agent downloads the new code from
# the same server, checks it against that hash, saves it in its own state
# directory and restarts into it. It still runs as the same unprivileged user.
# NOTE: this trusts the server - whoever controls it can push code to agents
# that have updates enabled (the default; install with --no-updates to refuse).
# The installed copy stays in place: if an update fails to start three times,
# the agent drops it and falls back to the installed version.

MAX_UPDATE_ATTEMPTS = 3
_VERSION_RE = re.compile(r'^VERSION = "([0-9.]+)"', re.M)


def _version_tuple(v):
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return ()


def _state_dir():
    d = os.environ.get("STATE_DIRECTORY") or os.environ.get("SERVERSTATS_STATE_DIR")
    return d.split(":")[0] if d else None


def updates_enabled():
    if IS_WINDOWS:  # os.exec* doesn't replace a process there; rerun install.ps1 to update
        return False
    if IS_ANDROID:
        # Off on phones, as on Windows: updating means rerunning install-termux.sh,
        # so the server can never hand code to a phone.
        return False
    d = _state_dir()
    return os.environ.get("SERVERSTATS_UPDATES", "1") != "0" and bool(d) and os.access(d, os.W_OK)


def _update_paths():
    d = _state_dir()
    return os.path.join(d, "serverstats_agent.py"), os.path.join(d, "update-attempts")


def _write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def maybe_run_updated_copy(argv):
    """At startup: hand over to a newer, downloaded copy if there is one."""
    if os.environ.get("SERVERSTATS_RUNNING_UPDATE") or not updates_enabled():
        return
    code_path, attempts_path = _update_paths()
    try:
        code = _read(code_path)
    except OSError:
        return
    m = _VERSION_RE.search(code)
    if not m or _version_tuple(m.group(1)) <= _version_tuple(VERSION):
        os.remove(code_path)  # stale: the installed version is as new or newer
        return
    try:
        attempts = int(_read(attempts_path).strip() or 0)
    except (OSError, ValueError):
        attempts = 0
    if attempts >= MAX_UPDATE_ATTEMPTS:
        print("update to %s failed to start %d times; using installed %s" % (m.group(1), attempts, VERSION),
              file=sys.stderr, flush=True)
        os.replace(code_path, code_path + ".failed")  # remembered, so it isn't retried
        return
    _write(attempts_path, str(attempts + 1))
    os.environ["SERVERSTATS_RUNNING_UPDATE"] = "1"
    os.environ.setdefault("SERVERSTATS_ENTRY", os.path.abspath(sys.argv[0]))
    os.execv(sys.executable, [sys.executable, code_path] + list(argv))


_healthy = False


def _mark_update_healthy():
    """The updated copy reported successfully: reset its failed-start count."""
    global _healthy
    if os.environ.get("SERVERSTATS_RUNNING_UPDATE") and not _healthy:
        try:
            _write(_update_paths()[1], "0")
            _healthy = True
        except OSError:
            pass


def failed_update_version():
    """Version of an update that failed to start here, if any."""
    try:
        m = _VERSION_RE.search(_read(_update_paths()[0] + ".failed"))
    except (OSError, TypeError):
        return None
    return m.group(1) if m else None


def _apply_update(opener, url, update, argv):
    version, want = str(update.get("version", "")), str(update.get("sha256", "")).lower()
    if not re.match(r"^[0-9a-f]{64}$", want) or _version_tuple(version) <= _version_tuple(VERSION):
        return
    if version == failed_update_version():
        print("not updating to %s: it failed to start here before" % version, file=sys.stderr, flush=True)
        return
    with opener.open(url.rstrip("/") + "/api/agent/serverstats_agent.py", timeout=30) as resp:
        code = resp.read(4 * 1024 * 1024)
    if hashlib.sha256(code).hexdigest() != want:
        raise ValueError("downloaded update doesn't match the announced hash")
    text = code.decode("utf-8")
    compile(text, "serverstats_agent.py", "exec")  # refuse anything that isn't valid Python
    code_path, attempts_path = _update_paths()
    _write(code_path, text)
    _write(attempts_path, "0")
    print("updating %s -> %s" % (VERSION, version), flush=True)
    entry = os.environ.get("SERVERSTATS_ENTRY") or os.path.abspath(sys.argv[0])
    env = dict(os.environ)
    env.pop("SERVERSTATS_RUNNING_UPDATE", None)
    os.execve(sys.executable, [sys.executable, entry] + list(argv), env)


# -- keeping reports while the server is away ---------------------------------
#
# When the server can't be reached the agent keeps measuring and stores a slim
# copy of each report (only what the history charts use: no processes, Docker
# or GPU data). Once a live report gets through again it sends the saved ones,
# oldest first, in chunks. It only does this if the server says it understands
# them ("backfill" in its reply to a normal report), so an older server is
# never sent something it would mistake for a live report.

BUFFER_MAX_HOURS = 48
BUFFER_MAX_ITEMS = 20000
# On a phone the 48 hours is the limit that should bite, not a count: a drone
# relay buffers GPS fixes every 5 seconds alongside the usual reports, and a
# count cap would quietly cut the track short. This is set high enough that
# hours x 3600 / interval is always the smaller of the two.
ANDROID_BUFFER_MAX_ITEMS = 100000
BACKFILL_CHUNK = 500
# The phone-only sections of a report, kept in buffered reports too.
PHONE_SECTIONS = ("location", "battery", "cellular", "wifi", "cpu_clock", "android")


def _slim(sample):
    """What the server can still store from a report, and nothing else.

    Normally that's what the history charts use. A phone's report keeps its
    phone sections as well: the GPS track is the whole reason a relay buffers,
    and a fix dropped here is a stretch of the route gone for good. The
    temperature list stays trimmed to the sensors the server keeps - the
    hottest CPU one, which the temperature chart draws, and the battery, which
    has its own chart - rather than all 19 of a phone's thermal zones, which
    the server would throw away anyway.
    """
    dio, tasks = sample.get("disk_io") or {}, sample.get("tasks") or {}
    temps = [t for t in sample.get("temps") or []
             if isinstance(t, dict) and isinstance(t.get("temp"), (int, float))]
    pool = [t for t in temps if t.get("kind") == "cpu"] or [t for t in temps if t.get("kind") != "battery"]
    keep = [max(pool, key=lambda t: t["temp"])] if pool else []
    keep += [t for t in temps if t.get("kind") == "battery"][:1]
    out = {
        "collected_at": sample.get("collected_at"),
        "interval": sample.get("interval"),
        "cpu": sample.get("cpu"),
        "memory": sample.get("memory"),
        "load": sample.get("load"),
        "net": sample.get("net"),
        "disk_io": {k: dio.get(k) for k in ("read_rate", "write_rate", "util")},
        "tasks": {k: tasks.get(k) for k in ("total", "threads")},
        "disks": [{k: d.get(k) for k in ("mount", "device", "fs", "total", "used", "free", "percent")}
                  for d in sample.get("disks") or [] if isinstance(d, dict)],
        "temps": keep,
    }
    if sample.get("platform") == "android":
        out["platform"] = "android"
        for key in PHONE_SECTIONS:
            if sample.get(key) is not None:
                out[key] = sample[key]
    return out


class _Backlog(object):
    """A queue of slim reports, mirrored to a JSON-lines file readable only by
    this user so a restart or a reboot doesn't lose it. Without a usable file it
    simply lives in memory.

    Two limits, oldest dropped first: `max_age` seconds (the one that's meant to
    bite) and `limit` items (a backstop against an absurd interval).

    Nothing here is ever rewritten in place. A new report is one appended line,
    flushed to the phone's flash before the call returns, so a process that is
    killed - or a phone whose battery dies - loses at most the line it was
    writing, and a half-written last line is skipped when the file is read back.
    Trimming goes through a temporary file and a rename, so a crash mid-trim
    leaves either the old file or the new one, never a mangled one.
    """

    def __init__(self, limit, path=None, max_age=None):
        self.limit = max(int(limit), 1)
        self.max_age = max_age
        self.path = path
        self.items = collections.deque()
        self.dropped = 0  # reports that aged out or overflowed, never sent
        self._lines = 0   # lines in the file, which may run a little ahead of the queue
        if path:
            self._load()

    def __len__(self):
        return len(self.items)

    def _load(self):
        try:
            with open(self.path, "r") as f:
                lines = f.read().splitlines()
        except OSError:
            lines = []
        kept = 0
        for line in lines:
            try:
                item = json.loads(line)
            except ValueError:
                continue  # junk, or the half-written line a kill left behind
            if isinstance(item, dict):
                self.items.append(item)
                kept += 1
        self._trim()
        if kept != len(lines) or len(self.items) != kept:  # junk, surplus or aged-out lines
            self._rewrite()
        else:
            self._lines = len(lines)

    def _trim(self, now=None):
        """Drop the oldest reports that are past either limit. Returns how many."""
        gone = 0
        if self.max_age:
            now = time.time() if now is None else now
            oldest = now - self.max_age
            while self.items:
                at = self.items[0].get("collected_at")
                # A report with no time of its own can't be aged out; the count
                # limit is what bounds it.
                if not isinstance(at, (int, float)) or isinstance(at, bool) or at >= oldest:
                    break
                self.items.popleft()
                gone += 1
        while len(self.items) > self.limit:
            self.items.popleft()
            gone += 1
        self.dropped += gone
        return gone

    def _rewrite(self):
        if not self.path:
            return
        try:
            if not self.items:
                self._lines = 0
                if os.path.exists(self.path):
                    os.remove(self.path)
                return
            tmp = self.path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                for item in self.items:
                    f.write(json.dumps(item, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)  # either the old file or the new one, never half of one
            self._lines = len(self.items)
        except OSError as e:
            print("cannot save buffered reports to %s: %s (keeping them in memory)" % (self.path, e),
                  file=sys.stderr, flush=True)
            self.path = None

    def add(self, item):
        self.items.append(item)
        aged = self._trim()
        if not self.path:
            return
        if aged or self._lines >= self.limit + max(self.limit // 4, 10):
            self._rewrite()  # the file has outgrown the queue, or reports aged out
            return
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps(item, separators=(",", ":")) + "\n")
                # On disk before this returns: a phone can lose power at any
                # moment, and an unflushed report is a report that never existed.
                f.flush()
                os.fsync(f.fileno())
            self._lines += 1
        except OSError as e:
            print("cannot save buffered reports to %s: %s (keeping them in memory)" % (self.path, e),
                  file=sys.stderr, flush=True)
            self.path = None

    def peek(self, n):
        return list(self.items)[:n]

    def drop(self, n):
        for _ in range(min(n, len(self.items))):
            self.items.popleft()
        self._rewrite()

    def clear(self):
        self.items.clear()
        self._rewrite()


def _make_backlog(hours, interval):
    """The backlog for `hours` of reports (0 turns buffering off -> None).

    The count cap is a backstop; `hours` is the limit that's meant to decide
    what's kept, so on a phone - where a report carries a few GPS fixes as
    well - the cap is set high enough that the hours always come first.
    """
    hours = min(max(hours, 0.0), BUFFER_MAX_HOURS)
    if hours <= 0:
        return None
    cap = ANDROID_BUFFER_MAX_ITEMS if IS_ANDROID else BUFFER_MAX_ITEMS
    limit = max(int(min(hours * 3600.0 / interval, cap)), 1)
    d = os.environ.get("SERVERSTATS_SPOOL_DIR") or _state_dir()
    return _Backlog(limit, os.path.join(d, "backlog.jsonl") if d else None,
                    max_age=hours * 3600.0)


def _transient(code):
    """HTTP answers that mean "the server is away", not "this report is refused"."""
    return code in (408, 425, 429) or code >= 500


def _retry_delay(failures, interval):
    """While buffering, how long to leave the server alone after a failed attempt
    (the agent still measures every interval). Same pacing as the old longer waits."""
    return 0.0 if failures < 3 else max(min(interval * failures, 300.0) - interval, 0.0)


def _flush_backlog(opener, args, backlog, takes):
    """Send one chunk of saved reports. Refused (4xx) -> dropped; not ready -> kept for next time."""
    chunk = backlog.peek(max(min(takes, BACKFILL_CHUNK), 1))
    if not chunk:
        return
    try:
        reply = _post(opener, args.url, args.token, {"backfill": chunk, "sent_at": time.time()})
    except urllib.error.HTTPError as e:
        if _transient(e.code):
            print("server not ready for buffered reports (HTTP %d); will retry" % e.code, file=sys.stderr, flush=True)
        else:
            print("server refused buffered reports (HTTP %d); dropping %d" % (e.code, len(chunk)), file=sys.stderr, flush=True)
            backlog.drop(len(chunk))
        return
    except Exception as e:
        print("sending buffered reports failed: %s; will retry" % e, file=sys.stderr, flush=True)
        return
    backlog.drop(len(chunk))
    print("sent %d buffered report(s), %d left" % (len(chunk), len(backlog)), flush=True)


def run_agent(args, argv):
    if not args.url or not args.token:
        sys.exit("agent mode needs --url and --token (or SERVERSTATS_URL / SERVERSTATS_TOKEN)")
    ctx = ssl.create_default_context(cafile=args.ca_file or None)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirects())
    interval = max(args.interval, 2.0)
    sample = min(args.sample, interval / 2)
    failures = 0
    snapshot = None
    can_update = updates_enabled()
    _ABNORMAL.follow_journal = True   # a long-running agent reports journal errors once each
    if IS_ANDROID:
        # GPS runs at its own cadence on its own thread, and battery/cellular on
        # a second one, so a Termux:API call that takes seconds (or hangs until
        # its timeout) never holds up a report.
        _ANDROID.start(interval, getattr(args, "gps_interval", GPS_INTERVAL))
        print(_ANDROID.startup_line(), flush=True)
    backlog = _make_backlog(getattr(args, "buffer_hours", 0.0), interval)
    takes = None          # reports per chunk the server accepts; None = not heard yet, 0 = it doesn't
    rejected = False      # the last answer was a refusal (bad token, login redirect...), not "away"
    next_attempt = 0.0    # while buffering: don't try the server again before this
    announced = False
    if backlog is not None and len(backlog):
        print("found %d buffered report(s) from before" % len(backlog), flush=True)
    print("serverstats-agent %s reporting to %s every %ss (remote updates %s, %s)"
          % (VERSION, args.url, interval, "on" if can_update else "off",
             "buffering up to %d reports (%gh) while the server is away"
             % (backlog.limit, (backlog.max_age or 0) / 3600.0) if backlog is not None else "no buffering"),
          flush=True)
    while True:
        started = time.monotonic()
        sample_data = None
        try:
            sample_data, snapshot = collect(sample, args.max_procs, snapshot)
            sample_data["interval"] = interval  # lets the server judge staleness
            sample_data["updates"] = can_update
            if can_update:
                sample_data["update_failed"] = failed_update_version()
            if backlog is not None and failures >= 3 and not rejected and takes != 0 and started < next_attempt:
                backlog.add(_slim(sample_data))  # still waiting before the next try
                sample_data = None
            else:
                reply = _post(opener, args.url, args.token, sample_data)
                sample_data = None  # delivered
                if failures:
                    print("reporting recovered after %d failure(s)" % failures, flush=True)
                failures, rejected, announced = 0, False, False
                _mark_update_healthy()
                takes = reply.get("backfill") if isinstance(reply.get("backfill"), int) \
                    and not isinstance(reply.get("backfill"), bool) else 0
                if backlog is not None:
                    if takes <= 0:
                        backlog.clear()  # an older server: it can't use them
                    elif len(backlog):
                        _flush_backlog(opener, args, backlog, takes)
                settings = reply.get("settings")
                if isinstance(settings, dict) and isinstance(settings.get("docker"), bool):
                    if _DOCKER.override != settings["docker"]:
                        print("Docker stats turned %s from the dashboard" % ("on" if settings["docker"] else "off"), flush=True)
                    _DOCKER.override = settings["docker"]
                if isinstance(settings, dict) and isinstance(settings.get("gpu"), bool):
                    if _GPU.override != settings["gpu"]:
                        print("GPU stats turned %s from the dashboard" % ("on" if settings["gpu"] else "off"), flush=True)
                    _GPU.override = settings["gpu"]
                if isinstance(reply.get("scan"), dict):
                    _SCANNER.maybe_start(opener, args.url, args.token, reply["scan"])
                if can_update and isinstance(reply.get("update"), dict):
                    try:
                        _apply_update(opener, args.url, reply["update"], argv)
                    except Exception as e:
                        print("update failed: %s" % e, file=sys.stderr, flush=True)
        except urllib.error.HTTPError as e:
            failures += 1
            rejected = not _transient(e.code)
            print("server rejected report: HTTP %d %s" % (e.code, e.reason), file=sys.stderr, flush=True)
            if e.code in (401, 403):
                print("check the token and that /api/ingest bypasses the auth proxy", file=sys.stderr, flush=True)
        except Exception as e:  # network errors, DNS, TLS...
            failures += 1
            rejected = False
            print("report failed: %s" % e, file=sys.stderr, flush=True)
        if sample_data is not None and backlog is not None and not rejected and takes != 0:
            # An attempt to reach the server just failed: keep this report, try again later.
            if not announced:
                print("buffering reports until the server is back", flush=True)
                announced = True
            backlog.add(_slim(sample_data))
            next_attempt = time.monotonic() + _retry_delay(failures, interval)
        buffering = backlog is not None and failures and not rejected and takes != 0
        # Without buffering: back off gently while the server is unreachable (max 5 minutes).
        # With it we keep measuring every interval and just try the server less often.
        wait = interval if buffering or failures < 3 else min(interval * failures, 300)
        time.sleep(max(wait - (time.monotonic() - started), 0.5))


def enroll(url, name, ca_file=None):
    """Join the server with the join key (SERVERSTATS_JOIN_KEY); print "name token"."""
    key = os.environ.get("SERVERSTATS_JOIN_KEY", "")
    if not url or not key:
        sys.exit("enrolling needs --url and SERVERSTATS_JOIN_KEY")
    ctx = ssl.create_default_context(cafile=ca_file or None)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirects())
    body = json.dumps({"key": key, "name": name, "hostname": socket.gethostname()}).encode()
    req = urllib.request.Request(
        url.rstrip("/") + "/api/enroll", data=body, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "serverstats-agent/" + VERSION},
    )
    try:
        with opener.open(req, timeout=30) as resp:
            reply = json.loads(resp.read(65536).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read(65536).decode("utf-8", "replace")).get("detail")
        except Exception:
            detail = e.reason
        sys.exit("joining failed: HTTP %d %s" % (e.code, detail))
    except Exception as e:
        sys.exit("joining failed: %s" % e)
    if not isinstance(reply, dict) or not re.match(r"^[0-9a-f]{64}$", str(reply.get("token", ""))):
        sys.exit("joining failed: unexpected reply from server")
    print("%s %s" % (reply["name"], reply["token"]))


def _load_env_file(argv):
    """Apply KEY=VALUE lines from --env-file PATH before reading settings.

    Used under OpenRC, where the token must not appear on the command line
    (visible in `ps`); the file is readable only by root and the agent user.
    Variables already set in the environment win.
    """
    path = None
    for i, a in enumerate(argv):
        if a == "--env-file" and i + 1 < len(argv):
            path = argv[i + 1]
        elif a.startswith("--env-file="):
            path = a.split("=", 1)[1]
    if not path:
        return
    try:
        lines = _read(path).splitlines()
    except OSError as e:
        sys.exit("cannot read --env-file %s: %s" % (path, e))
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        os.environ.setdefault(key.strip(), value)


def main():
    _load_env_file(sys.argv[1:])
    env = os.environ.get
    ap = argparse.ArgumentParser(description="ServerStats agent / collector")
    ap.add_argument("--env-file", help="read SERVERSTATS_* settings from this KEY=VALUE file")
    ap.add_argument("--once", action="store_true", help="print one JSON sample to stdout and exit")
    ap.add_argument("--docker-helper", nargs="?", const=DOCKER_HELPER_SOCK, metavar="SOCKET",
                    help="run the Docker helper service (needs Docker access) on SOCKET")
    ap.add_argument("--scan-helper", nargs="?", const=SCAN_HELPER_SOCK, metavar="SOCKET",
                    help="run the root scan helper (read-only disk usage scans for the agent) on SOCKET")
    ap.add_argument("--enroll", metavar="NAME", help="join the server as NAME using SERVERSTATS_JOIN_KEY, print 'name token'")
    ap.add_argument("--url", default=env("SERVERSTATS_URL"), help="server base URL, e.g. https://stats.example.com")
    ap.add_argument("--token", default=env("SERVERSTATS_TOKEN"), help="per-host token from the server config")
    ap.add_argument("--interval", type=float, default=float(env("SERVERSTATS_INTERVAL", "15")), help="seconds between reports")
    ap.add_argument("--sample", type=float, default=1.0, help="CPU sampling window in seconds")
    ap.add_argument("--max-procs", type=int, default=int(env("SERVERSTATS_MAX_PROCS", "500")), help="report at most N processes (0 = all)")
    # A phone defaults to the full 48 hours: it is often offline exactly while
    # it is collecting the track that matters most, and after two days flat its
    # battery is gone anyway.
    ap.add_argument("--buffer-hours", type=float,
                    default=float(env("SERVERSTATS_BUFFER_HOURS", "48" if IS_ANDROID else "24")),
                    help="keep this many hours of reports while the server is away, up to 48 (0 = don't)")
    ap.add_argument("--gps-interval", type=float, default=float(env("SERVERSTATS_GPS_INTERVAL", "5")),
                    help="Android: seconds between GPS fix attempts (its own loop, default 5)")
    ap.add_argument("--ca-file", default=env("SERVERSTATS_CA_FILE"), help="custom CA bundle for self-signed setups")
    ap.add_argument("--log-file", default=env("SERVERSTATS_LOG_FILE"),
                    help="agent mode: write output to this file (rotated at 1 MB) instead of stdout/stderr")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args()

    if args.docker_helper:
        # Always the installed code: the helper never runs a remote update.
        serve_docker_helper(args.docker_helper)
        return
    if args.scan_helper:
        # Always the installed code, like the Docker helper: never a remote update.
        serve_scan_helper(args.scan_helper)
        return
    if args.enroll:
        enroll(args.url, args.enroll, args.ca_file)
        return
    if args.once:
        json.dump(collect(args.sample, args.max_procs)[0], sys.stdout, separators=(",", ":"))
        sys.stdout.write("\n")
        return
    if args.log_file:
        sys.stdout = sys.stderr = _LogFile(args.log_file)
    maybe_run_updated_copy(sys.argv[1:])
    try:
        run_agent(args, sys.argv[1:])
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
