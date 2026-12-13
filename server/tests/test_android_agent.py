"""The Android side of the agent, with Termux:API faked by scripts on PATH.

Nothing here talks to a phone: `termux-location` and friends are small shell
scripts this file writes, so the tests exercise the real subprocess handling -
timeouts, API_ERROR, a command that isn't there - rather than a stubbed one.
"""

import json
import os
import stat
import time
import types

import pytest

import agent_collector as mod


# -- fake Termux:API ---------------------------------------------------------

FIX = {"latitude": 52.37021, "longitude": 4.89516, "altitude": 11.4, "accuracy": 8.0,
       "vertical_accuracy": 3.0, "bearing": 142.0, "speed": 1.4, "elapsedMs": 1200,
       "provider": "gps"}
BATTERY = {"health": "GOOD", "percentage": 64, "plugged": "UNPLUGGED", "status": "DISCHARGING",
           "temperature": 29.3, "current": -210000}
CELLINFO = [{"type": "lte", "registered": True, "dbm": -95, "level": 3, "rsrp": -95, "rsrq": -11,
             "rssnr": 85, "asu": 24},
            {"type": "lte", "registered": False, "dbm": -111, "level": 1}]
DEVICEINFO = {"network_operator_name": "Vodafone", "network_type": "LTE", "data_state": "connected",
              "network_roaming": False}


def _script(path, body):
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture()
def termux(tmp_path, monkeypatch):
    """A PATH with fake termux-* commands on it. Returns the bin directory."""
    binned = tmp_path / "bin"
    binned.mkdir()
    _script(binned / "termux-location", "cat %s" % json.dumps(str(tmp_path / "fix.json")))
    (tmp_path / "fix.json").write_text(json.dumps(FIX))
    _script(binned / "termux-battery-status", "cat << 'EOF'\n%s\nEOF" % json.dumps(BATTERY))
    _script(binned / "termux-telephony-cellinfo", "cat << 'EOF'\n%s\nEOF" % json.dumps(CELLINFO))
    _script(binned / "termux-telephony-deviceinfo", "cat << 'EOF'\n%s\nEOF" % json.dumps(DEVICEINFO))
    _script(binned / "termux-wifi-connectioninfo", 'echo \'{"ssid": "\\"shed\\"", "rssi": -58}\'')
    monkeypatch.setenv("PATH", str(binned) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setenv("SERVERSTATS_ANDROID", "1")
    return binned


def test_termux_api_readings_are_parsed(termux):
    fix, err = mod._one_fix()
    assert err is None
    assert (fix["lat"], fix["lon"], fix["accuracy"], fix["provider"]) == (52.37021, 4.89516, 8.0, "gps")
    assert fix["id"] and fix["t"] - fix["fix_time"] == pytest.approx(1.2, abs=0.01)  # elapsedMs
    assert mod._one_fix()[0]["id"] != fix["id"]  # every fix gets its own record id

    bat, err = mod._battery_reading()
    assert err is None and bat["percent"] == 64 and bat["temp"] == 29.3
    # Android's own words are passed through; the dashboard is what lowercases them
    assert bat["status"] == "DISCHARGING" and bat["plugged"] == "UNPLUGGED"
    assert bat["health"] == "GOOD" and bat["current"] == -210000 and bat["id"]

    cell, err = mod._cellular_reading()
    assert err is None and cell["operator"] == "Vodafone" and cell["network"] == "LTE"
    assert cell["dbm"] == -95 and cell["level"] == 3 and cell["rsrp"] == -95
    assert cell["sinr"] == pytest.approx(8.5)        # rssnr is in tenths of a dB
    assert cell["type"] == "lte" and len(cell["cells"]) == 2
    assert mod._wifi_reading()[0]["ssid"] == "shed"  # Android quotes the SSID


def test_a_termux_call_that_hangs_is_a_missing_reading_not_a_crash(termux, monkeypatch):
    _script(termux / "termux-location", "sleep 30")
    monkeypatch.setattr(mod, "TERMUX_LOCATION_TIMEOUT", 1.0)
    started = time.time()
    fix, err = mod._one_fix()
    assert fix is None and "timed out" in err
    assert time.time() - started < 10  # it didn't wait for the command

    # the other readings still work while location is stuck
    assert mod._battery_reading()[0]["percent"] == 64


def test_a_hung_call_does_not_leave_its_children_running(termux, monkeypatch):
    """termux-api wrappers start helpers; the timeout kills the whole group."""
    marker = termux.parent / "child-ran"
    _script(termux / "termux-location",
            "sh -c 'sleep 4; echo late > %s' &\nwait" % marker)
    monkeypatch.setattr(mod, "TERMUX_LOCATION_TIMEOUT", 0.5)
    assert mod._one_fix()[0] is None
    time.sleep(5)
    assert not marker.exists()


def test_api_error_and_junk_are_errors_not_readings(termux):
    _script(termux / "termux-location", 'echo \'{"API_ERROR": "no permission"}\'')
    fix, err = mod._one_fix()
    assert fix is None and "no permission" in err

    _script(termux / "termux-battery-status", "echo 'not json at all'")
    bat, err = mod._battery_reading()
    assert bat is None and err

    _script(termux / "termux-telephony-cellinfo", "exit 3")
    cell, err = mod._cellular_reading()
    assert cell is None or cell.get("dbm") is None

    # a reading with no position is not a fix
    _script(termux / "termux-location", "echo '{\"accuracy\": 5}'")
    assert mod._one_fix() == (None, "termux-location returned no position")


def test_a_missing_termux_api_is_reported_once_not_raised(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    data, err = mod._termux(["termux-location"], 2.0)
    assert data is None and "termux-location" in err


def test_thermal_zones_are_converted_per_zone_and_the_odd_ones_skipped():
    """The J3's 19 zones mix whole degrees, thousandths, and things that aren't
    temperatures at all. A wrong unit would read as a fire; a zero would be a lie."""
    assert mod._zone_temp("34") == 34.0            # tsens_tz_sensor*: whole degrees
    assert mod._zone_temp("22700") == 22.7         # battery: thousandths
    assert mod._zone_temp("31614") == pytest.approx(31.6, abs=0.05)
    assert mod._zone_temp("0") is None             # a sensor with nothing attached
    assert mod._zone_temp("-50") is None and mod._zone_temp("99999999") is None
    assert mod._zone_temp("junk") is None
    assert mod._zone_kind("tsens_tz_sensor7") == "cpu"
    assert mod._zone_kind("case_therm") == "board" and mod._zone_kind("pa_therm0") == "board"
    assert mod._zone_kind("battery") == "battery"
    assert mod._zone_kind("ac") is None            # a charger flag, not a temperature
    assert mod._zone_kind("mpp2_div1") is None     # unknown scale: better left out


# -- the offline buffer ------------------------------------------------------

def _android_report(n, t, fixes=3, gps_step=5.0):
    """A report as the Android agent builds it: stats plus the fixes since the last one."""
    return {
        "collected_at": t, "platform": "android", "interval": 15.0,
        "cpu": {"count": 4, "percent": None, "online": 4, "visible_percent": 2.0},
        "memory": {"percent": 70.0}, "load": None, "net": {}, "tasks": {}, "disks": [],
        "disk_io": {"read_rate": None, "write_rate": None, "util": None},
        "temps": [{"name": "tsens_tz_sensor0", "kind": "cpu", "temp": 38.0},
                  {"name": "battery", "kind": "battery", "temp": 29.0}],
        "cpu_clock": {"moving": True, "cores": [{"id": i, "cur": 960000, "max": 1401000} for i in range(4)]},
        "android": {"device": "SM-J320FN", "api": 27, "missing": ["cpu_percent"], "notes": []},
        "location": {"fixes": [{"id": "f%d-%d" % (n, k), "t": t - (fixes - 1 - k) * gps_step,
                                "fix_time": t - (fixes - 1 - k) * gps_step - 1.2,
                                "lat": 52.0 + n * 1e-5, "lon": 4.9 + n * 1e-5, "alt": 10.0,
                                "accuracy": 8.0, "vacc": 3.0, "bearing": 90.0, "speed": 1.2,
                                "provider": "gps"} for k in range(fixes)],
                     "error": None, "throttled": False, "dropped": 0},
        "battery": {"id": "b%d" % n, "t": t, "percent": 64.0, "status": "discharging",
                    "plugged": "", "health": "good", "temp": 29.0, "current": -210000},
        "cellular": {"id": "c%d" % n, "t": t, "type": "lte", "operator": "Vodafone", "network": "LTE",
                     "dbm": -95.0, "level": 3.0, "rsrp": -95.0, "rsrq": -11.0, "sinr": 8.5, "cells": []},
        "wifi": None, "processes": [], "docker": None,
    }


def test_buffered_android_reports_keep_the_phone_sections():
    """_slim throws away what the server would only average; on a phone the GPS
    track, battery and signal are the data, so they have to survive."""
    slim = mod._slim(_android_report(1, 1000.0))
    assert len(slim["location"]["fixes"]) == 3
    assert slim["location"]["fixes"][0]["id"] == "f1-0"
    assert slim["battery"]["percent"] == 64.0 and slim["cellular"]["dbm"] == -95.0
    assert slim["cpu_clock"]["cores"] and slim["android"]["api"] == 27
    assert slim["platform"] == "android"
    # the hottest sensor and the battery survive; the other zones don't (the
    # server keeps only those two, and 19 zones x 48 h is megabytes on the phone)
    assert {t["kind"] for t in slim["temps"]} == {"cpu", "battery"}
    assert "processes" not in slim

    # a Linux report is slimmed exactly as before: no phone sections appear
    linux = mod._slim({"collected_at": 1000.0, "platform": "linux", "cpu": {"count": 1, "percent": 3.0},
                       "memory": {"percent": 1.0}, "load": [0, 0, 0], "net": {}, "disk_io": {},
                       "tasks": {}, "disks": [], "temps": [], "processes": [{"pid": 1}]})
    assert not any(k in linux for k in ("location", "battery", "cellular", "android", "cpu_clock"))


def test_the_android_buffer_is_bounded_by_time_not_by_a_count(tmp_path):
    """48 h of 15-second reports is ~11,500 items: the count cap must not bite first."""
    assert mod.ANDROID_BUFFER_MAX_ITEMS >= 48 * 3600 / 15 * 2
    plain = mod._make_backlog(48.0, 15.0)   # not Android: the normal cap
    b = mod._Backlog(mod.ANDROID_BUFFER_MAX_ITEMS, str(tmp_path / "b.jsonl"), max_age=48 * 3600)
    assert plain is not None and b.limit > plain.limit
    assert b.max_age == 48 * 3600

    now = time.time()
    # three days of reports: everything past 48 h goes, the rest stays
    for i in range(0, 3 * 24 * 3600, 60):
        b.add({"collected_at": now - 3 * 24 * 3600 + i})
    kept = list(b.items)
    assert b.dropped > 0
    assert all(it["collected_at"] >= now - 48 * 3600 - 60 for it in kept)
    assert len(kept) == pytest.approx(48 * 3600 / 60, abs=2)
    assert kept == sorted(kept, key=lambda it: it["collected_at"])  # oldest first
    # nothing was lost to the count cap: what went, went because it was too old
    assert len(kept) < b.limit


def test_a_half_written_line_costs_only_that_line(tmp_path):
    """The phone can be switched off mid-write. Everything already fsynced must
    still be there, and the torn last line must not take the file with it."""
    path = str(tmp_path / "backlog.jsonl")
    now = time.time()
    b = mod._Backlog(1000, path, max_age=48 * 3600)
    for i in range(20):
        b.add(_android_report(i, now - (20 - i) * 15))
    with open(path) as f:
        whole = f.read()
    assert whole.endswith("\n") and len(whole.splitlines()) == 20

    # killed mid-write: the last line never got its newline
    with open(path, "a") as f:
        f.write(json.dumps(_android_report(99, now))[:400])
    torn = mod._Backlog(1000, path, max_age=48 * 3600)
    items = list(torn.items)
    assert len(items) == 20
    assert [i["collected_at"] for i in items] == [now - (20 - i) * 15 for i in range(20)]
    assert sum(len(i["location"]["fixes"]) for i in items) == 60  # every fix still there
    # and the file was rewritten clean, so the torn line can't come back
    with open(path) as f:
        assert f.read() == whole

    # the same for a line that is valid JSON but not a report
    with open(path, "a") as f:
        f.write("[1,2,3]\n7\n")
    assert len(mod._Backlog(1000, path, max_age=48 * 3600)) == 20


# -- the long outage ---------------------------------------------------------

def _drive_android(monkeypatch, tmp_path, outage_hours, interval=15.0, gps_step=5.0,
                   buffer_hours=48.0, takes=500, stop_after=None):
    """Run the REAL agent loop on a fake clock: the server is away for
    `outage_hours`, then takes everything. Returns what it received.

    The agent is the Android one: every report carries the GPS fixes taken
    since the last one, so the track is inside the backlog, not beside it.
    """
    import urllib.error

    clock = {"mono": 1000.0, "wall": 1_700_000_000.0}
    srv = {"down": True}
    out = {"live": [], "backfill": [], "chunks": [], "sent_fixes": [], "collected": 0,
           "acked": [], "queue_at_ack": []}
    back_at = clock["wall"] + outage_hours * 3600

    def fake_collect(sample_s, max_procs, prev):
        n = out["collected"] = out["collected"] + 1
        return _android_report(n, clock["wall"], fixes=int(interval // gps_step), gps_step=gps_step), {}

    def fake_post(opener, url, token, payload, timeout=15):
        if "backfill" in payload:
            if srv["down"]:
                raise urllib.error.URLError("connection refused")
            out["chunks"].append(len(payload["backfill"]))
            for s in payload["backfill"]:
                out["backfill"].append(s["collected_at"])
                out["sent_fixes"] += [f["id"] for f in s["location"]["fixes"]]
            return {"ok": True, "backfill": takes}
        if srv["down"]:
            raise urllib.error.URLError("connection refused")
        out["live"].append(payload["collected_at"])
        out["sent_fixes"] += [f["id"] for f in payload["location"]["fixes"]]
        return {"ok": True, "backfill": takes}

    def fake_sleep(s):
        clock["mono"] += s
        clock["wall"] += s
        if srv["down"] and clock["wall"] >= back_at:
            srv["down"] = False
        if stop_after is not None and clock["wall"] - 1_700_000_000.0 > stop_after:
            raise _AndroidStop()
        if not srv["down"] and not out["backfill"] and clock["wall"] > back_at + 10 * 3600:
            raise _AndroidStop()  # it never caught up: don't spin forever
        if out["live"] and out["backfill"] and not _pending(agent_backlog):
            raise _AndroidStop()  # everything measured has reached the server

    fake_time = types.SimpleNamespace(monotonic=lambda: clock["mono"], time=lambda: clock["wall"],
                                      sleep=fake_sleep)
    agent_backlog = {}
    real_make = mod._make_backlog

    def make(hours, iv):
        b = real_make(hours, iv)
        agent_backlog["b"] = b
        return b

    monkeypatch.setattr(mod, "time", fake_time)
    monkeypatch.setattr(mod, "collect", fake_collect)
    monkeypatch.setattr(mod, "_post", fake_post)
    monkeypatch.setattr(mod, "_make_backlog", make)
    monkeypatch.setattr(mod, "updates_enabled", lambda: False)
    monkeypatch.setattr(mod, "_mark_update_healthy", lambda: None)
    monkeypatch.setattr(mod, "IS_ANDROID", True)
    monkeypatch.setattr(mod._ANDROID, "start", lambda *a: None)
    monkeypatch.setattr(mod._ANDROID, "startup_line", lambda: "android (faked)")
    for var in ("STATE_DIRECTORY", "SERVERSTATS_STATE_DIR", "SERVERSTATS_SPOOL_DIR"):
        monkeypatch.delenv(var, raising=False)
    (tmp_path / "spool").mkdir(exist_ok=True)
    monkeypatch.setenv("SERVERSTATS_SPOOL_DIR", str(tmp_path / "spool"))
    args = types.SimpleNamespace(url="http://server", token="t" * 40, interval=interval, sample=1.0,
                                 max_procs=10, ca_file=None, buffer_hours=buffer_hours,
                                 gps_interval=gps_step)
    with pytest.raises(_AndroidStop):
        mod.run_agent(args, [])
    out["backlog"] = agent_backlog.get("b")
    out["spool"] = tmp_path / "spool" / "backlog.jsonl"
    return out


class _AndroidStop(Exception):
    pass


def _pending(holder):
    b = holder.get("b")
    return b is not None and len(b) > 0


def test_a_47_hour_outage_loses_no_gps_fixes(monkeypatch, tmp_path):
    """The whole point of the phone: 47 hours with no signal, GPS every 5 s, and
    then every single fix reaches the server, in order, once."""
    out = _drive_android(monkeypatch, tmp_path, outage_hours=47.0)
    reports = out["collected"]
    assert reports > 47 * 3600 / 15 * 0.99      # it kept measuring the whole time
    # every report reached the server exactly once, and the buffered ones in order
    sent = out["live"] + out["backfill"]
    assert len(sent) == reports == len(set(sent))
    assert out["backfill"] == sorted(out["backfill"])
    # and with them every fix: 3 per report, none cut by a count cap
    assert len(out["sent_fixes"]) == reports * 3 == len(set(out["sent_fixes"]))
    assert out["backlog"].dropped == 0
    # sent in batches no bigger than the server allows, oldest first
    assert out["chunks"] and max(out["chunks"]) <= 500
    # nothing is left on disk once the server has it
    assert len(out["backlog"]) == 0 and not out["spool"].exists()


def test_a_backlog_entry_goes_only_once_the_server_has_acknowledged_it(monkeypatch, tmp_path):
    """A chunk the server never answered must still be in the backlog afterwards."""
    import urllib.error
    # still offline after 4 hours: ~960 buffered reports, more than one chunk
    out = _drive_android(monkeypatch, tmp_path, outage_hours=12.0, stop_after=4 * 3600)
    held = len(out["backlog"])
    assert held > 0 and out["spool"].exists()
    lines = out["spool"].read_text().splitlines()
    assert len(lines) == held     # on disk, not only in memory

    # the server takes one chunk and then goes away again: only that chunk goes
    b = out["backlog"]
    before = len(b)
    taken = b.peek(500)
    b.drop(len(taken))
    assert len(b) == before - len(taken)
    assert len(out["spool"].read_text().splitlines()) == len(b)
    # what is left still has its fixes, oldest first
    left = list(b.items)
    assert left[0]["collected_at"] < left[-1]["collected_at"]
    assert all(s["location"]["fixes"] for s in left)
