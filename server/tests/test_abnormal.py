"""The Abnormalities card: what agents report, what the server makes of it, and muting."""

import json

import pytest

from test_app import ACTION, TOKEN_A, USER, client, ingest, sample  # noqa: F401  (client is a fixture)


def report(client, abnormal=None, **over):
    """One agent report, with the abnormal section set exactly (the real collector's is replaced)."""
    r = ingest(client, TOKEN_A, sample(abnormal=abnormal, **over))
    assert r.status_code == 200
    return r


def card(client, host="alpha"):
    r = client.get(f"/api/hosts/{host}/abnormalities", headers=USER)
    assert r.status_code == 200
    return r.json()


def by_kind(data, kind):
    return [i for i in data["items"] if i["kind"] == kind]


def group(unit="nginx.service", sig="upstream timed out (#) while reading", count=1, prio=3, msg=None):
    return {"unit": unit, "sig": sig, "msg": msg or sig.replace("#", "110"), "count": count,
            "first": 1_700_000_000.0, "last": 1_700_000_000.0, "prio": prio}


# -- battery ------------------------------------------------------------------------

def test_low_battery_only_while_discharging(client):
    report(client, {"batteries": [{"name": "BAT0", "percent": 80, "status": "Discharging"}]})
    assert card(client)["items"] == []
    report(client, {"batteries": [{"name": "BAT0", "percent": 15, "status": "Discharging"}]})
    data = card(client)
    (item,) = by_kind(data, "battery")
    assert item["active"] and item["severity"] == "warning" and data["attention"] == 1
    # Charging at 15% is fine, and a battery that isn't doing anything ("Not charging") isn't low either.
    report(client, {"batteries": [{"name": "BAT0", "percent": 15, "status": "Charging"}]})
    data = card(client)
    assert not by_kind(data, "battery")[0]["active"] and data["attention"] == 0
    report(client, {"batteries": [{"name": "BAT0", "percent": 3, "status": "Not charging"}]})
    assert card(client)["attention"] == 0


def test_critical_battery(client):
    report(client, {"batteries": [{"name": "BAT0", "percent": 6, "status": "Discharging"}]})
    (item,) = by_kind(card(client), "battery")
    assert item["severity"] == "critical" and "critically" in item["title"]


def test_phone_battery_counts_too(client):
    report(client, {}, battery={"percent": 12, "status": "DISCHARGING", "plugged": "", "health": "",
                                "temp": None, "current": None})
    (item,) = by_kind(card(client), "battery")
    assert item["key"] == "phone" and item["active"]


def test_muting_keeps_the_item_but_drops_the_badge(client):
    report(client, {"batteries": [{"name": "BAT0", "percent": 5, "status": "Discharging"}]})
    hosts = {h["name"]: h for h in client.get("/api/hosts", headers=USER).json()}
    assert hosts["alpha"]["abnormal_attention"] == 1 and hosts["beta"]["abnormal_attention"] == 0

    r = client.post("/api/hosts/alpha/abnormal-mute", json={"kind": "battery", "muted": True}, headers=ACTION)
    assert r.status_code == 200
    data = card(client)
    assert data["muted"] == ["battery"] and data["attention"] == 0
    (item,) = by_kind(data, "battery")
    assert item["muted"] and item["active"]   # still recorded, still listed
    assert client.get("/api/hosts/alpha", headers=USER).json()["abnormal_attention"] == 0
    # Muting is per host.
    assert card(client, "beta")["muted"] == []

    client.post("/api/hosts/alpha/abnormal-mute", json={"kind": "battery", "muted": False}, headers=ACTION)
    assert card(client)["attention"] == 1


def test_mute_endpoint_is_validated(client):
    body = {"kind": "battery", "muted": True}
    assert client.post("/api/hosts/alpha/abnormal-mute", json=body, headers=USER).status_code == 403
    assert client.post("/api/hosts/alpha/abnormal-mute", json={"kind": "bogus", "muted": True},
                       headers=ACTION).status_code == 400
    assert client.post("/api/hosts/alpha/abnormal-mute", json={"kind": "battery", "muted": "yes"},
                       headers=ACTION).status_code == 400
    assert client.post("/api/hosts/alpha/abnormal-mute", json={}, headers=ACTION).status_code == 400
    assert client.post("/api/hosts/nope/abnormal-mute", json=body, headers=ACTION).status_code == 404
    assert client.post("/api/hosts/alpha/abnormal-mute", json=body).status_code == 401  # no SSO header


# -- network links ------------------------------------------------------------------

def link(state="up", changes=2, iface="eth0"):
    return {"net": [{"iface": iface, "state": state, "changes": changes}]}


def test_link_drop_between_reports_is_caught_by_the_counter(client):
    report(client, link("up", 2))
    assert card(client)["items"] == []                      # the first look is only a starting point
    report(client, link("up", 2))
    assert card(client)["items"] == []                      # steady
    report(client, link("up", 4))                           # dropped and came back between reports
    (item,) = by_kind(card(client), "network")
    assert item["count"] == 2 and not item["active"] and "came back" in item["title"]
    report(client, link("down", 5))
    (item,) = by_kind(card(client), "network")
    assert item["count"] == 3 and item["active"] and "is down" in item["title"]
    report(client, link("up", 6))
    (item,) = by_kind(card(client), "network")
    assert item["count"] == 4 and not item["active"]


def test_a_port_that_was_always_down_is_not_abnormal(client):
    report(client, link("down", 0, "enp3s0"))
    report(client, link("down", 0, "enp3s0"))
    assert card(client)["items"] == []


def test_link_state_change_without_a_counter(client):
    report(client, link("up", None))
    report(client, link("down", None))
    (item,) = by_kind(card(client), "network")
    assert item["active"] and item["count"] == 1


# -- failed units -------------------------------------------------------------------

def test_failed_unit_appears_and_resolves(client):
    report(client, {"failed_units": [{"unit": "backup.service", "desc": "Nightly backup"}]})
    data = card(client)
    (item,) = by_kind(data, "units")
    assert item["active"] and item["severity"] == "error" and data["attention"] == 1
    report(client, {"failed_units": []})
    (item,) = by_kind(card(client), "units")
    assert not item["active"] and card(client)["attention"] == 0
    report(client, {"failed_units": None})   # couldn't ask: nothing changes
    assert not by_kind(card(client), "units")[0]["active"]


# -- journal ------------------------------------------------------------------------

def test_journal_errors_add_up_and_become_repeated(client):
    import time
    now = time.time()
    g = lambda n: dict(group(count=n), first=now - 30, last=now - 10)  # noqa: E731
    report(client, {"journal": {"available": True, "groups": [g(1)]}})
    data = card(client)
    (item,) = by_kind(data, "journal")
    assert item["count"] == 1 and not item["repeated"] and item["severity"] == "info" and data["attention"] == 0
    report(client, {"journal": {"available": True, "groups": [g(1)]}})
    report(client, {"journal": {"available": True, "groups": [g(4)]}})
    data = card(client)
    (item,) = by_kind(data, "journal")
    assert item["count"] == 6 and item["repeated"] and item["active"] and item["severity"] == "error"
    assert data["attention"] == 1
    # A report with no journal section (between the agent's once-a-minute looks) changes nothing.
    report(client, {"net": []})
    assert by_kind(card(client), "journal")[0]["count"] == 6


def test_old_journal_errors_are_not_current(client):
    report(client, {"journal": {"available": True, "groups": [group(count=9)]}})   # last seen in 2023
    (item,) = by_kind(card(client), "journal")
    assert item["repeated"] and not item["active"]
    assert card(client)["attention"] == 0


def test_journal_errors_are_grouped_by_unit_and_message(client):
    report(client, {"journal": {"available": True, "groups": [
        group("a.service", count=3), group("b.service", count=3), group("a.service", "other (#)", count=3)]}})
    assert len(by_kind(card(client), "journal")) == 3


def test_unreadable_journal_says_so_once_and_clears(client):
    report(client, {"journal": {"available": False, "groups": []}})
    report(client, {"journal": {"available": False, "groups": []}})
    (item,) = by_kind(card(client), "journal")
    assert item["key"] == "!access" and item["active"] and "systemd-journal" in item["detail"]
    assert item["severity"] == "info" and card(client)["attention"] == 0
    report(client, {"journal": {"available": True, "groups": []}})
    assert not by_kind(card(client), "journal")[0]["active"]


# -- validation and plumbing --------------------------------------------------------

def test_abnormal_section_is_untrusted(client):
    evil = {"net": [{"iface": "x" * 500, "state": {"a": 1}, "changes": -5}, "junk", {"iface": ""}],
            "batteries": [{"name": "BAT0", "percent": 900, "status": "Discharging"}, {"name": "B", "percent": "x"}],
            "failed_units": "all of them",
            "journal": {"available": "yes", "groups": [{"unit": "u", "sig": "s", "count": 10 ** 18},
                                                        {"unit": "u", "sig": "s", "count": -1}, 5]}}
    report(client, evil)
    data = client.get("/api/hosts/alpha", headers=USER).json()
    assert "abnormal" not in data               # raw section isn't sent to every browser
    card(client)                                # and nothing it held broke the card


def test_abnormal_follows_a_rename_and_goes_with_removal(client):
    from app.main import app
    store = app.state.store
    report(client, {"failed_units": [{"unit": "x.service", "desc": ""}]})
    client.post("/api/hosts/alpha/abnormal-mute", json={"kind": "battery", "muted": True}, headers=ACTION)
    store.rename_host("alpha", "gamma")
    assert store.abnormalities("alpha") == {"items": [], "muted": [], "attention": 0}
    moved = store.abnormalities("gamma")
    assert [i["key"] for i in moved["items"]] == ["x.service"] and moved["muted"] == ["battery"]
    store.remove_host("gamma")
    assert store.abnormalities("gamma") == {"items": [], "muted": [], "attention": 0}


def test_resolved_items_are_forgotten_after_a_month(client):
    from app.main import app
    store = app.state.store
    report(client, {"failed_units": [{"unit": "x.service", "desc": ""}]})
    report(client, {"failed_units": []})
    import time
    store.compact({"alpha", "beta"}, now=time.time() + 40 * 86400)
    assert store.abnormalities("alpha")["items"] == []


# -- the agent's side ----------------------------------------------------------------

def test_agent_groups_repeats_by_signature():
    import agent_collector as a
    s = a._abn_signature
    assert s("connect to 10.0.0.5:5432 failed (pid 1234)") == s("connect to 10.0.0.9:5432 failed (pid 77)")
    assert s("block 0xdeadbeef bad") == s("block 0xcafef00d bad")
    assert s("disk sda failed") != s("disk sdb is failing")


def test_agent_journal_parsing(monkeypatch):
    import agent_collector as a
    lines = [
        {"MESSAGE": "timeout talking to 10.0.0.1", "_SYSTEMD_UNIT": "app.service", "PRIORITY": "3",
         "__REALTIME_TIMESTAMP": "1700000000000000"},
        {"MESSAGE": "timeout talking to 10.0.0.2", "_SYSTEMD_UNIT": "app.service", "PRIORITY": "2",
         "__REALTIME_TIMESTAMP": "1700000060000000"},
        {"MESSAGE": "EXT4-fs error", "_TRANSPORT": "kernel", "SYSLOG_IDENTIFIER": "kernel", "PRIORITY": "3",
         "__REALTIME_TIMESTAMP": "1700000100000000"},
        {"MESSAGE": [1, 2, 3], "_COMM": "binary"},     # binary message: skipped
    ]
    out = "\n".join(json.dumps(x) for x in lines) + "\nnot json\n"
    monkeypatch.setattr(a, "_abn_run", lambda cmd: (0, out, ""))
    res = a._abn_journal(0)
    assert res["available"] and len(res["groups"]) == 2
    app = next(g for g in res["groups"] if g["unit"] == "app.service")
    assert app["count"] == 2 and app["prio"] == 2 and app["first"] < app["last"]
    assert any(g["unit"] == "kernel" for g in res["groups"])


def test_agent_journal_without_access_or_without_journalctl(monkeypatch):
    import agent_collector as a
    monkeypatch.setattr(a, "_abn_run", lambda cmd: (0, "", "Hint: You are currently not seeing messages from other users"))
    assert a._abn_journal(0) == {"available": False, "groups": []}
    monkeypatch.setattr(a, "_abn_run", lambda cmd: None)
    assert a._abn_journal(0) is None


def test_agent_failed_units_parsing(monkeypatch):
    import agent_collector as a
    # `--plain --no-legend` output: no bullet, columns UNIT LOAD ACTIVE SUB DESCRIPTION.
    out = "backup.service loaded failed failed Nightly backup\nodd.mount   loaded failed failed Odd mount\n\n"
    monkeypatch.setattr(a, "_abn_run", lambda cmd: (0, out, ""))
    assert a._abn_failed_units() == [{"unit": "backup.service", "desc": "Nightly backup"},
                                     {"unit": "odd.mount", "desc": "Odd mount"}]
    monkeypatch.setattr(a, "_abn_run", lambda cmd: (1, "", "no systemd"))
    assert a._abn_failed_units() is None


def test_agent_reports_journal_once_and_only_when_following(monkeypatch):
    import agent_collector as a
    monkeypatch.setattr(a, "IS_ANDROID", False)
    monkeypatch.setattr(a, "_abn_net", lambda: [])
    monkeypatch.setattr(a, "_abn_batteries", lambda: [])
    monkeypatch.setattr(a, "_abn_failed_units", lambda: [])
    found = {"available": True, "groups": [group()]}
    monkeypatch.setattr(a, "_abn_journal", lambda since: found)

    one_shot = a._Abnormal()                    # `--once` over SSH: would repeat itself every poll
    assert "journal" not in one_shot.report()

    agent = a._Abnormal()
    agent.follow_journal = True
    assert agent.report()["journal"] == found
    assert "journal" not in agent.report()      # already sent; the next look is a minute away


# -- dismissing (temporary, per warning) -------------------------------------------

def dismiss(client, body, headers=ACTION):
    return client.post("/api/hosts/alpha/abnormal-dismiss", json=body, headers=headers)


def two_failed_units(client):
    report(client, {"failed_units": [{"unit": "a.service", "desc": ""}, {"unit": "b.service", "desc": ""}]})


def test_dismiss_hides_one_warning_for_a_day_and_it_comes_back(client):
    import time
    from app.main import app
    two_failed_units(client)
    assert card(client)["attention"] == 2
    r = dismiss(client, {"kind": "units", "key": "a.service"})
    assert r.status_code == 200 and r.json()["changed"] == 1
    data = card(client)
    a = next(i for i in data["items"] if i["key"] == "a.service")
    assert a["dismissed_until"] and a["active"] and data["attention"] == 1       # still listed, not counted
    assert client.get("/api/hosts/alpha", headers=USER).json()["abnormal_attention"] == 1
    # About a day, and then it counts again while it is still failing.
    assert 23.9 * 3600 < a["dismissed_until"] - time.time() < 24.1 * 3600
    later = app.state.store.abnormalities("alpha", now=time.time() + 25 * 3600)
    assert later["attention"] == 2
    assert next(i for i in later["items"] if i["key"] == "a.service")["dismissed_until"] is None


def test_restore_brings_a_dismissed_warning_back_early(client):
    two_failed_units(client)
    dismiss(client, {"kind": "units", "key": "a.service"})
    assert dismiss(client, {"kind": "units", "key": "a.service", "restore": True}).status_code == 200
    assert card(client)["attention"] == 2


def test_dismiss_all_and_restore_all(client):
    two_failed_units(client)
    report(client, {"batteries": [{"name": "BAT0", "percent": 5, "status": "Discharging"}],
                    "failed_units": [{"unit": "a.service", "desc": ""}, {"unit": "b.service", "desc": ""}]})
    assert card(client)["attention"] == 3
    assert dismiss(client, {"all": True}).json()["changed"] == 3
    assert card(client)["attention"] == 0
    assert dismiss(client, {"all": True}).json()["changed"] == 0     # nothing left to dismiss
    assert dismiss(client, {"all": True, "restore": True}).json()["changed"] == 3
    assert card(client)["attention"] == 3


def test_dismiss_all_does_not_touch_resolved_warnings(client):
    two_failed_units(client)
    report(client, {"failed_units": [{"unit": "a.service", "desc": ""}]})     # b.service is fixed
    assert dismiss(client, {"all": True}).json()["changed"] == 1


def test_a_dismissed_warning_survives_reports_and_a_new_episode_is_still_dismissed_only_until_it_expires(client):
    two_failed_units(client)
    dismiss(client, {"kind": "units", "key": "a.service"})
    two_failed_units(client)                                                  # still failing: stays dismissed
    assert card(client)["attention"] == 1


def test_dismiss_is_validated(client):
    two_failed_units(client)
    good = {"kind": "units", "key": "a.service"}
    assert dismiss(client, good, USER).status_code == 403
    assert client.post("/api/hosts/alpha/abnormal-dismiss", json=good).status_code == 401
    for body in ({}, {"kind": "units"}, {"key": "a.service"}, {"kind": "bogus", "key": "x"}, {"kind": "units", "key": 5},
                 {"all": "yes"}, {**good, "restore": "no"}, [1, 2], "text"):
        assert dismiss(client, body).status_code == 400, body
    assert dismiss(client, {"kind": "units", "key": "nope.service"}).status_code == 404
    assert client.post("/api/hosts/nope/abnormal-dismiss", json=good, headers=ACTION).status_code == 404
    assert card(client)["attention"] == 2                                     # nothing was dismissed


def test_old_databases_gain_the_column(tmp_path):
    import sqlite3
    from app.store import Store
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE abnormalities (host TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL,"
                " title TEXT NOT NULL, detail TEXT, count INTEGER NOT NULL DEFAULT 1, first_seen REAL NOT NULL,"
                " last_seen REAL NOT NULL, active INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (host, kind, key))")
    con.execute("INSERT INTO abnormalities VALUES ('h','units','x.service','error','x.service has failed','',1,1,2,1)")
    con.commit(); con.close()
    store = Store(db)
    assert store.dismiss_abnormal("h", "units", "x.service") == 1
