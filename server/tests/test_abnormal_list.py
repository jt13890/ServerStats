"""Fleet-wide abnormality listing (GET /api/abnormalities) and the read-only API token."""

import time

import pytest

from test_app import ACTION, TOKEN_A, TOKEN_B, USER, client, ingest, sample  # noqa: F401  (client is a fixture)

API_TOKEN = "r" * 40


def report(client, token, abnormal=None, **over):
    r = ingest(client, token, sample(abnormal=abnormal, **over))
    assert r.status_code == 200
    return r


def fleet(client, headers=USER, **params):
    r = client.get("/api/abnormalities", headers=headers, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def mute(client, host, kind):
    r = client.post(f"/api/hosts/{host}/abnormal-mute", json={"kind": kind, "muted": True}, headers={**USER, **ACTION})
    assert r.status_code == 200


def setup_fleet(client):
    """alpha: a failed unit and a one-off journal error; beta: a critically low battery."""
    now = time.time()
    report(client, TOKEN_A, {
        "failed_units": [{"unit": "backup.service", "desc": "Nightly backup"}],
        "journal": {"available": True, "groups": [{
            "unit": "nginx.service", "sig": "upstream timed out", "msg": "upstream timed out", "count": 1,
            "first": now - 30, "last": now - 10, "prio": 3}]},
    })
    report(client, TOKEN_B, {"batteries": [{"name": "BAT0", "percent": 5, "status": "Discharging"}]})


def test_lists_what_needs_attention_across_hosts_worst_first(client):
    setup_fleet(client)
    data = fleet(client)
    assert [(i["host"], i["kind"], i["severity"]) for i in data["items"]] == [
        ("beta", "battery", "critical"), ("alpha", "units", "error")]
    assert all(i["attention"] and i["active"] for i in data["items"])
    assert data["attention"] == {"alpha": 1, "beta": 1} and data["total"] == 2 and data["hosts_checked"] == 2


def test_current_adds_one_offs_and_muted_and_all_adds_resolved(client):
    setup_fleet(client)
    mute(client, "beta", "battery")
    assert [i["host"] for i in fleet(client)["items"]] == ["alpha"]
    current = fleet(client, status="current")["items"]
    assert {(i["host"], i["kind"]) for i in current} == {("alpha", "units"), ("alpha", "journal"), ("beta", "battery")}
    assert next(i for i in current if i["kind"] == "battery")["muted"]
    report(client, TOKEN_A, {"failed_units": []})    # backup.service recovered
    assert ("alpha", "units") not in {(i["host"], i["kind"]) for i in fleet(client, status="current")["items"]}
    resolved = [i for i in fleet(client, status="all")["items"] if i["kind"] == "units"]
    assert len(resolved) == 1 and not resolved[0]["active"]


def test_filters(client):
    setup_fleet(client)
    assert [i["host"] for i in fleet(client, host="alpha")["items"]] == ["alpha"]
    assert [i["kind"] for i in fleet(client, kind="battery")["items"]] == ["battery"]
    assert [i["severity"] for i in fleet(client, min_severity="critical")["items"]] == ["critical"]
    assert [i["kind"] for i in fleet(client, status="current", min_severity="info")["items"]].count("journal") == 1
    assert fleet(client, hours=1)["total"] == 2
    one = fleet(client, limit=1)
    assert len(one["items"]) == 1 and one["total"] == 2


@pytest.mark.parametrize("params,code", [
    ({"status": "bad"}, 400), ({"kind": "disk"}, 400), ({"min_severity": "huge"}, 400),
    ({"hours": "0"}, 400), ({"hours": "nan"}, 400), ({"limit": "0"}, 400), ({"limit": "1001"}, 400),
    ({"host": "nobody"}, 404),
])
def test_bad_options_are_refused(client, params, code):
    assert client.get("/api/abnormalities", headers=USER, params=params).status_code == code


def test_empty_fleet(client):
    data = fleet(client)
    assert data["items"] == [] and data["attention"] == {} and data["total"] == 0


# -- read-only API token --------------------------------------------------------------

@pytest.fixture()
def token_client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app import config
    from test_app import CONFIG

    monkeypatch.setenv("SERVERSTATS_API_TOKEN", API_TOKEN)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(CONFIG)
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config.load, "__defaults__", (cfg_file,))
    from app.main import app

    with TestClient(app) as c:
        yield c


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_api_token_reads_the_fleet_list_and_nothing_else(token_client):
    setup_fleet(token_client)
    assert token_client.get("/api/abnormalities", headers=bearer(API_TOKEN)).json()["total"] == 2
    assert token_client.get("/api/abnormalities", headers=bearer("x" * 40)).status_code == 401
    assert token_client.get("/api/abnormalities").status_code == 401
    # The token is not a way into the rest of the UI API, nor into anything that changes state.
    assert token_client.get("/api/hosts", headers=bearer(API_TOKEN)).status_code == 401
    assert token_client.get("/api/hosts/alpha/abnormalities", headers=bearer(API_TOKEN)).status_code == 401
    assert token_client.post("/api/hosts/alpha/abnormal-dismiss", json={"all": True},
                             headers={**bearer(API_TOKEN), "X-ServerStats-Action": "1"}).status_code == 401
    assert token_client.post("/api/abnormalities", headers=bearer(API_TOKEN)).status_code == 401
    # An agent's own token doesn't open it either.
    assert token_client.get("/api/abnormalities", headers=bearer(TOKEN_A)).status_code == 401


def test_no_api_token_configured_means_none_is_accepted(client):
    assert client.get("/api/abnormalities", headers=bearer("")).status_code == 401
    assert client.get("/api/abnormalities", headers={"Authorization": "Bearer"}).status_code == 401


def test_short_api_token_is_ignored():
    from app import config
    assert config._api_token("short") == ""
    assert config._api_token(API_TOKEN) == API_TOKEN
