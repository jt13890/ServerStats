"""The overview's load graph: every host's load over time, and which hosts it shows by default."""

import copy
import time

from test_app import ACTION, TOKEN_A, TOKEN_B, USER, client, ingest, sample  # noqa: F401  (client is a fixture)


def seed(client, host, token, loads, step=600):
    """Give a host an hour-spaced-ish history: one stored report per entry of `loads` (CPU %), ending now."""
    from app.main import app
    assert ingest(client, token, sample()).status_code == 200
    base = copy.deepcopy(app.state.store.state(host).data)
    now = time.time()
    for i, cpu in enumerate(loads):
        data = copy.deepcopy(base)
        data["cpu"]["percent"] = cpu
        app.state.store.record(host, data, now=now - (len(loads) - i) * step)
    # The app rolled up at startup, so its marker is already "now": rewind it so these backdated rows
    # are averaged into the 5-minute tier the way an hour of real running would have.
    store = app.state.store
    store.set_flag("m5", 0)
    store.set_flag("h1", 0)
    store.rollup()


def fleet(client, hours=24):
    r = client.get(f"/api/fleet-load?hours={hours}", headers=USER)
    assert r.status_code == 200
    return r.json()


def test_every_host_has_a_load_series(client):
    seed(client, "alpha", TOKEN_A, [10, 10, 10, 10, 10, 10])
    seed(client, "beta", TOKEN_B, [90, 90, 90, 90, 90, 90])
    data = fleet(client)
    assert data["names"] == ["alpha", "beta"] and data["default"] == ["alpha", "beta"]
    a, b = data["hosts"]["alpha"], data["hosts"]["beta"]
    assert len(a["t"]) == len(a["load"]) >= 2 and a["t"] == sorted(a["t"])
    assert max(a["load"]) < max(b["load"])
    assert all(0 <= v <= 100 for v in a["load"] + b["load"])


def test_long_ranges_are_averaged_into_wider_buckets(client):
    seed(client, "alpha", TOKEN_A, [20] * 12, step=300)
    short, long_ = fleet(client, 6), fleet(client, 720)
    assert long_["bucket"] > short["bucket"] >= 300
    assert len(long_["hosts"]["alpha"]["t"]) < len(short["hosts"]["alpha"]["t"])
    assert fleet(client, 10 ** 6)["hours"] == 720   # clamped to 30 days
    assert fleet(client, 0)["hours"] == 1


def test_default_hosts_can_be_chosen(client):
    assert client.post("/api/fleet-graph", json={"hosts": ["alpha"]}, headers=USER).status_code == 403
    r = client.post("/api/fleet-graph", json={"hosts": ["alpha"]}, headers=ACTION)
    assert r.status_code == 200 and r.json()["default"] == ["alpha"]
    assert fleet(client)["default"] == ["alpha"]
    assert fleet(client)["names"] == ["alpha", "beta"]          # beta can still be switched on in the page
    client.post("/api/fleet-graph", json={"hosts": []}, headers=ACTION)
    assert fleet(client)["default"] == []
    client.post("/api/fleet-graph", json={"hosts": ["alpha", "beta"]}, headers=ACTION)
    assert fleet(client)["default"] == ["alpha", "beta"]


def test_choice_is_validated(client):
    for body in ({}, {"hosts": "alpha"}, {"hosts": [1]}, {"hosts": ["nope"]}):
        assert client.post("/api/fleet-graph", json=body, headers=ACTION).status_code == 400
    assert client.post("/api/fleet-graph", json={"hosts": ["alpha"]}).status_code == 401   # no SSO header
    assert fleet(client)["default"] == ["alpha", "beta"]          # nothing changed


def test_the_choice_survives_a_rename_and_other_settings(client):
    from app.main import app
    client.post("/api/fleet-graph", json={"hosts": ["beta"]}, headers=ACTION)
    app.state.store.set_docker_pref("alpha", True)                 # shares the same row; must not undo it
    assert app.state.store.graph_prefs() == {"alpha": False, "beta": True}
    app.state.store.rename_host("alpha", "gamma")
    assert app.state.store.graph_prefs() == {"gamma": False, "beta": True}
