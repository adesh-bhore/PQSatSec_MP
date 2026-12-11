"""REST API smoke tests (Req 2) + path traversal rejection (Req 44.11)."""
import time

from fastapi.testclient import TestClient

from pqsatsec.api import app

client = TestClient(app)


def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["ok"]


def test_catalogs():
    for path in ("/api/suites", "/api/profiles", "/api/links", "/api/scenarios"):
        assert client.get(path).status_code == 200
    assert "C1" in {s["id"] for s in client.get("/api/suites").json()["suites"]}
    assert "class" in client.get("/api/profiles").json()["profiles"][0]
    names = {s["name"] for s in client.get("/api/scenarios").json()["scenarios"]}
    assert {"full_demo", "hndl_demo", "dos_demo"} <= names


def test_start_stop_conflict_and_commands():
    # stop when idle -> 409
    assert client.post("/api/sim/stop").status_code == 409
    r = client.post("/api/sim/start", json={"suite": "P2", "profile": "B",
                                            "link": "link_100kbps_leo", "seed": 42,
                                            "speed": 8.0})
    assert r.status_code == 200
    run_id = r.json()["run_id"]
    # second start -> 409
    assert client.post("/api/sim/start", json={}).status_code == 409
    st = client.get("/api/sim/status").json()
    assert st["run_id"] == run_id and st["suite"] == "P2"
    # attacks
    assert client.post("/api/attack/dos", json={"action": "start", "params": {"rate_pps": 20}}).status_code == 200
    assert client.post("/api/attack/dos", json={"action": "start", "params": {"rate_pps": 999}}).status_code == 422
    assert client.post("/api/attack/dos", json={"action": "stop"}).status_code == 200
    # suite switch command (P2 -> H1 allowed)
    r = client.post("/api/sim/command", json={"cmd": "SWITCH_SUITE", "suite": "H1"})
    assert r.status_code == 200 and r.json()["accepted"]
    time.sleep(0.2)
    r = client.post("/api/sim/command", json={"cmd": "SWITCH_SUITE", "suite": "X9"})
    assert r.json()["accepted"] is False
    # hndl
    assert client.post("/api/scenario/hndl").status_code == 200
    assert client.post("/api/sim/stop").status_code == 200


def test_results_path_traversal_rejected():
    for bad in ("../../etc/passwd.csv", "a/b.csv", "..%2fetc.csv"):
        r = client.get(f"/api/results/{bad}")
        assert r.status_code in (400, 404)
    r = client.get("/api/results/nope.csv")
    assert r.status_code == 404
    assert "python -m pqsatsec bench" in r.json()["detail"]


def test_conformance_shape():
    r = client.get("/api/conformance")
    if r.status_code == 404:
        assert "generate_command" in r.json()
    else:
        body = r.json()
        assert {"generated_at", "versions", "checks"} <= set(body)
        assert body["versions"]["python"]


def test_ws_stream():
    from starlette.testclient import TestClient as SC
    with SC(app) as wsclient:
        client.post("/api/sim/start", json={"suite": "C1", "seed": 1, "speed": 8.0})
        with wsclient.websocket_connect("/ws/events?since_seq=0") as ws:
            got = ws.receive_json()
            assert "type" in got
        client.post("/api/sim/stop")
