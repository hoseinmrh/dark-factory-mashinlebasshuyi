"""Local contract regression through the HTTP entry point."""
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter


class Fixture:
    def __init__(self, database, source=None):
        self.database = database
        self.source = Path(__file__).parent if source is None else source
        self.timings = {}
        self.process = None

    def start(self):
        start = perf_counter()
        self.process = subprocess.Popen(
            [getattr(sys, "_base_executable", sys.executable), "-B", "app.py"], cwd=self.source,
            env=dict(os.environ, PORT="0", EXPOSURE_DB=str(self.database)),
            stdout=subprocess.PIPE, text=True,
        )
        announcement = self.process.stdout.readline()
        self.connection = http.client.HTTPConnection(
            "127.0.0.1", int(announcement.rsplit(" ", 1)[-1]), timeout=10,
        )
        self.call("GET", "/health", 200)
        print(f"Start to healthy: {perf_counter() - start:.3f}s")

    def stop(self):
        self.connection.close()
        self.process.kill()
        self.process.wait()
        self.process.stdout.close()

    def call(self, method, path, status, body=None, token=None, key=None, label=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        raw = json.dumps(body).encode() if body is not None else None
        start = perf_counter()
        self.connection.request(method, path, raw, headers)
        response = self.connection.getresponse()
        returned = response.read()
        elapsed = (perf_counter() - start) * 1000
        kind = label or f"{method} {path}"
        self.timings[kind] = max(elapsed, self.timings.get(kind, 0))
        value = json.loads(returned) if returned else None
        assert response.status == status, (method, path, status, response.status, value)
        return value


def regression(fixture, with_planner):
    call = fixture.call
    reset = {
        "teams": [{"team_id": "t1", "token": "team"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                         "windows": [0, 3]}],
        "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
    }
    call("POST", "/_test/reset", 204, reset)
    release = {"package": "alpha", "version": "1.9.0", "day": 0}
    original = call("POST", "/releases", 201, release, "feed", "first")
    call("POST", "/releases", 201, dict(release, version="1.10.0"), "feed", "second")
    scan_path = "/deployments/d1/scans"
    scan = {"day": 3, "packages": [{"package": "alpha", "version": "1.9.0"}]}
    call("POST", scan_path, 200, scan, "scanner", "scan")
    advisory = {"advisory_id": "A1", "package": "alpha", "day": 3, "severity": 90,
                "likelihood": 0, "ranges": [{"introduced": None, "fixed": "1.10.0"}]}
    assert call("GET", "/summary", 200, token="ops")["risk"] == 0
    call("POST", "/advisories", 201, advisory, "feed", "advisory")
    assert call("GET", "/summary", 200, token="ops")["risk"] == 270
    call("POST", "/advisories/A1/exploited", 200, {"day": 3}, "feed", "flag")
    assert call("GET", "/summary", 200, token="ops")["risk"] == 2700
    change_path = "/deployments/d1/changes"
    call("POST", change_path, 200, {"day": 3, "criticality": 4}, "ops", "increase")
    assert call("GET", "/summary", 200, token="ops")["risk"] == 3600
    call("POST", change_path, 200, {"day": 3, "criticality": 3}, "ops", "restore")
    exposure = call("GET", "/exposures", 200, token="team")["exposures"][0]
    assert exposure == {"deployment_id": "d1", "advisory_id": "A1", "package": "alpha", "ecosystem": "plain",
                        "via": ["alpha"], "accepted_until": None,
                        "version": "1.9.0", "opened_day": 3, "fix_by": 10,
                        "exploited": True, "overdue": False}
    call("POST", "/tokens", 200, {"day": 10, "role": "feed", "token": "new-feed"}, "ops", "rotate")
    refusal = call("POST", "/releases", 409, dict(release, version="1.11.0"), "new-feed", "stale")
    assert refusal["error"]["code"] == "stale_time"
    assert call("GET", "/summary", 200, token="ops")["day"] == 10
    assert call("GET", "/summary", 200, token="ops")["risk"] == 2700
    plan_body = {"day": 10, "slots": int(with_planner)}
    plan = call("POST", "/plans", 201, plan_body, "ops", "plan", "plan first")
    upgrades = [{"deployment_id": "d1", "ecosystem": "plain", "package": "alpha", "version": "1.10.0"}]
    assert plan["plan"]["upgrades"] == (upgrades if with_planner else [])
    assert call("POST", "/plans", 201, plan_body, "ops", "plan", "plan repeat") == plan
    assert call("GET", "/exposures", 200, token="team")["exposures"] == [exposure]
    call("POST", scan_path, 200, dict(scan, day=11), "scanner", "same")
    assert call("GET", "/summary", 200, token="ops")["risk"] == 13500
    snapshot = call("GET", "/_test/export", 200)
    print(f"Export: {len(json.dumps(snapshot, separators=(',', ':')).encode())} bytes")
    fixture.stop()
    fixture.start()
    assert call("POST", "/releases", 201, release, "new-feed", "first", "release restart repeat") == original
    assert call("POST", "/releases", 409, dict(release, version="1.11.0"), "new-feed", "stale",
                "refusal restart repeat") == refusal
    assert call("POST", "/plans", 201, plan_body, "ops", "plan", "plan restart repeat") == plan
    call("POST", scan_path, 200, {"day": 11, "packages": []}, "scanner", "clear")
    assert call("GET", "/summary", 200, token="ops")["open_exposures"] == 0
    call("POST", "/_test/import", 204, snapshot)
    assert call("GET", "/summary", 200, token="ops")["risk"] == 13500
    call("POST", scan_path, 200, {"day": 12, "packages": []}, "scanner", "clear")
    call("POST", scan_path, 200, dict(scan, day=13), "scanner", "reopen")
    reopened = call("GET", "/exposures", 200, token="team")["exposures"][0]
    assert reopened == dict(exposure, opened_day=13, fix_by=20)
    assert call("GET", "/summary", 200, token="ops")["risk"] == 2700
    call("POST", "/_test/reset", 204, reset)
    assert call("GET", "/summary", 200, token="ops")["risk"] == 0


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        database = Path(work) / "state.sqlite3"
        fixture = Fixture(database)
        fixture.start()
        try:
            regression(fixture, with_planner="--without-planner" not in sys.argv)
            for name, duration in sorted(fixture.timings.items()):
                print(f"{duration:7.2f} ms  {name}")
            print(f"SQLite and WAL: {sum(path.stat().st_size for path in database.parent.glob('state*'))} bytes")
        finally:
            fixture.stop()
