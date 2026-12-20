"""Verify dependency bundles, exposure roots and historical reads over HTTP."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from check_ecosystems import RESET
from check_http import Fixture


def release(call, package, version, requirements=()):
    body = {"package": package, "version": version, "day": 0, "requires": [
        {"package": target, "range": {"introduced": start, "fixed": end}}
        for target, start, end in requirements
    ]}
    result = call("POST", "/releases", 201, body, "feed", package + version)
    assert result["release"] == dict(body, ecosystem="plain")


def bundle_and_history(fixture, with_planner):
    call = fixture.call
    call("POST", "/_test/reset", 204, RESET)
    release(call, "lib", "1.0.0")
    release(call, "lib", "2.0.0")
    release(call, "lib", "3.0.0")
    release(call, "client", "1.0.0", [("lib", None, "2.0.0")])
    release(call, "client", "2.0.0", [("lib", "2.0.0", "3.0.0")])
    release(call, "worker", "1.0.0", [("lib", None, "2.0.0")])
    call("POST", "/advisories", 201, {
        "advisory_id": "A1", "package": "lib", "day": 0, "severity": 95, "likelihood": 0,
        "ranges": [{"introduced": None, "fixed": "2.0.0"}],
    }, "feed", "advisory")
    path = "/deployments/d1/scans"
    initial = [{"package": name, "version": "1.0.0"} for name in ("client", "lib", "worker")]
    call("POST", path, 200, {"day": 0, "packages": initial}, "scanner", "initial")
    query = "/exposures?deployment_id=d1"
    exposure = call("GET", query, 200, token="ops")["exposures"][0]
    assert exposure["via"] == ["client", "worker"]
    assert call("GET", query + "&ecosystem=crane", 200, token="ops")["exposures"] == []
    call("POST", path, 200, {"day": 1, "packages": initial[:2]}, "scanner", "remove-worker")
    assert call("GET", query + "&as_of=0", 200, token="ops")["exposures"] == [exposure]
    assert call("GET", query + "&ecosystem=plain&as_of=0", 200, token="ops")["exposures"] == [exposure]
    assert call("GET", query + "&ecosystem=crane&as_of=0", 200, token="ops")["exposures"] == []
    assert call("GET", query + "&as_of=1", 200, token="ops")["exposures"][0]["via"] == ["client"]
    small = call("POST", "/plans", 201, {"day": 1, "slots": int(with_planner)}, "ops", "one")
    assert small["plan"]["upgrades"] == []
    body = {"day": 2, "slots": 2 if with_planner else 0}
    plan = call("POST", "/plans", 201, body, "ops", "bundle", "bundle first")
    upgrades = [{"deployment_id": "d1", "ecosystem": "plain", "package": name, "version": "2.0.0"}
                for name in ("client", "lib")]
    assert sorted(plan["plan"]["upgrades"], key=lambda item: item["package"]) == (
        upgrades if with_planner else [])
    assert call("POST", "/plans", 201, body, "ops", "bundle", "bundle repeat") == plan
    applied = [{"package": name, "version": "2.0.0"} for name in ("client", "lib")]
    call("POST", path, 200, {"day": 2, "packages": applied}, "scanner", "applied")
    assert call("GET", query + "&as_of=2", 200, token="ops")["exposures"] == []
    call("POST", path, 200, {"day": 3, "packages": initial[:2]}, "scanner", "regressed")
    call("POST", path, 200, {"day": 3, "packages": applied}, "scanner", "closed-same-day")
    assert call("GET", query + "&as_of=3", 200, token="ops")["exposures"] == []
    call("POST", path, 200, {"day": 3, "packages": initial[:2]}, "scanner", "reopened-same-day")
    reopened = call("GET", query + "&as_of=3", 200, token="ops")["exposures"][0]
    assert reopened == dict(exposure, via=["client"], opened_day=3, fix_by=10)
    call("POST", "/deployments/d1/changes", 200, {"day": 9, "criticality": 5}, "ops", "change")
    call("POST", "/advisories/A1/exploited", 200, {"day": 12}, "feed", "exploit")
    assert call("GET", "/summary?as_of=9", 200, token="ops")["risk"] == 475
    assert call("GET", "/summary?as_of=11", 200, token="ops")["risk"] == 2375
    assert call("GET", "/summary?as_of=12", 200, token="ops")["risk"] == 23750
    assert call("GET", "/deployments/d1?as_of=8", 200, token="ops")["deployment"]["criticality"] == 3
    assert call("GET", "/deployments/d1?as_of=9", 200, token="ops")["deployment"]["criticality"] == 5
    assert call("GET", query + "&as_of=11", 200, token="ops")["exposures"][0]["overdue"]
    assert not call("GET", query + "&as_of=11", 200, token="ops")["exposures"][0]["exploited"]
    snapshot = call("GET", "/_test/export", 200)
    call("POST", "/_test/import", 204, snapshot)
    fixture.stop()
    fixture.start()
    assert call("GET", query + "&as_of=0", 200, token="ops")["exposures"] == [exposure]
    assert call("POST", "/plans", 201, body, "ops", "bundle", "bundle restart repeat") == plan
    assert call("GET", "/summary?as_of=12", 200, token="ops")["risk"] == 23750


def migrate(stage2, stage3):
    old, new = stage2.call, stage3.call
    old("POST", "/_test/reset", 204, RESET)
    body = {"ecosystem": "heron", "package": "lib", "version": "1.0", "day": 4}
    original = old("POST", "/releases", 201, body, "feed", "historic-release")
    old("POST", "/deployments/d1/scans", 200, {"day": 5, "packages": [
        {"ecosystem": "heron", "package": "lib", "version": "1"}
    ]}, "scanner", "historic-scan")
    new("POST", "/_test/import", 204, old("GET", "/_test/export", 200))
    assert new("POST", "/releases", 201, body, "feed", "historic-release") == original
    new("GET", "/summary?as_of=4", 422, token="ops")
    assert new("GET", "/summary?as_of=5", 200, token="ops")["day"] == 5
    new("POST", "/deployments/d1/changes", 200, {"day": 7, "criticality": 4}, "ops", "updated")
    new("POST", "/_test/import", 204, new("GET", "/_test/export", 200))
    stage3.stop()
    stage3.start()
    assert new("POST", "/releases", 201, body, "feed", "historic-release") == original
    new("GET", "/deployments/d1?as_of=4", 422, token="ops")
    assert new("GET", "/deployments/d1?as_of=6", 200, token="ops")["deployment"]["criticality"] == 3
    assert new("GET", "/deployments/d1?as_of=7", 200, token="ops")["deployment"]["criticality"] == 4


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage2", type=lambda path: Path(path).resolve())
    parser.add_argument("--without-planner", action="store_true")
    options = parser.parse_args()
    with TemporaryDirectory() as work:
        directory = Path(work)
        current = Fixture(directory / "current.sqlite3")
        current.start()
        try:
            bundle_and_history(current, not options.without_planner)
            if options.stage2 is not None:
                previous = Fixture(directory / "prior.sqlite3", options.stage2)
                previous.start()
                try:
                    migrate(previous, current)
                finally:
                    previous.stop()
            print(f"SQLite and WAL: {sum(path.stat().st_size for path in directory.glob('current*'))} bytes")
            for name in ("bundle first", "bundle repeat", "bundle restart repeat", "POST /_test/import"):
                print(f"{name}: {current.timings[name]:.2f} ms")
        finally:
            current.stop()
