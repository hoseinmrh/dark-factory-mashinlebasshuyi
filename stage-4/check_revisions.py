"""Verify late receipts, known cutoffs, accepted risk and prior-stage migration."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from check_ecosystems import RESET
from check_http import Fixture


def revisions(fixture, with_planner):
    call = fixture.call
    call("POST", "/_test/reset", 204, RESET)
    for package in ("lib", "web"):
        for version in ("1.0.0", "2.0.0"):
            call("POST", "/releases", 201, {"package": package, "version": version, "day": 0},
                 "feed", package + version)
    for aid, package, severity in (("A", "lib", 70), ("B", "web", 45)):
        call("POST", "/advisories", 201, {"advisory_id": aid, "package": package, "day": 0,
             "severity": severity, "likelihood": 0, "ranges": [{"introduced": None, "fixed": "2.0.0"}]},
             "feed", aid)
    path = "/deployments/d1/scans"
    running = [{"package": package, "version": "1.0.0"} for package in ("lib", "web")]
    call("POST", path, 200, {"day": 1, "packages": running}, "scanner", "initial")
    call("POST", path, 200, {"day": 7, "packages": running}, "scanner", "later")
    amend = call("POST", "/advisories/A/amendments", 200, {"day": 9, "severity": 90}, "feed", "severity")
    assert amend["advisory"]["amended_day"] == 9
    acceptance = {"deployment_id": "d1", "advisory_id": "B", "day": 9, "until": 10}
    call("POST", "/acceptances", 201, acceptance, "team", "accept")
    acceptance_a = dict(acceptance, advisory_id="A", day=9, until=14)
    call("POST", "/acceptances", 201, acceptance_a, "ops", "accept-a")
    plan_body = {"day": 10, "slots": 1 if with_planner else 0}
    plan = call("POST", "/plans", 201, plan_body, "ops", "plan", "first plan")
    assert plan["plan"]["upgrades"] == []
    assert call("GET", "/summary", 200, token="ops")["risk"] == 0
    call("POST", "/advisories/A/exploited", 200, {"day": 11, "since": 8}, "feed", "flag")
    plan_body = {"day": 14, "slots": 1 if with_planner else 0}
    plan = call("POST", "/plans", 201, plan_body, "ops", "expired-b", "eligible plan")
    expected = [{"deployment_id": "d1", "ecosystem": "plain", "package": "web", "version": "2.0.0"}]
    assert plan["plan"]["upgrades"] == (expected if with_planner else [])
    call("POST", "/plans", 201, {"day": 16, "slots": 0}, "ops", "advance")
    late = {"day": 2, "packages": [dict(running[0], version="2.0.0"), running[1]]}
    result = call("POST", path, 200, late, "scanner", "late", "late scan first")
    assert result["deployment"]["last_scan_day"] == 7
    assert result["deployment"]["packages"][0]["version"] == "1.0.0"
    assert call("POST", path, 200, late, "scanner", "late", "late scan repeat") == result
    stale = call("POST", path, 409, dict(late, day=1), "scanner", "too-late")
    assert stale["error"]["code"] == "stale_time"
    old = call("GET", "/exposures?as_of=8&known=10", 200, token="ops")["exposures"][0]
    corrected = call("GET", "/exposures?as_of=8&known=16", 200, token="ops")["exposures"][0]
    assert old["opened_day"] == 1 and old["fix_by"] == 31 and not old["exploited"]
    assert corrected["opened_day"] == 7 and corrected["fix_by"] == 37 and corrected["exploited"]
    active = call("GET", "/exposures?as_of=10&known=16", 200, token="ops")["exposures"][0]
    assert active["fix_by"] == 14 and active["accepted_until"] == 14 and not active["overdue"]
    assert call("GET", "/summary?as_of=8&known=10", 200, token="ops")["risk"] == 345
    assert call("GET", "/summary?as_of=8&known=11", 200, token="ops")["risk"] == 2235
    assert call("GET", "/summary?as_of=10&known=16", 200, token="ops")["risk"] == 0
    assert call("GET", "/summary?as_of=15", 200, token="ops")["risk"] == 13635
    call("POST", "/advisories/A/withdrawal", 200, {"day": 17}, "feed", "withdraw")
    assert call("GET", "/summary", 200, token="ops")["risk"] == 135
    assert call("POST", "/advisories/A/amendments", 409, {"day": 17, "severity": 30},
                "feed", "withdrawn")["error"]["code"] == "withdrawn"
    snapshot = call("GET", "/_test/export", 200)
    call("POST", "/_test/import", 204, snapshot)
    fixture.stop()
    fixture.start()
    assert call("POST", "/plans", 201, plan_body, "ops", "expired-b", "plan restart repeat") == plan
    assert call("POST", path, 200, late, "scanner", "late", "late restart repeat") == result
    assert call("GET", "/summary?as_of=8&known=10", 200, token="ops")["risk"] == 345
    assert call("GET", "/summary", 200, token="ops")["risk"] == 135
    return snapshot


def migrate(prior, current):
    old, new = prior.call, current.call
    old("POST", "/_test/reset", 204, RESET)
    body = {"package": "lib", "version": "1.0.0", "day": 0}
    old("POST", "/releases", 201, body, "feed", "legacy-release")
    advisory = {"advisory_id": "A", "package": "lib", "day": 0, "severity": 70, "likelihood": 0,
                "ranges": [{"introduced": None, "fixed": None}]}
    original = old("POST", "/advisories", 201, advisory, "feed", "legacy-advisory")
    path = "/deployments/d1/scans"
    scan = {"day": 6, "packages": [{"package": "lib", "version": "1.0.0"}]}
    old("POST", path, 200, scan, "scanner", "legacy-scan")
    old("POST", "/plans", 201, {"day": 9, "slots": 0}, "ops", "legacy-plan")
    assert old("POST", path, 409, dict(scan, day=8), "scanner", "legacy-stale")["error"]["code"] == "stale_time"
    new("POST", "/_test/import", 204, old("GET", "/_test/export", 200))
    assert new("POST", "/advisories", 201, advisory, "feed", "legacy-advisory") == original
    assert new("POST", path, 409, dict(scan, day=8), "scanner", "legacy-stale")["error"]["code"] == "stale_time"
    new("GET", "/summary?as_of=8&known=8", 422, token="ops")
    assert new("GET", "/summary?as_of=8&known=9", 200, token="ops")["risk"] == 210
    new("POST", path, 409, dict(scan, day=8), "scanner", "below-floor")
    new("POST", path, 200, dict(scan, day=9), "scanner", "on-floor")
    snapshot = new("GET", "/_test/export", 200)
    new("POST", "/_test/import", 204, snapshot)
    current.stop()
    current.start()
    new("GET", "/summary?as_of=8&known=8", 422, token="ops")
    assert new("POST", "/advisories", 201, advisory, "feed", "legacy-advisory") == original
    new("POST", path, 409, dict(scan, day=8), "scanner", "below-floor-restart")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage3", type=lambda path: Path(path).resolve())
    parser.add_argument("--without-planner", action="store_true")
    options = parser.parse_args()
    with TemporaryDirectory() as work:
        directory = Path(work)
        fixture = Fixture(directory / "current.sqlite3")
        fixture.start()
        try:
            snapshot = revisions(fixture, not options.without_planner)
            if options.stage3 is not None:
                previous = Fixture(directory / "prior.sqlite3", options.stage3)
                previous.start()
                try:
                    migrate(previous, fixture)
                finally:
                    previous.stop()
            print(f"Journal events: {len(snapshot['snapshot']['journal'])}")
            print(f"SQLite and WAL: {sum(path.stat().st_size for path in directory.glob('current*'))} bytes")
            for name in ("eligible plan", "late scan first", "late scan repeat", "late restart repeat",
                         "GET /_test/export", "POST /_test/import"):
                print(f"{name}: {fixture.timings[name]:.2f} ms")
        finally:
            fixture.stop()
