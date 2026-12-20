"""Replay the dense late-scan and acceptance-journal transfer regressions."""
import argparse
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from time import perf_counter

from check_http import Fixture
from check_summary_load import load


def verify_transfer(fixture, verify):
    call = fixture.call
    snapshot = call("GET", "/_test/export", 200, label="export")
    size = len(json.dumps(snapshot, separators=(",", ":")).encode())
    print(f"Export: {size:,} bytes in {call_timing(fixture, 'export')}", flush=True)
    for label in ("first import", "repeat import"):
        call("POST", "/_test/import", 204, snapshot, label=label)
        print(f"{label}: {call_timing(fixture, label)}", flush=True)
        verify()


def call_timing(fixture, label):
    return f"{fixture.timings[label]:,.2f} ms"


def late_fixture(fixture):
    load(fixture, flag=False)
    call = fixture.call
    vulnerable = {"day": 175, "packages": [{"package": "p0", "version": "1.10.0"}]}
    clean = {"day": 165, "packages": [{"package": "p0", "version": "1.150.0"}]}
    for i in range(300):
        call("POST", f"/deployments/d{i:03d}/scans", 200, vulnerable, "scanner", f"later-{i}", "later scan")
    call("POST", "/advisories/a000/exploited", 200, {"day": 179, "since": 160}, "feed", "flag0")
    late = None
    for i in range(300):
        late = call("POST", f"/deployments/d{i:03d}/scans", 200, clean, "scanner", f"late-{i}", "late scan")
    body = {"day": 179, "slots": 300}
    plan = call("POST", "/plans", 201, body, "ops", "late-plan", "plan")
    assert len(plan["plan"]["upgrades"]) == 300

    def verify():
        assert call("GET", "/summary", 200, token="ops")["risk"] == 91350000
        assert call("GET", "/summary?as_of=168&known=178", 200, token="ops")["risk"] == 450000000
        assert call("GET", "/summary?as_of=168&known=179", 200, token="ops")["open_exposures"] == 0
        assert call("POST", "/plans", 201, body, "ops", "late-plan", "plan retry") == plan
        assert call("POST", "/deployments/d299/scans", 200, clean, "scanner", "late-299",
                    "scan retry") == late

    verify_transfer(fixture, verify)


def expiry_fixture(fixture):
    call = fixture.call
    random = Random(27)
    deployments = [{"deployment_id": f"d{i:03d}", "team_id": "t1",
                    "criticality": i // 100 + 1, "windows": [0]} for i in range(300)]
    call("POST", "/_test/reset", 204, {
        "teams": [{"team_id": "t1", "token": "team"}], "deployments": deployments,
        "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
    })
    package = {"ecosystem": "heron", "package": "p"}
    for i in range(3000):
        call("POST", "/releases", 201, dict(package, version=f"1.{i}.0", day=0),
             "feed", f"release-{i}", "release")
    for j in range(600):
        aid = f"a{j:03d}"
        ranges = [{"introduced": f"1.{300*k}.0", "fixed": f"1.{300*k+random.randint(1,299)}.0"}
                  for k in range(10)]
        call("POST", "/advisories", 201, dict(package, advisory_id=aid, severity=95,
             likelihood=0, day=0, ranges=ranges), "feed", aid, "advisory")
        call("POST", f"/advisories/{aid}/exploited", 200, {"day": 0}, "feed", f"flag-{j}", "flag")
    for day in range(100):
        for i in range(day, 300, 100):
            call("POST", f"/deployments/d{i:03d}/scans", 200,
                 {"day": day, "packages": [dict(package, version="1.0.0")]},
                 "scanner", f"scan-{i}", "initial scan")
    for i in range(300):
        for j in range(1, 600, 2):
            acceptance = {"deployment_id": f"d{i:03d}", "advisory_id": f"a{j:03d}",
                          "day": 140, "until": 140 + random.randint(0, 6)}
            original = call("POST", "/acceptances", 201, acceptance, "ops", f"a{i}-{j}", "accept")
    body = {"day": 140, "slots": 1}
    plan = call("POST", "/plans", 201, body, "ops", "expiry-plan", "plan")
    assert len(plan["plan"]["upgrades"]) == 300
    assert {upgrade["version"] for upgrade in plan["plan"]["upgrades"]} == {"1.2999.0"}

    def verify():
        assert call("GET", "/summary", 200, token="ops")["risk"] == 855000000
        assert call("GET", "/summary?as_of=139&known=139", 200, token="ops")["risk"] == 1710000000
        assert call("GET", "/summary?as_of=139&known=140", 200, token="ops")["risk"] == 1710000000
        assert call("POST", "/plans", 201, body, "ops", "expiry-plan", "plan retry") == plan
        assert call("POST", "/acceptances", 201, acceptance, "ops", "a299-599",
                    "acceptance retry") == original

    verify_transfer(fixture, verify)
    for i in range(300):
        call("POST", f"/deployments/d{i:03d}/scans", 200,
             {"day": 140, "packages": [dict(package, version="1.2999.0")]},
             "scanner", f"applied-{i}", "applied scan")
    assert call("GET", "/summary", 200, token="ops")["risk"] == 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", choices=("late", "expiry"))
    options = parser.parse_args()
    with TemporaryDirectory() as work:
        database = Path(work) / "transfer.sqlite3"
        fixture = Fixture(database)
        fixture.start()
        start = perf_counter()
        try:
            (late_fixture if options.fixture == "late" else expiry_fixture)(fixture)
            for label in ("late scan", "accept", "plan", "plan retry", "scan retry", "acceptance retry"):
                if label in fixture.timings:
                    print(f"{label}: {call_timing(fixture, label)}")
            print(f"Elapsed: {perf_counter() - start:.2f} s")
        finally:
            fixture.stop()
