"""Verify canonical identity, grouped plans and Stage 1 migration over HTTP."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from check_http import Fixture
from versions import version_key


RESET = {
    "teams": [{"team_id": "t1", "token": "team"}],
    "deployments": [
        {"deployment_id": deployment, "team_id": "t1", "criticality": 3, "windows": [0, 1, 2]}
        for deployment in ("d1", "d2", "d3")
    ],
    "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
}


def version_examples():
    cases = {
        "wren": ["1.0.0-rc.alpha", "1.0.0-rc.2", "1.0.0-rc.2.x", "1.0.0"],
        "heron": ["2.dev1", "2a1", "2b1", "2rc1", "2", "2.post1", "1!0"],
        "crane": ["0~", "0", "1~", "1", "1-1~", "1-1", "1a", "1.", "1+", "1:0"],
    }
    for ecosystem, versions in cases.items():
        keys = [version_key(ecosystem, version) for version in versions]
        assert all(left < right for left, right in zip(keys, keys[1:])), ecosystem
    for ecosystem, a, b in [
        ("wren", "1.0.0+build", "1.0.0"),
        ("heron", "0!1.0", "1"),
        ("crane", "001.02-000", "1.2"),
    ]:
        assert version_key(ecosystem, a) == version_key(ecosystem, b)


def migrate(stage1, stage2):
    old = stage1.call
    new = stage2.call
    old("POST", "/_test/reset", 204, RESET)
    release = {"package": "libz", "version": "1.0.0", "day": 0}
    old_release = old("POST", "/releases", 201, release, "feed", "legacy")
    scan = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}
    old_deployment = old("POST", "/deployments/d1/scans", 200, scan, "scanner", "legacy-scan")
    snapshot = old("GET", "/_test/export", 200)
    new("POST", "/_test/import", 204, snapshot)
    after_import = new("GET", "/deployments/d1", 200, token="ops")["deployment"]
    assert after_import["packages"] == [dict(scan["packages"][0], ecosystem="plain")]
    assert new("POST", "/releases", 201, release, "feed", "legacy") == old_release
    assert new("POST", "/deployments/d1/scans", 200, scan, "scanner", "legacy-scan") == old_deployment
    roundtrip = new("GET", "/_test/export", 200)
    new("POST", "/_test/import", 204, roundtrip)
    assert new("POST", "/releases", 201, release, "feed", "legacy") == old_release


def stage_two(fixture):
    call = fixture.call
    package = {"ecosystem": "heron", "package": "libz"}
    for i, ver in enumerate(("1.0", "2.0", "3.0")):
        call("POST", "/releases", 201, dict(package, version=ver, day=0), "feed", f"heron-{i}")
    clash = call("POST", "/releases", 409, dict(package, version="2.0.0", day=0),
                 "feed", "canonical-clash")
    assert clash["error"]["code"] == "already_released"
    call("POST", "/advisories", 201, dict(package, day=0, advisory_id="A1", severity=95,
         likelihood=100, ranges=[{"introduced": None, "fixed": "2"}]), "feed", "advisory")
    for deployment_id in ("d1", "d2", "d3"):
        call("POST", f"/deployments/{deployment_id}/scans", 200,
             {"day": 0, "packages": [dict(package, version="1")]}, "scanner", deployment_id)
    assert call("GET", "/exposures?ecosystem=plain", 200, token="ops")["exposures"] == []
    assert len(call("GET", "/exposures?ecosystem=heron", 200, token="ops")["exposures"]) == 3
    yank = dict(package, version="2", day=0)
    result = call("POST", "/yanks", 200, yank, "feed", "yank")
    assert result["yank"]["version"] == "2.0"
    assert call("POST", "/yanks", 200, yank, "feed", "yank", "yank repeat") == result
    call("POST", "/freezes", 201, {"deployment_id": "d3", "from": 1, "until": 1, "day": 0},
         "team", "freeze")
    body = {"day": 1, "slots": 1}
    result = call("POST", "/plans", 201, body, "ops", "group-plan", "group first")
    assert sorted(result["plan"]["upgrades"], key=lambda item: item["deployment_id"]) == [
        dict(package, deployment_id=did, version="3.0") for did in ("d1", "d2")
    ]
    assert call("POST", "/plans", 201, body, "ops", "group-plan", "group repeat") == result
    result = call("POST", "/plans", 201, {"day": 2, "slots": 1}, "ops", "after-freeze")
    assert len(result["plan"]["upgrades"]) == 3
    fixture.connection.request("GET", "/dashboard")
    page = fixture.connection.getresponse()
    content = page.read()
    assert page.status == 200 and page.getheader("Content-Type").startswith("text/html")
    assert b'data-testid="dashboard-open"' in content
    print(f"Dashboard document: {len(content)} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage1", type=lambda path: Path(path).resolve(),
                        help="also check migration from a Stage 1 source directory")
    options = parser.parse_args()
    version_examples()
    with TemporaryDirectory() as work:
        directory = Path(work)
        stage2 = Fixture(directory / "current.sqlite3")
        stage2.start()
        try:
            if options.stage1 is None:
                stage2.call("POST", "/_test/reset", 204, RESET)
            else:
                stage1 = Fixture(directory / "legacy.sqlite3", options.stage1)
                stage1.start()
                try:
                    migrate(stage1, stage2)
                finally:
                    stage1.stop()
            stage_two(stage2)
            for name in ("group first", "group repeat", "yank repeat"):
                print(f"{name}: {stage2.timings[name]:.2f} ms")
            print(f"SQLite and WAL: {sum(path.stat().st_size for path in directory.glob('current*'))} bytes")
        finally:
            stage2.stop()
