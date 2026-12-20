"""Reproduce the 50-client summary and plan deadline regression."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter

from check_http import Fixture


def load(fixture):
    call = fixture.call
    deployments = [{"deployment_id": f"d{i:03d}", "team_id": "t1",
                    "criticality": 5, "windows": list(range(7))} for i in range(300)]
    call("POST", "/_test/reset", 204, {
        "teams": [{"team_id": "t1", "token": "team"}], "deployments": deployments,
        "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
    })
    for i in range(3000):
        call("POST", "/releases", 201, {"package": "p0", "version": f"1.{i}.0", "day": 0},
             "feed", f"release-{i}", "release")
    ranges = [{"introduced": f"1.{300 * i}.0", "fixed": f"1.{300 * i + 150}.0"}
              for i in range(10)]
    for i in range(600):
        call("POST", "/advisories", 201, {"advisory_id": f"a{i:03d}", "package": "p0",
             "ranges": ranges, "day": 0, "severity": 100, "likelihood": 0},
             "feed", f"advisory-{i}", "advisory")
    for i, deployment in enumerate(deployments):
        call("POST", f"/deployments/{deployment['deployment_id']}/scans", 200,
             {"day": 0, "packages": [{"package": "p0", "version": f"1.{i % 10}.0"}]},
             "scanner", f"scan-{i}", "scan")
    for i in range(3):
        call("POST", f"/advisories/a{i:03d}/exploited", 200, {"day": 179},
             "feed", f"flag-{i}", "flag")


def concurrent_requests(port, key):
    ready = Barrier(50)

    def request(index):
        with_connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            with_connection.connect()
            ready.wait(timeout=10)
            started = perf_counter()
            headers = {"Authorization": "Bearer ops", "Idempotency-Key": key}
            try:
                if index == 0:
                    with_connection.request("POST", "/plans", '{"day":179,"slots":300}', headers)
                else:
                    with_connection.request("GET", "/summary", headers=headers)
                response = with_connection.getresponse()
                result = json.loads(response.read())
                return perf_counter() - started, response.status, result
            except TimeoutError:
                return perf_counter() - started, None, None
        finally:
            with_connection.close()

    with ThreadPoolExecutor(max_workers=50) as clients:
        return list(clients.map(request, range(50)))


def check(port):
    first = concurrent_requests(port, "concurrent-plan")
    retry = concurrent_requests(port, "concurrent-plan")
    expected = {"day": 179, "open_exposures": 180000, "overdue": 180000,
                "exploited_open": 900, "risk": 470250000}
    for label, results in (("first", first), ("retry", retry)):
        timings = [item[0] for item in results]
        print(f"{label}: plan {timings[0]:.3f}s, worst summary {max(timings[1:]):.3f}s, "
              f"median {median(timings):.3f}s, timeouts {sum(item[1] is None for item in results)}")
    for results in (first, retry):
        assert all(elapsed < 1 and status is not None for elapsed, status, _ in results), "1s deadline"
        assert results[0][1] == 201 and len(results[0][2]["plan"]["upgrades"]) == 300
        assert all(status == 200 and result == expected for _, status, result in results[1:])
    assert first[0][2] == retry[0][2]


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        fixture = Fixture(Path(work) / "state.sqlite3")
        fixture.start()
        try:
            load(fixture)
            check(fixture.connection.port)
        finally:
            fixture.stop()
