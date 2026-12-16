"""Exercise the public API using a fresh server and private database per test."""

import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import zlib


RESET = {
    "teams": [{"team_id": "t", "token": "one"}, {"team_id": "u", "token": "two"}],
    "deployments": [
        {"deployment_id": "d", "team_id": "t", "criticality": 4, "windows": [0, 1]},
        {"deployment_id": "e", "team_id": "u", "criticality": 5, "windows": [1]},
    ],
    "feed_token": "f", "ops_token": "o", "scanner_token": "s",
}


class HttpTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = os.path.join(temp.name, "state.db")
        self.start()
        self.request("/_test/reset", RESET, status=204)

    def start(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(Path(__file__).with_name("server.py"))],
            env=dict(os.environ, DB_PATH=self.path, PORT=str(self.port)),
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self.stop)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and self.process.poll() is None:
            try:
                self.request("/health")
                return
            except OSError:
                time.sleep(0.025)
        self.fail("Server failed to become ready")

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=5)

    def send(self, path, body=None, token="o", key=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if key is not None:
            headers["Idempotency-Key"] = key
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            raw = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
            conn.request("GET" if raw is None else "POST", path, raw, headers)
            response = conn.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else None
        finally:
            conn.close()

    def request(self, path, body=None, token="o", key=None, status=200, code=None):
        actual, value = self.send(path, body, token, key)
        self.assertEqual(actual, status, (path, value))
        if code:
            self.assertEqual(value["error"]["code"], code)
            self.assertTrue(value["error"]["message"])
        return value

    def test_precedence_and_refusals_across_rotation_restart_and_import(self):
        path = "/deployments/missing/scans"
        for token, status, code in [(None, 401, "unauthenticated"),
                                    ("one", 403, "forbidden"), ("s", 404, "not_found")]:
            self.request(path, b"{", token, None, status, code)
        self.request("/deployments/e", token="one", status=404, code="not_found")
        self.request("/exposures?deployment_id=d", token="two", status=404, code="not_found")
        package = {"package": "p", "version": "1.0.0"}
        scan = {"day": 2, "packages": [package]}
        path = "/deployments/d/scans"
        refused = self.request(path, scan, "s", "x", 409, "unknown_release")
        self.request("/releases", dict(package, day=1), "f", "x", 201)
        self.request(path, scan, "s", "ok")
        self.request("/tokens", {"day": 4, "role": "scanner", "token": "new"}, "o", "x")
        self.request(path, scan, "s", "ok", 401, "unauthenticated")
        self.request(path, {"day": 5, "packages": []}, "new", "empty")
        snapshot = self.request("/_test/export")
        self.stop()
        self.start()
        for restored in (False, True):
            if restored:
                self.request("/_test/reset", RESET, status=204)
                self.request("/_test/import", snapshot, status=204)
            self.assertEqual(self.request(path, scan, "new", "x", 409), refused)
            replay = self.request(path, dict(reversed(list(scan.items()))), "new", "ok")
            self.assertEqual(replay["deployment"]["packages"], [package])
            self.assertEqual(self.request("/deployments/d")["deployment"]["packages"], [])
            self.request(path, dict(scan, day=0), "new", "ok", 409, "idempotency_key_reuse")
            self.request(path, dict(scan, day=False), "new", "ok", 422, "validation_failed")
            self.request(path, scan, "new", "late", 409, "stale_time")
            self.request("/tokens", {"day": 7, "team_id": "t", "token": "s"},
                         "o", "used", 409, "token_taken")
            self.request("/_test/import", dict(snapshot, data=snapshot["data"] + "!"),
                         status=422, code="validation_failed")
            self.request("/_test/reset", dict(RESET, feed_token="o"), status=422)
            self.assertEqual(self.request("/summary")["day"], 5)

    def test_plan_target_windows_deadline_and_read_only_inventory(self):
        for version in ("1.9.0", "1.10.0", "1.11.0", "2.0.0"):
            self.request("/releases", dict(package="p", version=version, day=0), "f", version, 201)
        scan = {"packages": [{"package": "p", "version": "1.9.0"}], "day": 0}
        for dep in "de":
            self.request(f"/deployments/{dep}/scans", scan, "s", dep)
        self.request("/advisories/A/exploited", {"day": 0}, "f", "early", 404, "not_found")
        for aid, start, stop, severity in (("A", None, "1.10.0", 90),
                                            ("B", None, "1.11.0", 70),
                                            ("C", "2.0.0", None, 100)):
            body = dict(advisory_id=aid, package="p", day=0, severity=severity, likelihood=0,
                        ranges=[dict(introduced=start, fixed=stop)])
            self.request("/advisories", body, "f", aid, 201)
        self.request("/advisories/A/exploited", {"day": 0}, "f", "early", 404, "not_found")
        self.request("/advisories/A/exploited", {"day": 0}, "f", "flag")
        self.assertEqual(self.request("/summary")["risk"], 8730)
        body = {"day": 7, "slots": 1000}
        result = self.request("/plans", body, "o", "p", 201)
        self.assertEqual(result["plan"]["upgrades"], [
            {"deployment_id": "d", "package": "p", "version": "1.11.0"}])
        self.assertEqual(self.request("/summary")["overdue"], 0)
        self.assertEqual(self.request("/deployments/d")["deployment"]["packages"], scan["packages"])
        self.request("/plans", body, "o", "dup", 409, "already_planned")
        self.request("/plans", {"slots": 0, "day": 8}, "o", "p2", 201)
        self.assertEqual(self.request("/summary")["risk"], 41130)
        self.assertEqual(self.request("/plans", body, "o", "p", 201), result)
        self.assertEqual(self.request("/summary")["day"], 8)
        snapshot = self.request("/_test/export")
        self.stop()
        self.path += ".fresh"
        self.start()
        self.request("/_test/import", snapshot, status=204)
        self.assertEqual(self.request("/summary")["risk"], 41130)
        self.assertEqual(self.request("/plans", body, "o", "p", 201), result)
        # Even a well-framed and re-checksummed snapshot cannot inject a day
        # that was never accepted. Failed validation leaves this instance intact.
        rows = json.loads(zlib.decompress(base64.b64decode(snapshot["data"])))
        rows[0][0][0] = "99"
        payload = base64.b64encode(zlib.compress(json.dumps(rows).encode())).decode()
        forged = dict(snapshot, data=payload, sha256=hashlib.sha256(payload.encode()).hexdigest())
        self.request("/_test/import", forged, status=422, code="validation_failed")
        self.assertEqual(self.request("/summary")["day"], 8)
        self.assertEqual(self.request("/deployments/d")["deployment"]["packages"], scan["packages"])

    def test_first_validation_refusal_reserves_key_across_restart_and_transfer(self):
        invalid = {"package": "p", "version": "01.2.3", "day": 8}
        valid = dict(invalid, version="1.2.3")
        refused = self.request("/releases", invalid, "f", "same-key", 422, "validation_failed")
        self.request("/releases", valid, "f", "same-key", 409, "idempotency_key_reuse")
        self.request("/releases", b"{", "f", "malformed", 422, "validation_failed")
        self.assertEqual(self.request("/summary")["day"], 0)
        self.request("/tokens", {"day": 1, "role": "feed", "token": "new-feed"}, "o", "same-key")
        snapshot = self.request("/_test/export")
        for fresh in (False, True):
            self.stop()
            if fresh:
                self.path += ".fresh"
            self.start()
            if fresh:
                self.request("/_test/import", snapshot, status=204)
            self.assertEqual(self.request("/releases", invalid, "new-feed", "same-key", 422), refused)
            for key in ("same-key", "malformed"):
                self.request("/releases", b"!", "new-feed", key, 422, "validation_failed")
                self.request("/releases", valid, "new-feed", key, 409, "idempotency_key_reuse")
                self.request("/plans", {"slots": 0, "day": 8}, "new-feed", key, 403, "forbidden")
            self.assertEqual(self.request("/summary")["day"], 1)
            self.request("/releases", valid, "new-feed", "unused", 201)
            self.request("/releases", invalid, "new-feed", "unused", 422, "validation_failed")
            self.request("/releases", valid, "new-feed", "unused", 201)

    def test_concurrent_plan_and_replay(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            def plan(key):
                return self.send("/plans", {"day": 0, "slots": 1}, "o", key)
            repeated = list(pool.map(plan, ["one"] * 50))
            self.assertTrue(all(r == repeated[0] for r in repeated))
            self.assertEqual(repeated[0][0], 201)
            results = list(pool.map(lambda i: self.send(
                "/plans", {"day": 1, "slots": 0}, "o", str(i)), range(50)))
            self.assertEqual(sum(status == 201 for status, _ in results), 1)
            self.assertEqual(sum(status == 409 and body["error"]["code"] == "already_planned"
                                 for status, body in results), 49)


if __name__ == "__main__":
    unittest.main()
