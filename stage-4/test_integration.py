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

    def start(self, server=Path(__file__).with_name('server.py')):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(server)],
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
            self.assertEqual(replay["deployment"]["packages"], [dict(package, ecosystem="plain")])
            self.assertEqual(self.request("/deployments/d")["deployment"]["packages"], [])
            self.request(path, dict(scan, day=0), "new", "ok", 409, "idempotency_key_reuse")
            self.request(path, dict(scan, day=False), "new", "ok", 422, "validation_failed")
            self.assertEqual(self.request(path, scan, "new", "late")["deployment"]["last_scan_day"], 5)
            self.request("/tokens", {"day": 7, "team_id": "t", "token": "s"},
                         "o", "used", 409, "token_taken")
            self.request("/_test/import", dict(snapshot, data=snapshot["data"] + "!"),
                         status=422, code="validation_failed")
            self.request("/_test/reset", dict(RESET, feed_token="o"), status=422)
            self.assertEqual(self.request("/summary")["day"], 5)

    def test_plan_target_windows_deadline_and_read_only_inventory(self):
        for version in ("1.9.0", "1.10.0", "1.11.0", "2.0.0"):
            self.request("/releases", dict(package="p", version=version, day=0), "f", version, 201)
        scan = {"packages": [{"ecosystem": "plain", "package": "p", "version": "1.9.0"}], "day": 0}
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
            {"deployment_id": "d", "ecosystem": "plain", "package": "p", "version": "1.11.0"}])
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

    def test_shared_targets_yanks_and_inclusive_freezes(self):
        for dep in "de":
            self.request(f"/deployments/{dep}/changes", {"day": 0, "windows": list(range(7))},
                         "o", "change-" + dep)
        packages = []
        for eco, old, alias, new in [
            ("plain", "1.0.0", "1.0.0", "2.0.0"),
            ("heron", "1", "1.0", "2.0"),
            ("wren", "1.0.0", "1.0.0+x", "2.0.0+build"),
            ("crane", "1", "1-00", "2-0"),
        ]:
            item = {"ecosystem": eco, "package": "libz"}
            for version in (old, new):
                self.request("/releases", dict(item, day=0, version=version), "f", eco + version, 201)
            self.request("/advisories", dict(item, day=0, advisory_id=eco, likelihood=0,
                         severity=95 if eco == "heron" else 40, ranges=[dict(introduced=None, fixed=new)]),
                         "f", eco, 201)
            packages.append(dict(item, version=alias))
        for dep in "de":
            self.request(f"/deployments/{dep}/scans", dict(day=0, packages=packages), "s", dep)
        self.assertEqual(len(self.request("/exposures?ecosystem=wren")["exposures"]), 2)

        def plan(day, slots):
            return self.request("/plans", dict(day=day, slots=slots), "o", f"plan-{day}", 201)["plan"]["upgrades"]

        first = plan(0, 1)
        self.assertEqual([(u["deployment_id"], u["ecosystem"], u["version"]) for u in first],
                         [("d", "heron", "2.0"), ("e", "heron", "2.0")])
        self.assertEqual(len(plan(1, 5)), 8)
        freeze = {"deployment_id": "d", "from": 2, "until": 3, "day": 1}
        self.request("/freezes", freeze, "two", "other", 404, "not_found")
        self.request("/freezes", freeze, "one", "own", 201)
        self.request("/freezes", dict(freeze, until=1), "o", "bad", 422, "validation_failed")
        yank = dict(day=1, ecosystem="heron", package="libz", version="2.0.0")
        self.assertEqual(self.request("/yanks", yank, "f", "y")["yank"]["version"], "2.0")
        self.request("/yanks", yank, "f", "y2", 409, "already_yanked")
        self.request("/yanks", dict(yank, version="1.0"), "f", "old")
        self.request("/deployments/e/scans", dict(day=1, packages=packages), "s", "yanked")
        self.request("/releases", dict(yank, version="3"), "f", "later", 201)
        for day in [2, 3]:
            upgrades = plan(day, 10)
            self.assertEqual({u["deployment_id"] for u in upgrades}, {"e"})
            self.assertEqual(len(upgrades), 4)
            self.assertEqual([u["version"] for u in upgrades if u["ecosystem"] == "heron"], ["3"])
            if day == 2:
                snapshot = self.request("/_test/export")
                self.stop()
                self.path += ".restored"
                self.start()
                self.request("/_test/import", snapshot, status=204)
                self.request("/freezes", freeze, "one", "own", 201)
                self.request("/yanks", yank, "f", "y")
        self.assertEqual(len(plan(4, 4)), 7)
        self.assertEqual(self.request("/summary")["open_exposures"], 8)

    def test_stage_one_upgrade_and_exact_historical_replays(self):
        old_server = Path(__file__).resolve().parents[1] / "stage-1" / "server.py"
        if not old_server.is_file():
            self.skipTest("This migration test uses the accepted sibling service")
        self.stop()
        self.path += ".old"
        self.start(old_server)
        self.request("/_test/reset", RESET, status=204)
        item = {"package": "p", "version": "1.0.0"}
        records = [
            ("/releases", dict(item, day=0, ecosystem="plain"), "f", "invalid", 422),
            ("/releases", dict(item, day=0), "f", "r1", 201),
            ("/releases", dict(item, day=0, version="2.0.0"), "f", "r2", 201),
            ("/deployments/d/scans", dict(day=0, packages=[item]), "s", "scan", 200),
            ("/advisories", dict(advisory_id="legacy", package="p", severity=90, likelihood=100,
                                 day=1, ranges=[dict(introduced=None, fixed="2.0.0")]), "f", "adv", 201),
            ("/plans", dict(day=7, slots=1), "o", "plan", 201),
            ("/tokens", dict(day=8, role="scanner", token="rotated"), "o", "rotate", 200),
        ]
        expected = [self.request(*args) for args in records]
        self.assertEqual(len(expected[-2]["plan"]["upgrades"]), 1)
        snapshot = self.request("/_test/export")
        for generation in (1, 2):
            self.stop()
            self.path += ".fresh"
            self.start()
            self.request("/_test/import", snapshot, status=204)
            for (path, body, token, key, status), original in zip(records, expected):
                actual = self.request(path, body, "rotated" if token == "s" else token, key, status)
                self.assertEqual(actual, original)
            exposure = self.request("/exposures?ecosystem=plain")["exposures"][0]
            self.assertEqual((exposure["ecosystem"], exposure["fix_by"]), ("plain", 8))
            if generation == 1:
                self.request("/freezes", {"day": 9, "deployment_id": "d", "from": 9, "until": 14},
                             "one", "new-freeze", 201)
                snapshot = self.request("/_test/export")
        self.assertEqual(self.request("/summary")["day"], 9)
        self.assertEqual(self.request("/plans", dict(day=14, slots=1), "o", "frozen", 201)
                         ["plan"]["upgrades"], [])

    def test_end_of_day_history_and_simultaneous_plan(self):
        def release(package, version, bounds=None):
            reqs = [] if bounds is None else [
                {"package": "lib", "range": dict(introduced=bounds[0], fixed=bounds[1])}]
            body = dict(ecosystem="heron", package=package, version=version, day=0, requires=reqs)
            self.assertEqual(self.request("/releases", body, "f", package + version, 201),
                             {"release": body})

        for v in ("1", "1.1", "2"):
            release("lib", v)
        for p in ("api", "worker"):
            release(p, "1", (None, "1.1"))
        release("api", "2", ("1.1", None))
        release("worker", "2", ("1.1", "2"))

        def scan(day, key, version, roots=()):
            packages = [] if version is None else [
                dict(ecosystem="heron", package="lib", version=version),
                *(dict(ecosystem="heron", package=p, version="1") for p in roots)]
            return self.request("/deployments/d/scans", dict(day=day, packages=packages), "s", key)

        scan(1, "initial", "1.0", ["api", "worker"])
        advisory = dict(advisory_id="A", ecosystem="heron", package="lib", day=2,
                        ranges=[dict(introduced=None, fixed="1.1")], severity=90, likelihood=1)
        self.request("/advisories", advisory, "f", "adv", 201)
        self.request("/deployments/d/changes", dict(day=2, criticality=2, windows=[2, 3]),
                     "o", "change")
        for slots, day in [(2, 2), (3, 3)]:
            plan = self.request("/plans", dict(day=day, slots=slots), "o", str(day), 201)["plan"]
            expected = {} if slots == 2 else {"api": "2", "lib": "1.1", "worker": "2"}
            self.assertEqual({u["package"]: u["version"] for u in plan["upgrades"]}, expected)
        scan(4, "alias", "1.0.0", ["worker"])
        self.request("/advisories/A/exploited", {"day": 5}, "f", "flag")
        self.request("/deployments/d/changes", dict(day=6, criticality=5), "o", "change2")
        scan(11, "closed", None)
        scan(12, "reopen", "1")
        scan(12, "close-again", "2")
        scan(12, "last", "1.0", ["api"])
        scan(13, "removed", None)
        self.request("/summary?as_of=14", status=422, code="validation_failed")
        self.request("/exposures?as_of=4&deployment_id=d", token="two", status=404, code="not_found")

        def check():
            for day, risk in [(0, 0), (1, 0), (2, 180), (4, 180), (5, 1800), (6, 4500),
                              (9, 4500), (10, 22500), (11, 0), (12, 4500), (13, 0)]:
                summary = self.request(f"/summary?as_of={day}")
                self.assertEqual((summary["day"], summary["risk"]), (day, risk))
            initial = self.request("/deployments/d?as_of=0", token="one")["deployment"]
            self.assertEqual(initial, {**RESET["deployments"][0], "last_scan_day": None, "packages": []})
            dep = self.request("/deployments/d?as_of=3")["deployment"]
            self.assertEqual((dep["criticality"], dep["windows"], dep["last_scan_day"]), (2, [2, 3], 1))
            for day, via, version, opened in [(3, ["api", "worker"], "1.0", 2),
                                               (4, ["worker"], "1.0.0", 2), (12, ["api"], "1.0", 12)]:
                page = self.request(f"/exposures?as_of={day}&limit=1&ecosystem=heron", token="one")
                self.assertFalse(page["has_more"])
                self.assertEqual(page["exposures"], [
                    dict(deployment_id="d", advisory_id="A", package="lib", ecosystem="heron",
                         version=version, opened_day=opened, fix_by=opened + 7,
                         via=via, exploited=day >= 5, overdue=False, accepted_until=None)])
            self.assertEqual(self.request("/exposures?as_of=4&after=d/A")["exposures"], [])
            self.assertEqual(self.request("/exposures?as_of=4&ecosystem=plain")["exposures"], [])
            self.assertEqual(self.request("/summary")["day"], 13)

        check()
        self.stop()
        self.start()
        check()
        snapshot = self.request("/_test/export")
        self.request("/_test/reset", RESET, status=204)
        self.request("/_test/import", snapshot, status=204)
        check()

    def test_stage_two_floor_and_original_responses(self):
        old_server = Path(__file__).resolve().parents[1] / "stage-2" / "server.py"
        if not old_server.is_file():
            self.skipTest("This migration test uses the accepted sibling service")
        self.stop()
        self.path += ".old"
        self.start(old_server)
        self.request("/_test/reset", RESET, status=204)
        item = dict(package="lib", ecosystem="wren", version="1.0.0+feed")
        release = dict(item, day=1)
        invalid = dict(release, requires=[])
        records = [
            ("/releases", invalid, "f", "invalid", 422),
            ("/releases", release, "f", "ok", 201),
            ("/releases", dict(release, version="2.0.0"), "f", "new", 201),
            ("/deployments/d/scans", dict(day=2, packages=[dict(item, version="1.0.0+x")]), "s", "scan", 200),
            ("/advisories", dict(advisory_id="old", ecosystem="wren", package="lib", day=3,
                                 ranges=[dict(introduced=None, fixed="2.0.0")],
                                 severity=90, likelihood=10), "f", "adv", 201),
            ("/plans", dict(day=7, slots=1), "o", "old-plan", 201),
        ]
        expected = [self.request(*r) for r in records]
        self.assertNotIn("requires", expected[1]["release"])
        snapshot = self.request("/_test/export")
        for generation in (2, 3):
            self.stop()
            self.path += ".new"
            self.start()
            self.request("/_test/import", snapshot, status=204)
            for args, original in zip(records, expected):
                self.assertEqual(self.request(*args), original)
            for path in ("/summary", "/deployments/d", "/exposures"):
                self.request(path + "?as_of=6", status=422, code="validation_failed")
            exposure = self.request("/exposures?as_of=7")["exposures"][0]
            self.assertEqual((exposure["via"], exposure["version"], exposure["opened_day"]),
                             (["lib"], "1.0.0+x", 3))
            if generation == 2:
                self.request("/deployments/d/scans", dict(day=8, packages=[]), "s", "removed")
                snapshot = self.request("/_test/export")
        self.assertEqual(self.request("/summary?as_of=7")["risk"], 360)
        self.assertEqual(self.request("/summary")["open_exposures"], 0)
        self.request("/_test/reset", RESET, status=204)
        self.assertEqual(self.request("/summary?as_of=0")["day"], 0)

    def test_late_observations_and_advisory_revisions(self):
        pkg = dict(ecosystem="heron", package="lib", version="1")
        for version in ("1", "2"):
            self.request("/releases", dict(pkg, version=version, day=0), "f", version, 201)
        adv = dict(advisory_id="a", ecosystem="heron", package="lib", severity=40,
                   likelihood=1, ranges=[dict(introduced=None, fixed="2")], day=1)
        self.request("/advisories", adv, "f", "pub", 201)
        scan = "/deployments/d/scans"
        self.request(scan, dict(day=2, packages=[pkg]), "s", "first")
        amend = "/advisories/a/amendments"
        flag = "/advisories/a/exploited"
        self.request(amend, dict(day=3, ranges=[dict(introduced="1", fixed="1.0")]),
                     "f", "bad", 422, "validation_failed")
        self.request(flag, dict(day=5, since=0), "f", "early", 409, "before_publication")
        self.request(amend, dict(day=5, severity=90), "f", "sev")
        self.request(scan, dict(day=7, packages=[dict(pkg, version="1.0")]), "s", "latest")
        self.request(flag, dict(day=10, since=4), "f", "flag")
        self.assertEqual(self.request("/summary")["risk"], 18000)
        late = self.request(scan, dict(day=6, packages=[]), "s", "gap")
        self.assertEqual(late["deployment"]["last_scan_day"], 7)
        self.assertEqual(self.request("/summary")["risk"], 3600)
        self.assertEqual(self.request("/deployments/d?as_of=6")["deployment"]["packages"], [])
        acceptance = dict(day=10, deployment_id="d", advisory_id="a", until=15)
        self.request("/acceptances", acceptance, "two", "no", 404, "not_found")
        self.request("/acceptances", acceptance, "one", "yes", 201)
        self.request("/acceptances", dict(acceptance, until=12), "o", "short", 201)
        self.request("/advisories/a/withdrawal", dict(day=16), "f", "withdraw")
        self.request(amend, dict(day=17, severity=50), "f", "gone", 409, "withdrawn")
        self.request(scan, dict(day=1, packages=[]), "s", "old", 409, "stale_time")
        self.request(scan, dict(day=2, packages=[pkg]), "s", "boundary")
        self.request("/summary?as_of=10&known=9", status=422)
        self.request("/summary?as_of=10&known=17", status=422)
        self.request("/summary?known=16", status=422)
        snapshot = self.request("/_test/export")
        for transfer in (False, True):
            self.stop()
            if transfer:
                self.path += ".new"
            self.start()
            if transfer:
                self.request("/_test/import", snapshot, status=204)
            for query, risk in [("4&known=9", 160), ("4", 1600), ("6&known=9", 360),
                                ("6", 0), ("9", 3600), ("10", 0), ("15", 0), ("16", 0)]:
                self.assertEqual(self.request("/summary?as_of=" + query)["risk"], risk)
            for query, expected in [("4", (2, 92, None)), ("9&known=9", (2, 9, None)),
                                    ("9", (7, 14, None)), ("15", (7, 14, 15))]:
                row = self.request("/exposures?as_of=" + query)["exposures"][0]
                self.assertEqual((row["opened_day"], row["fix_by"], row["accepted_until"]), expected)
                self.assertFalse(row["overdue"])
            self.assertEqual(self.request("/summary")["day"], 16)
            self.assertEqual(self.request("/exposures")["exposures"], [])

    def test_stage_three_knowledge_floor_and_prior_refusals(self):
        old = Path(__file__).resolve().parents[1] / "stage-3" / "server.py"
        if not old.is_file():
            self.skipTest("This migration test uses the accepted sibling service")
        self.stop()
        self.path += ".old"
        self.start(old)
        self.request("/_test/reset", RESET, status=204)
        item = dict(package="lib", version="1.0.0")
        scan = "/deployments/d/scans"
        records = [
            ("/releases", dict(item, day=0, requires=[]), "f", "r", 201),
            (scan, dict(day=1, packages=[item]), "s", "s", 200),
            ("/advisories", dict(advisory_id="A", package="lib", day=2, severity=90,
                                 likelihood=1, ranges=[dict(introduced=None, fixed=None)]), "f", "a", 201),
            ("/plans", dict(day=8, slots=1), "o", "plan", 201),
            ("/advisories/A/exploited", dict(day=8, since=3), "f", "flag", 422),
            (scan, dict(day=7, packages=[]), "s", "stale", 409),
        ]
        expected = [self.request(*args) for args in records]
        snapshot = self.request("/_test/export")
        for n in range(2):
            self.stop()
            self.path += ".new"
            self.start()
            self.request("/_test/import", snapshot, status=204)
            self.assertEqual([self.request(*args) for args in records], expected)
            self.request("/summary?as_of=3&known=7", status=422)
            self.assertEqual(self.request("/summary?as_of=3&known=8")["risk"], 360)
            self.request(scan, dict(day=7, packages=[]), "s", f"old{n}", 409, "stale_time")
            if n == 0:
                self.request("/advisories/A/exploited", dict(day=9, since=3), "f", "new")
                self.request(scan, dict(day=8, packages=[]), "s", "at-floor")
                snapshot = self.request("/_test/export")
        self.assertEqual(self.request("/summary?as_of=3")["risk"], 3600)
        self.assertEqual(self.request("/summary")["open_exposures"], 0)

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
