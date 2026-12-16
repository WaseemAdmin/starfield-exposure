"""Isolated tests for validated domain operations inside a caller's transaction."""

import sqlite3
import unittest

from common import ApiError
from domain import execute


class DomainTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE deployments(deployment_id TEXT PRIMARY KEY, team_id TEXT,
                criticality INTEGER, windows TEXT, last_scan_day TEXT);
            CREATE TABLE releases(package TEXT, version TEXT, day TEXT, PRIMARY KEY(package,version));
            CREATE TABLE advisories(advisory_id TEXT PRIMARY KEY, package TEXT, ranges TEXT,
                severity INTEGER, likelihood INTEGER, published_day TEXT, exploited_day TEXT);
            CREATE TABLE packages(deployment_id TEXT, package TEXT, version TEXT,
                PRIMARY KEY(deployment_id,package));
            CREATE TABLE exposures(deployment_id TEXT, advisory_id TEXT, opened_day TEXT,
                fix_by TEXT, PRIMARY KEY(deployment_id,advisory_id));
            INSERT INTO deployments VALUES ('d','t',3,'[0,3]',NULL),
                ('d1','other',2,'[2]',NULL), ('d2','t',1,'[3]',NULL);
        """)

    def call(self, op, ident=None, day=0, team=None, query=None, **body):
        if op not in {"summary", "deployment", "advisory", "exposures"}:
            body["day"] = day
        status, data = execute(self.db, op, ident, body, query or {"limit": 100}, team, day)
        self.assertEqual(status, 201 if op in {"releases", "advisories"} else 200)
        return data

    def publish(self, aid, severity=90, day=0, bounds=((None, None),)):
        return self.call("advisories", advisory_id=aid, package="p", severity=severity,
                         likelihood=0, day=day, ranges=[
                             {"introduced": lo, "fixed": hi} for lo, hi in bounds
                         ])["advisory"]

    def scan(self, day, version, dep="d"):
        packages = [] if version is None else [{"package": "p", "version": version}]
        return self.call("scans", dep, day, packages=packages)["deployment"]

    def conflict(self, code, action, *args, **kwargs):
        with self.assertRaises(ApiError) as err:
            action(*args, **kwargs)
        self.assertEqual((err.exception.status, err.exception.code), (409, code))

    def test_scan_and_publication_openings(self):
        bounds = [(None, "1.10.0"), ("2.0.0", "3.0.0"), ("2.0.0", None)]
        self.publish("early", bounds=bounds)
        for version in ("1.9.0", "1.10.0", "2.0.0"):
            self.call("releases", package="p", version=version)
        self.scan(1, "1.9.0")
        self.publish("late", day=2, bounds=bounds)
        self.scan(3, "2.0.0")
        rows = self.call("exposures", day=3)["exposures"]
        self.assertEqual([(r["advisory_id"], r["opened_day"], r["fix_by"], r["version"])
                          for r in rows], [("early", 1, 8, "2.0.0"), ("late", 2, 9, "2.0.0")])
        self.scan(4, "1.10.0")
        self.assertEqual(self.call("exposures", day=4), {"exposures": [], "has_more": False})
        self.scan(4, "1.9.0")
        self.assertEqual([r["fix_by"] for r in self.call("exposures", day=4)["exposures"]],
                         [11, 11])
        self.assertEqual(self.scan(5, None)["packages"], [])
        self.assertEqual(self.call("summary", day=5), {
            "day": 5, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
        })

    def test_conflicts_and_scan_atomicity(self):
        initial = self.call("deployment", "d")["deployment"]
        self.assertIsNone(initial["last_scan_day"])
        self.assertEqual(initial["packages"], [])
        packages = [{"package": p, "version": "0.0.0"} for p in ("z", "p")]
        for p in packages:
            self.assertEqual(self.call("releases", **p)["release"], {**p, "day": 0})
        self.conflict("already_released", self.call, "releases", **packages[0])
        previous = self.call("scans", "d", packages=packages)
        self.assertEqual(previous["deployment"]["packages"], packages[::-1])
        self.publish("a")
        self.conflict("already_exists", self.publish, "a", 10)
        self.conflict("unknown_release", self.call, "scans", "d", 2, packages=[
            packages[0], {"package": "p", "version": "0.0.1"}])
        self.assertEqual(self.call("deployment", "d"), previous)
        self.assertEqual(self.call("summary")["risk"], 270)
        self.assertTrue(self.db.in_transaction)

    def test_risk_deadline_and_unbounded_days(self):
        day = 10 ** 30 - 8
        self.call("releases", package="p", version="0.0.0")
        self.scan(day, "0.0.0")
        advisory = self.publish("a", day=day)
        self.assertIsNone(advisory["exploited_day"])
        self.assertEqual(advisory["published_day"], day)
        exploited = self.call("exploited", "a", day)
        self.assertEqual(exploited["advisory"], {**advisory, "exploited_day": day})
        self.conflict("already_exploited", self.call, "exploited", "a", day + 1)
        self.assertEqual(self.call("advisory", "a", day + 1), exploited)
        self.call("changes", "d", day + 2, windows=[5, 0])
        record = self.call("changes", "d", day + 3, criticality=5)["deployment"]
        self.assertEqual((record["windows"], record["last_scan_day"]), ([5, 0], day))
        for delta, late, risk in [(7, False, 4500), (8, True, 22500)]:
            self.assertEqual(self.call("summary", day=day + delta), {
                "day": day + delta, "open_exposures": 1, "overdue": int(late),
                "exploited_open": 1, "risk": risk,
            })
            self.assertEqual(self.call("exposures", day=day + delta)["exposures"], [{
                "deployment_id": "d", "advisory_id": "a", "package": "p", "version": "0.0.0",
                "opened_day": day, "fix_by": day + 7, "exploited": True, "overdue": late,
            }])

    def test_thresholds_and_scoped_pagination(self):
        self.call("releases", package="p", version="1.0.0")
        for dep in ("d2", "d1", "d"):
            self.scan(0, "1.0.0", dep)
        for severity in (90, 89, 70, 69, 40, 39, 0):
            self.publish(str(severity), severity)
        page = self.call("exposures", query={"limit": 7, "deployment_id": "d"})
        self.assertFalse(page["has_more"])
        self.assertEqual([r["fix_by"] for r in page["exposures"]], [180, 180, 90, 90, 30, 30, 7])
        for team, next_dep in [("t", "d2"), (None, "d1")]:
            page = self.call("exposures", team=team, query={"limit": 2, "after": ("d", "89")})
            self.assertTrue(page["has_more"])
            self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]],
                             [("d", "90"), (next_dep, "0")])
        final = self.call("exposures", team="t", query={"limit": 1, "after": ("d2", "9")})
        self.assertEqual(final["exposures"][0]["advisory_id"], "90")
        self.assertFalse(final["has_more"])


if __name__ == "__main__":
    unittest.main()
