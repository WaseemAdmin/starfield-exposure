"""Isolated tests for validated domain operations inside a caller's transaction."""

import json
import sqlite3
import unittest

from common import ApiError
from domain import execute, via_for


class DomainTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE deployments(deployment_id TEXT PRIMARY KEY, team_id TEXT,
                criticality INTEGER, windows TEXT, last_scan_day TEXT);
            CREATE TABLE releases(ecosystem TEXT, package TEXT, version TEXT, day TEXT,
                version_id TEXT, yanked_day TEXT, requires TEXT NOT NULL DEFAULT '[]',
                PRIMARY KEY(ecosystem,package,version_id));
            CREATE TABLE advisories(advisory_id TEXT PRIMARY KEY, ecosystem TEXT, package TEXT,
                ranges TEXT, severity INTEGER, likelihood INTEGER, published_day TEXT, exploited_day TEXT,
                amended_day TEXT, withdrawn_day TEXT);
            CREATE TABLE acceptances(deployment_id TEXT, advisory_id TEXT, start_day TEXT, until_day TEXT);
            CREATE TABLE packages(deployment_id TEXT, ecosystem TEXT, package TEXT, version TEXT,
                PRIMARY KEY(deployment_id,ecosystem,package));
            CREATE TABLE exposures(deployment_id TEXT, advisory_id TEXT, opened_day TEXT,
                fix_by TEXT, PRIMARY KEY(deployment_id,advisory_id));
            INSERT INTO deployments VALUES ('d','t',3,'[0,3]',NULL),
                ('d1','other',2,'[2]',NULL), ('d2','t',1,'[3]',NULL);
        """)

    def call(self, op, ident=None, day=0, team=None, query=None, **body):
        if op not in {"summary", "deployment", "advisory", "exposures"}:
            body["day"] = day
        status, data = execute(self.db, op, ident, body, query or {"limit": 100}, team, day)
        self.assertEqual(status, 201 if op in {"releases", "advisories", "acceptances"} else 200)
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
            self.assertEqual(self.call("releases", **p)["release"],
                             {**p, "day": 0, "ecosystem": "plain", "requires": []})
        self.conflict("already_released", self.call, "releases", **packages[0])
        previous = self.call("scans", "d", packages=packages)
        self.assertEqual(previous["deployment"]["packages"],
                         [{**p, "ecosystem": "plain"} for p in packages[::-1]])
        self.assertNotIn("ecosystem", packages[0])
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
                "deployment_id": "d", "advisory_id": "a", "ecosystem": "plain",
                "package": "p", "version": "0.0.0",
                "opened_day": day, "fix_by": day + 7, "exploited": True, "overdue": late,
                "via": ["p"], "accepted_until": None,
            }])

    def test_amendment_continuity_and_same_day_reopening(self):
        for version in ("1.0.0", "2.0.0", "3.0.0"):
            self.call("releases", package="p", version=version)
        for dep, version in zip(("d", "d1", "d2"), ("1.0.0", "2.0.0", "3.0.0")):
            self.scan(1, version, dep)
        published = self.publish("A", 15, 2, [(None, "3.0.0")])
        self.assertIsNone(published["amended_day"])
        self.assertIsNone(published["withdrawn_day"])
        ranges = [{"introduced": "2.0.0", "fixed": None}]
        amended = self.call("amendments", "A", 15, severity=99, ranges=ranges)["advisory"]
        self.assertEqual(amended, {**published, "amended_day": 15, "severity": 99, "ranges": ranges})
        rows = self.call("exposures", day=15)["exposures"]
        self.assertEqual([(r["deployment_id"], r["opened_day"], r["fix_by"], r["overdue"])
                          for r in rows], [("d1", 2, 9, True), ("d2", 15, 22, False)])
        self.call("amendments", "A", 15, ranges=[{"introduced": None, "fixed": None}])
        self.call("amendments", "A", 16, severity=40)
        rows = self.call("exposures", day=16)["exposures"]
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in rows],
                         [(15, 105), (2, 92), (15, 105)])
        self.assertEqual(self.call("summary", day=16)["risk"], 6 * 40)

    def test_flag_since_and_withdrawal_precedence(self):
        self.call("releases", package="p", version="1.0.0")
        self.scan(1, "1.0.0")
        self.publish("a", day=3)
        self.conflict("before_publication", self.call, "exploited", "a", 9, since=2)
        self.assertIsNone(self.call("advisory", "a", 3)["advisory"]["exploited_day"])
        flagged = self.call("exploited", "a", 10, since=3)["advisory"]
        self.assertEqual(flagged["exploited_day"], 3)
        self.assertEqual(self.call("summary", day=10)["risk"], 3 * 90 * 10)
        withdrawn = self.call("withdrawal", "a", 11)["advisory"]
        self.assertEqual(withdrawn, {**flagged, "withdrawn_day": 11})
        self.conflict("withdrawn", self.call, "amendments", "a", 11, severity=0)
        self.conflict("withdrawn", self.call, "withdrawal", "a", 11)
        self.conflict("withdrawn", self.call, "exploited", "a", 11, since=0)
        self.scan(12, "1.0.0")
        self.assertEqual(self.call("summary", day=12)["open_exposures"], 0)
        self.assertEqual(self.call("advisory", "a", 12)["advisory"], withdrawn)

    def test_acceptance_intervals_reopening_and_exact_days(self):
        self.call("releases", package="p", version="1.0.0")
        self.publish("a")
        pair = {"deployment_id": "d", "advisory_id": "a"}
        self.conflict("not_exposed", self.call, "acceptances", **pair, until=1)
        self.scan(0, "1.0.0")
        self.call("exploited", "a", 0, since=0)
        self.conflict("not_exposed", self.call, "acceptances", deployment_id="d",
                      advisory_id="unknown", until=1)
        for until in (99, 100, 99):
            self.assertEqual(self.call("acceptances", day=9, **pair, until=until),
                             {"acceptance": {**pair, "from": 9, "until": until}})
        self.scan(10, None)
        self.scan(10, "1.0.0")
        for day, accepted in ((10, 100), (100, 100), (101, None)):
            row, = self.call("exposures", day=day)["exposures"]
            self.assertEqual((row["opened_day"], row["fix_by"], row["accepted_until"]),
                             (10, 17, accepted))
            self.assertEqual(row["overdue"], accepted is None)
            self.assertEqual(self.call("summary", day=day), {
                "day": day, "open_exposures": 1, "overdue": int(accepted is None),
                "exploited_open": 1, "risk": 13500 if accepted is None else 0,
            })
        huge = 10 ** 30
        self.call("acceptances", day=huge, **pair, until=huge)
        self.assertEqual(self.call("exposures", day=huge)["exposures"][0]["accepted_until"], huge)
        self.assertEqual(self.call("summary", day=huge)["risk"], 0)
        self.assertEqual(self.call("summary", day=huge + 1)["risk"], 13500)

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

    def test_alias_release_yank_and_scan_spellings(self):
        for ecosystem, released, alias in [
            ("wren", "1.2.3-rc.2+origin", "1.2.3-rc.2+rescan"),
            ("heron", "1.2", "0!1.2.0"),
            ("crane", "001a0-00", "1a"),
        ]:
            with self.subTest(ecosystem=ecosystem):
                original = {"ecosystem": ecosystem, "package": "p", "version": released}
                other = {**original, "version": alias}
                self.conflict("unknown_release", self.call, "yanks", **other)
                self.assertEqual(self.call("releases", **original)["release"],
                                 {**original, "day": 0, "requires": []})
                self.conflict("already_released", self.call, "releases", **other)
                self.assertEqual(self.call("yanks", **other)["yank"], {**original, "day": 0})
                self.conflict("already_yanked", self.call, "yanks", **original)
                self.conflict("already_released", self.call, "releases", **other)
                self.assertEqual(self.call("scans", "d", packages=[other])["deployment"]["packages"],
                                 [other])
        self.call("releases", package="p", version="1.2.3")
        self.assertEqual(self.call("yanks", day=8, package="p", version="1.2.3"), {
            "yank": {"ecosystem": "plain", "package": "p", "version": "1.2.3", "day": 8}
        })
        self.assertEqual(self.db.execute(
            "SELECT yanked_day FROM releases WHERE ecosystem='plain'"
        ).fetchone()[0], "8")

    def test_mixed_ecosystems_and_filtered_pages(self):
        entries = [{"ecosystem": eco, "package": "p", "version": version} for eco, version in [
            ("wren", "1.0.0+meta"), ("plain", "1.0.0"), ("heron", "1"), ("crane", "1~rc")
        ]]
        for entry in entries:
            self.call("releases", **entry)
        self.publish("plain")
        for dep in ("d", "d1", "d2"):
            scanned = self.call("scans", dep, day=1, packages=entries)["deployment"]
            self.assertEqual(scanned["packages"], entries[::-1])
        for eco in ("heron", "wren", "crane"):
            advisory = self.call("advisories", day=2, ecosystem=eco, advisory_id=eco, package="p",
                                 ranges=[{"introduced": None, "fixed": None}],
                                 severity=30, likelihood=1)["advisory"]
            self.assertEqual(advisory["ecosystem"], eco)
        self.assertEqual(self.call("summary", day=2)["open_exposures"], 12)
        query = {"ecosystem": "heron", "limit": 1}
        first = self.call("exposures", day=2, team="t", query=query)
        self.assertTrue(first["has_more"])
        self.assertEqual(first["exposures"][0]["deployment_id"], "d")
        self.assertEqual(first["exposures"][0]["version"], "1")
        last = self.call("exposures", day=2, team="t", query={**query, "after": ("d", "heron")})
        self.assertFalse(last["has_more"])
        self.assertEqual(last["exposures"][0]["deployment_id"], "d2")
        self.call("scans", "d", day=3, packages=entries[:1])
        rows = self.call("exposures", day=3, query={"limit": 50, "deployment_id": "d"})["exposures"]
        self.assertEqual([(r["ecosystem"], r["version"]) for r in rows], [("wren", "1.0.0+meta")])

    def test_alias_bounds_and_unchanged_deadline(self):
        entry = {"ecosystem": "heron", "package": "p"}
        for version in ("1", "2"):
            self.call("releases", **entry, version=version)
        ranges = [{"introduced": "0!1.0", "fixed": "2.0.0.0"}]
        self.call("advisories", **entry, ranges=ranges, advisory_id="A", severity=90, likelihood=0)
        self.assertEqual(self.call("advisory", "A")["advisory"]["ranges"], ranges)
        for day, spelling in [(1, "1.0"), (5, "0!1")]:
            self.call("scans", "d", day, packages=[{**entry, "version": spelling}])
            row, = self.call("exposures", day=day)["exposures"]
            self.assertEqual((row["opened_day"], row["fix_by"], row["version"]), (1, 8, spelling))
        self.call("scans", "d", 6, packages=[{**entry, "version": "2.0"}])
        self.assertEqual(self.call("exposures", day=6)["exposures"], [])

    def test_identical_text_uses_the_packages_order(self):
        entries = [{"ecosystem": eco, "package": "p", "version": "1"}
                   for eco in ("heron", "crane")]
        self.call("releases", **entries[0])
        self.conflict("unknown_release", self.call, "scans", "d", packages=entries)
        self.call("releases", **entries[1])
        self.call("scans", "d", packages=entries)
        for eco in ("heron", "crane"):
            self.call("advisories", ecosystem=eco, package="p", advisory_id=eco,
                      severity=95, likelihood=50, ranges=[{"introduced": None, "fixed": "1.0"}])
        # Heron pads the release, whereas Crane compares the dot as another run.
        row, = self.call("exposures")["exposures"]
        self.assertEqual(row["ecosystem"], "crane")

    def test_release_persists_original_requirements(self):
        requires = [
            {"package": "unused", "range": {"introduced": "0!1.0", "fixed": "2.0"}},
            {"package": "libz", "range": {"introduced": None, "fixed": "3.post1"}},
        ]
        body = {"ecosystem": "heron", "package": "app", "version": "2.1", "day": 3}
        self.assertEqual(self.call("releases", **body, requires=requires)["release"],
                         {**body, "requires": requires})
        self.conflict("already_released", self.call, "releases",
                      **{**body, "version": "2.1.0"}, requires=[])
        stored = self.db.execute("SELECT requires FROM releases").fetchone()[0]
        self.assertEqual(stored, json.dumps(requires, separators=(",", ":"), sort_keys=True))
        self.assertEqual(json.loads(stored), requires)

    def test_via_follows_installed_edges_across_diamonds_and_cycles(self):
        self.assertEqual(via_for(self.db, []), {})
        graph = {
            "app": ["left", "right", "absent"],
            "worker": ["p"],
            "left": ["p"],
            "right": ["p"],
            "p": ["left"],
            "cycle-a": ["cycle-b"],
            "cycle-b": ["cycle-a"],
            "solo": [],
        }
        for name, targets in graph.items():
            requires = [
                {"package": target, "range": {"introduced": "2", "fixed": None}}
                for target in targets
            ]
            self.call("releases", ecosystem="heron", package=name, version="1", requires=requires)
        self.call("releases", package="absent", version="1.0.0")
        self.call("releases", package="p", version="1.0.0")
        packages = [{"ecosystem": "heron", "package": name, "version": "0!1.0"} for name in graph]
        packages += [{"ecosystem": "plain", "package": name, "version": "1.0.0"}
                     for name in ("absent", "p")]
        self.call("scans", "d", day=1, packages=packages)
        for advisory in ("A", "B"):
            self.call("advisories", day=2, ecosystem="heron", package="p",
                      advisory_id=advisory, severity=90, likelihood=0,
                      ranges=[{"introduced": None, "fixed": None}])
        expected = {
            ("heron", "app"): ["app"],
            ("heron", "worker"): ["worker"],
            ("heron", "left"): ["app", "worker"],
            ("heron", "right"): ["app"],
            ("heron", "p"): ["app", "worker"],
            ("heron", "cycle-a"): [],
            ("heron", "cycle-b"): [],
            ("heron", "solo"): ["solo"],
            ("plain", "absent"): ["absent"],
            ("plain", "p"): ["p"],
        }
        self.assertEqual(via_for(self.db, packages), expected)
        for day, removed, roots in [
            (2, set(), ["app", "worker"]),
            (3, {"app", "right"}, ["worker"]),
            (4, {"app", "right", "worker"}, []),
        ]:
            if removed:
                remaining = [entry for entry in packages if entry["package"] not in removed]
                self.call("scans", "d", day=day, packages=remaining)
            rows = self.call("exposures", day=day, query={"deployment_id": "d", "limit": 2})["exposures"]
            self.assertEqual([(row["advisory_id"], row["via"], row["fix_by"]) for row in rows],
                             [("A", roots, 9), ("B", roots, 9)])


if __name__ == "__main__":
    unittest.main()
