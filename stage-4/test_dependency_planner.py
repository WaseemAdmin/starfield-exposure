"""Dependency planning against an isolated fleet, including an exhaustive oracle."""

import itertools
import json
import random
import sqlite3
import unittest

from common import version_id
from dependency_planner import upgrades


V1, V2, V3 = "1.0.0", "2.0.0", "3.0.0"


def req(name, lo=None, hi=None):
    return {"package": name, "range": {"introduced": lo, "fixed": hi}}


class PlannerTests(unittest.TestCase):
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
            CREATE TABLE freezes(deployment_id TEXT, start_day TEXT, until_day TEXT);
        """)

    def release(self, name, version, *requires, eco="plain", yanked=False):
        self.db.execute("INSERT INTO releases VALUES (?,?,?,'0',?,?,?)",
                        (eco, name, version, version_id(version, eco),
                         "0" if yanked else None, json.dumps(requires)))

    def install(self, dep, packages, eco="plain", windows=(0,), criticality=3):
        self.db.execute("INSERT OR IGNORE INTO deployments VALUES (?,'t',?,?,'0')",
                        (dep, criticality, json.dumps(windows)))
        self.db.executemany("INSERT INTO packages VALUES (?,?,?,?)",
                            [(dep, eco, p, v) for p, v in packages.items()])

    def alert(self, name, fixed=V2, eco="plain", severity=80):
        aid = f"{eco}.{name}"
        ranges = json.dumps([{"introduced": None, "fixed": fixed}])
        self.db.execute("INSERT INTO advisories VALUES (?,?,?,?,?,0,'0',NULL,NULL,NULL)",
                        (aid, eco, name, ranges, severity))
        self.db.execute("""INSERT INTO exposures
                           SELECT deployment_id,?,'0','30' FROM packages
                           WHERE ecosystem=? AND package=?""", (aid, eco, name))

    def test_specification_three_way_upgrade(self):
        for name in ("api", "worker"):
            self.release(name, V1, req("libz", None, "1.1.0"))
        self.release("api", V2, req("libz", "1.1.0"))
        self.release("worker", V2, req("libz", "1.1.0", V2))
        for v in (V1, "1.1.0", V2):
            self.release("libz", v)
        self.install("d", dict(api=V1, worker=V1, libz=V1))
        self.alert("libz", "1.1.0")
        self.assertEqual(upgrades(self.db, 0, 2), [])
        plan = upgrades(self.db, 0, 3)
        self.assertEqual({x["package"]: x["version"] for x in plan},
                         {"api": V2, "libz": "1.1.0", "worker": V2})
        self.assertEqual(upgrades(self.db, 1, 3), [])

    def test_cycle_backtracking_and_unrelated_broken_edge(self):
        self.release("x", V1)
        self.release("x", V2, req("y", V2, V3))
        self.release("x", V3, req("y", V3))
        self.release("y", V1)
        self.release("y", V2, req("x", V3))
        self.release("y", V3, req("x", V3))
        self.release("other", V1, req("missing"))
        self.install("d", dict(x=V1, y=V1, other=V1))
        self.alert("x", severity=0)
        self.assertEqual(upgrades(self.db, 0, 1), [])
        self.assertEqual([(u["package"], u["version"]) for u in upgrades(self.db, 0, 2)],
                         [("x", V3), ("y", V3)])

    def test_unchanged_parent_and_missing_or_yanked_targets(self):
        self.release("parent", V1, req("child", None, V2), yanked=True)
        self.release("parent", V2, req("missing"))
        self.release("parent", V3, yanked=True)
        self.release("child", V1)
        self.release("child", V2)
        self.release("missing", V1, eco="wren")
        self.install("d", dict(parent=V1, child=V1))
        self.install("d", dict(missing=V1), eco="wren")
        self.alert("child")
        self.assertEqual(upgrades(self.db, 0, 3), [])
        self.release("missing", V1)
        self.assertEqual(upgrades(self.db, 0, 3), [])
        self.install("d", dict(missing=V1))
        self.assertEqual(len(upgrades(self.db, 0, 2)), 2)

    def test_shared_aliases_plain_separation_and_inclusive_freeze(self):
        self.release("x", "1", eco="heron", yanked=True)
        self.release("x", "2.0", req("y", "2.0"), eco="heron")
        self.release("y", "1", eco="heron")
        self.release("y", "2", eco="heron")
        for v in (V1, V2):
            self.release("x", v)
        for dep in "abc":
            self.install(dep, {"x": "0!1.0", "y": "1.0.0"}, eco="heron")
            self.install(dep, {"x": V1})
        self.alert("x", "2", eco="heron")
        self.alert("x", severity=1)
        self.db.execute("INSERT INTO freezes VALUES ('c','0','7')")
        for day in (0, 7, 14):
            plan = upgrades(self.db, day, 3)
            heron = {(u["deployment_id"], u["package"], u["version"])
                     for u in plan if u["ecosystem"] == "heron"}
            self.assertEqual(heron, {(d, p, v) for d in ("ab" if day <= 7 else "abc")
                                     for p, v in [("x", "2.0"), ("y", "2")]})
            self.assertEqual(len(plan), len(heron) + 1)
            self.assertEqual(plan, upgrades(self.db, day, 3))

    def test_later_choices_cannot_break_a_selected_target(self):
        self.release("x", V1)
        self.release("x", V2, req("y", None, V2))
        self.release("y", V1)
        self.release("y", V2)
        self.install("d", dict(x=V1, y=V1))
        self.alert("x", severity=85)
        self.alert("y", severity=10)
        self.assertEqual([u["package"] for u in upgrades(self.db, 0, 2)], ["x"])

    def test_alternative_shared_target_after_budget_is_spent(self):
        for version in (V1, V2, V3):
            self.release("lib", version, eco="wren")
        # The first deployment can only move to V3. The second prefers V2
        # but can share V3, even when the single slot is already taken.
        self.release("app", V1, req("lib", V3), eco="wren")
        self.install("a", dict(lib=V1, app=V1), eco="wren", criticality=5)
        self.install("b", dict(lib=V1), eco="wren", criticality=1)
        self.alert("lib", eco="wren")
        expected = [{"deployment_id": d, "ecosystem": "wren", "package": "lib", "version": V3}
                    for d in "ab"]
        self.assertEqual(upgrades(self.db, 0, 1), expected)
        self.db.execute("PRAGMA reverse_unordered_selects = ON")
        self.assertEqual(upgrades(self.db, 0, 1), expected)

    def test_deadlines_and_criticality_affect_priority_without_changing_compatibility(self):
        self.release("p", V1)
        self.release("p", V2, req("q"))
        self.release("q", V1)
        self.install("a", dict(p=V1, q=V1), criticality=4)
        self.install("b", dict(p=V1, q=V1), criticality=1)
        self.alert("p")
        self.db.execute("UPDATE exposures SET fix_by='7' WHERE deployment_id='b'")
        self.assertEqual(upgrades(self.db, 0, 1)[0]["deployment_id"], "a")
        self.assertEqual(upgrades(self.db, 14, 1)[0]["deployment_id"], "b")

    def test_accepted_masks_are_per_deployment_for_both_planners(self):
        for v in (V1, V2, V3):
            self.release("p", v, eco="wren")
        for dep in "abc":
            self.install(dep, dict(p=V1), eco="wren")
        self.alert("p", eco="wren", severity=0)
        self.db.execute("INSERT INTO advisories VALUES ('B','wren','p',?,0,0,'0',NULL,NULL,NULL)",
                        (json.dumps([{"introduced": None, "fixed": V3}]),))
        self.db.execute("INSERT INTO exposures SELECT deployment_id,'B','0','180' FROM deployments")
        self.db.executemany("INSERT INTO acceptances VALUES (?,?,'7','14')",
                            [("a", "wren.p"), ("b", "B"), ("c", "wren.p"), ("c", "B")])
        # All releases have the same risk cost. Each root must still close an
        # unaccepted exposure even when its neighbor has a different mask.
        for dependencies in (False, True):
            if dependencies:
                self.release("unused", V1, req("p"), eco="wren")
            for day in (7, 14):
                plan = upgrades(self.db, day, 3)
                self.assertEqual({u["deployment_id"]: u["version"] for u in plan},
                                 {"a": V3, "b": V2})
            for day in (0, 21):
                self.assertEqual(len(upgrades(self.db, day, 1)), 3)

    def test_accepted_advisory_has_zero_priority_and_withdrawal_cannot_drive_plan(self):
        for name in ("p", "q"):
            for v in (V1, V2):
                self.release(name, v)
        self.install("d", dict(p=V1, q=V1))
        self.alert("p", severity=100)
        self.alert("q", severity=1)
        self.db.execute("INSERT INTO acceptances VALUES ('d','plain.p','0','42')")
        self.db.execute("UPDATE advisories SET exploited_day='0' WHERE package='p'")
        self.assertEqual([x["package"] for x in upgrades(self.db, 42, 2)], ["q"])
        self.db.execute("UPDATE advisories SET withdrawn_day='42' WHERE package='q'")
        self.db.execute("DELETE FROM exposures WHERE advisory_id='plain.q'")
        self.assertEqual(upgrades(self.db, 42, 2), [])
        self.release("unused", V1, req("p"))
        self.assertEqual(upgrades(self.db, 42, 2), [])
        self.assertEqual([x["package"] for x in upgrades(self.db, 49, 2)], ["p"])

    def test_accepted_package_can_still_be_a_required_companion(self):
        self.release("p", V1)
        self.release("p", V2, req("q", V2))
        self.release("q", V1)
        self.release("q", V2)
        self.install("d", dict(p=V1, q=V1))
        self.alert("p")
        self.alert("q")
        self.db.execute("INSERT INTO acceptances VALUES ('d','plain.q','0','0')")
        self.assertEqual(upgrades(self.db, 0, 1), [])
        self.assertEqual({u["package"] for u in upgrades(self.db, 0, 2)}, {"p", "q"})

    def test_small_fleets_against_exhaustive_search(self):
        rng = random.Random(2989)
        versions = (V1, V2, V3)
        names = "abcd"
        for trial in range(75):
            for table in ("deployments", "packages", "exposures", "advisories", "releases"):
                self.db.execute(f"DELETE FROM {table}")
            eco = rng.choice(("plain", "wren"))
            requirements = {}
            yanked = set()
            for name, version in itertools.product(names, versions):
                edges = []
                for q in names:
                    if q != name and rng.random() < 0.36:
                        start, end = sorted(rng.sample(range(4), 2))
                        edges.append(req(q, versions[start], versions[end] if end < 3 else None))
                requirements[name, version] = edges
                if rng.random() < 0.2:
                    yanked.add((name, version))
                self.release(name, version, *edges, eco=eco, yanked=(name, version) in yanked)
            for dep in "ab":
                self.install(dep, dict.fromkeys(names, V1), eco=eco)
            vulnerable = set(rng.sample(names, rng.randint(1, 4)))
            for name in sorted(vulnerable):
                self.alert(name, eco=eco)

            def valid(state):
                for p, v in state.items():
                    if v != V1 and (p, v) in yanked:
                        return False
                    for edge in requirements[p, v]:
                        other, bounds = state[edge["package"]], edge["range"]
                        if v == V1 and other == V1:
                            continue
                        if other < bounds["introduced"] or (bounds["fixed"] and other >= bounds["fixed"]):
                            return False
                return True

            def cost(fleet):
                return len({(d if eco == "plain" else "", p, v) for d, state in fleet.items()
                            for p, v in state.items() if v != V1})

            possible = [dict(zip(names, vs)) for vs in itertools.product(versions, repeat=4)]
            possible = [state for state in possible if valid(state)]
            for slots in (0, 1, 2, 3, 5):
                with self.subTest(trial=trial, slots=slots):
                    result = upgrades(self.db, 0, slots)
                    fleet = {d: dict.fromkeys(names, V1) for d in "ab"}
                    for item in result:
                        d, p = item["deployment_id"], item["package"]
                        self.assertEqual(item["ecosystem"], eco)
                        self.assertEqual(fleet[d][p], V1)
                        self.assertIn(item["version"], (V2, V3))
                        fleet[d][p] = item["version"]
                    self.assertTrue(all(valid(state) for state in fleet.values()))
                    self.assertLessEqual(cost(fleet), slots)
                    if cost(fleet) < slots:
                        for d, selected in fleet.items():
                            for state in possible:
                                if any(v != V1 and state[p] != v for p, v in selected.items()):
                                    continue
                                closes = any(selected[p] == V1 and state[p] != V1 for p in vulnerable)
                                if closes:
                                    self.assertGreater(cost({**fleet, d: state}), slots)


if __name__ == "__main__":
    unittest.main()
