"""Select a released target for each eligible installation, then allocate slots."""

import json
from bisect import bisect_left
from collections import defaultdict
from itertools import accumulate

from common import version_key


class Targets:
    """Index each advisory's union of ranges over the sorted releases of one package."""

    def __init__(self, versions, advisories):
        self.versions = sorted(versions, key=version_key)
        self.index = {v: i for i, v in enumerate(self.versions)}
        keys = list(map(version_key, self.versions))
        n = len(keys)
        # Sweep range boundaries once. The bit set identifies active advisories
        # even when their severity is zero or multiple ranges overlap.
        masks = [0] * (n + 1)
        costs = [0] * (n + 1)
        self.intervals = {}
        self.weights = {}
        for k, (aid, ranges, severity, exploited, likelihood) in enumerate(advisories):
            spans = []
            for r in json.loads(ranges):
                lo, hi = r["introduced"], r["fixed"]
                start = bisect_left(keys, version_key(lo)) if lo else 0
                stop = bisect_left(keys, version_key(hi)) if hi else n
                if start < stop:
                    spans.append((start, stop))
            merged = []
            for start, stop in sorted(spans):
                if merged and start <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(stop, merged[-1][1]))
                else:
                    merged.append((start, stop))
            self.intervals[aid] = merged
            # Expected exploitation pressure is a secondary signal. Keep all
            # arithmetic integral and give confirmed exploitation full weight.
            weight = severity * (10000 if exploited else 1000 + likelihood)
            self.weights[aid] = weight
            for start, stop in merged:
                masks[start] ^= 1 << k
                masks[stop] ^= 1 << k
                costs[start] += weight
                costs[stop] -= weight
        mask = 0
        self.masks = []
        for change in masks[:-1]:
            mask ^= change
            self.masks.append(mask)
        self.costs = list(accumulate(costs[:-1]))
        self.cache = {}

    def choose(self, current, wait, penalties):
        # A still-affected upgrade retains the existing deadline. New exposures
        # cannot become overdue before the next window (at most seven days).
        index = self.index[current]
        active = self.masks[index]
        if not active or index == len(self.versions) - 1:
            return None
        # All deployments with the same deadline profile share an ordered
        # target list, even when they run different versions of this package.
        signature = wait, tuple(penalties)
        if signature not in self.cache:
            self.cache[signature] = self._rank(wait, penalties)
        costs, order = self.cache[signature]
        for i in order:
            if i > index and active & ~self.masks[i]:
                return costs[index] - costs[i], self.versions[i]
        return None

    def _rank(self, wait, penalties):
        extra = [0] * (len(self.versions) + 1)
        for aid, late_days in penalties:
            penalty = 4 * late_days * self.weights[aid]
            for start, stop in self.intervals[aid]:
                extra[start] += penalty
                extra[stop] -= penalty
        costs = [base * wait + late for base, late in zip(self.costs, accumulate(extra))]
        return costs, sorted(range(len(costs)), key=costs.__getitem__)


def upgrades(db, day, slots):
    if not slots:
        return []
    available = {}
    for dep, criticality, windows in db.execute(
        "SELECT deployment_id, criticality, windows FROM deployments"
    ):
        days = json.loads(windows)
        if day % 7 in days:
            wait = min((w - day) % 7 or 7 for w in days)
            available[dep] = criticality, wait
    if not available:
        return []

    versions = defaultdict(list)
    for package, version in db.execute("SELECT package, version FROM releases"):
        versions[package].append(version)
    advisories = defaultdict(list)
    affected_package = {}
    for package, aid, ranges, severity, exploited, likelihood in db.execute(
        "SELECT package, advisory_id, ranges, severity, exploited_day IS NOT NULL, "
        "likelihood FROM advisories"
    ):
        advisories[package].append((aid, ranges, severity, exploited, likelihood))
        affected_package[aid] = package
    targets = {p: Targets(versions[p], rows) for p, rows in advisories.items()
               if len(versions[p]) > 1}
    if not targets:
        return []

    # Only deadlines reached before the next possible window need adjustments.
    penalties = defaultdict(list)
    horizon = str(day + 6)
    for dep, aid, fix_by in db.execute(
        """SELECT deployment_id, advisory_id, fix_by FROM exposures
           WHERE (length(fix_by), fix_by) < (?, ?)""", (len(horizon), horizon)
    ):
        package = affected_package[aid]
        if dep in available and package in targets:
            wait = available[dep][1]
            late = min(wait, day + wait - 1 - int(fix_by))
            if late > 0:
                penalties[dep, package].append((aid, late))

    candidates = []
    for dep, package, current in db.execute("SELECT * FROM packages"):
        if dep not in available or package not in targets:
            continue
        criticality, wait = available[dep]
        choice = targets[package].choose(current, wait, penalties.get((dep, package), ()))
        if choice is not None:
            gain, target = choice
            candidates.append((-criticality * gain, dep, package, target))
    # Even neutral or negative gains must fill remaining slots when they close
    # an exposure. A deployment/package pair appears at most once.
    return [{"deployment_id": dep, "package": package, "version": version}
            for _, dep, package, version in sorted(candidates)[:slots]]
