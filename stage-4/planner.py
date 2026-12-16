"""Rank upgrades by risk avoided before the next window and share eligible slots."""

import json
from bisect import bisect_left
from collections import defaultdict
from itertools import accumulate

from common import version_key


def accepted_advisories(db, day, owners):
    """Group active acceptances by deployment and full package identity."""
    today = str(day)
    active = defaultdict(set)
    for dep, aid in db.execute(
        """SELECT deployment_id, advisory_id FROM acceptances
           WHERE (length(start_day), start_day) <= (:digits, :today)
             AND (length(until_day), until_day) >= (:digits, :today)""",
        {"digits": len(today), "today": today},
    ):
        if aid in owners:
            active[dep, owners[aid]].add(aid)
    return {key: frozenset(ids) for key, ids in active.items()}


class Targets:
    """Index each advisory's union of ranges over the sorted releases of one package."""

    def __init__(self, ecosystem, versions, advisories):
        self.ecosystem = ecosystem
        releases = sorted((version_key(v, ecosystem), v, yanked) for v, yanked in versions)
        keys = [key for key, _, _ in releases]
        self.versions = [v for _, v, _ in releases]
        self.index = {key: i for i, key in enumerate(keys)}
        # Keep yanked releases in the index because a scan can still name one.
        self.allowed = [i for i, (_, _, yanked) in enumerate(releases) if not yanked]
        n = len(keys)
        # Sweep range boundaries once. The bit set identifies active advisories
        # even when their severity is zero or multiple ranges overlap.
        masks = [0] * (n + 1)
        costs = [0] * (n + 1)
        self.intervals = {}
        self.weights = {}
        self.bits = {}
        for k, (aid, ranges, severity, exploited, likelihood) in enumerate(advisories):
            self.bits[aid] = 1 << k
            spans = []
            for r in json.loads(ranges):
                lo, hi = r["introduced"], r["fixed"]
                start = bisect_left(keys, version_key(lo, ecosystem)) if lo else 0
                stop = bisect_left(keys, version_key(hi, ecosystem)) if hi else n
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

    def active_mask(self, index, accepted):
        active = self.masks[index]
        for aid in accepted:
            active &= ~self.bits[aid]
        return active

    def choose(self, current, wait, penalties, purchased=None, accepted=frozenset()):
        # A still-affected upgrade retains the existing deadline. New exposures
        # cannot become overdue before the next window (at most seven days).
        index = self.index[version_key(current, self.ecosystem)]
        active = self.active_mask(index, accepted)
        if not active or index == len(self.versions) - 1:
            return None
        # All deployments with the same deadline profile share an ordered
        # target list, even when they run different versions of this package.
        signature = wait, tuple(penalties), accepted
        if signature not in self.cache:
            self.cache[signature] = self._rank(wait, penalties, accepted)
        costs, order = self.cache[signature]
        for i in order:
            if (i > index and active & ~self.masks[i]
                    and (purchased is None or self.versions[i] in purchased)):
                return costs[index] - costs[i], self.versions[i]
        return None

    def _rank(self, wait, penalties, accepted):
        extra = [0] * (len(self.versions) + 1)
        # Cancel the accepted advisory's base cost on all covered versions,
        # including a potential target that would reintroduce the exposure.
        for aid in accepted:
            discount = wait * self.weights[aid]
            for start, stop in self.intervals[aid]:
                extra[start] -= discount
                extra[stop] += discount
        for aid, late_days in penalties:
            if aid in accepted:
                continue
            penalty = 4 * late_days * self.weights[aid]
            for start, stop in self.intervals[aid]:
                extra[start] += penalty
                extra[stop] -= penalty
        costs = [base * wait + late for base, late in zip(self.costs, accumulate(extra))]
        return costs, sorted(self.allowed, key=costs.__getitem__)


def upgrades(db, day, slots):
    if not slots:
        return []
    frozen = {dep for dep, start, end in db.execute("SELECT * FROM freezes")
              if int(start) <= day <= int(end)}
    available = {}
    for dep, criticality, windows in db.execute(
        "SELECT deployment_id, criticality, windows FROM deployments"
    ):
        days = json.loads(windows)
        if dep not in frozen and day % 7 in days:
            wait = min((w - day) % 7 or 7 for w in days)
            available[dep] = criticality, wait
    if not available:
        return []

    versions = defaultdict(list)
    for eco, name, version, yanked in db.execute(
        "SELECT ecosystem, package, version, yanked_day IS NOT NULL FROM releases"
    ):
        versions[eco, name].append((version, yanked))
    advisories = defaultdict(list)
    affected_package = {}
    for eco, name, aid, ranges, severity, exploited, likelihood in db.execute(
        "SELECT ecosystem, package, advisory_id, ranges, severity, exploited_day IS NOT NULL, "
        "likelihood FROM advisories WHERE withdrawn_day IS NULL"
    ):
        advisories[eco, name].append((aid, ranges, severity, exploited, likelihood))
        affected_package[aid] = (eco, name)
    targets = {p: Targets(p[0], versions[p], rows) for p, rows in advisories.items()
               if len(versions[p]) > 1}
    if not targets:
        return []
    accepted = accepted_advisories(db, day, affected_package)

    # Only deadlines reached before the next possible window need adjustments.
    penalties = defaultdict(list)
    horizon = str(day + 6)
    for dep, aid, fix_by in db.execute(
        """SELECT deployment_id, advisory_id, fix_by FROM exposures
           WHERE (length(fix_by), fix_by) < (?, ?)""", (len(horizon), horizon)
    ):
        package = affected_package.get(aid)
        if dep in available and package in targets:
            wait = available[dep][1]
            late = min(wait, day + wait - 1 - int(fix_by))
            if late > 0:
                penalties[dep, package].append((aid, late))

    # Each installation nominates its best target. Aggregate the value of a
    # shared target across deployments, keeping plain upgrades independent.
    groups = defaultdict(list)
    for dep, eco, name, current in db.execute("SELECT * FROM packages"):
        package = eco, name
        if dep not in available or package not in targets:
            continue
        criticality, wait = available[dep]
        choice = targets[package].choose(current, wait, penalties.get((dep, package), ()),
                                         accepted=accepted.get((dep, package), frozenset()))
        if choice is not None:
            gain, version = choice
            slot = (eco, name, version, dep if eco == "plain" else "")
            groups[slot].append((dep, current, criticality * gain))

    def priority(slot):
        members = groups[slot]
        # Stable deployment/name tie breaking also preserves Stage 1 plans
        # exactly when verifying a journal made entirely of plain releases.
        return -sum(m[2] for m in members), min(m[0] for m in members), slot

    ranked = sorted(groups, key=priority)
    selected = defaultdict(set)
    result = []

    def add(dep, eco, name, version):
        result.append({"deployment_id": dep, "ecosystem": eco, "package": name,
                       "version": version})

    for slot in ranked[:slots]:
        eco, name, version, _ = slot
        if eco != "plain":
            selected[eco, name].add(version)
        for dep, _, _ in sorted(groups[slot]):
            add(dep, eco, name, version)

    # A deployment whose preferred version lost the ranking may still share
    # a selected target at no extra slot cost. Never upgrade a pair twice.
    for slot in ranked[slots:]:
        eco, name, _, _ = slot
        package = eco, name
        if package not in selected:
            continue
        for dep, current, _ in sorted(groups[slot]):
            choice = targets[package].choose(current, available[dep][1],
                                             penalties.get((dep, package), ()), selected[package],
                                             accepted.get((dep, package), frozenset()))
            if choice is not None and choice[0] >= 0:
                add(dep, eco, name, choice[1])
    return result
