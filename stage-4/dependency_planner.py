"""Plan simultaneous upgrades using release domains and pairwise constraints."""

import json
from bisect import bisect_left
from collections import defaultdict
from copy import copy
from fractions import Fraction

import planner
from common import version_key


class _Package:
    """Release indices are ordered by version. A bit denotes one possible target."""

    def __init__(self, package, releases, advisories):
        self.key = package
        self.targets = planner.Targets(package[0], releases, advisories)
        self.keys = list(self.targets.index)
        self.allowed = sum(1 << i for i in self.targets.allowed)
        self.required = [set() for _ in self.keys]
        self.limits = [{} for _ in self.keys]
        self.reverse = defaultdict(lambda: defaultdict(int))
        self.fixes = {}
        self.ranks = {}

    def require(self, index, other, bounds):
        self.required[index].add(other.key)
        lo, hi = bounds["introduced"], bounds["fixed"]
        start = bisect_left(other.keys, version_key(lo, self.key[0])) if lo else 0
        stop = bisect_left(other.keys, version_key(hi, self.key[0])) if hi else len(other.keys)
        self.limits[index][other.key] = (1 << stop) - (1 << start)

        # In the reverse direction this release is incompatible everywhere
        # outside [start, stop). Toggle at the boundaries, even for empty spans.
        events = other.reverse[self.key]
        for boundary in (0, start, stop):
            events[boundary] ^= 1 << index

    def finish(self):
        for parent, events in self.reverse.items():
            rejected = 0
            for index, limits in enumerate(self.limits):
                rejected ^= events.get(index, 0)
                if rejected:
                    # If the pair forms a cycle both directions must hold.
                    limits[parent] = limits.get(parent, -1) & ~rejected
        self.reverse.clear()

    def closing_targets(self, current, accepted):
        if (current, accepted) not in self.fixes:
            masks = self.targets.masks
            active = self.targets.active_mask(current, accepted)
            self.fixes[current, accepted] = sum(
                1 << i for i in self.targets.allowed
                if i > current and active & ~masks[i]
            ) if active else 0
        return self.fixes[current, accepted]

    def rank(self, wait, penalties, accepted):
        signature = wait, tuple(penalties), accepted
        if signature not in self.ranks:
            self.ranks[signature] = self.targets._rank(wait, penalties, accepted)
        return self.ranks[signature]


def _catalog(db):
    releases = defaultdict(list)
    requirements = []
    for eco, name, version, yanked, requires in db.execute(
        "SELECT ecosystem, package, version, yanked_day IS NOT NULL, requires FROM releases"
    ):
        releases[eco, name].append((version, yanked))
        if requires != "[]":
            requirements.append(((eco, name), version, json.loads(requires)))
    advisories = defaultdict(list)
    owners = {}
    for eco, name, aid, ranges, severity, exploited, likelihood in db.execute(
        "SELECT ecosystem, package, advisory_id, ranges, severity, exploited_day IS NOT NULL, "
        "likelihood FROM advisories WHERE withdrawn_day IS NULL ORDER BY advisory_id"
    ):
        advisories[eco, name].append((aid, ranges, severity, exploited, likelihood))
        owners[aid] = eco, name
    catalog = {p: _Package(p, rows, advisories[p]) for p, rows in releases.items()}
    for p, version, requirements_list in requirements:
        source = catalog[p]
        index = source.targets.index[version_key(version, p[0])]
        for req in requirements_list:
            q = p[0], req["package"]
            if q in catalog:
                source.require(index, catalog[q], req["range"])
            else:
                source.allowed &= ~(1 << index)
    for pkg in catalog.values():
        pkg.finish()
    return catalog, owners


class _Deployment:
    def __init__(self, ident, criticality, wait, installed, catalog, penalties, accepted):
        self.ident = ident
        self.criticality = criticality
        self.catalog = catalog
        self.current = installed
        self.domains = {}
        self.costs = {}
        self.order = {}
        self.roots = {}
        for p, index in installed.items():
            pkg = catalog[p]
            choices = pkg.allowed & -(2 << index)
            for i in pkg.targets.allowed:
                if i > index and pkg.required[i] and not pkg.required[i] <= installed.keys():
                    choices &= ~(1 << i)
            # Keeping the scanned release is always an option initially, even
            # if yanked or if an unrelated requirement is already broken.
            self.domains[p] = choices | (1 << index)
            if choices:
                ignored = accepted.get((ident, p), frozenset())
                self.costs[p], self.order[p] = pkg.rank(wait, penalties.get((ident, p), ()), ignored)
                fixes = choices & pkg.closing_targets(index, ignored)
                if fixes:
                    self.roots[p] = fixes
        self.initial = self.domains
        self.proposals = {}
        self.offers = {}
        self.prerequisites = {}

    def _required_changes(self, p):
        # If *every* possible upgrade of p excludes q's current version,
        # q must also change. Discover these implications before branching
        # so a cycle that exceeds the budget can fail in one pass.
        if p not in self.prerequisites:
            common = None
            for i in self.order[p]:
                if not self.initial[p] & (1 << i) or i == self.current[p]:
                    continue
                incompatible = {
                    q for q, mask in self.catalog[p].limits[i].items()
                    if q in self.current and not mask & (1 << self.current[q])
                }
                common = incompatible if common is None else common & incompatible
                if not common:
                    break
            self.prerequisites[p] = common or set()
        return self.prerequisites[p]

    def gain(self, bundle):
        return sum(
            self.costs[p][self.current[p]] - self.costs[p][target] for p, target in bundle
        )

    def nominate(self, slots):
        if self.offers:
            return
        gains = {}
        for root in self.roots:
            if root not in self.proposals:
                solution = self.find(root, slots, {})
                if solution is not None:
                    bundle, after = solution
                    solution = tuple(sorted(bundle)), after
                self.proposals[root] = solution
            solution = self.proposals[root]
            if solution is not None:
                bundle, _ = solution
                if bundle not in gains:
                    gains[bundle] = self.gain(bundle)
                self.offers[root] = bundle, gains[bundle]

    def find(self, root, budget, shared):
        """Find a compatible addition closing at least one exposure on root."""
        if root not in self.domains:
            return None
        domains = self.domains.copy()
        domains[root] &= self.roots[root]
        if not domains[root]:
            return None
        forced = {root}
        stack = [root]
        while stack:
            for q in self._required_changes(stack.pop()):
                if q in domains and q not in forced:
                    domains[q] &= ~(1 << self.current[q])
                    if not domains[q]:
                        return None
                    forced.add(q)
                    stack.append(q)
        return self._search(domains, forced, budget, shared)

    def _search(self, domains, forced, budget, shared):
        # Every package without its installed option needs a new version.
        # Distinct packages cannot share a slot within one deployment.
        paid = sum(not (domains[p] & shared.get(p, 0)) for p in forced)
        if paid > budget:
            return None
        if paid == budget:
            for p in forced:
                free = domains[p] & shared.get(p, 0)
                if free:
                    domains[p] = free
        p = min(forced, key=lambda q: (domains[q].bit_count(), q))
        options = domains.pop(p)
        if not options:
            return None
        forced.remove(p)
        failed = set()
        for i in self.order[p]:
            bit = 1 << i
            if not options & bit:
                continue
            cost = int(not (bit & shared.get(p, 0)))
            remaining = domains.copy()
            pending = forced.copy()
            changes = []
            # Constraints are symmetric. Restricting every remaining domain
            # now also protects the selected release from all later choices.
            for q, mask in self.catalog[p].limits[i].items():
                if q not in remaining:
                    continue
                reduced = remaining[q] & mask
                if not reduced:
                    break
                if reduced != remaining[q]:
                    remaining[q] = reduced
                    changes.append((q, reduced))
                    if not reduced & (1 << self.current[q]):
                        pending.add(q)
            else:
                if not pending:
                    return [(p, i)], remaining
                # Equal effects on all unassigned variables have identical
                # continuations, even if the selected versions differ.
                signature = cost, tuple(sorted(changes))
                if signature in failed:
                    continue
                solution = self._search(remaining, pending, budget - cost, shared)
                if solution is not None:
                    bundle, after = solution
                    bundle.append((p, i))
                    return bundle, after
                failed.add(signature)
        return None


def _eligible(db, day, catalog, owners):
    frozen = {dep for dep, start, end in db.execute("SELECT * FROM freezes")
              if int(start) <= day <= int(end)}
    available = {}
    for dep, criticality, windows in db.execute(
        "SELECT deployment_id, criticality, windows FROM deployments ORDER BY deployment_id"
    ):
        windows = json.loads(windows)
        if dep not in frozen and day % 7 in windows:
            available[dep] = criticality, min((w - day) % 7 or 7 for w in windows)

    accepted = planner.accepted_advisories(db, day, owners)
    penalties = defaultdict(list)
    horizon = str(day + 6)
    # Group identical histories before decoding them. Large deployments often
    # have the same hundreds of advisories and deadlines as their peers.
    histories = {}
    for dep, rows in db.execute(
        """SELECT deployment_id, json_group_array(json_array(advisory_id, fix_by))
           FROM exposures WHERE (length(fix_by), fix_by) < (?, ?)
           GROUP BY deployment_id""", (len(horizon), horizon)
    ):
        if dep in available:
            wait = available[dep][1]
            if (rows, wait) not in histories:
                history = defaultdict(list)
                for aid, fix_by in json.loads(rows):
                    late = min(wait, day + wait - 1 - int(fix_by))
                    if late > 0 and aid in owners:
                        history[owners[aid]].append((aid, late))
                histories[rows, wait] = history
            for p, entries in histories[rows, wait].items():
                penalties[dep, p] = entries

    installed = defaultdict(dict)
    for dep, eco, name, version in db.execute("SELECT * FROM packages"):
        if dep in available:
            p = eco, name
            installed[dep][p] = catalog[p].targets.index[version_key(version, eco)]
    # Reuse immutable initial domains and candidate searches when deployments
    # have the same installations, window horizon and deadline penalties.
    profiles = {}
    searches = {}
    for dep, (criticality, wait) in available.items():
        if not installed[dep]:
            continue
        signature = wait, tuple(sorted(
            (p, i, tuple(penalties.get((dep, p), ())), accepted.get((dep, p), frozenset()))
            for p, i in installed[dep].items()
        ))
        if signature not in profiles:
            profile = _Deployment(dep, criticality, wait, installed[dep], catalog, penalties, accepted)
            # Different deadline profiles can rank releases in identical
            # order. Accepted risks can still change which targets close
            # an eligible exposure, even when every release has equal cost.
            ordering = tuple((p, i, tuple(profile.order.get(p, ())), profile.roots.get(p, 0))
                             for p, i, _, _ in signature[1])
            profile.proposals = searches.setdefault(ordering, {})
            profiles[signature] = profile
        instance = copy(profiles[signature])
        instance.ident, instance.criticality = dep, criticality
        yield instance


def upgrades(db, day, slots):
    if not slots:
        return []
    if not db.execute("SELECT 1 FROM releases WHERE requires <> '[]' LIMIT 1").fetchone():
        return planner.upgrades(db, day, slots)

    catalog, owners = _catalog(db)
    groups = defaultdict(list)
    for dep in _eligible(db, day, catalog, owners):
        dep.nominate(slots)
        for root, (bundle, gain) in dep.offers.items():
            key = bundle, dep.ident if root[0] == "plain" else ""
            groups[key].append((dep, root, dep.criticality * gain))

    def priority(key):
        # Count each deployment only once when several roots nominate the
        # same bundle. Reward risk avoided per slot, including shared savings.
        gains = {dep.ident: gain for dep, _, gain in groups[key]}
        return -Fraction(sum(gains.values()), len(key[0])), min(gains), key

    result = []
    shared = {}
    for key in sorted(groups, key=priority):
        for dep, root, _ in sorted(groups[key], key=lambda row: (row[0].ident, row[1])):
            if root not in dep.domains or (not slots and root[0] == "plain"):
                continue
            if dep.domains is dep.initial and sum(
                not (shared.get(p, 0) & (1 << i)) for p, i in key[0]
            ) <= slots:
                solution = dep.proposals[root]
            else:
                solution = dep.find(root, slots, shared)
            if solution is None:
                continue
            bundle, remaining = solution
            if not slots and dep.gain(bundle) < 0:
                continue
            dep.domains = remaining
            for p, i in sorted(bundle):
                if p[0] == "plain":
                    slots -= 1
                elif not shared.get(p, 0) & (1 << i):
                    shared[p] = shared.get(p, 0) | (1 << i)
                    slots -= 1
                result.append({"deployment_id": dep.ident, "ecosystem": p[0],
                               "package": p[1], "version": catalog[p].targets.versions[i]})
    # A failed root cannot become feasible later. Any intervening upgrades of
    # that deployment could have been included in the same search, and each
    # newly shared slot cost at least as much as it could save that search.
    return result
