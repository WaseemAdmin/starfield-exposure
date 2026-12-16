"""Effective-time reads and reconstruction after a late scan.

Only scans and exploit flags can change what we know about a previous day.
The sequence breaks ties on the effective day, and received is the high-water
mark at acceptance. These derived indexes are rebuilt by replay on import.
"""

from collections import defaultdict
from functools import lru_cache
import json

import domain
from common import ApiError, version_id


SCHEMA = """
CREATE TABLE IF NOT EXISTS moments(
    seq INTEGER PRIMARY KEY, kind TEXT, ident TEXT, day TEXT, received TEXT, data TEXT
);
CREATE INDEX IF NOT EXISTS event_lookup ON moments(kind, ident, length(day), day, seq);
"""


def clear(db):
    db.execute("DELETE FROM moments")
    _summary.cache_clear()
    _inventory.cache_clear()


def _event(db, kind, ident, day, received, data):
    db.execute("INSERT INTO moments(kind,ident,day,received,data) VALUES (?,?,?,?,?)",
               (kind, ident, str(day), str(received), json.dumps(data, separators=(",", ":"))))
    _summary.cache_clear()


def save(db, day, deployment):
    # Changes to windows and criticality are independent of late inventory.
    _event(db, "config", deployment["deployment_id"], day, day,
           [deployment["criticality"], deployment["windows"]])


def record(db, op, day, result):
    if op == "changes":
        save(db, day, result["deployment"])
    elif op == "scans":
        dep = result["deployment"]
        _scan(db, dep["deployment_id"], day, day, dep["packages"])
    elif op in ("advisories", "amendments", "withdrawal"):
        a = result["advisory"]
        _event(db, "revision", a["advisory_id"], day, day,
               [a["ecosystem"], a["package"], a["severity"],
                a["ranges"] if op != "withdrawal" else []])
    elif op == "exploited":
        a = result["advisory"]
        _event(db, "flag", a["advisory_id"], a["exploited_day"], day, None)
    elif op == "acceptances":
        _summary.cache_clear()


def _scan(db, dep, day, received, packages):
    _event(db, "scan", dep, day, received,
           [(p.get("ecosystem", "plain"), p["package"], p["version"]) for p in packages])


@lru_cache(maxsize=4096)
def _inventory(data):
    return {(eco, name): version for eco, name, version in json.loads(data)}


def _packages(inventory):
    return [dict(ecosystem=eco, package=name, version=v)
            for (eco, name), v in sorted(inventory.items())]


def _latest(db, kind, ident, day):
    stamp = str(day)
    return db.execute(
        """SELECT day,data FROM moments WHERE kind=? AND ident=?
             AND (length(day),day) <= (?,?)
           ORDER BY length(day) DESC,day DESC,seq DESC LIMIT 1""",
        (kind, ident, len(stamp), stamp)).fetchone()


def _deployment(db, ident, day):
    team = db.execute("SELECT team_id FROM deployments WHERE deployment_id=?", (ident,)).fetchone()[0]
    criticality, windows = json.loads(_latest(db, "config", ident, day)[1])
    scan = _latest(db, "scan", ident, day)
    return dict(deployment_id=ident, team_id=team, criticality=criticality, windows=windows,
                last_scan_day=int(scan[0]) if scan else None,
                packages=_packages(_inventory(scan[1])) if scan else [])


class _Revisions:
    """Coverage after each revision of one package, shared across deployments."""

    def __init__(self, ecosystem):
        self.ecosystem = ecosystem
        self.times = []
        self.rules = []
        self.ids = []
        self.bits = {}
        self.masks = {}

    def add(self, moment, aid, ranges):
        if aid not in self.bits:
            self.bits[aid] = 1 << len(self.ids)
            self.ids.append(aid)
        self.times.append(moment)
        self.rules.append((self.bits[aid], ranges))

    def masks_for(self, version):
        # Index zero means before publication. Each revision changes one bit.
        if version not in self.masks:
            active = 0
            masks = [0]
            for bit, ranges in self.rules:
                if domain._affected(version, ranges, self.ecosystem):
                    active |= bit
                else:
                    active &= ~bit
                masks.append(active)
            self.masks[version] = masks
        return self.masks[version]

    def openings(self, package, scans):
        # Walk backwards from the read moment. The first transition out of
        # coverage for each still-open advisory identifies its opening.
        i = len(scans) - 1
        j = len(self.times)
        masks = self.masks_for(scans[i][1][package])
        remaining = masks[j]
        while remaining:
            if j and self.times[j - 1] > scans[i][0]:
                j -= 1
                day = self.times[j][0]
                # No other advisory can change at this moment.
                if not remaining & self.rules[j][0]:
                    continue
            else:
                day = scans[i][0][0]
                i -= 1
                previous = scans[i][1].get(package) if i >= 0 else None
                if previous is None:
                    masks = None
                else:
                    masks = self.masks_for(previous)
            before = masks[j] if masks else 0
            opened = remaining & ~before
            remaining &= before
            while opened:
                bit = opened & -opened
                yield self.ids[bit.bit_length() - 1], day
                opened ^= bit


@lru_cache(maxsize=2048)
def _revision(data):
    # Cache only immutable values keyed by the entire revision. Late scans
    # can reuse the same range text without depending on transaction state.
    eco, name, severity, ranges = json.loads(data)
    return eco, name, severity, json.dumps(ranges, separators=(",", ":"))


def _catalog(db, day, known):
    revisions, severities, exploited = {}, {}, set()
    stamp, cutoff = str(day), str(known)
    for seq, kind, aid, effective, data in db.execute(
        """SELECT seq,kind,ident,day,data FROM moments
           WHERE kind IN ('revision','flag') AND (length(day),day) <= (?,?)
             AND (length(received),received) <= (?,?)
           ORDER BY seq""", (len(stamp), stamp, len(cutoff), cutoff)):
        if kind == "flag":
            exploited.add(aid)
            continue
        eco, name, severity, ranges = _revision(data)
        key = eco, name
        if key not in revisions:
            revisions[key] = _Revisions(eco)
        revisions[key].add((int(effective), seq), aid, ranges)
        severities[aid] = severity
    return revisions, severities, exploited


def _scans(db, dep, day, known):
    stamp, cutoff = str(day), str(known)
    return [((int(d), seq), _inventory(data)) for d, seq, data in db.execute(
        """SELECT day,seq,data FROM moments WHERE kind='scan' AND ident=?
             AND (length(day),day) <= (?,?) AND (length(received),received) <= (?,?)
           ORDER BY length(day),day,seq""", (dep, len(stamp), stamp, len(cutoff), cutoff))]


def _open(scans, revisions, ecosystem=None):
    if scans:
        for package in scans[-1][1]:
            if package in revisions and (ecosystem is None or package[0] == ecosystem):
                for aid, opened in revisions[package].openings(package, scans):
                    yield aid, opened, package


def late_scan(db, dep, body, today):
    day = body["day"]
    for p in body["packages"]:
        eco = p.get("ecosystem", "plain")
        if not db.execute("SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND version_id=?",
                          (eco, p["package"], version_id(p["version"], eco))).fetchone():
            raise ApiError(409, "unknown_release")
    _scan(db, dep, day, today, body["packages"])
    scans = _scans(db, dep, today, today)
    (latest_day, _), inventory = scans[-1]
    if latest_day == day:
        db.execute("UPDATE deployments SET last_scan_day=? WHERE deployment_id=?", (str(day), dep))
        db.execute("DELETE FROM packages WHERE deployment_id=?", (dep,))
        db.executemany("INSERT INTO packages VALUES (?,?,?,?)",
                       ((dep, *key, v) for key, v in inventory.items()))
    # Even when superseded, a scan may split or join a continuous exposure.
    revisions, severity, _ = _catalog(db, today, today)
    db.execute("DELETE FROM exposures WHERE deployment_id=?", (dep,))
    db.executemany("INSERT INTO exposures VALUES (?,?,?,?)",
                   (domain._opening(dep, aid, opened, severity[aid])
                    for aid, opened, _ in _open(scans, revisions)))
    return 200, domain._deployment(db, dep)


def _accepted(db, day):
    result = defaultdict(dict)
    for dep, aid, start, until in db.execute("SELECT * FROM acceptances"):
        until = int(until)
        if int(start) <= day <= until:
            result[dep][aid] = max(until, result[dep].get(aid, 0))
    return result


@lru_cache(maxsize=256)
def _summary(db, day, known):
    revisions, severity, exploited = _catalog(db, day, known)
    accepted = _accepted(db, day)
    delays = {aid: int(domain._deadline(0, sev)) for aid, sev in severity.items()}
    total = overdue = flagged = risk = 0
    for (dep,) in db.execute("SELECT deployment_id FROM deployments"):
        criticality = json.loads(_latest(db, "config", dep, day)[1])[0]
        exemptions = accepted[dep]
        for aid, opened, _ in _open(_scans(db, dep, day, known), revisions):
            total += 1
            active = aid in exploited
            flagged += active
            if aid not in exemptions:
                late = day > opened + delays[aid]
                overdue += late
                risk += criticality * severity[aid] * (10 if active else 1) * (5 if late else 1)
    return dict(day=day, open_exposures=total, overdue=overdue, exploited_open=flagged, risk=risk)


def _exposures(db, day, known, team, query):
    revisions, severity, exploited = _catalog(db, day, known)
    accepted = _accepted(db, day)
    limit, after = query["limit"], query.get("after", ("", ""))
    page = []
    for dep, owner in db.execute("SELECT deployment_id,team_id FROM deployments ORDER BY deployment_id"):
        if dep < after[0] or (team is not None and team != owner) or dep != query.get("deployment_id", dep):
            continue
        scans = _scans(db, dep, day, known)
        roots = None
        for aid, opened, package in sorted(_open(scans, revisions, query.get("ecosystem"))):
            if (dep, aid) <= after:
                continue
            if len(page) == limit:
                return {"exposures": page, "has_more": True}
            inventory = scans[-1][1]
            if roots is None:
                roots = domain.via_for(db, _packages(inventory))
            due = int(domain._deadline(opened, severity[aid]))
            until = accepted[dep].get(aid)
            page.append(dict(deployment_id=dep, advisory_id=aid, ecosystem=package[0],
                             package=package[1], version=inventory[package], via=roots[package],
                             opened_day=opened, fix_by=due, exploited=aid in exploited,
                             overdue=until is None and day > due, accepted_until=until))
    return {"exposures": page, "has_more": False}


def read(db, op, ident, query, team, day, known):
    if op == "deployment":
        return 200, {"deployment": _deployment(db, ident, day)}
    if op == "summary":
        return 200, _summary(db, day, known)
    return 200, _exposures(db, day, known, team, query)
