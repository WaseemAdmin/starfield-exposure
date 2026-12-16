"""Exposure state transitions and views. The caller owns the transaction."""

import json
from functools import lru_cache

from common import ApiError, version_id, version_key


@lru_cache(maxsize=1024)
def _bounds(ranges, ecosystem):
    # Immutable, content-keyed bounds remain valid across reset and import.
    return tuple(
        (r["introduced"] and version_key(r["introduced"], ecosystem),
         r["fixed"] and version_key(r["fixed"], ecosystem))
        for r in json.loads(ranges)
    )


def _affected(version, ranges, ecosystem):
    key = version_key(version, ecosystem)
    return any(
        (start is None or start <= key) and (end is None or key < end)
        for start, end in _bounds(ranges, ecosystem)
    )


def _deadline(day, severity):
    if severity >= 90:
        delay = 7
    elif severity >= 70:
        delay = 30
    elif severity >= 40:
        delay = 90
    else:
        delay = 180
    return str(day + delay)


def _opening(deployment_id, advisory_id, day, severity):
    return deployment_id, advisory_id, str(day), _deadline(day, severity)


_OPEN = """
    INSERT INTO exposures(deployment_id, advisory_id, opened_day, fix_by)
    VALUES (?, ?, ?, ?)
"""


def _release(db, body, day):
    ecosystem = body.get("ecosystem", "plain")
    version = body["version"]
    requires = body.get("requires", [])
    # Canonical object keys keep the stored list stable when requests are replayed.
    encoded = json.dumps(requires, separators=(",", ":"), sort_keys=True)
    inserted = db.execute(
        """INSERT INTO releases(ecosystem, package, version, day, version_id, requires)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(ecosystem, package, version_id) DO NOTHING""",
        (ecosystem, body["package"], version, str(day), version_id(version, ecosystem), encoded),
    )
    if not inserted.rowcount:
        raise ApiError(409, "already_released")
    return {"release": {**body, "ecosystem": ecosystem, "requires": requires}}


def _yank(db, body, day):
    ecosystem = body.get("ecosystem", "plain")
    identity = (ecosystem, body["package"], version_id(body["version"], ecosystem))
    release = db.execute(
        """SELECT version, yanked_day FROM releases
           WHERE ecosystem = ? AND package = ? AND version_id = ?""", identity
    ).fetchone()
    if release is None:
        raise ApiError(409, "unknown_release")
    if release["yanked_day"] is not None:
        raise ApiError(409, "already_yanked")
    db.execute(
        """UPDATE releases SET yanked_day = ?
           WHERE ecosystem = ? AND package = ? AND version_id = ?""",
        (str(day), *identity),
    )
    return {"yank": {**body, "ecosystem": ecosystem, "version": release["version"]}}


def _publish(db, body, day):
    ident, package = body["advisory_id"], body["package"]
    ecosystem = body.get("ecosystem", "plain")
    ranges = json.dumps(body["ranges"], separators=(",", ":"))
    inserted = db.execute(
        """INSERT INTO advisories(advisory_id, ecosystem, package, ranges, severity,
                                  likelihood, published_day, exploited_day)
           VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
           ON CONFLICT(advisory_id) DO NOTHING""",
        (ident, ecosystem, package, ranges, body["severity"], body["likelihood"], str(day)),
    )
    if not inserted.rowcount:
        raise ApiError(409, "already_exists")
    installed = db.execute(
        "SELECT deployment_id, version FROM packages WHERE ecosystem = ? AND package = ?",
        (ecosystem, package),
    )
    db.executemany(_OPEN, (
        _opening(dep, ident, day, body["severity"])
        for dep, version in installed if _affected(version, ranges, ecosystem)
    ))


def _advisory(db, ident):
    result = dict(db.execute(
        "SELECT * FROM advisories WHERE advisory_id = ?", (ident,)
    ).fetchone())
    result["ranges"] = json.loads(result["ranges"])
    for field in ("published_day", "exploited_day", "amended_day", "withdrawn_day"):
        if result[field] is not None:
            result[field] = int(result[field])
    return {"advisory": result}


def _amend(db, advisory, body, day):
    ident = advisory["advisory_id"]
    ecosystem = advisory["ecosystem"]
    severity = body.get("severity", advisory["severity"])
    ranges = json.dumps(body.get("ranges", advisory["ranges"]), separators=(",", ":"), sort_keys=True)
    db.execute(
        "UPDATE advisories SET ranges = ?, severity = ?, amended_day = ? WHERE advisory_id = ?",
        (ranges, severity, str(day), ident),
    )
    previous = dict(db.execute(
        "SELECT deployment_id, opened_day FROM exposures WHERE advisory_id = ?", (ident,)
    ))
    if "ranges" in body:
        installed = db.execute(
            "SELECT deployment_id, version FROM packages WHERE ecosystem = ? AND package = ?",
            (ecosystem, advisory["package"]),
        )
        current = {dep for dep, version in installed if _affected(version, ranges, ecosystem)}
        db.executemany(
            "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
            ((dep, ident) for dep in previous.keys() - current),
        )
        db.executemany(_OPEN, (
            _opening(dep, ident, day, severity) for dep in current - previous.keys()
        ))
    else:
        current = previous.keys()
    # Continuous coverage keeps its first moment even when the severity changes.
    if severity != advisory["severity"]:
        db.executemany(
            "UPDATE exposures SET fix_by = ? WHERE deployment_id = ? AND advisory_id = ?",
            ((_deadline(int(previous[dep]), severity), dep, ident)
             for dep in current & previous.keys()),
        )


def _revise(db, op, ident, body, day):
    advisory = _advisory(db, ident)["advisory"]
    if advisory["withdrawn_day"] is not None:
        raise ApiError(409, "withdrawn")
    if op == "withdrawal":
        db.execute("UPDATE advisories SET withdrawn_day = ? WHERE advisory_id = ?", (str(day), ident))
        db.execute("DELETE FROM exposures WHERE advisory_id = ?", (ident,))
    elif op == "amendments":
        _amend(db, advisory, body, day)
    else:
        since = body.get("since", day)
        if since < advisory["published_day"]:
            raise ApiError(409, "before_publication")
        if advisory["exploited_day"] is not None:
            raise ApiError(409, "already_exploited")
        db.execute("UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?", (str(since), ident))
    return _advisory(db, ident)


def _accept(db, body, day):
    dep, aid = body["deployment_id"], body["advisory_id"]
    if not db.execute(
        "SELECT 1 FROM exposures WHERE deployment_id = ? AND advisory_id = ?", (dep, aid)
    ).fetchone():
        raise ApiError(409, "not_exposed")
    db.execute(
        "INSERT INTO acceptances(deployment_id, advisory_id, start_day, until_day) VALUES (?,?,?,?)",
        (dep, aid, str(day), str(body["until"])),
    )
    return {"acceptance": {"deployment_id": dep, "advisory_id": aid, "from": day,
                           "until": body["until"]}}


def _scan(db, ident, packages, day):
    reported = [(p.get("ecosystem", "plain"), p["package"], p["version"]) for p in packages]
    for ecosystem, package, version in reported:
        # Even a yanked release can still be installed.
        if not db.execute(
            "SELECT 1 FROM releases WHERE ecosystem = ? AND package = ? AND version_id = ?",
            (ecosystem, package, version_id(version, ecosystem)),
        ).fetchone():
            raise ApiError(409, "unknown_release")

    db.execute("DELETE FROM packages WHERE deployment_id = ?", (ident,))
    db.executemany(
        "INSERT INTO packages(deployment_id, ecosystem, package, version) VALUES (?, ?, ?, ?)",
        ((ident, *entry) for entry in reported),
    )
    db.execute(
        "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
        (str(day), ident),
    )

    # Diff by advisory, not version. Switching between two affected versions
    # keeps the original exposure even if they belong to disjoint ranges.
    previous = {row[0] for row in db.execute(
        "SELECT advisory_id FROM exposures WHERE deployment_id = ?", (ident,)
    )}
    candidates = db.execute(
        """SELECT a.advisory_id, a.severity, a.ranges, p.version, p.ecosystem
           FROM packages p JOIN advisories a
             ON a.ecosystem = p.ecosystem AND a.package = p.package
           WHERE p.deployment_id = ? AND a.withdrawn_day IS NULL""",
        (ident,),
    )
    current = {
        aid: severity for aid, severity, ranges, version, ecosystem in candidates
        if _affected(version, ranges, ecosystem)
    }
    db.executemany(
        "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
        ((ident, aid) for aid in previous - current.keys()),
    )
    db.executemany(_OPEN, (
        _opening(ident, aid, day, current[aid]) for aid in current.keys() - previous
    ))


def _installed_packages(db, ident):
    return [dict(row) for row in db.execute(
        """SELECT ecosystem, package, version FROM packages
           WHERE deployment_id = ? ORDER BY ecosystem, package""",
        (ident,),
    )]


def via_for(db, packages):
    """Map each installed package identity to the top-level names reaching it."""
    installed = {
        (package["ecosystem"], package["package"]):
        version_id(package["version"], package["ecosystem"])
        for package in packages
    }
    if not installed:
        return {}

    # Join by canonical release identity so scan aliases retain their dependencies.
    placeholders = ", ".join("(?, ?, ?)" for _ in installed)
    bindings = [
        value
        for (ecosystem, package), key in installed.items()
        for value in (ecosystem, package, key)
    ]
    requirements = db.execute(
        f"""WITH installed(ecosystem, package, version_id) AS (VALUES {placeholders})
            SELECT i.ecosystem, i.package, r.requires
            FROM installed i JOIN releases r USING (ecosystem, package, version_id)
            WHERE r.requires <> '[]'""",
        bindings,
    )
    edges = {}
    required = set()
    for ecosystem, package, encoded in requirements:
        targets = []
        for requirement in json.loads(encoded):
            target = ecosystem, requirement["package"]
            if target in installed:
                targets.append(target)
        edges[ecosystem, package] = targets
        required.update(targets)

    via = {identity: [] for identity in installed}
    for root in sorted(installed.keys() - required):
        pending = [root]
        visited = set()
        while pending:
            identity = pending.pop()
            if identity in visited:
                continue
            visited.add(identity)
            via[identity].append(root[1])
            pending.extend(edges.get(identity, ()))
    return via


def _deployment(db, ident):
    result = dict(db.execute(
        "SELECT * FROM deployments WHERE deployment_id = ?", (ident,)
    ).fetchone())
    result["windows"] = json.loads(result["windows"])
    if result["last_scan_day"] is not None:
        result["last_scan_day"] = int(result["last_scan_day"])
    result["packages"] = _installed_packages(db, ident)
    return {"deployment": result}


def _exposures(db, query, team_id, day):
    today = str(day)
    conditions, params = [], [len(today), today, len(today), today]
    if team_id is not None:
        conditions.append(
            "e.deployment_id IN (SELECT deployment_id FROM deployments WHERE team_id = ?)"
        )
        params.append(team_id)
    if "deployment_id" in query:
        conditions.append("e.deployment_id = ?")
        params.append(query["deployment_id"])
    if "ecosystem" in query:
        conditions.append("a.ecosystem = ?")
        params.append(query["ecosystem"])
    if "after" in query:
        conditions.append("(e.deployment_id, e.advisory_id) > (?, ?)")
        params.extend(query["after"])
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    limit = query["limit"]
    rows = db.execute(
        """SELECT e.deployment_id, e.advisory_id, a.ecosystem, a.package, p.version,
                  e.opened_day, e.fix_by, a.exploited_day IS NOT NULL AS exploited,
                  (SELECT until_day FROM acceptances
                   WHERE deployment_id = e.deployment_id AND advisory_id = e.advisory_id
                     AND (length(start_day), start_day) <= (?, ?)
                     AND (length(until_day), until_day) >= (?, ?)
                   ORDER BY length(until_day) DESC, until_day DESC LIMIT 1) AS accepted_until
           FROM exposures e JOIN advisories a ON a.advisory_id = e.advisory_id
           JOIN packages p ON p.deployment_id = e.deployment_id
                          AND p.ecosystem = a.ecosystem AND p.package = a.package"""
        + where + " ORDER BY e.deployment_id, e.advisory_id LIMIT ?",
        (*params, limit + 1),
    ).fetchall()
    items = []
    via_by_deployment = {}
    for row in rows[:limit]:
        item = dict(row)
        ident = item["deployment_id"]
        if ident not in via_by_deployment:
            via_by_deployment[ident] = via_for(db, _installed_packages(db, ident))
        item["via"] = via_by_deployment[ident][item["ecosystem"], item["package"]]
        item["opened_day"] = int(item["opened_day"])
        item["fix_by"] = int(item["fix_by"])
        item["exploited"] = bool(item["exploited"])
        if item["accepted_until"] is not None:
            item["accepted_until"] = int(item["accepted_until"])
        item["overdue"] = item["accepted_until"] is None and day > item["fix_by"]
        items.append(item)
    return {"exposures": items, "has_more": len(rows) > limit}


def _summary(db, day):
    # Decimal text sorts numerically by length then digits, even beyond int64.
    # A non-null exploited_day is always at or before the current accepted day.
    today = str(day)
    totals = db.execute(
        """WITH accepted AS (
               SELECT DISTINCT deployment_id, advisory_id FROM acceptances
               WHERE (length(start_day), start_day) <= (:digits, :today)
                 AND (length(until_day), until_day) >= (:digits, :today)
           ), weights AS (
               SELECT c.advisory_id IS NULL AND (length(e.fix_by), e.fix_by) < (:digits, :today) AS late,
                      a.exploited_day IS NOT NULL AS exploited,
                      CASE WHEN c.advisory_id IS NULL THEN d.criticality * a.severity ELSE 0 END AS base
               FROM exposures e
               JOIN deployments d ON d.deployment_id = e.deployment_id
               JOIN advisories a ON a.advisory_id = e.advisory_id
               LEFT JOIN accepted c ON c.deployment_id = e.deployment_id AND c.advisory_id = e.advisory_id
           )
           SELECT count(*) AS open_exposures, coalesce(sum(late), 0) AS overdue,
                  coalesce(sum(exploited), 0) AS exploited_open,
                  coalesce(sum(base * CASE WHEN exploited THEN 10 ELSE 1 END
                                    * CASE WHEN late THEN 5 ELSE 1 END), 0) AS risk
           FROM weights""",
        {"digits": len(today), "today": today},
    ).fetchone()
    return {"day": day, **totals}


def execute(db, op, ident, body, query, team_id, day):
    """Run a validated, authorized operation at its effective day."""
    if op == "releases":
        return 201, _release(db, body, day)
    if op == "yanks":
        return 200, _yank(db, body, day)
    if op == "advisories":
        _publish(db, body, day)
        return 201, _advisory(db, body["advisory_id"])
    if op in ("amendments", "withdrawal", "exploited"):
        return 200, _revise(db, op, ident, body, day)
    if op == "acceptances":
        return 201, _accept(db, body, day)
    if op == "advisory":
        return 200, _advisory(db, ident)
    if op == "scans":
        _scan(db, ident, body["packages"], day)
        return 200, _deployment(db, ident)
    if op == "changes":
        db.execute(
            """UPDATE deployments SET criticality = coalesce(?, criticality),
                                      windows = coalesce(?, windows)
               WHERE deployment_id = ?""",
            (body.get("criticality"),
             json.dumps(body["windows"]) if "windows" in body else None, ident),
        )
        return 200, _deployment(db, ident)
    if op == "deployment":
        return 200, _deployment(db, ident)
    if op == "exposures":
        return 200, _exposures(db, query, team_id, day)
    if op == "summary":
        return 200, _summary(db, day)
    raise ValueError(f"Unknown domain operation {op!r}")
