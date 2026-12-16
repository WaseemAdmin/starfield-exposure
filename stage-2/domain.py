"""Exposure state transitions and views. The caller owns the transaction."""

import json
from functools import lru_cache

from common import ApiError, version_key


@lru_cache(maxsize=1024)
def _bounds(ranges):
    # Immutable, content-keyed bounds remain valid across reset and import.
    return tuple(
        (r["introduced"] and version_key(r["introduced"]),
         r["fixed"] and version_key(r["fixed"]))
        for r in json.loads(ranges)
    )


def _affected(version, ranges):
    key = version_key(version)
    return any(
        (start is None or start <= key) and (end is None or key < end)
        for start, end in _bounds(ranges)
    )


def _opening(deployment_id, advisory_id, day, severity):
    if severity >= 90:
        delay = 7
    elif severity >= 70:
        delay = 30
    elif severity >= 40:
        delay = 90
    else:
        delay = 180
    return deployment_id, advisory_id, str(day), str(day + delay)


_OPEN = """
    INSERT INTO exposures(deployment_id, advisory_id, opened_day, fix_by)
    VALUES (?, ?, ?, ?)
"""


def _publish(db, body, day):
    ident, package = body["advisory_id"], body["package"]
    ranges = json.dumps(body["ranges"], separators=(",", ":"))
    inserted = db.execute(
        """INSERT INTO advisories(advisory_id, package, ranges, severity,
                                  likelihood, published_day, exploited_day)
           VALUES (?, ?, ?, ?, ?, ?, NULL)
           ON CONFLICT(advisory_id) DO NOTHING""",
        (ident, package, ranges, body["severity"], body["likelihood"], str(day)),
    )
    if not inserted.rowcount:
        raise ApiError(409, "already_exists")
    installed = db.execute(
        "SELECT deployment_id, version FROM packages WHERE package = ?", (package,)
    )
    db.executemany(_OPEN, (
        _opening(dep, ident, day, body["severity"])
        for dep, version in installed if _affected(version, ranges)
    ))


def _advisory(db, ident):
    result = dict(db.execute(
        "SELECT * FROM advisories WHERE advisory_id = ?", (ident,)
    ).fetchone())
    result["ranges"] = json.loads(result["ranges"])
    result["published_day"] = int(result["published_day"])
    if result["exploited_day"] is not None:
        result["exploited_day"] = int(result["exploited_day"])
    return {"advisory": result}


def _scan(db, ident, packages, day):
    reported = [(p["package"], p["version"]) for p in packages]
    for pair in reported:
        if not db.execute(
            "SELECT 1 FROM releases WHERE package = ? AND version = ?", pair
        ).fetchone():
            raise ApiError(409, "unknown_release")

    db.execute("DELETE FROM packages WHERE deployment_id = ?", (ident,))
    db.executemany(
        "INSERT INTO packages(deployment_id, package, version) VALUES (?, ?, ?)",
        ((ident, package, version) for package, version in reported),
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
        """SELECT a.advisory_id, a.severity, a.ranges, p.version
           FROM packages p JOIN advisories a ON a.package = p.package
           WHERE p.deployment_id = ?""",
        (ident,),
    )
    current = {
        aid: severity for aid, severity, ranges, version in candidates
        if _affected(version, ranges)
    }
    db.executemany(
        "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
        ((ident, aid) for aid in previous - current.keys()),
    )
    db.executemany(_OPEN, (
        _opening(ident, aid, day, current[aid]) for aid in current.keys() - previous
    ))


def _deployment(db, ident):
    result = dict(db.execute(
        "SELECT * FROM deployments WHERE deployment_id = ?", (ident,)
    ).fetchone())
    result["windows"] = json.loads(result["windows"])
    if result["last_scan_day"] is not None:
        result["last_scan_day"] = int(result["last_scan_day"])
    result["packages"] = [dict(row) for row in db.execute(
        """SELECT package, version FROM packages
           WHERE deployment_id = ? ORDER BY package""",
        (ident,),
    )]
    return {"deployment": result}


def _exposures(db, query, team_id, day):
    conditions, params = [], []
    if team_id is not None:
        conditions.append(
            "e.deployment_id IN (SELECT deployment_id FROM deployments WHERE team_id = ?)"
        )
        params.append(team_id)
    if "deployment_id" in query:
        conditions.append("e.deployment_id = ?")
        params.append(query["deployment_id"])
    if "after" in query:
        conditions.append("(e.deployment_id, e.advisory_id) > (?, ?)")
        params.extend(query["after"])
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    limit = query["limit"]
    rows = db.execute(
        """SELECT e.deployment_id, e.advisory_id, a.package, p.version,
                  e.opened_day, e.fix_by, a.exploited_day IS NOT NULL AS exploited
           FROM exposures e JOIN advisories a ON a.advisory_id = e.advisory_id
           JOIN packages p ON p.deployment_id = e.deployment_id AND p.package = a.package"""
        + where + " ORDER BY e.deployment_id, e.advisory_id LIMIT ?",
        (*params, limit + 1),
    ).fetchall()
    items = []
    for row in rows[:limit]:
        item = dict(row)
        item["opened_day"] = int(item["opened_day"])
        item["fix_by"] = int(item["fix_by"])
        item["exploited"] = bool(item["exploited"])
        item["overdue"] = day > item["fix_by"]
        items.append(item)
    return {"exposures": items, "has_more": len(rows) > limit}


def _summary(db, day):
    # Decimal text sorts numerically by length then digits, even beyond int64.
    # A non-null exploited_day is always at or before the current accepted day.
    today = str(day)
    totals = db.execute(
        """WITH weights AS (
               SELECT (length(e.fix_by), e.fix_by) < (?, ?) AS late,
                      a.exploited_day IS NOT NULL AS exploited,
                      d.criticality * a.severity AS base
               FROM exposures e
               JOIN deployments d ON d.deployment_id = e.deployment_id
               JOIN advisories a ON a.advisory_id = e.advisory_id
           )
           SELECT count(*) AS open_exposures, coalesce(sum(late), 0) AS overdue,
                  coalesce(sum(exploited), 0) AS exploited_open,
                  coalesce(sum(base * CASE WHEN exploited THEN 10 ELSE 1 END
                                    * CASE WHEN late THEN 5 ELSE 1 END), 0) AS risk
           FROM weights""",
        (len(today), today),
    ).fetchone()
    return {"day": day, **totals}


def execute(db, op, ident, body, query, team_id, day):
    """Run a validated, authorized operation at its effective day."""
    if op == "releases":
        inserted = db.execute(
            """INSERT INTO releases(package, version, day) VALUES (?, ?, ?)
               ON CONFLICT(package, version) DO NOTHING""",
            (body["package"], body["version"], str(day)),
        )
        if not inserted.rowcount:
            raise ApiError(409, "already_released")
        return 201, {"release": body}
    if op == "advisories":
        _publish(db, body, day)
        return 201, _advisory(db, body["advisory_id"])
    if op == "exploited":
        changed = db.execute(
            """UPDATE advisories SET exploited_day = ?
               WHERE advisory_id = ? AND exploited_day IS NULL""",
            (str(day), ident),
        )
        if not changed.rowcount:
            raise ApiError(409, "already_exploited")
        return 200, _advisory(db, ident)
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
