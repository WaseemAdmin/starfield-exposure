"""End-of-day reads from deployment snapshots and half-open exposure intervals.

Both indexes are derived from the request journal and rebuilt on state transfer.
Days use length then digits, so sqlite never converts them to floating point.
"""

import json
from functools import lru_cache

import domain


SCHEMA = """
CREATE TABLE IF NOT EXISTS deployment_days(
    deployment_id TEXT, digits INTEGER, day TEXT, criticality INTEGER, record TEXT,
    PRIMARY KEY(deployment_id, digits, day)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS closed_exposures(
    deployment_id TEXT, advisory_id TEXT, opened_day TEXT, fix_by TEXT, closed_day TEXT,
    PRIMARY KEY(deployment_id, advisory_id, opened_day)
) WITHOUT ROWID;

-- The clock is advanced inside the write savepoint before a scan. A deletion
-- during reset has no clock row. An interval contained entirely in one day
-- never appears at end of day, so it need not be archived.
CREATE TRIGGER IF NOT EXISTS close_interval AFTER DELETE ON exposures
WHEN OLD.opened_day <> (SELECT day FROM clock)
BEGIN
    INSERT INTO closed_exposures VALUES (
        OLD.deployment_id, OLD.advisory_id, OLD.opened_day, OLD.fix_by, (SELECT day FROM clock)
    );
END;
"""


def clear(db):
    _summary.cache_clear()
    db.execute("DELETE FROM deployment_days")
    db.execute("DELETE FROM closed_exposures")


def save(db, day, deployment):
    """Multiple scans and changes on one day leave just the last record."""
    stamp = str(day)
    db.execute("INSERT OR REPLACE INTO deployment_days VALUES (?, ?, ?, ?, ?)",
               (deployment["deployment_id"], len(stamp), stamp, deployment["criticality"],
                json.dumps(deployment, separators=(",", ":"))))


def _deployment(db, ident, day):
    stamp = str(day)
    row = db.execute(
        """SELECT record FROM deployment_days
           WHERE deployment_id = ? AND (digits, day) <= (?, ?)
           ORDER BY digits DESC, day DESC LIMIT 1""", (ident, len(stamp), stamp)
    ).fetchone()
    return json.loads(row[0])


# Exposures open at the requested date may still be open or may have closed
# since. The two sets are disjoint for each deployment/advisory pair.
_INTERVALS = """
    WITH active AS (
        SELECT deployment_id, advisory_id, opened_day, fix_by FROM exposures
         WHERE (length(opened_day), opened_day) <= (:digits, :day)
        UNION ALL
        SELECT deployment_id, advisory_id, opened_day, fix_by FROM closed_exposures
         WHERE (length(opened_day), opened_day) <= (:digits, :day)
           AND (length(closed_day), closed_day) > (:digits, :day)
    )
"""


# Only strictly past days reach this function. Their end-of-day values are
# final until the next reset or import, even if today's state keeps changing.
@lru_cache(maxsize=256)
def _summary(db, day):
    stamp = str(day)
    totals = db.execute(_INTERVALS + """
        , criticalities AS MATERIALIZED (
            SELECT d.deployment_id, (
                SELECT criticality FROM deployment_days h
                 WHERE h.deployment_id = d.deployment_id AND (digits, day) <= (:digits, :day)
                 ORDER BY digits DESC, day DESC LIMIT 1
            ) AS criticality FROM deployments d
        ), weights AS (
            SELECT (length(e.fix_by), e.fix_by) < (:digits, :day) AS late,
                   a.exploited_day IS NOT NULL AND
                     (length(a.exploited_day), a.exploited_day) <= (:digits, :day) AS exploited,
                   d.criticality * a.severity AS base
              FROM active e JOIN criticalities d USING(deployment_id)
              JOIN advisories a USING(advisory_id)
        )
        SELECT count(*) AS open_exposures, coalesce(sum(late), 0) AS overdue,
               coalesce(sum(exploited), 0) AS exploited_open,
               coalesce(sum(base * CASE WHEN exploited THEN 10 ELSE 1 END
                                 * CASE WHEN late THEN 5 ELSE 1 END), 0) AS risk
          FROM weights""", {"day": stamp, "digits": len(stamp)}).fetchone()
    return {"day": day, **totals}


def _exposures(db, day, team, query):
    stamp = str(day)
    limit = query["limit"]
    params = {"day": stamp, "digits": len(stamp), "count": limit + 1}
    filters = []
    if team is not None:
        filters.append("e.deployment_id IN (SELECT deployment_id FROM deployments WHERE team_id=:team)")
        params["team"] = team
    if "deployment_id" in query:
        filters.append("e.deployment_id = :dep")
        params["dep"] = query["deployment_id"]
    if "ecosystem" in query:
        filters.append("a.ecosystem = :eco")
        params["eco"] = query["ecosystem"]
    if "after" in query:
        filters.append("(e.deployment_id, e.advisory_id) > (:last_dep, :last_aid)")
        params["last_dep"], params["last_aid"] = query["after"]
    where = " WHERE " + " AND ".join(filters) if filters else ""
    rows = db.execute(_INTERVALS + """
        SELECT e.deployment_id, e.advisory_id, a.ecosystem, a.package,
               e.opened_day, e.fix_by, a.exploited_day
          FROM active e JOIN advisories a USING(advisory_id)"""
        + where + " ORDER BY e.deployment_id, e.advisory_id LIMIT :count", params).fetchall()
    page = []
    last_dep = None
    for dep, aid, eco, name, opened, due, exploited in rows[:limit]:
        if dep != last_dep:
            packages = _deployment(db, dep, day)["packages"]
            versions = {(p["ecosystem"], p["package"]): p["version"] for p in packages}
            roots = domain.via_for(db, packages)
            last_dep = dep
        page.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": eco,
                     "package": name, "version": versions[eco, name], "via": roots[eco, name],
                     "opened_day": int(opened), "fix_by": int(due),
                     "exploited": exploited is not None and int(exploited) <= day,
                     "overdue": day > int(due)})
    return {"exposures": page, "has_more": len(rows) > limit}


def read(db, op, ident, query, team, day):
    if op == "deployment":
        return 200, {"deployment": _deployment(db, ident, day)}
    if op == "summary":
        return 200, _summary(db, day)
    return 200, _exposures(db, day, team, query)
