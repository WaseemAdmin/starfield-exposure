"""Serialized request boundary. State changes and replay records commit together."""

import base64
import hashlib
import json
import os
import sqlite3
import threading
import zlib

import domain
import planner
import validation
from common import ApiError, version_id

_lock = threading.Lock()
_db = None
_summary = None

_SCHEMA = """
CREATE TABLE IF NOT EXISTS clock(day TEXT NOT NULL, initial TEXT);
INSERT INTO clock SELECT '0', NULL WHERE NOT EXISTS(SELECT 1 FROM clock);
CREATE TABLE IF NOT EXISTS callers(
    caller TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, team_id TEXT
);
CREATE TABLE IF NOT EXISTS used_tokens(token TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS deployments(
    deployment_id TEXT PRIMARY KEY, team_id TEXT, criticality INTEGER,
    windows TEXT, last_scan_day TEXT
);
CREATE TABLE IF NOT EXISTS releases(
    ecosystem TEXT, package TEXT, version TEXT, day TEXT, version_id TEXT,
    yanked_day TEXT, PRIMARY KEY(ecosystem, package, version_id)
);
CREATE TABLE IF NOT EXISTS advisories(
    advisory_id TEXT PRIMARY KEY, ecosystem TEXT, package TEXT, ranges TEXT, severity INTEGER,
    likelihood INTEGER, published_day TEXT, exploited_day TEXT
);
CREATE INDEX IF NOT EXISTS advisory_package ON advisories(ecosystem, package);
CREATE TABLE IF NOT EXISTS packages(
    deployment_id TEXT, ecosystem TEXT, package TEXT, version TEXT,
    PRIMARY KEY(deployment_id, ecosystem, package)
);
CREATE INDEX IF NOT EXISTS installed ON packages(ecosystem, package);
CREATE TABLE IF NOT EXISTS exposures(
    deployment_id TEXT, advisory_id TEXT, opened_day TEXT, fix_by TEXT,
    PRIMARY KEY(deployment_id, advisory_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS plans(day TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS freezes(
    deployment_id TEXT NOT NULL, start_day TEXT NOT NULL, until_day TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS retries(
    caller TEXT, key TEXT, fingerprint TEXT, status INTEGER, record TEXT,
    legacy INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(caller, key)
);
CREATE TABLE IF NOT EXISTS verified_exports(digest TEXT PRIMARY KEY);
"""

_TABLES = ("clock", "callers", "used_tokens", "deployments", "releases", "advisories",
           "packages", "exposures", "plans", "freezes", "retries")
_PERMISSIONS = {
    "feed": {"releases", "yanks", "advisories", "exploited"},
    "scanner": {"scans"},
    "ops": {"tokens", "freezes", "plans", "changes", "deployment", "exposures", "advisory", "summary"},
    "team": {"freezes", "deployment", "exposures"},
}


def initialize():
    global _db, _summary
    with _lock:
        if _db is not None:
            _db.close()
        _db = sqlite3.connect(os.environ.get("DB_PATH", "exposure.db"),
                              isolation_level=None, check_same_thread=False)
        _db.row_factory = sqlite3.Row
        _db.execute("PRAGMA journal_mode=WAL")
        _db.execute("PRAGMA synchronous=FULL")
        _db.execute("PRAGMA cache_size=-65536")
        _db.executescript(_SCHEMA)
        _summary = None


def _json(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _clear(db):
    for table in _TABLES:
        db.execute(f"DELETE FROM {table}")


def _reset(db, body):
    _clear(db)
    db.execute("INSERT INTO clock VALUES ('0', ?)", (_json(body),))
    callers = [(role, _json(body[role + "_token"]), None)
               for role in ("ops", "feed", "scanner")]
    callers.extend(("team/" + t["team_id"], _json(t["token"]), t["team_id"])
                   for t in body["teams"])
    db.executemany("INSERT INTO callers VALUES (?, ?, ?)", callers)
    db.execute("INSERT INTO used_tokens SELECT token FROM callers")
    db.executemany("INSERT INTO deployments VALUES (?, ?, ?, ?, NULL)", (
        (d["deployment_id"], d["team_id"], d["criticality"], _json(d["windows"]))
        for d in body["deployments"]
    ))


def _rotate(db, body):
    caller = body["role"] if "role" in body else "team/" + body["team_id"]
    if not db.execute("SELECT 1 FROM callers WHERE caller=?", (caller,)).fetchone():
        raise ApiError(404, "not_found")
    token = _json(body["token"])
    if not db.execute("INSERT OR IGNORE INTO used_tokens VALUES (?)", (token,)).rowcount:
        raise ApiError(409, "token_taken")
    db.execute("UPDATE callers SET token=? WHERE caller=?", (token, caller))
    return 200, {"token": {k: v for k, v in body.items() if k != "token"}}


def _deployment_access(db, ident, team):
    row = db.execute("SELECT team_id FROM deployments WHERE deployment_id=?", (ident,)).fetchone()
    if not row or (team is not None and row[0] != team):
        raise ApiError(404, "not_found")


def _authenticate(db, token):
    row = db.execute("SELECT caller, team_id FROM callers WHERE token=?", (_json(token),)).fetchone()
    if not row:
        raise ApiError(401, "unauthenticated")
    return row


def _authorize(db, op, ident, caller, team):
    if op not in _PERMISSIONS["team" if team is not None else caller]:
        raise ApiError(403, "forbidden")
    if op in ("deployment", "changes", "scans"):
        _deployment_access(db, ident, team)
    elif op in ("advisory", "exploited"):
        if not db.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (ident,)).fetchone():
            raise ApiError(404, "not_found")


def _apply(db, op, ident, body, today, team):
    day = body["day"]
    if day < today:
        raise ApiError(409, "stale_time")
    if op == "tokens":
        result = _rotate(db, body)
    elif op == "freezes":
        _deployment_access(db, body["deployment_id"], team)
        db.execute("INSERT INTO freezes VALUES (?, ?, ?)",
                   (body["deployment_id"], str(body["from"]), str(body["until"])))
        result = 201, {"freeze": body}
    elif op == "plans":
        if not db.execute("INSERT OR IGNORE INTO plans VALUES (?)", (str(day),)).rowcount:
            raise ApiError(409, "already_planned")
        result = 201, {"plan": {**body, "upgrades": planner.upgrades(db, day, body["slots"])}}
    else:
        if op == "advisories":
            # Range object member order must not affect the persisted view
            # when a foreign export is replayed from canonical requests.
            body = json.loads(_json(body))
        result = domain.execute(db, op, ident, body, {}, None, day)
    if day > today:
        db.execute("UPDATE clock SET day=?", (str(day),))
    return result


def _write(db, caller, key, op, ident, body, today, team):
    global _summary
    if not key or len(key) > 200:
        raise ApiError(422, "validation_failed")
    request = _json([op, ident, body])
    fingerprint = hashlib.sha256(request.encode()).hexdigest()
    prior = db.execute(
        "SELECT fingerprint, status, record, legacy FROM retries WHERE caller=? AND key=?", (caller, key)
    ).fetchone()
    if prior:
        original, response = json.loads(zlib.decompress(base64.b64decode(prior["record"])))
        if prior["fingerprint"] != fingerprint:
            # Stage 1 refused ecosystem fields. Its journal retains such bodies
            # as raw bytes, even when Stage 2 can now parse the same request.
            if not prior["legacy"] or len(original) != 4 or original[3]:
                raise ApiError(409, "idempotency_key_reuse")
            try:
                old, _ = validation.validate(original[0], base64.b64decode(original[2]), {})
            except ApiError:
                raise ApiError(409, "idempotency_key_reuse") from None
            if _json([original[0], original[1], old]) != request:
                raise ApiError(409, "idempotency_key_reuse")
        return prior["status"], response

    # A state refusal rolls back any partial work, but is itself a durable reply.
    db.execute("SAVEPOINT change")
    try:
        status, response = _apply(db, op, ident, body, today, team)
    except ApiError as error:
        db.execute("ROLLBACK TO change")
        status, response = error.response()
    else:
        if op not in ("tokens", "plans", "releases", "freezes", "yanks") or body["day"] != today:
            _summary = None
    db.execute("RELEASE change")
    return _remember(db, caller, key, request, fingerprint, status, response)


def _remember(db, caller, key, request, fingerprint, status, response):
    # Keep both sides of each operation in order. An invalid retry must never
    # replace an earlier successful response or change the original refusal.
    data = ("[" + request + "," + json.dumps(response, separators=(",", ":")) + "]").encode()
    record = base64.b64encode(zlib.compress(data, 1)).decode()
    db.execute("INSERT OR IGNORE INTO retries VALUES (?, ?, ?, ?, ?, 0)",
               (caller, key, fingerprint, status, record))
    return status, response


def _refuse(db, caller, key, op, ident, raw, query, error):
    if op not in validation.BODY_VALIDATORS or not key or len(key) > 200:
        raise error
    # A valid body on an unknown path may be retried after publication. Give
    # it the same canonical identity it will have once the path exists.
    try:
        body, _ = validation.validate(op, raw, query)
    except ApiError:
        # Invalid JSON cannot be canonicalized. Preserve the original bytes
        # and query so a fresh instance can verify the refusal during import.
        request = _json([op, ident, base64.b64encode(raw).decode(), query])
    else:
        request = _json([op, ident, body])
    fingerprint = hashlib.sha256(request.encode()).hexdigest()
    return _remember(db, caller, key, request, fingerprint, *error.response())


# The transfer format is a versioned, checksummed stream of data rows. Never
# execute supplied SQL, deserialize a database file or load Python objects.
_FORMAT = "exposure-stage-2/v1"
_LEGACY = "exposure-stage-1/v1"


def _upgrade(rows):
    """Map the Stage 1 table layout to Stage 2 without rewriting any reply."""
    if not isinstance(rows, list) or len(rows) != 10 or not all(type(t) is list for t in rows):
        raise ValueError
    rows[4] = [["plain", name, v, day, version_id(v), None] for name, v, day in rows[4]]
    rows[5] = [[aid, "plain", *fields] for aid, *fields in rows[5]]
    rows[6] = [[dep, "plain", name, v] for dep, name, v in rows[6]]
    rows[-1] = [[*entry, 1] for entry in rows[-1]]
    rows.insert(-1, [])  # No freezes before the upgrade.


def _legacy_response(value):
    """Project a replay to the original shape for comparison only."""
    if isinstance(value, list):
        return [_legacy_response(item) for item in value]
    if isinstance(value, dict):
        return {k: _legacy_response(v) for k, v in value.items() if k != "ecosystem"}
    return value


def _columns(db, table):
    return [row["name"] for row in db.execute(f"PRAGMA table_info({table})")]


def _export(db):
    parts = []
    for table in _TABLES:
        fields = ",".join(_columns(db, table))
        # Insertion order of the request journal is significant during replay.
        order = " ORDER BY rowid" if table == "retries" else ""
        rows = db.execute(
            f"SELECT json_group_array(json_array({fields})) FROM (SELECT * FROM {table}{order})"
        ).fetchone()[0]
        parts.append(rows.encode())
    payload = base64.b64encode(zlib.compress(b"[" + b",".join(parts) + b"]", 1)).decode()
    digest = hashlib.sha256(payload.encode()).hexdigest()
    # This local index is only an optimization. An export can also be restored
    # on a fresh instance, where the history will be independently checked.
    db.execute("INSERT OR IGNORE INTO verified_exports VALUES (?)", (_FORMAT + ":" + digest,))
    return {"format": _FORMAT, "data": payload, "sha256": digest}


def _check_history(db, rows):
    """Establish that a foreign snapshot is reachable, even if re-checksummed."""
    initial = rows[0][0][1]
    if initial is None:
        if rows[0] != [["0", None]] or any(rows[1:]):
            raise ValueError
        return
    reset, _ = validation.validate("reset", initial.encode(), {})
    _reset(db, reset)
    today = 0
    modern = False
    for caller, key, fingerprint, status, record, legacy in rows[-1]:
        if type(legacy) is not int or legacy not in (0, 1) or (legacy and modern):
            raise ValueError
        modern = not legacy
        if not isinstance(key, str) or not 1 <= len(key) <= 200:
            raise ValueError
        request, expected = json.loads(zlib.decompress(base64.b64decode(record, validate=True)))
        if hashlib.sha256(_json(request).encode()).hexdigest() != fingerprint:
            raise ValueError
        if not isinstance(request, list) or len(request) not in (3, 4):
            raise ValueError
        op, ident, body = request[:3]
        if op not in validation.BODY_VALIDATORS or (legacy and op in ("yanks", "freezes")):
            raise ValueError
        if op in ("scans", "changes", "exploited"):
            if not isinstance(ident, str) or not ident:
                raise ValueError
        elif ident is not None:
            raise ValueError
        actor = db.execute("SELECT team_id FROM callers WHERE caller=?", (caller,)).fetchone()
        if not actor:
            raise ValueError
        if len(request) == 4:
            raw, query = base64.b64decode(body, validate=True), request[3]
            if not isinstance(query, dict):
                raise ValueError
        else:
            raw, query = _json(body).encode(), {}
        db.execute("SAVEPOINT replay")
        try:
            _authorize(db, op, ident, caller, actor[0])
            body, _ = validation.validate(op, raw, query)
            if legacy and ("ecosystem" in body or any("ecosystem" in p for p in body.get("packages", []))):
                raise ApiError(422, "validation_failed")
            if len(request) == 4:
                raise ValueError
            actual, response = _apply(db, op, ident, body, today, actor[0])
            if legacy:
                response = _legacy_response(response)
            today = body["day"]
        except ApiError as error:
            db.execute("ROLLBACK TO replay")
            actual, response = error.response()
        db.execute("RELEASE replay")
        if status != actual or _json(response) != _json(expected):
            raise ValueError
    # The supplied materialized views must be exactly the ones implied by the
    # history. Rows may be stored in a different physical order across hosts.
    for name, records in zip(_TABLES[:-1], rows[:-1]):
        actual = sorted(map(tuple, db.execute(f"SELECT * FROM {name}")))
        if actual != sorted(map(tuple, records)):
            raise ValueError


def _restore(db, body):
    try:
        if set(body) != {"format", "data", "sha256"} or body["format"] not in (_FORMAT, _LEGACY):
            raise ValueError
        payload = body["data"]
        if not isinstance(payload, str) or hashlib.sha256(payload.encode()).hexdigest() != body["sha256"]:
            raise ValueError
        blob = base64.b64decode(payload, validate=True)
        unpacker = zlib.decompressobj()
        raw = unpacker.decompress(blob, 768 * 1024 * 1024)
        if not unpacker.eof or unpacker.unused_data:
            raise ValueError
        rows = json.loads(raw)
        if body["format"] == _LEGACY:
            _upgrade(rows)
        if type(rows) is not list or len(rows) != len(_TABLES) or len(rows[0]) != 1:
            raise ValueError
        for table, records in zip(_TABLES, rows):
            count = len(_columns(db, table))
            if type(records) is not list or any(type(r) is not list or len(r) != count for r in records):
                raise ValueError
        digest = body["format"] + ":" + body["sha256"]
        if not db.execute("SELECT 1 FROM verified_exports WHERE digest=?", (digest,)).fetchone():
            _check_history(db, rows)
            db.execute("INSERT INTO verified_exports VALUES (?)", (digest,))
        _clear(db)
        for table, records in zip(_TABLES, rows):
            count = len(_columns(db, table))
            params = ",".join(["?"] * count)
            db.executemany(f"INSERT INTO {table} VALUES ({params})", records)
    except (ValueError, TypeError, AttributeError, OverflowError, RecursionError,
            KeyError, IndexError, ApiError, zlib.error, sqlite3.Error):
        raise ApiError(422, "validation_failed") from None


def handle(op, ident, token, key, raw, query):
    """Linearize all operations, including reset/import, before returning to HTTP."""
    global _summary
    with _lock, _db as db:
        db.execute("BEGIN")
        if op in ("reset", "import", "export"):
            body, _ = validation.validate(op, raw, query)
            if op == "export":
                return 200, _export(db)
            if op == "reset":
                _reset(db, body)
            else:
                _restore(db, body)
            _summary = None
            return 204, None

        caller, team = _authenticate(db, token)
        try:
            _authorize(db, op, ident, caller, team)
            body, query = validation.validate(op, raw, query)
        except ApiError as error:
            return _refuse(db, caller, key, op, ident, raw, query, error)
        today = int(db.execute("SELECT day FROM clock").fetchone()[0])
        if op in validation.BODY_VALIDATORS:
            return _write(db, caller, key, op, ident, body, today, team)
        if op == "exposures" and "deployment_id" in query:
            _deployment_access(db, query["deployment_id"], team)
        if op == "summary":
            if _summary is None:
                _summary = domain.execute(db, op, ident, body, query, team, today)
            return _summary
        return domain.execute(db, op, ident, body, query, team, today)
