"""Validate and normalize the public request inputs."""

import json
import re

from common import ApiError, ECOSYSTEMS, version_key


ID_PATTERN = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
DECIMAL_PATTERN = re.compile(r"[0-9]+")
GET_OPERATIONS = {"export", "advisory", "deployment", "exposures", "summary"}
AS_OF_OPERATIONS = {"deployment", "exposures", "summary"}
KNOWN_OPERATIONS = {"exposures", "summary"}


def _invalid():
    return ApiError(422, "validation_failed")


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _invalid()
        result[key] = value
    return result


def _reject_constant(_):
    raise _invalid()


def _parse_body(raw):
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_json_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise _invalid() from None
    if not isinstance(value, dict):
        raise _invalid()
    return value


def _fields(value, required, optional=()):
    if not isinstance(value, dict) or not value.keys() >= set(required):
        raise _invalid()
    if value.keys() - set(required) - set(optional):
        raise _invalid()


def _integer(value, minimum, maximum=None):
    if type(value) is not int or value < minimum:
        raise _invalid()
    if maximum is not None and value > maximum:
        raise _invalid()


def _array(value):
    if not isinstance(value, list):
        raise _invalid()


def _match(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise _invalid()


def _ecosystem(value):
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise _invalid()
    return value


def _token(value):
    if not isinstance(value, str) or not value:
        raise _invalid()
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise _invalid() from None


def _windows(value):
    _array(value)
    if not 1 <= len(value) <= 7:
        raise _invalid()
    for day in value:
        _integer(day, 0, 6)
    if len(set(value)) != len(value):
        raise _invalid()


def _reset(body):
    _fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = set()
    for name in ("feed_token", "scanner_token", "ops_token"):
        token = body[name]
        _token(token)
        if token in tokens:
            raise _invalid()
        tokens.add(token)

    teams = body["teams"]
    _array(teams)
    team_ids = set()
    for team in teams:
        _fields(team, ("team_id", "token"))
        team_id, token = team["team_id"], team["token"]
        _match(team_id, ID_PATTERN)
        _token(token)
        if team_id in team_ids or token in tokens:
            raise _invalid()
        team_ids.add(team_id)
        tokens.add(token)

    deployments = body["deployments"]
    _array(deployments)
    deployment_ids = set()
    for deployment in deployments:
        _fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_id = deployment["deployment_id"]
        team_id = deployment["team_id"]
        _match(deployment_id, ID_PATTERN)
        _match(team_id, ID_PATTERN)
        _integer(deployment["criticality"], 1, 5)
        _windows(deployment["windows"])
        if deployment_id in deployment_ids or team_id not in team_ids:
            raise _invalid()
        deployment_ids.add(deployment_id)


def _tokens(body):
    _fields(body, ("day", "token"), ("team_id", "role"))
    _token(body["token"])
    if "team_id" in body:
        if "role" in body:
            raise _invalid()
        _match(body["team_id"], ID_PATTERN)
    elif body.get("role") not in ("feed", "scanner"):
        raise _invalid()


def _package_version(item):
    package = item["package"]
    _match(package, PACKAGE_PATTERN)
    ecosystem = _ecosystem(item.get("ecosystem", "plain"))
    version_key(item["version"], ecosystem)
    return ecosystem, package


def _range(value, ecosystem):
    _fields(value, ("introduced", "fixed"))
    introduced, fixed = value["introduced"], value["fixed"]
    start = None if introduced is None else version_key(introduced, ecosystem)
    end = None if fixed is None else version_key(fixed, ecosystem)
    if start is not None and end is not None and start >= end:
        raise _invalid()


def _ranges(values, ecosystem):
    _array(values)
    if not 1 <= len(values) <= 10:
        raise _invalid()
    for value in values:
        _range(value, ecosystem)


def _yanks(body):
    _fields(body, ("day", "package", "version"), ("ecosystem",))
    _package_version(body)


def _releases(body):
    _fields(body, ("day", "package", "version"), ("ecosystem", "requires"))
    ecosystem, package = _package_version(body)
    if "requires" not in body:
        return

    requirements = body["requires"]
    _array(requirements)
    if len(requirements) > 10:
        raise _invalid()
    names = {package}
    for requirement in requirements:
        _fields(requirement, ("package", "range"))
        name = requirement["package"]
        _match(name, PACKAGE_PATTERN)
        if name in names:
            raise _invalid()
        names.add(name)
        _range(requirement["range"], ecosystem)


def _advisories(body):
    _fields(body, ("day", "advisory_id", "package", "ranges", "severity", "likelihood"), ("ecosystem",))
    _match(body["advisory_id"], ID_PATTERN)
    _match(body["package"], PACKAGE_PATTERN)
    ecosystem = _ecosystem(body.get("ecosystem", "plain"))
    _integer(body["severity"], 0, 100)
    _integer(body["likelihood"], 0, 1000)
    _ranges(body["ranges"], ecosystem)


def _amendments(body, ecosystem=None):
    _fields(body, ("day",), ("ranges", "severity"))
    if len(body) == 1:
        raise _invalid()
    if "severity" in body:
        _integer(body["severity"], 0, 100)
    if "ranges" not in body:
        return
    if ecosystem is not None:
        _ranges(body["ranges"], _ecosystem(ecosystem))
        return

    # Before path authorization the advisory's ecosystem may be unavailable.
    # A refusal can still use a canonical body if one ecosystem accepts all ranges.
    for candidate in ECOSYSTEMS:
        try:
            _ranges(body["ranges"], candidate)
        except ApiError:
            continue
        return
    raise _invalid()


def _withdrawal(body):
    _fields(body, ("day",))


def _exploited(body):
    _fields(body, ("day",), ("since",))
    if "since" in body:
        _integer(body["since"], 0, body["day"])


def _scans(body):
    _fields(body, ("day", "packages"))
    packages = body["packages"]
    _array(packages)
    identities = set()
    for package in packages:
        _fields(package, ("package", "version"), ("ecosystem",))
        identity = _package_version(package)
        if identity in identities:
            raise _invalid()
        identities.add(identity)


def _changes(body):
    _fields(body, ("day",), ("criticality", "windows"))
    if len(body) == 1:
        raise _invalid()
    if "criticality" in body:
        _integer(body["criticality"], 1, 5)
    if "windows" in body:
        _windows(body["windows"])


def _plans(body):
    _fields(body, ("day", "slots"))
    _integer(body["slots"], 0, 1000)


def _freezes(body):
    _fields(body, ("day", "deployment_id", "from", "until"))
    _match(body["deployment_id"], ID_PATTERN)
    _integer(body["from"], body["day"])
    _integer(body["until"], body["from"])


def _acceptances(body):
    _fields(body, ("day", "deployment_id", "advisory_id", "until"))
    _match(body["deployment_id"], ID_PATTERN)
    _match(body["advisory_id"], ID_PATTERN)
    _integer(body["until"], body["day"])


BODY_VALIDATORS = {
    "tokens": _tokens,
    "releases": _releases,
    "yanks": _yanks,
    "advisories": _advisories,
    "amendments": _amendments,
    "withdrawal": _withdrawal,
    "exploited": _exploited,
    "scans": _scans,
    "changes": _changes,
    "plans": _plans,
    "freezes": _freezes,
    "acceptances": _acceptances,
}


def _exposure_query(query):
    if query.keys() - {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"}:
        raise _invalid()
    if any(len(values) != 1 for name, values in query.items() if name not in {"as_of", "known"}):
        raise _invalid()
    result = {"limit": 100}
    if "ecosystem" in query:
        result["ecosystem"] = _ecosystem(query["ecosystem"][0])
    if "deployment_id" in query:
        deployment_id = query["deployment_id"][0]
        _match(deployment_id, ID_PATTERN)
        result["deployment_id"] = deployment_id
    if "limit" in query:
        raw_limit = query["limit"][0]
        if not DECIMAL_PATTERN.fullmatch(raw_limit):
            raise _invalid()
        digits = raw_limit.lstrip("0")
        if not 1 <= len(digits) <= 3:
            raise _invalid()
        limit = int(digits)
        _integer(limit, 1, 500)
        result["limit"] = limit
    if "after" in query:
        deployment_id, _, advisory_id = query["after"][0].partition("/")
        _match(deployment_id, ID_PATTERN)
        _match(advisory_id, ID_PATTERN)
        result["after"] = (deployment_id, advisory_id)
    return result


def _query_day(values):
    if len(values) != 1 or not DECIMAL_PATTERN.fullmatch(values[0]):
        raise _invalid()
    # Discard leading zeros before conversion.
    return int(values[0].lstrip("0") or "0")


def validate(op, raw, query, *, ecosystem=None):
    """Return the body and query after structural validation."""
    if op == "exposures":
        normalized_query = _exposure_query(query)
    else:
        allowed = {"as_of"} if op in AS_OF_OPERATIONS else set()
        if op in KNOWN_OPERATIONS:
            allowed.add("known")
        if query.keys() - allowed:
            raise _invalid()
        normalized_query = {}
    if op in AS_OF_OPERATIONS and "as_of" in query:
        normalized_query["as_of"] = _query_day(query["as_of"])
    if op in KNOWN_OPERATIONS and "known" in query:
        if "as_of" not in normalized_query:
            raise _invalid()
        known = _query_day(query["known"])
        _integer(known, normalized_query["as_of"])
        normalized_query["known"] = known
    if op in GET_OPERATIONS:
        if raw:
            raise _invalid()
        return {}, normalized_query

    body = _parse_body(raw)
    if op == "reset":
        _reset(body)
    elif op != "import":
        _integer(body.get("day"), 0)
        validator = BODY_VALIDATORS[op]
        if op == "amendments":
            validator(body, ecosystem)
        else:
            validator(body)
    return body, normalized_query
