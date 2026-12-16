"""Shared primitives for the Exposure HTTP and domain layers."""

import json
import re
from functools import lru_cache


class ApiError(Exception):
    def __init__(self, status, code, message=None):
        self.status = status
        self.code = code
        self.message = message or code.replace("_", " ").capitalize() + "."
        super().__init__(self.message)

    def response(self):
        return self.status, {"error": {"code": self.code, "message": self.message}}


ECOSYSTEMS = ("plain", "wren", "heron", "crane")

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_CORE = rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}"
_IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_PLAIN = re.compile(_CORE)
_WREN = re.compile(rf"({_CORE})(?:-({_IDENTIFIERS}))?(?:\+{_IDENTIFIERS})?")
_HERON = re.compile(
    rf"(?:({_NUMBER})!)?({_NUMBER}(?:\.{_NUMBER}){{0,4}})"
    rf"(?:(a|b|rc|\.post|\.dev)({_NUMBER}))?"
)
_SUFFIX_ORDER = (".dev", "a", "b", "rc", None, ".post")
_CRANE = re.compile(rf"(?:({_NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_PUNCTUATION = {"~": -1, ".": 123, "+": 124}  # letters retain their ASCII codes


def _wren_identifier(text):
    if not text.isdigit():
        return 0, text
    if not re.fullmatch(_NUMBER, text):
        raise ApiError(422, "validation_failed")
    return 1, int(text)


def _crane_part(part):
    # Zero marks the end of each non-digit run, above tilde and below letters.
    # The final empty pair also compares a missing next run against a trailing
    # "~" correctly. An omitted digit run and an explicit zero have equal keys.
    pairs = []
    for chars, digits in re.findall(r"([^0-9]*)([0-9]*)", part):
        if len(digits) > 9:
            raise ApiError(422, "validation_failed")
        order = tuple(_PUNCTUATION.get(c, ord(c)) for c in chars) + (0,)
        pairs.append((order, int(digits or "0")))
    return tuple(pairs)


def version_key(version, ecosystem="plain"):
    """Return an immutable sort key within the package's ecosystem."""
    # Reject non-string JSON values before they can reach the cache or regexes.
    if (not isinstance(version, str) or len(version) > 64
            or not isinstance(ecosystem, str) or ecosystem not in ECOSYSTEMS):
        raise ApiError(422, "validation_failed")
    return _parse(version, ecosystem)


@lru_cache(maxsize=16384)
def _parse(version, ecosystem):
    if ecosystem == "plain" and _PLAIN.fullmatch(version):
        return tuple(map(int, version.split(".")))
    if ecosystem == "wren" and (match := _WREN.fullmatch(version)):
        core, pre = match.groups()
        identifiers = tuple(map(_wren_identifier, pre.split("."))) if pre else ()
        return (*map(int, core.split(".")), int(pre is None), identifiers)
    if ecosystem == "heron" and (match := _HERON.fullmatch(version)):
        epoch, release, suffix, number = match.groups()
        components = tuple(map(int, release.split(".")))
        padded = components + (0,) * (5 - len(components))
        return int(epoch or 0), padded, _SUFFIX_ORDER.index(suffix), int(number or 0)
    if ecosystem == "crane" and (match := _CRANE.fullmatch(version)):
        epoch, upstream, revision = match.groups()
        return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")
    raise ApiError(422, "validation_failed")


def version_id(version, ecosystem="plain"):
    """Stable SQLite identity. API responses always use the original spelling."""
    return json.dumps(version_key(version, ecosystem), separators=(",", ":"))
