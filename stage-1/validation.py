"""Validation helpers: versions, package names, ids, and the API error type."""

import hashlib
import json
import re

VERSION_RE = re.compile(
    r"^(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\Z"
)
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def payload(self):
        return {"error": {"code": self.code, "message": self.message}}


def fail(message, code="validation_failed", status=422):
    raise ApiError(status, code, message)


def parse_version(value):
    """Return a tuple of three ints, or None when the text is not a version."""
    if not isinstance(value, str) or not VERSION_RE.match(value):
        return None
    return tuple(int(part) for part in value.split("."))


def require_version(value, field):
    if parse_version(value) is None:
        fail("%s must be a version MAJOR.MINOR.PATCH" % field)
    return value


def require_package(value, field="package"):
    if not isinstance(value, str) or not PACKAGE_RE.match(value):
        fail("%s must be a package name" % field)
    return value


def require_id(value, field):
    if not isinstance(value, str) or not ID_RE.match(value):
        fail("%s must be an id" % field)
    return value


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def require_int(value, field, low=None, high=None):
    if not is_int(value):
        fail("%s must be an integer" % field)
    if low is not None and value < low:
        fail("%s is below its minimum" % field)
    if high is not None and value > high:
        fail("%s is above its maximum" % field)
    return value


def require_object(value, field, allowed, required=()):
    if not isinstance(value, dict):
        fail("%s must be an object" % field)
    for key in value:
        if key not in allowed:
            fail("%s has an unknown field %r" % (field, key))
    for key in required:
        if key not in value:
            fail("%s is missing %r" % (field, key))
    return value


def require_list(value, field, low=None, high=None):
    if not isinstance(value, list):
        fail("%s must be a list" % field)
    if low is not None and len(value) < low:
        fail("%s has too few items" % field)
    if high is not None and len(value) > high:
        fail("%s has too many items" % field)
    return value


def require_windows(value, field="windows"):
    require_list(value, field, low=1)
    seen = set()
    for item in value:
        require_int(item, field + " item", 0, 6)
        if item in seen:
            fail("%s must not repeat a day" % field)
        seen.add(item)
    return list(value)


def require_ranges(value, field="ranges"):
    require_list(value, field, low=1, high=10)
    out = []
    for item in value:
        require_object(
            item, field + " item", ("introduced", "fixed"),
            ("introduced", "fixed"),
        )
        lo = item["introduced"]
        hi = item["fixed"]
        if lo is not None:
            require_version(lo, "introduced")
        if hi is not None:
            require_version(hi, "fixed")
        if lo is not None and hi is not None:
            if parse_version(lo) >= parse_version(hi):
                fail("introduced must be older than fixed")
        out.append({"introduced": lo, "fixed": hi})
    return out


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def json_bytes(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def state_digest(state):
    return hashlib.sha256(canonical_json(state).encode("utf-8")).hexdigest()
