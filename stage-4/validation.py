"""Validation helpers: ecosystems, versions, names, ids, and the API error type.

Every ecosystem has its own version grammar and its own order.  A version is
parsed into a hashable sort key so that "the same version" can be decided by
comparing keys, never by comparing text, and so that the domain model can sort
and bisect released versions cheaply.
"""

import hashlib
import json
import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
DEFAULT_ECOSYSTEM = "plain"

MAX_VERSION_LENGTH = 64

PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")
IDEM_PATH_RE = re.compile(
    r"^(?:/tokens|/releases|/yanks|/freezes|/advisories|/acceptances"
    r"|/advisories/[^/]+/exploited"
    r"|/advisories/[^/]+/(?:amendments|withdrawal)"
    r"|/deployments/[^/]+/(?:scans|changes)|/plans)\Z"
)

# a number: decimal, at most 9 digits, no leading zero ("0" itself is allowed)
_NUMBER_RE = re.compile(r"^(?:0|[1-9][0-9]{0,8})\Z")
_NUM = r"(?:0|[1-9][0-9]{0,8})"

PLAIN_RE = re.compile(r"^(%s)\.(%s)\.(%s)\Z" % (_NUM, _NUM, _NUM))

_WREN_ID = r"[0-9A-Za-z-]+"
WREN_RE = re.compile(
    r"^(%s)\.(%s)\.(%s)(?:-(%s(?:\.%s)*))?(?:\+(%s(?:\.%s)*))?\Z"
    % (_NUM, _NUM, _NUM, _WREN_ID, _WREN_ID, _WREN_ID, _WREN_ID)
)

HERON_RE = re.compile(
    r"^(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+){0,4})"
    r"(?:(a|b|rc)([0-9]+)|\.(post|dev)([0-9]+))?\Z"
)

_CRANE_CHARS = r"[0-9A-Za-z.+~]"
CRANE_RE = re.compile(
    r"^(?:([0-9]+):)?([0-9]%s*)(?:-(%s+))?\Z" % (_CRANE_CHARS, _CRANE_CHARS)
)

_HERON_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}

# End of a crane run.  Ranks order the characters of a non-digit run:
# "~" is older than the end of the run, which is older than a letter, then
# ".", then "+".  A missing run is the end of the part, so every part is
# padded with end-of-run pairs to a fixed length before it is compared.
_CEND = (1, "")
_EMPTY_RUN = (_CEND,)
_CRANE_RUNS = 2 * MAX_VERSION_LENGTH + 2  # more runs than any part can hold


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


# ----------------------------------------------------------------------
# versions
# ----------------------------------------------------------------------
def _is_number(text):
    return isinstance(text, str) and _NUMBER_RE.match(text) is not None


def _plain_key(text):
    match = PLAIN_RE.match(text)
    if match is None:
        return None
    return tuple(int(part) for part in match.groups())


def _wren_key(text):
    match = WREN_RE.match(text)
    if match is None:
        return None
    major, minor, patch, pre, _build = match.groups()
    core = (int(major), int(minor), int(patch))
    if pre is None:
        # a version without a pre-release is newer than one with a pre-release
        return core + (1, ())
    identifiers = []
    for identifier in pre.split("."):
        if identifier.isdigit():
            if not _is_number(identifier):
                return None
            identifiers.append((1, int(identifier), ""))
        else:
            identifiers.append((0, 0, identifier))
    return core + (0, tuple(identifiers))


def _heron_key(text):
    match = HERON_RE.match(text)
    if match is None:
        return None
    epoch, release, letter, letter_num, dot, dot_num = match.groups()
    if epoch is not None and not _is_number(epoch):
        return None
    parts = release.split(".")
    values = []
    for part in parts:
        if not _is_number(part):
            return None
        values.append(int(part))
    values.extend([0] * (5 - len(values)))
    if letter is not None:
        if not _is_number(letter_num):
            return None
        kind, number = letter, int(letter_num)
    elif dot is not None:
        if not _is_number(dot_num):
            return None
        kind, number = dot, int(dot_num)
    else:
        kind, number = None, 0
    return (
        int(epoch) if epoch is not None else 0,
        tuple(values),
        _HERON_SUFFIX_RANK[kind],
        number,
    )


def _crane_nondigit(run):
    tokens = []
    for char in run:
        if char == "~":
            tokens.append((0, ""))
        elif "A" <= char <= "Z" or "a" <= char <= "z":
            tokens.append((2, char))
        elif char == ".":
            tokens.append((3, ""))
        elif char == "+":
            tokens.append((4, ""))
        else:  # pragma: no cover - the grammar admits no other character
            tokens.append((5, char))
    tokens.append(_CEND)
    return tuple(tokens)


def _crane_part(text):
    """Split a crane part into alternating non-digit and digit runs.

    A part that ends early is padded with end-of-run pairs, so that "1~" sorts
    below "1" (the "~" run is older than the end of the part) instead of the
    shorter tuple winning arbitrarily.
    """
    tokens = []
    index = 0
    length = len(text)
    while True:
        start = index
        while index < length and not ("0" <= text[index] <= "9"):
            index += 1
        tokens.append(_crane_nondigit(text[start:index]))
        start = index
        while index < length and "0" <= text[index] <= "9":
            index += 1
        run = text[start:index]
        tokens.append(int(run) if run else 0)
        if index >= length:
            break
    while len(tokens) < _CRANE_RUNS:
        tokens.append(_EMPTY_RUN)
        tokens.append(0)
    return tuple(tokens)


def _crane_key(text):
    match = CRANE_RE.match(text)
    if match is None:
        return None
    epoch, upstream, revision = match.groups()
    if epoch is not None and not _is_number(epoch):
        return None
    for run in re.findall(r"[0-9]+", upstream):
        if len(run) > 9:
            return None
    if revision is None:
        revision = "0"
    else:
        for run in re.findall(r"[0-9]+", revision):
            if len(run) > 9:
                return None
    return (
        int(epoch) if epoch is not None else 0,
        _crane_part(upstream),
        _crane_part(revision),
    )


@lru_cache(maxsize=1 << 18)
def _version_key(ecosystem, text):
    if ecosystem == "plain":
        return _plain_key(text)
    if ecosystem == "wren":
        return _wren_key(text)
    if ecosystem == "heron":
        return _heron_key(text)
    if ecosystem == "crane":
        return _crane_key(text)
    return None


def parse_version(ecosystem, text):
    """Return a sort key for the text in its ecosystem, or None if invalid."""
    if not isinstance(text, str) or len(text) > MAX_VERSION_LENGTH:
        return None
    return _version_key(ecosystem, text)


def require_version(value, field, ecosystem):
    if parse_version(ecosystem, value) is None:
        fail("%s must be a version of the %s ecosystem" % (field, ecosystem))
    return value


def same_version(ecosystem, left, right):
    a = parse_version(ecosystem, left)
    b = parse_version(ecosystem, right)
    return a is not None and a == b


# ----------------------------------------------------------------------
# names, ids, numbers, shapes
# ----------------------------------------------------------------------
def require_ecosystem_value(value, field="ecosystem"):
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        fail("%s must be one of plain, wren, heron and crane" % field)
    return value


def require_ecosystem(body, field="ecosystem"):
    """An optional ecosystem field of a request body; absent means plain."""
    if field not in body:
        return DEFAULT_ECOSYSTEM
    return require_ecosystem_value(body[field], field)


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


def require_dict(value, field):
    if not isinstance(value, dict):
        fail("%s must be an object" % field)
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


def require_ranges(value, field, ecosystem):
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
            require_version(lo, "introduced", ecosystem)
        if hi is not None:
            require_version(hi, "fixed", ecosystem)
        if lo is not None and hi is not None:
            if parse_version(ecosystem, lo) >= parse_version(ecosystem, hi):
                fail("introduced must be older than fixed")
        out.append({"introduced": lo, "fixed": hi})
    return out


def require_requirements(value, field, ecosystem, own_package):
    """A release's ``requires``: up to 10 other packages of the same ecosystem."""
    require_list(value, field, high=10)
    out = []
    seen = set()
    for index, item in enumerate(value):
        item_field = "%s[%d]" % (field, index)
        require_object(
            item, item_field, ("package", "range"), ("package", "range"),
        )
        package = require_package(item["package"], item_field + " package")
        if package == own_package:
            fail("%s must name a package other than its own" % item_field)
        if package in seen:
            fail("%s must not name a package twice" % field)
        seen.add(package)
        rng = item["range"]
        require_object(
            rng, item_field + " range", ("introduced", "fixed"),
            ("introduced", "fixed"),
        )
        lo = rng["introduced"]
        hi = rng["fixed"]
        if lo is not None:
            require_version(lo, item_field + " introduced", ecosystem)
        if hi is not None:
            require_version(hi, item_field + " fixed", ecosystem)
        if lo is not None and hi is not None:
            if parse_version(ecosystem, lo) >= parse_version(ecosystem, hi):
                fail("%s introduced must be older than fixed" % item_field)
        out.append({"package": package,
                    "range": {"introduced": lo, "fixed": hi}})
    return out


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def json_bytes(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


# ----------------------------------------------------------------------
# state transfer (§13)
# ----------------------------------------------------------------------
EXPORT_FORMAT = "exposure-stage4-state"
EXPORT_VERSION = 1
STAGE3_FORMAT = "exposure-stage3-state"
STAGE3_VERSION = 1
STAGE2_FORMAT = "exposure-stage2-state"
STAGE2_VERSION = 1
LEGACY_FORMAT = "exposure-stage1-state"
LEGACY_VERSION = 1

TEAM_PREFIX = "team:"
ROLES = ("feed", "scanner", "ops")

PAYLOAD_KEYS = (
    "teams", "deployments", "releases", "advisories", "freezes", "plans",
    "acceptances", "tokens", "used_tokens", "highest_day", "as_of_floor",
    "known_floor", "scan_floor", "seq", "requests", "idem",
)

DEPLOYMENT_KEYS = (
    "team_id", "criticality", "windows", "history", "packages",
    "last_scan_day", "scans",
)
RELEASE_KEYS = (
    "ecosystem", "package", "version", "day", "yanked_day", "requires",
)
ADVISORY_KEYS = (
    "advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
    "published_day", "exploited_day", "amended_day", "withdrawn_day",
    "events", "exploit",
)
EVENT_KEYS = ("seq", "day", "t", "ranges", "severity")
EXPLOIT_KEYS = ("seq", "day", "since")
ACCEPTANCE_KEYS = (
    "seq", "day", "deployment_id", "advisory_id", "from", "until",
)
FREEZE_KEYS = ("deployment_id", "from", "until", "day")
UPGRADE_KEYS = ("deployment_id", "ecosystem", "package", "version")
IDEM_KEYS = ("caller", "key", "path", "body", "status", "response")
REQUEST_KEYS = ("seq", "day")


def digest_of(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def exact_object(value, field, keys):
    if not isinstance(value, dict):
        fail("%s must be an object" % field)
    if set(value) != set(keys):
        fail("%s has the wrong fields" % field)
    return value


def require_identity(value, field):
    if not isinstance(value, str) or value == "":
        fail("%s must be an identity" % field)
    if value in ROLES:
        return value
    if value.startswith(TEAM_PREFIX):
        require_id(value[len(TEAM_PREFIX):], field)
        return value
    fail("%s must be an identity" % field)


def optional_day(value, field):
    if value is None:
        return None
    return require_int(value, field, 0)


def fix_window(severity):
    """Days an exposure may stay open, from the advisory severity (§9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def version_in_ranges(ranges, version_text, ecosystem):
    version = parse_version(ecosystem, version_text)
    if version is None:
        return False
    for item in ranges:
        lo = (parse_version(ecosystem, item["introduced"])
              if item["introduced"] else None)
        hi = (parse_version(ecosystem, item["fixed"])
              if item["fixed"] else None)
        if (lo is None or version >= lo) and (hi is None or version < hi):
            return True
    return False


# ----------------------------------------------------------------------
# imports
# ----------------------------------------------------------------------
def validate_export_doc(doc):
    """Accept a document produced by this service or an earlier stage."""
    exact_object(doc, "import document", ("format", "version", "digest",
                                          "payload"))
    payload = doc["payload"]
    if not isinstance(payload, dict):
        fail("import payload must be an object")
    if not isinstance(doc["digest"], str):
        fail("import document has no digest")
    if doc["digest"] != digest_of(payload):
        fail("import document failed its integrity check")
    fmt = doc["format"]
    if not isinstance(fmt, str):
        fail("import document has an unknown format")
    if fmt == EXPORT_FORMAT:
        if not is_int(doc["version"]) or doc["version"] != EXPORT_VERSION:
            fail("import document has an unknown version")
        return validate_state_payload(payload)
    if fmt == STAGE3_FORMAT:
        if not is_int(doc["version"]) or doc["version"] != STAGE3_VERSION:
            fail("import document has an unknown version")
        return validate_state_payload(stage3_to_stage4(payload))
    if fmt == STAGE2_FORMAT:
        if not is_int(doc["version"]) or doc["version"] != STAGE2_VERSION:
            fail("import document has an unknown version")
        return validate_state_payload(
            stage3_to_stage4(stage2_to_stage3(payload))
        )
    if fmt == LEGACY_FORMAT:
        if not is_int(doc["version"]) or doc["version"] != LEGACY_VERSION:
            fail("import document has an unknown version")
        return validate_state_payload(
            stage3_to_stage4(stage2_to_stage3(legacy_payload(payload),
                                              floor=0))
        )
    fail("import document has an unknown format")


def stage3_to_stage4(payload):
    """Rewrite a stage-3 payload into the stage-4 shape.

    Stage-3 advisories were never amended or withdrawn and stage-3 has no
    acceptances, so each advisory gains one publish event and its exploit flag
    becomes an exploit record.  Stage-3 keeps no request log, so the document's
    moments (scans, changes, publications, exploits, releases, yanks, freezes
    and plans) are numbered in ``(day, order)`` order and become both the
    per-record ``seq`` values and the accepted-request log.  The floors keep a
    late scan and a ``known`` view from reaching behind the export.
    """
    if not isinstance(payload, dict):
        fail("import payload must be an object")
    out = dict(payload)
    out.pop("exposures", None)
    out.pop("closed_exposures", None)
    highest_day = payload.get("highest_day")
    highest = highest_day if is_int(highest_day) and highest_day >= 0 else 0
    out["as_of_floor"] = payload.get("as_of_floor", 0)
    out["known_floor"] = highest
    out["scan_floor"] = highest
    out["acceptances"] = []

    deployments = payload.get("deployments")
    if not isinstance(deployments, dict):
        fail("import payload has malformed deployments")
    advisories = payload.get("advisories")
    if not isinstance(advisories, dict):
        fail("import payload has malformed advisories")
    releases = payload.get("releases")
    if not isinstance(releases, list):
        fail("import payload has malformed releases")
    freezes = payload.get("freezes")
    if not isinstance(freezes, list):
        fail("import payload has malformed freezes")
    plans = payload.get("plans")
    if not isinstance(plans, list):
        fail("import payload has malformed plans")

    moments = []

    def moment(day, holder):
        if not is_int(day):
            fail("import payload has a malformed day")
        moments.append((day, holder))

    for dep_id, raw in deployments.items():
        if not isinstance(raw, dict):
            fail("import payload has malformed deployments")
        if not isinstance(raw.get("scans", []), list):
            fail("import payload has malformed scans")
        if not isinstance(raw.get("history", []), list):
            fail("import payload has malformed history")
        for scan in raw.get("scans") or ():
            if not isinstance(scan, dict):
                fail("import payload has malformed scans")
            moment(scan.get("day"), ("scan", scan))
        for entry in raw.get("history") or ():
            if not isinstance(entry, dict):
                fail("import payload has malformed history")
            moment(entry.get("day"), ("history", entry))
    for adv_id, raw in advisories.items():
        if not isinstance(raw, dict):
            fail("import payload has malformed advisories")
        moment(raw.get("published_day"), ("publish", raw))
        if raw.get("exploited_day") is not None:
            moment(raw["exploited_day"], ("exploit", raw))
    for rel in releases:
        if not isinstance(rel, dict):
            fail("import payload has malformed releases")
        moment(rel.get("day"), ("release", rel))
        if rel.get("yanked_day") is not None:
            moment(rel["yanked_day"], ("yank", rel))
    for freeze in freezes:
        if not isinstance(freeze, dict):
            fail("import payload has malformed freezes")
        moment(freeze.get("day"), ("freeze", freeze))
    for plan in plans:
        if not isinstance(plan, dict):
            fail("import payload has malformed plans")
        moment(plan.get("day"), ("plan", plan))

    moments.sort(key=lambda item: item[0])
    requests = []
    for seq, (day, holder) in enumerate(moments, start=1):
        requests.append({"seq": seq, "day": day})
        kind, record = holder
        if kind in ("scan", "history"):
            record["seq"] = seq
        elif kind == "publish":
            record["events"] = [{
                "seq": seq,
                "day": day,
                "t": "publish",
                "ranges": [dict(r) for r in record["ranges"]],
                "severity": record["severity"],
            }]
            record["amended_day"] = None
            record["withdrawn_day"] = None
            record["exploit"] = None
        elif kind == "exploit":
            record["exploit"] = {"seq": seq, "day": day,
                                 "since": record["exploited_day"]}

    out["seq"] = len(moments)
    out["requests"] = requests

    rewritten = {}
    for dep_id, raw in deployments.items():
        dep = dict(raw)
        dep["scans"] = [dict(scan) for scan in raw.get("scans") or ()]
        dep["history"] = [dict(entry) for entry in raw.get("history") or ()]
        rewritten[dep_id] = dep
    out["deployments"] = rewritten

    out["advisories"] = {
        adv_id: dict(raw) for adv_id, raw in advisories.items()
    }
    out["releases"] = [dict(rel) for rel in releases]
    out["plans"] = [dict(plan) for plan in plans]
    out["freezes"] = [dict(freeze) for freeze in freezes]
    return out


def stage2_to_stage3(payload, floor=None):
    """Rewrite a stage-2 payload into the stage-3 shape.

    Stage-2 releases require nothing and stage-2 state keeps no per-day scan
    history, so the latest scan is reconstructed from what the deployment
    currently runs.  ``floor`` is the lowest ``as_of`` the imported state can
    answer for; it defaults to the highest day the document records.
    """
    if not isinstance(payload, dict):
        fail("import payload must be an object")
    out = dict(payload)
    highest_day = payload.get("highest_day")
    if floor is None:
        floor = highest_day if is_int(highest_day) and highest_day >= 0 else 0
    out["as_of_floor"] = floor

    deployments = payload.get("deployments")
    if not isinstance(deployments, dict):
        fail("import payload has malformed deployments")
    converted = {}
    for dep_id, raw in deployments.items():
        if not isinstance(raw, dict):
            fail("import payload has malformed deployments")
        dep = dict(raw)
        packages = raw.get("packages")
        last_scan_day = raw.get("last_scan_day")
        if isinstance(packages, list) and is_int(last_scan_day):
            dep["scans"] = [{"day": last_scan_day, "packages": packages}]
        else:
            dep["scans"] = []
        converted[dep_id] = dep
    out["deployments"] = converted

    releases = payload.get("releases")
    if not isinstance(releases, list):
        fail("import payload has malformed releases")
    rewritten = []
    for entry in releases:
        if not isinstance(entry, dict):
            fail("import payload has malformed releases")
        release = dict(entry)
        release["requires"] = []
        rewritten.append(release)
    out["releases"] = rewritten
    return out


def legacy_payload(payload):
    """Rewrite a stage-1 payload into the stage-2 shape, all packages plain."""
    if not isinstance(payload, dict):
        fail("import payload must be an object")
    try:
        out = dict(payload)

        raw_deployments = payload["deployments"]
        if not isinstance(raw_deployments, dict):
            fail("import payload has malformed deployments")
        deployments = {}
        for dep_id, raw in raw_deployments.items():
            if not isinstance(raw, dict) or not isinstance(
                raw.get("packages"), dict
            ):
                fail("import payload has malformed deployments")
            dep = dict(raw)
            dep["packages"] = [
                {
                    "ecosystem": DEFAULT_ECOSYSTEM,
                    "package": name,
                    "version": version,
                }
                for name, version in raw["packages"].items()
            ]
            deployments[dep_id] = dep
        out["deployments"] = deployments

        raw_releases = payload["releases"]
        if not isinstance(raw_releases, list):
            fail("import payload has malformed releases")
        releases = []
        for entry in raw_releases:
            if not isinstance(entry, dict):
                fail("import payload has malformed releases")
            release = dict(entry)
            release["ecosystem"] = DEFAULT_ECOSYSTEM
            release["yanked_day"] = None
            releases.append(release)
        out["releases"] = releases

        raw_advisories = payload["advisories"]
        if not isinstance(raw_advisories, dict):
            fail("import payload has malformed advisories")
        advisories = {}
        for adv_id, raw in raw_advisories.items():
            if not isinstance(raw, dict):
                fail("import payload has malformed advisories")
            advisory = dict(raw)
            advisory["ecosystem"] = DEFAULT_ECOSYSTEM
            advisories[adv_id] = advisory
        out["advisories"] = advisories

        raw_plans = payload["plans"]
        if not isinstance(raw_plans, list):
            fail("import payload has malformed plans")
        plans = []
        for entry in raw_plans:
            if not isinstance(entry, dict):
                fail("import payload has malformed plans")
            plan = dict(entry)
            upgrades = []
            for upgrade in plan.get("upgrades") or ():
                if not isinstance(upgrade, dict):
                    fail("import payload has malformed plans")
                item = dict(upgrade)
                item["ecosystem"] = DEFAULT_ECOSYSTEM
                upgrades.append(item)
            plan["upgrades"] = upgrades
            plans.append(plan)
        out["plans"] = plans

        out["freezes"] = []
        return out
    except ApiError:
        raise
    except (KeyError, TypeError, AttributeError):
        fail("import document is malformed")


def validate_state_payload(payload):
    """Check a state document strictly enough to install it without error.

    Beyond types and ranges this enforces the invariants the service itself
    always maintains, so a hand-built document is refused even when its digest
    has been recomputed.  Stage 4 keeps every accepted request in a log with a
    strictly increasing ``seq``; each record whose order matters (a scan, a
    deployment change, an advisory event) names the request it came from, so
    the log and those references are checked against each other.
    """
    exact_object(payload, "import payload", PAYLOAD_KEYS)
    highest_day = require_int(payload["highest_day"], "highest_day", 0)
    as_of_floor = require_int(payload["as_of_floor"], "as_of_floor", 0)
    known_floor = require_int(payload["known_floor"], "known_floor", 0)
    scan_floor = require_int(payload["scan_floor"], "scan_floor", 0)
    seq_max = require_int(payload["seq"], "seq", 0)
    if as_of_floor > highest_day:
        fail("as_of_floor is newer than the highest day")
    if known_floor < as_of_floor or known_floor > highest_day:
        fail("known_floor is outside the days the document covers")
    if scan_floor < 0 or scan_floor > highest_day:
        fail("scan_floor is outside the days the document covers")

    def newest(day, field):
        if day > highest_day:
            fail("%s is newer than the highest day" % field)
        return day

    requests = []
    request_days = {}
    expected_seq = 1
    for index, entry in enumerate(require_list(payload["requests"], "requests")):
        exact_object(entry, "requests[%d]" % index, REQUEST_KEYS)
        seq = require_int(entry["seq"], "request seq", 1)
        day = require_int(entry["day"], "request day", 0)
        if seq != expected_seq:
            fail("requests must be numbered from 1 without gaps")
        expected_seq += 1
        # Requests are logged in acceptance order, so a late scan's day may be
        # lower than one accepted before it.
        request_days[seq] = newest(day, "request day")
        requests.append({"seq": seq, "day": day})
    if seq_max != len(requests):
        fail("seq must count the accepted requests")

    def check_seq(value, day, field):
        seq = require_int(value, field + " seq", 1)
        if request_days.get(seq) != day:
            fail("%s seq does not name an accepted request of that day" % field)
        return seq

    teams = []
    team_ids = set()
    for index, item in enumerate(require_list(payload["teams"], "teams")):
        team_id = require_id(item, "teams[%d]" % index)
        if team_id in team_ids:
            fail("teams must be unique")
        team_ids.add(team_id)
        teams.append(team_id)

    tokens = {}
    identities = set()
    for token, identity in require_dict(
        payload["tokens"], "tokens"
    ).items():
        if not isinstance(token, str) or token == "":
            fail("token names must be non-empty strings")
        identity = require_identity(identity, "tokens[%r]" % token)
        if identity.startswith(TEAM_PREFIX) and (
            identity[len(TEAM_PREFIX):] not in team_ids
        ):
            fail("token %r names an unknown team" % token)
        if identity in identities:
            fail("only one token may be current for an identity")
        identities.add(identity)
        tokens[token] = identity

    used_tokens = []
    seen_used = set()
    for index, item in enumerate(
        require_list(payload["used_tokens"], "used_tokens")
    ):
        if not isinstance(item, str) or item == "":
            fail("used_tokens[%d] must be a non-empty string" % index)
        if item in seen_used:
            fail("used_tokens must be unique")
        seen_used.add(item)
        used_tokens.append(item)
    for token in tokens:
        if token not in seen_used:
            fail("a current token is missing from used_tokens")

    deployments = {}
    for dep_id, raw in require_dict(
        payload["deployments"], "deployments"
    ).items():
        require_id(dep_id, "deployment id")
        exact_object(raw, "deployment %s" % dep_id, DEPLOYMENT_KEYS)
        team_id = require_id(raw["team_id"], "deployment team_id")
        if team_id not in team_ids:
            fail("deployment %s names an unknown team" % dep_id)
        history = []
        previous = (0, 0)
        for entry in require_list(raw["history"], "deployment history"):
            exact_object(entry, "deployment history entry",
                         ("day", "seq", "criticality", "windows"))
            day = newest(require_int(entry["day"], "history day", 0),
                         "history day")
            seq = check_seq(entry["seq"], day, "history")
            if (day, seq) < previous:
                fail("deployment history must be in moment order")
            previous = (day, seq)
            history.append({
                "day": day,
                "seq": seq,
                "criticality": require_int(
                    entry["criticality"], "history criticality", 1, 5),
                "windows": require_windows(entry["windows"]),
            })
        packages = {}
        for item in require_list(raw["packages"], "deployment packages"):
            exact_object(item, "deployment package",
                         ("ecosystem", "package", "version"))
            ecosystem = require_ecosystem_value(
                item["ecosystem"], "package ecosystem")
            package = require_package(item["package"])
            version = require_version(
                item["version"], "scanned version", ecosystem)
            key = (ecosystem, package)
            if key in packages:
                fail("a deployment may list a package only once")
            packages[key] = version
        last_scan_day = optional_day(raw["last_scan_day"], "last_scan_day")
        if last_scan_day is not None:
            newest(last_scan_day, "last_scan_day")
        scans = []
        previous_scan = (0, 0)
        for scan in require_list(raw["scans"], "deployment scans"):
            exact_object(scan, "deployment scan", ("day", "seq", "packages"))
            scan_day = newest(require_int(scan["day"], "scan day", 0),
                              "scan day")
            scan_seq = check_seq(scan["seq"], scan_day, "scan")
            if (scan_day, scan_seq) < previous_scan:
                fail("deployment scans must be in moment order")
            previous_scan = (scan_day, scan_seq)
            scan_packages = []
            seen_scan_packages = set()
            for item in require_list(scan["packages"], "scan packages"):
                exact_object(item, "scan package",
                             ("ecosystem", "package", "version"))
                scan_ecosystem = require_ecosystem_value(
                    item["ecosystem"], "package ecosystem")
                scan_package = require_package(item["package"])
                scan_version = require_version(
                    item["version"], "scanned version", scan_ecosystem)
                scan_key = (scan_ecosystem, scan_package)
                if scan_key in seen_scan_packages:
                    fail("a scan may list a package only once")
                seen_scan_packages.add(scan_key)
                scan_packages.append({
                    "ecosystem": scan_ecosystem,
                    "package": scan_package,
                    "version": scan_version,
                })
            scans.append({
                "day": scan_day,
                "seq": scan_seq,
                "packages": scan_packages,
            })
        deployments[dep_id] = {
            "team_id": team_id,
            "criticality": require_int(
                raw["criticality"], "deployment criticality", 1, 5),
            "windows": require_windows(raw["windows"]),
            "history": history,
            "packages": packages,
            "last_scan_day": last_scan_day,
            "scans": scans,
        }

    releases = []
    released = {}
    release_texts = {}
    for index, entry in enumerate(
        require_list(payload["releases"], "releases")
    ):
        exact_object(entry, "releases[%d]" % index, RELEASE_KEYS)
        ecosystem = require_ecosystem_value(
            entry["ecosystem"], "release ecosystem")
        package = require_package(entry["package"])
        version = require_version(
            entry["version"], "release version", ecosystem)
        day = newest(require_int(entry["day"], "release day", 0),
                     "release day")
        yanked_day = optional_day(entry["yanked_day"], "yanked_day")
        if yanked_day is not None:
            newest(yanked_day, "yanked_day")
            if yanked_day < day:
                fail("a release cannot be yanked before it was released")
        key = (ecosystem, package)
        seen = released.setdefault(key, set())
        version_key = parse_version(ecosystem, version)
        if version_key in seen:
            fail("releases must not repeat a version")
        seen.add(version_key)
        release_texts.setdefault(key, set()).add(version)
        requires = require_requirements(
            entry["requires"], "requires", ecosystem, package)
        releases.append({
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "day": day,
            "yanked_day": yanked_day,
            "requires": requires,
        })

    advisories = {}
    for adv_id, raw in require_dict(
        payload["advisories"], "advisories"
    ).items():
        require_id(adv_id, "advisory id")
        exact_object(raw, "advisory %s" % adv_id, ADVISORY_KEYS)
        if raw["advisory_id"] != adv_id:
            fail("advisory %s has a mismatched id" % adv_id)
        ecosystem = require_ecosystem_value(
            raw["ecosystem"], "advisory ecosystem")
        published_day = newest(
            require_int(raw["published_day"], "published_day", 0),
            "published_day")
        exploited_day = optional_day(raw["exploited_day"], "exploited_day")
        if exploited_day is not None:
            newest(exploited_day, "exploited_day")
            if exploited_day < published_day:
                fail("an advisory cannot be exploited before publication")
        package = require_package(raw["package"])
        ranges = require_ranges(raw["ranges"], "ranges", ecosystem)
        severity = require_int(raw["severity"], "severity", 0, 100)
        likelihood = require_int(raw["likelihood"], "likelihood", 0, 1000)
        events_raw = require_list(raw["events"], "advisory events", low=1)
        events = []
        previous_event = (0, 0)
        latest_ranges = None
        latest_severity = None
        amended_day = None
        withdrawn_day = None
        for index, item in enumerate(events_raw):
            field = "advisory %s event %d" % (adv_id, index)
            if not isinstance(item, dict):
                fail("%s must be an object" % field)
            for key in item:
                if key not in EVENT_KEYS:
                    fail("%s has an unknown field %r" % (field, key))
            kind = item.get("t")
            if kind not in ("publish", "amend", "withdraw"):
                fail("%s has an unknown kind" % field)
            event_day = newest(require_int(item.get("day"), field + " day", 0),
                               field + " day")
            event_seq = check_seq(item.get("seq"), event_day, field)
            if (event_day, event_seq) < previous_event:
                fail("advisory %s events must be in moment order" % adv_id)
            previous_event = (event_day, event_seq)
            event = {"seq": event_seq, "day": event_day, "t": kind}
            if kind == "withdraw":
                if "ranges" in item or "severity" in item:
                    fail("%s: a withdrawal changes nothing" % field)
                if withdrawn_day is not None:
                    fail("advisory %s was withdrawn twice" % adv_id)
                if index != len(events_raw) - 1:
                    fail("advisory %s was changed after its withdrawal"
                         % adv_id)
                withdrawn_day = event_day
            else:
                if withdrawn_day is not None:
                    fail("advisory %s was changed after its withdrawal"
                         % adv_id)
                if kind == "publish":
                    if index != 0:
                        fail("advisory %s has a second publication" % adv_id)
                    if event_day != published_day:
                        fail("advisory %s published on the wrong day" % adv_id)
                    if "ranges" not in item or "severity" not in item:
                        fail("%s: a publication needs ranges and severity"
                             % field)
                else:
                    if index == 0:
                        fail("advisory %s was amended before publication"
                             % adv_id)
                    if "ranges" not in item and "severity" not in item:
                        fail("%s: an amendment needs ranges or severity"
                             % field)
                    amended_day = event_day
                if "ranges" in item:
                    event["ranges"] = require_ranges(
                        item["ranges"], field + " ranges", ecosystem
                    )
                    latest_ranges = event["ranges"]
                if "severity" in item:
                    event["severity"] = require_int(
                        item["severity"], field + " severity", 0, 100
                    )
                    latest_severity = event["severity"]
            events.append(event)
        if latest_ranges is None or latest_severity is None:
            fail("advisory %s has no current values" % adv_id)
        if latest_ranges != ranges or latest_severity != severity:
            fail("advisory %s does not show its last published values"
                 % adv_id)
        exploit_raw = raw["exploit"]
        exploit = None
        if exploit_raw is None:
            if exploited_day is not None:
                fail("advisory %s shows an exploit it does not record" % adv_id)
        else:
            exact_object(exploit_raw, "advisory %s exploit" % adv_id,
                         EXPLOIT_KEYS)
            exploit_day = newest(
                require_int(exploit_raw["day"], "exploit day", 0),
                "exploit day")
            exploit_since = require_int(
                exploit_raw["since"], "exploit since", 0, exploit_day)
            if exploit_since < published_day:
                fail("an advisory cannot be exploited before publication")
            if exploit_since != exploited_day:
                fail("advisory %s shows the wrong exploited_day" % adv_id)
            exploit = {
                "seq": check_seq(exploit_raw["seq"], exploit_day,
                                 "exploit"),
                "day": exploit_day,
                "since": exploit_since,
            }
        if amended_day != raw["amended_day"]:
            fail("advisory %s shows the wrong amended_day" % adv_id)
        if withdrawn_day != raw["withdrawn_day"]:
            fail("advisory %s shows the wrong withdrawn_day" % adv_id)
        advisories[adv_id] = {
            "advisory_id": adv_id,
            "ecosystem": ecosystem,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": published_day,
            "exploited_day": exploited_day,
            "events": events,
            "exploit": exploit,
        }

    # a deployment may only run versions that were actually released
    for dep_id, dep in deployments.items():
        for key, version in dep["packages"].items():
            ecosystem = key[0]
            if parse_version(ecosystem, version) not in released.get(key, ()):
                fail("deployment %s runs an unreleased version" % dep_id)
        for scan in dep["scans"]:
            for item in scan["packages"]:
                key = (item["ecosystem"], item["package"])
                if parse_version(key[0], item["version"]) not in released.get(
                    key, ()
                ):
                    fail("deployment %s scanned an unreleased version" % dep_id)
        if dep["scans"]:
            latest = max(
                dep["scans"], key=lambda scan: (scan["day"], scan["seq"])
            )
            if dep["last_scan_day"] != latest["day"]:
                fail("last_scan_day must be the highest scan day")
            latest_packages = {
                (item["ecosystem"], item["package"]): item["version"]
                for item in latest["packages"]
            }
            if latest_packages != dep["packages"]:
                fail("a deployment runs what its latest scan reported")
        elif dep["last_scan_day"] is not None:
            fail("last_scan_day needs a scan")

    freezes = []
    for index, entry in enumerate(require_list(payload["freezes"], "freezes")):
        exact_object(entry, "freezes[%d]" % index, FREEZE_KEYS)
        dep_id = require_id(entry["deployment_id"], "freeze deployment")
        if dep_id not in deployments:
            fail("freeze names an unknown deployment")
        day = newest(require_int(entry["day"], "freeze day", 0), "freeze day")
        start = require_int(entry["from"], "freeze from", 0)
        end = require_int(entry["until"], "freeze until", 0)
        if start < day:
            fail("a freeze cannot start before its day")
        if end < start:
            fail("a freeze cannot end before it starts")
        freezes.append({
            "deployment_id": dep_id, "from": start, "until": end, "day": day,
        })

    plans = []
    plan_days = set()
    for index, entry in enumerate(require_list(payload["plans"], "plans")):
        exact_object(entry, "plans[%d]" % index, ("day", "slots", "upgrades"))
        day = newest(require_int(entry["day"], "plan day", 0), "plan day")
        if day in plan_days:
            fail("plans must not repeat a day")
        plan_days.add(day)
        upgrades = []
        upgraded = set()
        for upgrade in require_list(entry["upgrades"], "plan upgrades"):
            exact_object(upgrade, "plan upgrade", UPGRADE_KEYS)
            dep_id = require_id(upgrade["deployment_id"], "upgrade deployment")
            if dep_id not in deployments:
                fail("plan names an unknown deployment")
            ecosystem = require_ecosystem_value(
                upgrade["ecosystem"], "upgrade ecosystem")
            package = require_package(upgrade["package"])
            version = require_version(
                upgrade["version"], "upgrade version", ecosystem)
            if version not in release_texts.get((ecosystem, package), ()):
                fail("plan upgrades to an unreleased version")
            key = (dep_id, ecosystem, package)
            if key in upgraded:
                fail("a plan upgrades a deployment and package once")
            upgraded.add(key)
            upgrades.append({
                "deployment_id": dep_id,
                "ecosystem": ecosystem,
                "package": package,
                "version": version,
            })
        plans.append({
            "day": day,
            "slots": require_int(entry["slots"], "plan slots", 0, 1000),
            "upgrades": upgrades,
        })

    acceptances = []
    previous_acceptance = (0, 0)
    for index, entry in enumerate(
        require_list(payload["acceptances"], "acceptances")
    ):
        exact_object(entry, "acceptances[%d]" % index, ACCEPTANCE_KEYS)
        dep_id = require_id(
            entry["deployment_id"], "acceptance deployment")
        adv_id = require_id(
            entry["advisory_id"], "acceptance advisory")
        if dep_id not in deployments:
            fail("acceptance names an unknown deployment")
        if adv_id not in advisories:
            fail("acceptance names an unknown advisory")
        acc_day = newest(
            require_int(entry["day"], "acceptance day", 0), "acceptance day")
        acc_seq = check_seq(entry["seq"], acc_day, "acceptance")
        if (acc_day, acc_seq) < previous_acceptance:
            fail("acceptances must be in moment order")
        previous_acceptance = (acc_day, acc_seq)
        start = require_int(entry["from"], "acceptance from", 0)
        end = require_int(entry["until"], "acceptance until", 0)
        if start != acc_day:
            fail("an acceptance runs from the day it was made")
        if end < start:
            fail("an acceptance cannot end before it starts")
        acceptances.append({
            "seq": acc_seq,
            "day": acc_day,
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "from": start,
            "until": end,
        })

    idem = []
    seen_idem = set()
    for index, entry in enumerate(require_list(payload["idem"], "idem")):
        exact_object(entry, "idem[%d]" % index, IDEM_KEYS)
        caller = require_identity(entry["caller"], "idempotency caller")
        key = entry["key"]
        if not isinstance(key, str) or not (1 <= len(key) <= 200):
            fail("idempotency key must be 1 to 200 characters")
        path = entry["path"]
        if not isinstance(path, str) or not IDEM_PATH_RE.match(path):
            fail("idempotency path is not an idempotent endpoint")
        body = entry["body"]
        if not isinstance(body, str):
            fail("idempotency body must be a string")
        try:
            parsed_body = json.loads(body)
        except (TypeError, ValueError):
            fail("idempotency body must be JSON")
        if not isinstance(parsed_body, dict) or canonical_json(parsed_body) != body:
            fail("idempotency body must be a canonical JSON object")
        status = require_int(entry["status"], "idempotency status", 100, 599)
        response = entry["response"]
        if not isinstance(response, dict):
            fail("idempotency response must be an object")
        error = response.get("error")
        if status >= 400:
            if (set(response) != {"error"} or not isinstance(error, dict)
                    or set(error) != {"code", "message"}
                    or not isinstance(error["code"], str)
                    or not isinstance(error["message"], str)):
                fail("a refusal idempotency record needs an error response")
        elif "error" in response:
            fail("a success idempotency record cannot carry an error")
        if (caller, key) in seen_idem:
            fail("idempotency keys must be unique per caller")
        seen_idem.add((caller, key))
        idem.append({
            "caller": caller, "key": key, "path": path, "body": body,
            "status": status, "response": response,
        })

    return {
        "teams": teams,
        "deployments": {
            dep_id: {
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": list(dep["windows"]),
                "history": [
                    {
                        "day": item["day"],
                        "seq": item["seq"],
                        "criticality": item["criticality"],
                        "windows": list(item["windows"]),
                    }
                    for item in dep["history"]
                ],
                "packages": [
                    {
                        "ecosystem": key[0],
                        "package": key[1],
                        "version": dep["packages"][key],
                    }
                    for key in sorted(dep["packages"])
                ],
                "last_scan_day": dep["last_scan_day"],
                "scans": [
                    {
                        "day": scan["day"],
                        "seq": scan["seq"],
                        "packages": [
                            {
                                "ecosystem": item["ecosystem"],
                                "package": item["package"],
                                "version": item["version"],
                            }
                            for item in scan["packages"]
                        ],
                    }
                    for scan in dep["scans"]
                ],
            }
            for dep_id, dep in deployments.items()
        },
        "releases": releases,
        "advisories": advisories,
        "freezes": freezes,
        "plans": plans,
        "acceptances": acceptances,
        "tokens": tokens,
        "used_tokens": used_tokens,
        "highest_day": highest_day,
        "as_of_floor": as_of_floor,
        "known_floor": known_floor,
        "scan_floor": scan_floor,
        "seq": seq_max,
        "requests": requests,
        "idem": idem,
    }
