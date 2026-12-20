"""Validation helpers: versions, package names, ids, and the API error type."""

import hashlib
import json
import re

VERSION_RE = re.compile(
    r"^(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\Z"
)
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")
IDEM_PATH_RE = re.compile(
    r"^(?:/tokens|/releases|/advisories|/advisories/[^/]+/exploited"
    r"|/deployments/[^/]+/(?:scans|changes)|/plans)\Z"
)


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


# ----------------------------------------------------------------------
# state transfer (§13)
# ----------------------------------------------------------------------
EXPORT_FORMAT = "exposure-stage1-state"
EXPORT_VERSION = 1
TEAM_PREFIX = "team:"
ROLES = ("feed", "scanner", "ops")

PAYLOAD_KEYS = (
    "teams", "deployments", "releases", "advisories", "plans", "exposures",
    "closed_exposures", "tokens", "used_tokens", "highest_day", "idem",
)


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


def validate_export_doc(doc):
    """Accept only a document produced by this service's export (§13)."""
    exact_object(doc, "import document", ("format", "version", "digest",
                                          "payload"))
    if doc["format"] != EXPORT_FORMAT:
        fail("import document has an unknown format")
    if not is_int(doc["version"]) or doc["version"] != EXPORT_VERSION:
        fail("import document has an unknown version")
    payload = doc["payload"]
    if not isinstance(payload, dict):
        fail("import payload must be an object")
    if not isinstance(doc["digest"], str):
        fail("import document has no digest")
    if doc["digest"] != digest_of(payload):
        fail("import document failed its integrity check")
    return validate_state_payload(payload)


def fix_window(severity):
    """Days an exposure may stay open, from the advisory severity (§9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def version_in_ranges(ranges, version_text):
    version = parse_version(version_text)
    if version is None:
        return False
    for item in ranges:
        lo = parse_version(item["introduced"]) if item["introduced"] else None
        hi = parse_version(item["fixed"]) if item["fixed"] else None
        if (lo is None or version >= lo) and (hi is None or version < hi):
            return True
    return False


def validate_state_payload(payload):
    """Check a state document strictly enough to install it without error.

    Beyond types and ranges this enforces the invariants the service itself
    always maintains, so a hand-built document is refused even when its digest
    has been recomputed.
    """
    exact_object(payload, "import payload", PAYLOAD_KEYS)
    highest_day = require_int(payload["highest_day"], "highest_day", 0)

    def newest(day, field):
        if day > highest_day:
            fail("%s is newer than the highest day" % field)
        return day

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
        exact_object(raw, "deployment %s" % dep_id, (
            "team_id", "criticality", "windows", "history", "packages",
            "last_scan_day"))
        team_id = require_id(raw["team_id"], "deployment team_id")
        if team_id not in team_ids:
            fail("deployment %s names an unknown team" % dep_id)
        history = []
        previous = -1
        for entry in require_list(raw["history"], "deployment history"):
            exact_object(entry, "deployment history entry",
                         ("day", "criticality", "windows"))
            day = require_int(entry["day"], "history day", 0)
            if day < previous:
                fail("deployment history must be in day order")
            previous = day
            history.append({
                "day": newest(day, "history day"),
                "criticality": require_int(
                    entry["criticality"], "history criticality", 1, 5),
                "windows": require_windows(entry["windows"]),
            })
        packages = {}
        for package, version in require_dict(
            raw["packages"], "deployment packages"
        ).items():
            require_package(package)
            packages[package] = require_version(version, "scanned version")
        last_scan_day = optional_day(raw["last_scan_day"], "last_scan_day")
        if last_scan_day is not None:
            newest(last_scan_day, "last_scan_day")
        deployments[dep_id] = {
            "team_id": team_id,
            "criticality": require_int(
                raw["criticality"], "deployment criticality", 1, 5),
            "windows": require_windows(raw["windows"]),
            "history": history,
            "packages": packages,
            "last_scan_day": last_scan_day,
        }

    releases = []
    released = {}
    for index, entry in enumerate(
        require_list(payload["releases"], "releases")
    ):
        exact_object(entry, "releases[%d]" % index,
                     ("package", "version", "day"))
        release = {
            "package": require_package(entry["package"]),
            "version": require_version(entry["version"], "release version"),
            "day": newest(require_int(entry["day"], "release day", 0),
                          "release day"),
        }
        seen = released.setdefault(release["package"], set())
        if release["version"] in seen:
            fail("releases must not repeat a version")
        seen.add(release["version"])
        releases.append(release)

    advisories = {}
    for adv_id, raw in require_dict(
        payload["advisories"], "advisories"
    ).items():
        require_id(adv_id, "advisory id")
        exact_object(raw, "advisory %s" % adv_id, (
            "advisory_id", "package", "ranges", "severity", "likelihood",
            "published_day", "exploited_day"))
        if raw["advisory_id"] != adv_id:
            fail("advisory %s has a mismatched id" % adv_id)
        published_day = newest(
            require_int(raw["published_day"], "published_day", 0),
            "published_day")
        exploited_day = optional_day(raw["exploited_day"], "exploited_day")
        if exploited_day is not None:
            newest(exploited_day, "exploited_day")
            if exploited_day < published_day:
                fail("an advisory cannot be exploited before publication")
        advisories[adv_id] = {
            "advisory_id": adv_id,
            "package": require_package(raw["package"]),
            "ranges": require_ranges(raw["ranges"]),
            "severity": require_int(raw["severity"], "severity", 0, 100),
            "likelihood": require_int(
                raw["likelihood"], "likelihood", 0, 1000),
            "published_day": published_day,
            "exploited_day": exploited_day,
        }

    # a deployment may only run versions that were actually released
    for dep_id, dep in deployments.items():
        for package, version in dep["packages"].items():
            if version not in released.get(package, ()):
                fail("deployment %s runs an unreleased version" % dep_id)

    plans = []
    plan_days = set()
    for index, entry in enumerate(require_list(payload["plans"], "plans")):
        exact_object(entry, "plans[%d]" % index, ("day", "slots", "upgrades"))
        day = newest(require_int(entry["day"], "plan day", 0), "plan day")
        if day in plan_days:
            fail("plans must not repeat a day")
        plan_days.add(day)
        upgrades = []
        for upgrade in require_list(entry["upgrades"], "plan upgrades"):
            exact_object(upgrade, "plan upgrade",
                         ("deployment_id", "package", "version"))
            dep_id = require_id(upgrade["deployment_id"], "upgrade deployment")
            if dep_id not in deployments:
                fail("plan names an unknown deployment")
            package = require_package(upgrade["package"])
            version = require_version(upgrade["version"], "upgrade version")
            if version not in released.get(package, ()):
                fail("plan upgrades to an unreleased version")
            upgrades.append({
                "deployment_id": dep_id,
                "package": package,
                "version": version,
            })
        plans.append({
            "day": day,
            "slots": require_int(entry["slots"], "plan slots", 0, 1000),
            "upgrades": upgrades,
        })

    exposures = []
    seen_exposures = set()
    for index, entry in enumerate(
        require_list(payload["exposures"], "exposures")
    ):
        exact_object(entry, "exposures[%d]" % index, (
            "deployment_id", "advisory_id", "opened_day", "fix_by"))
        dep_id = require_id(entry["deployment_id"], "exposure deployment")
        adv_id = require_id(entry["advisory_id"], "exposure advisory")
        if dep_id not in deployments:
            fail("exposure names an unknown deployment")
        if adv_id not in advisories:
            fail("exposure names an unknown advisory")
        if (dep_id, adv_id) in seen_exposures:
            fail("exposures must be unique")
        seen_exposures.add((dep_id, adv_id))
        opened_day = newest(
            require_int(entry["opened_day"], "opened_day", 0), "opened_day")
        fix_by = require_int(entry["fix_by"], "fix_by", 0)
        advisory = advisories[adv_id]
        if opened_day < advisory["published_day"]:
            fail("an exposure cannot open before its advisory")
        if fix_by != opened_day + fix_window(advisory["severity"]):
            fail("an exposure has a fix_by that its severity does not allow")
        # an open exposure means the deployment is still inside the ranges
        version = deployments[dep_id]["packages"].get(advisory["package"])
        if version is None or not version_in_ranges(
            advisory["ranges"], version
        ):
            fail("an open exposure needs an affected version")
        exposures.append({
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "opened_day": opened_day,
            "fix_by": fix_by,
        })

    closed_exposures = []
    for index, entry in enumerate(
        require_list(payload["closed_exposures"], "closed_exposures")
    ):
        exact_object(entry, "closed_exposures[%d]" % index, (
            "deployment_id", "advisory_id", "opened_day", "fix_by",
            "closed_day"))
        dep_id = require_id(entry["deployment_id"], "exposure deployment")
        adv_id = require_id(entry["advisory_id"], "exposure advisory")
        if dep_id not in deployments:
            fail("closed exposure names an unknown deployment")
        if adv_id not in advisories:
            fail("closed exposure names an unknown advisory")
        opened_day = newest(
            require_int(entry["opened_day"], "opened_day", 0), "opened_day")
        fix_by = require_int(entry["fix_by"], "fix_by", 0)
        closed_day = newest(
            require_int(entry["closed_day"], "closed_day", 0), "closed_day")
        advisory = advisories[adv_id]
        if opened_day < advisory["published_day"]:
            fail("an exposure cannot open before its advisory")
        if fix_by != opened_day + fix_window(advisory["severity"]):
            fail("an exposure has a fix_by that its severity does not allow")
        if closed_day < opened_day:
            fail("an exposure cannot close before it opened")
        closed_exposures.append({
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "opened_day": opened_day,
            "fix_by": fix_by,
            "closed_day": closed_day,
        })

    # The service always holds an open exposure for every published advisory
    # whose ranges still cover what a deployment runs; a document without one
    # could not have been exported by it.
    deployments_by_package = {}
    for dep_id, dep in deployments.items():
        for package in dep["packages"]:
            deployments_by_package.setdefault(package, []).append(dep_id)
    for adv_id, advisory in advisories.items():
        if advisory["published_day"] > highest_day:
            continue
        parsed = [
            (
                parse_version(item["introduced"]) if item["introduced"] else None,
                parse_version(item["fixed"]) if item["fixed"] else None,
            )
            for item in advisory["ranges"]
        ]
        for dep_id in deployments_by_package.get(advisory["package"], ()):
            version = parse_version(
                deployments[dep_id]["packages"][advisory["package"]]
            )
            inside = False
            for lo, hi in parsed:
                if ((lo is None or version >= lo)
                        and (hi is None or version < hi)):
                    inside = True
                    break
            if inside and (dep_id, adv_id) not in seen_exposures:
                fail("a deployment exposed to %s has no open exposure" % adv_id)

    idem = []
    seen_idem = set()
    for index, entry in enumerate(require_list(payload["idem"], "idem")):
        exact_object(entry, "idem[%d]" % index, (
            "caller", "key", "path", "body", "status", "response"))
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
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "plans": plans,
        "exposures": exposures,
        "closed_exposures": closed_exposures,
        "tokens": tokens,
        "used_tokens": used_tokens,
        "highest_day": highest_day,
        "idem": idem,
    }
