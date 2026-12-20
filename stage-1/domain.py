"""Exposure domain model.

Every state change is expressed as an *event*.  Events are applied to memory
and appended to the durable log in a single fsynced transaction before the
HTTP response is sent.  On startup the last snapshot is loaded and the log of
its generation is replayed through the same ``_apply_event`` path, so a
restart restores exactly what the service had acknowledged.

The HTTP layer serialises requests with one lock, so the model itself needs no
internal locking.
"""

from bisect import bisect_right
from functools import lru_cache

from validation import (
    EXPORT_FORMAT,
    EXPORT_VERSION,
    digest_of,
    fix_window,
    parse_version,
)

TEAM_PREFIX = "team:"


@lru_cache(maxsize=1 << 16)
def _parse(text):
    return parse_version(text)


class World:
    def __init__(self, storage):
        self.storage = storage
        self._reset_state()
        self._load()

    # ------------------------------------------------------------------
    # state and derived indexes
    # ------------------------------------------------------------------
    def _reset_state(self):
        self.teams = set()              # team ids
        self.deployments = {}           # deployment_id -> record
        self.releases = []              # [{package, version, day}]
        self.released = {}              # package -> set of version text
        self.release_versions = {}      # package -> sorted version text list
        self.advisories = {}            # advisory_id -> record
        self.plans = {}                 # day -> {day, slots, upgrades}
        self.exposures = {}             # (deployment_id, advisory_id) -> record
        self.closed_exposures = []      # closed exposures, in closing order
        self.tokens = {}                # token -> caller identity
        self.used_tokens = set()        # every token ever handed out
        self.highest_day = 0
        self.idem = {}                  # (caller, key) -> record
        self._range_cache = {}
        self._inside_cache = {}         # (advisory_id, version) -> bool
        self._outside_cache = {}        # advisory_id -> (stamp, parsed, texts)
        self._release_count = {}        # package -> number of releases seen
        # derived indexes
        self.advisories_by_package = {}  # package -> set(advisory_id)
        self.deployments_by_package = {}  # package -> set(deployment_id)
        self.exposures_by_dep = {}       # deployment_id -> set(advisory_id)

    def _rebuild_indexes(self):
        self.advisories_by_package = {}
        for adv_id, adv in self.advisories.items():
            self.advisories_by_package.setdefault(adv["package"], set()).add(
                adv_id
            )
        self.deployments_by_package = {}
        for dep_id, dep in self.deployments.items():
            for package in dep["packages"]:
                self.deployments_by_package.setdefault(package, set()).add(
                    dep_id
                )
        self.exposures_by_dep = {}
        for dep_id, adv_id in self.exposures:
            self.exposures_by_dep.setdefault(dep_id, set()).add(adv_id)

    # ------------------------------------------------------------------
    # persistence
    # ------------------------------------------------------------------
    def _load(self):
        snap = self.storage.read_snapshot()
        generation = 0
        replayed = 0
        if snap is not None:
            self._load_state_dict(snap["state"])
            generation = snap["generation"]
            self.storage.gen = generation
        for batch in self.storage.read_events(generation):
            for event in batch:
                self._apply_event(event)
                replayed += 1
        self._rebuild_indexes()
        if replayed >= 2000:
            # Fold a long log into a fresh snapshot so restarts stay fast.
            self.storage.replace_state(self._state_dict())
        else:
            self.storage.open_log(generation)

    def _state_dict(self):
        return {
            "teams": sorted(self.teams),
            "deployments": {
                dep_id: {
                    "team_id": dep["team_id"],
                    "criticality": dep["criticality"],
                    "windows": list(dep["windows"]),
                    "history": [
                        {
                            "day": e["day"],
                            "criticality": e["criticality"],
                            "windows": list(e["windows"]),
                        }
                        for e in dep["history"]
                    ],
                    "packages": dict(dep["packages"]),
                    "last_scan_day": dep["last_scan_day"],
                }
                for dep_id, dep in self.deployments.items()
            },
            "releases": [dict(rel) for rel in self.releases],
            "advisories": {
                adv_id: {
                    "advisory_id": adv_id,
                    "package": adv["package"],
                    "ranges": [dict(r) for r in adv["ranges"]],
                    "severity": adv["severity"],
                    "likelihood": adv["likelihood"],
                    "published_day": adv["published_day"],
                    "exploited_day": adv["exploited_day"],
                }
                for adv_id, adv in self.advisories.items()
            },
            "plans": [
                {
                    "day": plan["day"],
                    "slots": plan["slots"],
                    "upgrades": [dict(u) for u in plan["upgrades"]],
                }
                for plan in self.plans.values()
            ],
            "exposures": [
                {
                    "deployment_id": key[0],
                    "advisory_id": key[1],
                    "opened_day": rec["opened_day"],
                    "fix_by": rec["fix_by"],
                }
                for key, rec in self.exposures.items()
            ],
            "closed_exposures": [dict(rec) for rec in self.closed_exposures],
            "tokens": dict(self.tokens),
            "used_tokens": sorted(self.used_tokens),
            "highest_day": self.highest_day,
            "idem": [
                {
                    "caller": key[0],
                    "key": key[1],
                    "path": rec["path"],
                    "body": rec["body"],
                    "status": rec["status"],
                    "response": rec["response"],
                }
                for key, rec in self.idem.items()
            ],
        }

    def _load_state_dict(self, doc):
        """Install a previously produced state dict (validated by the caller)."""
        self._reset_state()
        self.teams = set(doc["teams"])
        for dep_id, raw in doc["deployments"].items():
            self.deployments[dep_id] = {
                "team_id": raw["team_id"],
                "criticality": raw["criticality"],
                "windows": list(raw["windows"]),
                "history": [
                    {
                        "day": e["day"],
                        "criticality": e["criticality"],
                        "windows": list(e["windows"]),
                    }
                    for e in raw["history"]
                ],
                "packages": dict(raw["packages"]),
                "last_scan_day": raw["last_scan_day"],
            }
        for rel in doc["releases"]:
            self._remember_release(
                {"package": rel["package"], "version": rel["version"],
                 "day": rel["day"]}
            )
        for adv_id, raw in doc["advisories"].items():
            self.advisories[adv_id] = {
                "advisory_id": adv_id,
                "package": raw["package"],
                "ranges": [dict(r) for r in raw["ranges"]],
                "severity": raw["severity"],
                "likelihood": raw["likelihood"],
                "published_day": raw["published_day"],
                "exploited_day": raw["exploited_day"],
            }
        for plan in doc["plans"]:
            self.plans[plan["day"]] = {
                "day": plan["day"],
                "slots": plan["slots"],
                "upgrades": [dict(u) for u in plan["upgrades"]],
            }
        for rec in doc["exposures"]:
            self.exposures[(rec["deployment_id"], rec["advisory_id"])] = {
                "opened_day": rec["opened_day"],
                "fix_by": rec["fix_by"],
            }
        self.closed_exposures = [
            dict(rec) for rec in doc.get("closed_exposures", ())
        ]
        self.tokens = dict(doc["tokens"])
        self.used_tokens = set(doc["used_tokens"])
        self.highest_day = doc["highest_day"]
        for rec in doc["idem"]:
            self.idem[(rec["caller"], rec["key"])] = {
                "path": rec["path"],
                "body": rec["body"],
                "status": rec["status"],
                "response": rec["response"],
            }
        self._rebuild_indexes()

    def reset(self, teams, deployments, feed_token, scanner_token, ops_token):
        """Replace all state with the reset document, durably."""
        self._reset_state()
        self.teams = {tid for tid, _ in teams}
        for tid, token in teams:
            self.tokens[token] = TEAM_PREFIX + tid
        self.tokens[feed_token] = "feed"
        self.tokens[scanner_token] = "scanner"
        self.tokens[ops_token] = "ops"
        self.used_tokens = set(self.tokens)
        for dep_id, raw in deployments.items():
            self.deployments[dep_id] = {
                "team_id": raw["team_id"],
                "criticality": raw["criticality"],
                "windows": list(raw["windows"]),
                "history": [],
                "packages": {},
                "last_scan_day": None,
            }
        self._rebuild_indexes()
        self.storage.replace_state(self._state_dict())

    # ------------------------------------------------------------------
    # state transfer (§13)
    # ------------------------------------------------------------------
    def export_doc(self):
        """A complete, self-identifying state document for POST /_test/import."""
        payload = self._state_dict()
        return {
            "format": EXPORT_FORMAT,
            "version": EXPORT_VERSION,
            "digest": digest_of(payload),
            "payload": payload,
        }

    def import_state(self, doc):
        """Replace all state with a validated export document, durably."""
        self._load_state_dict(doc)
        self._rebuild_indexes()
        self.storage.replace_state(self._state_dict())

    # ------------------------------------------------------------------
    # events
    # ------------------------------------------------------------------
    def commit(self, events, idem_record=None):
        """Apply events and append them (plus an optional idem record) durably."""
        for event in events:
            self._apply_event(event)
        tx = list(events)
        if idem_record is not None:
            tx.append({"t": "idem", "record": idem_record})
            self._store_idem(idem_record)
        self.storage.append_tx(tx)

    def record_idem(self, idem_record):
        """Durably remember a refusal response for an idempotency key."""
        self._store_idem(idem_record)
        self.storage.append_tx([{"t": "idem", "record": idem_record}])

    def _apply_event(self, event):
        kind = event["t"]
        if kind == "release":
            self._remember_release(
                {"package": event["package"], "version": event["version"],
                 "day": event["day"]}
            )
            self._raise_day(event["day"])
        elif kind == "advisory":
            self._ev_advisory(event["advisory"], event["day"])
        elif kind == "exploited":
            self.advisories[event["advisory_id"]]["exploited_day"] = event["day"]
            self._raise_day(event["day"])
        elif kind == "scan":
            self._ev_scan(event["deployment_id"], event["packages"],
                          event["day"])
        elif kind == "change":
            self._ev_change(
                event["deployment_id"], event["day"],
                event.get("criticality"), event.get("windows"),
            )
        elif kind == "token":
            self._ev_token(event["identity"], event["token"], event["day"])
        elif kind == "plan":
            self.plans[event["day"]] = {
                "day": event["day"],
                "slots": event["slots"],
                "upgrades": [dict(u) for u in event["upgrades"]],
            }
            self._raise_day(event["day"])
        elif kind == "idem":
            self._store_idem(event["record"])
        else:  # pragma: no cover - log is written by this module only
            raise ValueError("unknown event %r" % (kind,))

    def _raise_day(self, day):
        if day > self.highest_day:
            self.highest_day = day

    def _remember_release(self, rel):
        self.releases.append(rel)
        package = rel["package"]
        self.released.setdefault(package, set()).add(rel["version"])
        # Versions are sorted when first needed; a scan or a plan is far less
        # frequent than a release, and re-sorting on every release is quadratic.
        self.release_versions.pop(package, None)
        self._release_count[package] = self._release_count.get(package, 0) + 1

    def _versions_of(self, package):
        cached = self.release_versions.get(package)
        if cached is None:
            cached = sorted(self.released.get(package, ()), key=_parse)
            self.release_versions[package] = cached
        return cached

    def _ev_advisory(self, advisory, day):
        adv_id = advisory["advisory_id"]
        record = {
            "advisory_id": adv_id,
            "package": advisory["package"],
            "ranges": [dict(r) for r in advisory["ranges"]],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": day,
            "exploited_day": None,
        }
        self.advisories[adv_id] = record
        self._range_cache.pop(adv_id, None)
        self.advisories_by_package.setdefault(record["package"], set()).add(
            adv_id
        )
        # Publication can open an exposure on a deployment already running an
        # affected version (§9: exposure opens through advisory publication).
        for dep_id in self.deployments_by_package.get(record["package"], ()):
            version = self.deployments[dep_id]["packages"].get(
                record["package"]
            )
            if version is not None and self.version_inside(adv_id, version):
                key = (dep_id, adv_id)
                if key not in self.exposures:
                    self.exposures[key] = {
                        "opened_day": day,
                        "fix_by": day + fix_window(record["severity"]),
                    }
                    self.exposures_by_dep.setdefault(dep_id, set()).add(adv_id)
        self._raise_day(day)

    def _ev_scan(self, dep_id, packages, day):
        dep = self.deployments[dep_id]
        for package in dep["packages"]:
            group = self.deployments_by_package.get(package)
            if group is not None:
                group.discard(dep_id)
        new_packages = {p["package"]: p["version"] for p in packages}
        dep["packages"] = new_packages
        dep["last_scan_day"] = day
        for package in new_packages:
            self.deployments_by_package.setdefault(package, set()).add(dep_id)
        self._sync_exposures(dep_id, day)
        self._raise_day(day)

    def _sync_exposures(self, dep_id, day):
        """Open/close a deployment's exposures after what it runs changed."""
        dep = self.deployments[dep_id]
        existing = self.exposures_by_dep.get(dep_id)
        if existing:
            for adv_id in list(existing):
                adv = self.advisories[adv_id]
                version = dep["packages"].get(adv["package"])
                inside = (
                    adv["published_day"] <= day
                    and version is not None
                    and self.version_inside(adv_id, version)
                )
                if not inside:
                    record = self.exposures.pop((dep_id, adv_id))
                    existing.discard(adv_id)
                    self.closed_exposures.append({
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "opened_day": record["opened_day"],
                        "fix_by": record["fix_by"],
                        "closed_day": day,
                    })
        for package, version in dep["packages"].items():
            for adv_id in self.advisories_by_package.get(package, ()):
                adv = self.advisories[adv_id]
                if adv["published_day"] > day:
                    continue
                key = (dep_id, adv_id)
                if key in self.exposures:
                    continue
                if self.version_inside(adv_id, version):
                    self.exposures[key] = {
                        "opened_day": day,
                        "fix_by": day + fix_window(adv["severity"]),
                    }
                    self.exposures_by_dep.setdefault(dep_id, set()).add(adv_id)

    def _ev_change(self, dep_id, day, criticality, windows):
        dep = self.deployments[dep_id]
        old_crit, old_windows = self.values_at(dep_id, day)
        dep["history"].append(
            {
                "day": day,
                "criticality": criticality if criticality is not None
                else old_crit,
                "windows": list(windows) if windows is not None
                else list(old_windows),
            }
        )
        self._raise_day(day)

    def _ev_token(self, identity, token, day):
        for held in [t for t, ident in self.tokens.items() if ident == identity]:
            del self.tokens[held]
        self.tokens[token] = identity
        self.used_tokens.add(token)
        self._raise_day(day)

    def _store_idem(self, record):
        self.idem[(record["caller"], record["key"])] = {
            "path": record["path"],
            "body": record["body"],
            "status": record["status"],
            "response": record["response"],
        }

    # ------------------------------------------------------------------
    # views
    # ------------------------------------------------------------------
    def values_at(self, dep_id, day):
        dep = self.deployments[dep_id]
        for entry in reversed(dep["history"]):
            if entry["day"] <= day:
                return entry["criticality"], entry["windows"]
        return dep["criticality"], dep["windows"]

    def deployment_view(self, dep_id):
        day = self.highest_day
        dep = self.deployments[dep_id]
        criticality, windows = self.values_at(dep_id, day)
        return {
            "deployment_id": dep_id,
            "team_id": dep["team_id"],
            "criticality": criticality,
            "windows": list(windows),
            "packages": [
                {"package": package, "version": dep["packages"][package]}
                for package in sorted(dep["packages"])
            ],
            "last_scan_day": dep["last_scan_day"],
        }

    def advisory_view(self, adv_id):
        adv = self.advisories[adv_id]
        return {
            "advisory_id": adv_id,
            "package": adv["package"],
            "ranges": [
                {"introduced": r["introduced"], "fixed": r["fixed"]}
                for r in adv["ranges"]
            ],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }

    def exposure_view(self, key):
        day = self.highest_day
        dep_id, adv_id = key
        rec = self.exposures[key]
        adv = self.advisories[adv_id]
        return {
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "package": adv["package"],
            "version": self.deployments[dep_id]["packages"].get(adv["package"]),
            "opened_day": rec["opened_day"],
            "fix_by": rec["fix_by"],
            "exploited": adv["exploited_day"] is not None,
            "overdue": day > rec["fix_by"],
        }

    # ------------------------------------------------------------------
    # ranges, versions, weights
    # ------------------------------------------------------------------
    def _ranges(self, adv_id):
        cached = self._range_cache.get(adv_id)
        if cached is None:
            cached = []
            for item in self.advisories[adv_id]["ranges"]:
                lo = _parse(item["introduced"]) if item["introduced"] else None
                hi = _parse(item["fixed"]) if item["fixed"] else None
                cached.append((lo, hi))
            self._range_cache[adv_id] = cached
        return cached

    def version_inside(self, adv_id, version_text):
        cached = self._inside_cache.get((adv_id, version_text))
        if cached is not None:
            return cached
        version = _parse(version_text)
        if version is None:
            result = False
        else:
            result = False
            for lo, hi in self._ranges(adv_id):
                if (lo is None or version >= lo) and (hi is None or version < hi):
                    result = True
                    break
        self._inside_cache[(adv_id, version_text)] = result
        return result

    def _outside_versions(self, adv_id):
        """(parsed versions, texts) of the package outside every range."""
        stamp = self._release_count.get(
            self.advisories[adv_id]["package"], 0
        )
        cached = self._outside_cache.get(adv_id)
        if cached is not None and cached[0] == stamp:
            return cached[1], cached[2]
        parsed = []
        texts = []
        for version_text in self._versions_of(
            self.advisories[adv_id]["package"]
        ):
            if not self.version_inside(adv_id, version_text):
                parsed.append(_parse(version_text))
                texts.append(version_text)
        self._outside_cache[adv_id] = (stamp, parsed, texts)
        return parsed, texts

    def _closing_target(self, adv_id, current_text):
        """Oldest released version newer than current outside every range."""
        current = _parse(current_text)
        if current is None:
            return None
        parsed, texts = self._outside_versions(adv_id)
        index = bisect_right(parsed, current)
        if index >= len(parsed):
            return None
        return texts[index]

    def weight(self, key, day, values_map=None):
        dep_id, adv_id = key
        rec = self.exposures[key]
        adv = self.advisories[adv_id]
        if values_map is not None:
            criticality, _ = values_map[dep_id]
        else:
            criticality, _ = self.values_at(dep_id, day)
        weight = criticality * adv["severity"]
        exploited_day = adv["exploited_day"]
        if exploited_day is not None and exploited_day <= day:
            weight *= 10
        if day > rec["fix_by"]:
            weight *= 5
        return weight

    def _values_map(self, day):
        return {
            dep_id: self.values_at(dep_id, day)
            for dep_id in self.deployments
        }

    def summary(self):
        day = self.highest_day
        values_map = self._values_map(day)
        overdue = 0
        exploited_open = 0
        risk = 0
        for key in self.exposures:
            rec = self.exposures[key]
            adv = self.advisories[key[1]]
            if day > rec["fix_by"]:
                overdue += 1
            if adv["exploited_day"] is not None:
                exploited_open += 1
            risk += self.weight(key, day, values_map)
        return {
            "day": day,
            "open_exposures": len(self.exposures),
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }

    # ------------------------------------------------------------------
    # plans (§14 starting policy)
    # ------------------------------------------------------------------
    def build_plan(self, day, slots):
        if slots <= 0:
            return []
        weekday = day % 7
        values_map = self._values_map(day)
        candidates = []
        for key in self.exposures:
            dep_id, adv_id = key
            _, windows = values_map[dep_id]
            if weekday not in windows:
                continue
            package = self.advisories[adv_id]["package"]
            current = self.deployments[dep_id]["packages"].get(package)
            if current is None:
                continue
            if self._closing_target(adv_id, current) is None:
                continue
            candidates.append(
                (-self.weight(key, day, values_map), dep_id, adv_id)
            )
        candidates.sort()
        upgrades = []
        chosen = set()
        for _, dep_id, adv_id in candidates:
            if len(upgrades) >= slots:
                break
            package = self.advisories[adv_id]["package"]
            if (dep_id, package) in chosen:
                continue
            current = self.deployments[dep_id]["packages"].get(package)
            target = self._closing_target(adv_id, current)
            if target is None:
                continue
            chosen.add((dep_id, package))
            upgrades.append(
                {"deployment_id": dep_id, "package": package, "version": target}
            )
        return upgrades

    # ------------------------------------------------------------------
    # exposure listing
    # ------------------------------------------------------------------
    def list_exposures(self, team_id, deployment_id, after, limit):
        keys = []
        for key in self.exposures:
            dep_id = key[0]
            if deployment_id is not None and dep_id != deployment_id:
                continue
            if team_id is not None:
                if self.deployments[dep_id]["team_id"] != team_id:
                    continue
            if after is not None and key <= after:
                continue
            keys.append(key)
        keys.sort()
        page = keys[:limit]
        return [self.exposure_view(key) for key in page], len(keys) > limit
