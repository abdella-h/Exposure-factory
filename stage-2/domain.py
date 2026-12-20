"""Exposure domain model, stage 2.

Every state change is expressed as an *event*.  Events are applied to memory
and appended to the durable log in a single fsynced transaction before the
HTTP response is sent.  On startup the last snapshot is loaded and the log of
its generation is replayed through the same ``_apply_event`` path, so a
restart restores exactly what the service had acknowledged.

Packages are keyed by ``(ecosystem, name)`` and versions are compared and
ordered inside their own ecosystem.  The HTTP layer serialises requests with
one lock, so the model itself needs no internal locking.
"""

from bisect import bisect_right
from functools import lru_cache

from validation import (
    DEFAULT_ECOSYSTEM,
    EXPORT_FORMAT,
    EXPORT_VERSION,
    digest_of,
    fix_window,
    parse_version,
)

TEAM_PREFIX = "team:"


@lru_cache(maxsize=1 << 18)
def _parse(ecosystem, text):
    return parse_version(ecosystem, text)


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
        self.releases = []              # [{ecosystem, package, version, day,
                                        #   yanked_day}]
        self.released = {}              # (ecosystem, package) -> {key: text}
        self.release_records = {}       # ((eco, pkg), version key) -> record
        self.release_versions = {}      # (eco, pkg) -> [(key, text)] sorted
        self.advisories = {}            # advisory_id -> record
        self.freezes = []               # [{deployment_id, from, until, day}]
        self.plans = {}                 # day -> {day, slots, upgrades}
        self.exposures = {}             # (deployment_id, advisory_id) -> rec
        self.closed_exposures = []      # closed exposures, in closing order
        self.tokens = {}                # token -> caller identity
        self.used_tokens = set()        # every token ever handed out
        self.highest_day = 0
        self.idem = {}                  # (caller, key) -> record
        self._range_cache = {}
        self._inside_cache = {}         # (advisory_id, version) -> bool
        self._outside_cache = {}        # advisory_id -> (stamp, parsed, texts)
        self._release_count = {}        # (eco, pkg) -> changes to releases
        # derived indexes
        self.advisories_by_package = {}  # (eco, pkg) -> set(advisory_id)
        self.deployments_by_package = {}  # (eco, pkg) -> set(deployment_id)
        self.exposures_by_dep = {}       # deployment_id -> set(advisory_id)

    def _rebuild_indexes(self):
        self.advisories_by_package = {}
        for adv_id, adv in self.advisories.items():
            key = (adv["ecosystem"], adv["package"])
            self.advisories_by_package.setdefault(key, set()).add(adv_id)
        self.deployments_by_package = {}
        for dep_id, dep in self.deployments.items():
            for key in dep["packages"]:
                self.deployments_by_package.setdefault(key, set()).add(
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
                    "packages": [
                        {
                            "ecosystem": key[0],
                            "package": key[1],
                            "version": dep["packages"][key],
                        }
                        for key in sorted(dep["packages"])
                    ],
                    "last_scan_day": dep["last_scan_day"],
                }
                for dep_id, dep in self.deployments.items()
            },
            "releases": [dict(rel) for rel in self.releases],
            "advisories": {
                adv_id: {
                    "advisory_id": adv_id,
                    "ecosystem": adv["ecosystem"],
                    "package": adv["package"],
                    "ranges": [dict(r) for r in adv["ranges"]],
                    "severity": adv["severity"],
                    "likelihood": adv["likelihood"],
                    "published_day": adv["published_day"],
                    "exploited_day": adv["exploited_day"],
                }
                for adv_id, adv in self.advisories.items()
            },
            "freezes": [dict(f) for f in self.freezes],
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
                "packages": {
                    (item["ecosystem"], item["package"]): item["version"]
                    for item in raw["packages"]
                },
                "last_scan_day": raw["last_scan_day"],
            }
        for rel in doc["releases"]:
            self._remember_release({
                "ecosystem": rel["ecosystem"],
                "package": rel["package"],
                "version": rel["version"],
                "day": rel["day"],
                "yanked_day": rel.get("yanked_day"),
            })
        for adv_id, raw in doc["advisories"].items():
            self.advisories[adv_id] = {
                "advisory_id": adv_id,
                "ecosystem": raw.get("ecosystem", DEFAULT_ECOSYSTEM),
                "package": raw["package"],
                "ranges": [dict(r) for r in raw["ranges"]],
                "severity": raw["severity"],
                "likelihood": raw["likelihood"],
                "published_day": raw["published_day"],
                "exploited_day": raw["exploited_day"],
            }
        for freeze in doc.get("freezes", ()):
            self.freezes.append(dict(freeze))
        for plan in doc["plans"]:
            self.plans[plan["day"]] = {
                "day": plan["day"],
                "slots": plan["slots"],
                "upgrades": [
                    {
                        "deployment_id": u["deployment_id"],
                        "ecosystem": u.get("ecosystem", DEFAULT_ECOSYSTEM),
                        "package": u["package"],
                        "version": u["version"],
                    }
                    for u in plan["upgrades"]
                ],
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
            self._remember_release({
                "ecosystem": event["ecosystem"],
                "package": event["package"],
                "version": event["version"],
                "day": event["day"],
                "yanked_day": None,
            })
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
        elif kind == "yank":
            self._ev_yank(event)
        elif kind == "freeze":
            self.freezes.append({
                "deployment_id": event["deployment_id"],
                "from": event["from"],
                "until": event["until"],
                "day": event["day"],
            })
            self._raise_day(event["day"])
        elif kind == "idem":
            self._store_idem(event["record"])
        else:  # pragma: no cover - log is written by this module only
            raise ValueError("unknown event %r" % (kind,))

    def _raise_day(self, day):
        if day > self.highest_day:
            self.highest_day = day

    # ------------------------------------------------------------------
    # releases, yanks
    # ------------------------------------------------------------------
    def _remember_release(self, rel):
        key = (rel["ecosystem"], rel["package"])
        version_key = _parse(rel["ecosystem"], rel["version"])
        self.releases.append(rel)
        self.released.setdefault(key, {})[version_key] = rel["version"]
        self.release_records[(key, version_key)] = rel
        # Versions are sorted when first needed; a scan or a plan is far less
        # frequent than a release, and re-sorting on every release is quadratic.
        self.release_versions.pop(key, None)
        self._release_count[key] = self._release_count.get(key, 0) + 1

    def _versions_of(self, key):
        cached = self.release_versions.get(key)
        if cached is None:
            cached = sorted(
                self.released.get(key, {}).items(), key=lambda item: item[0]
            )
            self.release_versions[key] = cached
        return cached

    def _ev_yank(self, event):
        key = (event["ecosystem"], event["package"])
        version_key = _parse(event["ecosystem"], event["version"])
        record = self.release_records[(key, version_key)]
        record["yanked_day"] = event["day"]
        # Outside-range caches depend on which releases are yanked.
        self._release_count[key] = self._release_count.get(key, 0) + 1
        self._raise_day(event["day"])

    def release_text(self, ecosystem, package, version_text):
        """The release record for a version, or None if it was not released."""
        version_key = _parse(ecosystem, version_text)
        return self.release_records.get(((ecosystem, package), version_key))

    # ------------------------------------------------------------------
    # advisories, scans, exposures
    # ------------------------------------------------------------------
    def _ev_advisory(self, advisory, day):
        adv_id = advisory["advisory_id"]
        record = {
            "advisory_id": adv_id,
            "ecosystem": advisory.get("ecosystem", DEFAULT_ECOSYSTEM),
            "package": advisory["package"],
            "ranges": [dict(r) for r in advisory["ranges"]],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": day,
            "exploited_day": None,
        }
        self.advisories[adv_id] = record
        self._range_cache.pop(adv_id, None)
        key = (record["ecosystem"], record["package"])
        self.advisories_by_package.setdefault(key, set()).add(adv_id)
        # Publication can open an exposure on a deployment already running an
        # affected version (§9: exposure opens through advisory publication).
        for dep_id in self.deployments_by_package.get(key, ()):
            version = self.deployments[dep_id]["packages"].get(key)
            if version is not None and self.version_inside(adv_id, version):
                ekey = (dep_id, adv_id)
                if ekey not in self.exposures:
                    self.exposures[ekey] = {
                        "opened_day": day,
                        "fix_by": day + fix_window(record["severity"]),
                    }
                    self.exposures_by_dep.setdefault(dep_id, set()).add(adv_id)
        self._raise_day(day)

    def _ev_scan(self, dep_id, packages, day):
        dep = self.deployments[dep_id]
        for key in dep["packages"]:
            group = self.deployments_by_package.get(key)
            if group is not None:
                group.discard(dep_id)
        new_packages = {
            (p["ecosystem"], p["package"]): p["version"] for p in packages
        }
        dep["packages"] = new_packages
        dep["last_scan_day"] = day
        for key in new_packages:
            self.deployments_by_package.setdefault(key, set()).add(dep_id)
        self._sync_exposures(dep_id, day)
        self._raise_day(day)

    def _sync_exposures(self, dep_id, day):
        """Open/close a deployment's exposures after what it runs changed."""
        dep = self.deployments[dep_id]
        existing = self.exposures_by_dep.get(dep_id)
        if existing:
            for adv_id in list(existing):
                adv = self.advisories[adv_id]
                key = (adv["ecosystem"], adv["package"])
                version = dep["packages"].get(key)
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
        for key, version in dep["packages"].items():
            for adv_id in self.advisories_by_package.get(key, ()):
                adv = self.advisories[adv_id]
                if adv["published_day"] > day:
                    continue
                ekey = (dep_id, adv_id)
                if ekey in self.exposures:
                    continue
                if self.version_inside(adv_id, version):
                    self.exposures[ekey] = {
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
                {
                    "ecosystem": key[0],
                    "package": key[1],
                    "version": dep["packages"][key],
                }
                for key in sorted(dep["packages"])
            ],
            "last_scan_day": dep["last_scan_day"],
        }

    def advisory_view(self, adv_id):
        adv = self.advisories[adv_id]
        return {
            "advisory_id": adv_id,
            "ecosystem": adv["ecosystem"],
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
        pkey = (adv["ecosystem"], adv["package"])
        return {
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "version": self.deployments[dep_id]["packages"].get(pkey),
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
            adv = self.advisories[adv_id]
            ecosystem = adv["ecosystem"]
            cached = []
            for item in adv["ranges"]:
                lo = (_parse(ecosystem, item["introduced"])
                      if item["introduced"] else None)
                hi = (_parse(ecosystem, item["fixed"])
                      if item["fixed"] else None)
                cached.append((lo, hi))
            self._range_cache[adv_id] = cached
        return cached

    def version_inside(self, adv_id, version_text):
        adv = self.advisories[adv_id]
        cache_key = (adv_id, adv["ecosystem"], version_text)
        cached = self._inside_cache.get(cache_key)
        if cached is not None:
            return cached
        version = _parse(adv["ecosystem"], version_text)
        if version is None:
            result = False
        else:
            result = False
            for lo, hi in self._ranges(adv_id):
                if (lo is None or version >= lo) and (hi is None or version < hi):
                    result = True
                    break
        self._inside_cache[cache_key] = result
        return result

    def _outside_versions(self, adv_id):
        """(parsed versions, texts) of non-yanked releases outside every range."""
        adv = self.advisories[adv_id]
        key = (adv["ecosystem"], adv["package"])
        stamp = self._release_count.get(key, 0)
        cached = self._outside_cache.get(adv_id)
        if cached is not None and cached[0] == stamp:
            return cached[1], cached[2]
        parsed = []
        texts = []
        for version_key, version_text in self._versions_of(key):
            record = self.release_records.get((key, version_key))
            if record is not None and record["yanked_day"] is not None:
                continue
            if not self.version_inside(adv_id, version_text):
                parsed.append(version_key)
                texts.append(version_text)
        self._outside_cache[adv_id] = (stamp, parsed, texts)
        return parsed, texts

    def _closing_versions(self, adv_id, current):
        """Non-yanked versions newer than current outside every range."""
        parsed, texts = self._outside_versions(adv_id)
        index = bisect_right(parsed, current)
        for position in range(index, len(parsed)):
            yield parsed[position], texts[position]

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
    # plans (§1 rules 3-4 with stage-2 slots, §14 starting policy)
    # ------------------------------------------------------------------
    @staticmethod
    def _slot_key(ecosystem, dep_id, package, version_key):
        if ecosystem == DEFAULT_ECOSYSTEM:
            return (ecosystem, dep_id, package, version_key)
        return (ecosystem, package, version_key)

    def frozen_on(self, dep_id, day):
        for freeze in self.freezes:
            if (freeze["deployment_id"] == dep_id
                    and freeze["from"] <= day <= freeze["until"]):
                return True
        return False

    def _plan_target(self, adv_id, current, ecosystem, package,
                     slot_keys, slots):
        """Oldest closing version that keeps the plan within ``slots`` slots."""
        current_key = _parse(ecosystem, current)
        if current_key is None:
            return None
        for version_key, text in self._closing_versions(adv_id, current_key):
            if ecosystem == DEFAULT_ECOSYSTEM:
                if len(slot_keys) + 1 <= slots:
                    return version_key, text
            else:
                slot = self._slot_key(ecosystem, None, package, version_key)
                if slot in slot_keys or len(slot_keys) + 1 <= slots:
                    return version_key, text
        return None

    def build_plan(self, day, slots):
        if slots <= 0:
            return []
        weekday = day % 7
        values_map = self._values_map(day)
        candidates = []
        for key in self.exposures:
            dep_id, adv_id = key
            if self.frozen_on(dep_id, day):
                continue
            _, windows = values_map[dep_id]
            if weekday not in windows:
                continue
            adv = self.advisories[adv_id]
            current = self.deployments[dep_id]["packages"].get(
                (adv["ecosystem"], adv["package"])
            )
            if current is None:
                continue
            current_key = _parse(adv["ecosystem"], current)
            parsed, _ = self._outside_versions(adv_id)
            if current_key is None or bisect_right(parsed, current_key) >= len(parsed):
                continue
            candidates.append(
                (-self.weight(key, day, values_map), dep_id, adv_id)
            )
        candidates.sort()
        upgrades = []
        chosen = set()
        slot_keys = set()
        for _, dep_id, adv_id in candidates:
            adv = self.advisories[adv_id]
            ecosystem = adv["ecosystem"]
            package = adv["package"]
            if (dep_id, ecosystem, package) in chosen:
                continue
            current = self.deployments[dep_id]["packages"].get(
                (ecosystem, package)
            )
            if current is None:
                continue
            choice = self._plan_target(
                adv_id, current, ecosystem, package, slot_keys, slots
            )
            if choice is None:
                continue
            version_key, target = choice
            slot = self._slot_key(ecosystem, dep_id, package, version_key)
            if slot not in slot_keys:
                if len(slot_keys) + 1 > slots:
                    continue
                slot_keys.add(slot)
            chosen.add((dep_id, ecosystem, package))
            upgrades.append({
                "deployment_id": dep_id,
                "ecosystem": ecosystem,
                "package": package,
                "version": target,
            })
        return upgrades

    # ------------------------------------------------------------------
    # exposure listing
    # ------------------------------------------------------------------
    def list_exposures(self, team_id, deployment_id, ecosystem, after, limit):
        keys = []
        for key in self.exposures:
            dep_id, adv_id = key
            if deployment_id is not None and dep_id != deployment_id:
                continue
            if team_id is not None:
                if self.deployments[dep_id]["team_id"] != team_id:
                    continue
            if ecosystem is not None:
                if self.advisories[adv_id]["ecosystem"] != ecosystem:
                    continue
            if after is not None and key <= after:
                continue
            keys.append(key)
        keys.sort()
        page = keys[:limit]
        return [self.exposure_view(key) for key in page], len(keys) > limit
