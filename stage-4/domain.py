"""Exposure domain model, stage 4.

Every accepted state-changing request is one *moment*: moments are ordered by
the request's ``day`` and, within a day, by the order the service accepted
them (a strictly increasing ``seq``).  Exposures are derived from those
moments instead of being kept as a running list, so an amended advisory, a
withdrawal, an exploit found late or a scan that arrives late reshape what the
service says about earlier days.

Every state change is also expressed as an *event*.  Events are applied to
memory and appended to the durable log in a single fsynced transaction before
the HTTP response is sent.  On startup the last snapshot is loaded and the log
of its generation replayed through the same ``_apply_event`` path, so a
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
    version_in_ranges,
)

TEAM_PREFIX = "team:"
LATE_SCAN_WINDOW = 14


@lru_cache(maxsize=1 << 18)
def _parse(ecosystem, text):
    return parse_version(ecosystem, text)


@lru_cache(maxsize=1 << 16)
def _parsed_ranges(ecosystem, items):
    """Parse a tuple of ``(introduced, fixed)`` texts into comparison keys."""
    out = []
    for lo_text, hi_text in items:
        lo = _parse(ecosystem, lo_text) if lo_text is not None else None
        hi = _parse(ecosystem, hi_text) if hi_text is not None else None
        out.append((lo, hi))
    return tuple(out)


def _range_items(ranges):
    return tuple((item["introduced"], item["fixed"]) for item in ranges)


def _inside(parsed, version_key):
    if version_key is None or not parsed:
        return False
    for lo, hi in parsed:
        if (lo is None or version_key >= lo) and (hi is None or version_key < hi):
            return True
    return False


def _packages_json(packages):
    return [
        {
            "ecosystem": key[0],
            "package": key[1],
            "version": packages[key],
        }
        for key in sorted(packages)
    ]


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
                                        #   yanked_day, requires}]
        self.released = {}              # (ecosystem, package) -> {key: text}
        self.release_records = {}       # ((eco, pkg), version key) -> record
        self.release_versions = {}      # (eco, pkg) -> [(key, text)] sorted
        self.advisories = {}            # advisory_id -> record
        self.freezes = []               # [{deployment_id, from, until, day}]
        self.plans = {}                 # day -> {day, slots, upgrades}
        self.acceptances = []           # [{seq, day, deployment_id, ...}]
        self.acceptances_by_pair = {}   # (dep, adv) -> [acceptance]
        self.tokens = {}                # token -> caller identity
        self.used_tokens = set()        # every token ever handed out
        self.highest_day = 0
        self.as_of_floor = 0            # lowest day a past view may name
        self.known_floor = 0            # lowest day a ``known`` view may name
        self.scan_floor = 0             # lowest day a new scan may carry
        self.seq = 0                    # highest acceptance sequence number
        self.requests = []              # [{seq, day}] accepted requests
        self.idem = {}                  # (caller, key) -> record
        # derived indexes
        self.dep_pkgs = {}              # dep_id -> set of package keys
        self.deps_by_pkg = {}           # package key -> set of deployment ids
        self.advisories_by_pkg = {}     # package key -> set of advisory ids
        self.pairs = set()              # (dep_id, adv_id) that can expose
        self._pair_cache = {}           # pair -> [(interval)]
        self._cut_cache = {}            # (pair, as_of, cutoff) -> intervals
        self._range_cache = {}          # adv_id -> (version, parsed ranges)
        self._range_version = {}        # adv_id -> changes to its ranges
        self._inside_cache = {}         # (adv_id, version, text) -> bool
        self._outside_cache = {}        # adv_id -> (stamp, parsed, texts)
        self._release_count = {}        # (eco, pkg) -> changes to releases

    def _rebuild_indexes(self):
        self.acceptances_by_pair = {}
        for acc in self.acceptances:
            self.acceptances_by_pair.setdefault(
                (acc["deployment_id"], acc["advisory_id"]), []
            ).append(acc)
        self.dep_pkgs = {}
        self.deps_by_pkg = {}
        for dep_id, dep in self.deployments.items():
            packages = set()
            for scan in dep["scans"]:
                packages.update(scan["packages"])
            self.dep_pkgs[dep_id] = packages
            for key in packages:
                self.deps_by_pkg.setdefault(key, set()).add(dep_id)
        self.advisories_by_pkg = {}
        for adv_id, adv in self.advisories.items():
            self.advisories_by_pkg.setdefault(
                (adv["ecosystem"], adv["package"]), set()
            ).add(adv_id)

    def _forget_views(self):
        """Drop every derived cache; the state itself is unchanged."""
        self.pairs = set()
        self._pair_cache = {}
        self._cut_cache = {}
        self._range_cache = {}
        self._range_version = {}
        self._inside_cache = {}
        self._outside_cache = {}

    def _rebuild_derived(self):
        """Recompute the candidate pairs and their moment-derived intervals."""
        pairs = set()
        for dep_id, packages in self.dep_pkgs.items():
            for key in packages:
                for adv_id in self.advisories_by_pkg.get(key, ()):
                    pairs.add((dep_id, adv_id))
        self.pairs = pairs
        self._pair_cache = {}
        for pair in pairs:
            self._pair_cache[pair] = self._derive_intervals(pair)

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
        self._forget_views()
        self._rebuild_derived()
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
                            "day": entry["day"],
                            "seq": entry["seq"],
                            "criticality": entry["criticality"],
                            "windows": list(entry["windows"]),
                        }
                        for entry in dep["history"]
                    ],
                    "packages": _packages_json(dep["packages"]),
                    "last_scan_day": dep["last_scan_day"],
                    "scans": [
                        {
                            "day": scan["day"],
                            "seq": scan["seq"],
                            "packages": _packages_json(scan["packages"]),
                        }
                        for scan in dep["scans"]
                    ],
                }
                for dep_id, dep in self.deployments.items()
            },
            "releases": [
                {
                    "ecosystem": rel["ecosystem"],
                    "package": rel["package"],
                    "version": rel["version"],
                    "day": rel["day"],
                    "yanked_day": rel["yanked_day"],
                    "requires": [
                        {
                            "package": req["package"],
                            "range": dict(req["range"]),
                        }
                        for req in rel.get("requires") or ()
                    ],
                }
                for rel in self.releases
            ],
            "advisories": {
                adv_id: self._advisory_json(adv_id, adv)
                for adv_id, adv in self.advisories.items()
            },
            "freezes": [dict(freeze) for freeze in self.freezes],
            "plans": [
                {
                    "day": plan["day"],
                    "slots": plan["slots"],
                    "upgrades": [dict(upgrade) for upgrade in plan["upgrades"]],
                }
                for plan in self.plans.values()
            ],
            "acceptances": [
                {
                    "seq": acc["seq"],
                    "day": acc["day"],
                    "deployment_id": acc["deployment_id"],
                    "advisory_id": acc["advisory_id"],
                    "from": acc["from"],
                    "until": acc["until"],
                }
                for acc in self.acceptances
            ],
            "tokens": dict(self.tokens),
            "used_tokens": sorted(self.used_tokens),
            "highest_day": self.highest_day,
            "as_of_floor": self.as_of_floor,
            "known_floor": self.known_floor,
            "scan_floor": self.scan_floor,
            "seq": self.seq,
            "requests": [dict(request) for request in self.requests],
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

    @staticmethod
    def _event_json(event):
        item = {"seq": event["seq"], "day": event["day"], "t": event["t"]}
        if "ranges" in event:
            item["ranges"] = [dict(r) for r in event["ranges"]]
        if "severity" in event:
            item["severity"] = event["severity"]
        return item

    @classmethod
    def _advisory_json(cls, adv_id, adv):
        exploit = adv["exploit"]
        return {
            "advisory_id": adv_id,
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "ranges": [dict(r) for r in adv["ranges"]],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": exploit["since"] if exploit else None,
            "amended_day": cls._last_event_day(adv, "amend"),
            "withdrawn_day": cls._last_event_day(adv, "withdraw"),
            "events": [cls._event_json(event) for event in adv["events"]],
            "exploit": (
                {
                    "seq": exploit["seq"],
                    "day": exploit["day"],
                    "since": exploit["since"],
                }
                if exploit is not None else None
            ),
        }

    @staticmethod
    def _last_event_day(adv, kind):
        day = None
        for event in adv["events"]:
            if event["t"] == kind:
                day = event["day"]
        return day

    def _load_state_dict(self, doc):
        """Install a previously produced state dict (validated by the caller)."""
        self._reset_state()
        self.teams = set(doc["teams"])
        for dep_id, raw in doc["deployments"].items():
            scans = []
            best = None
            for scan in raw.get("scans", ()):
                entry = {
                    "day": scan["day"],
                    "seq": scan["seq"],
                    "packages": {
                        (item["ecosystem"], item["package"]): item["version"]
                        for item in scan["packages"]
                    },
                }
                scans.append(entry)
                if best is None or (entry["day"], entry["seq"]) > (
                    best["day"], best["seq"]
                ):
                    best = entry
            self.deployments[dep_id] = {
                "team_id": raw["team_id"],
                "criticality": raw["criticality"],
                "windows": list(raw["windows"]),
                "history": [
                    {
                        "day": entry["day"],
                        "seq": entry["seq"],
                        "criticality": entry["criticality"],
                        "windows": list(entry["windows"]),
                    }
                    for entry in raw["history"]
                ],
                "packages": {
                    (item["ecosystem"], item["package"]): item["version"]
                    for item in raw["packages"]
                },
                "last_scan_day": raw["last_scan_day"],
                "last_scan_seq": best["seq"] if best is not None else None,
                "max_scan_seq": max(
                    (scan["seq"] for scan in scans), default=0
                ),
                "scans": scans,
            }
        for rel in doc["releases"]:
            self._remember_release({
                "ecosystem": rel["ecosystem"],
                "package": rel["package"],
                "version": rel["version"],
                "day": rel["day"],
                "yanked_day": rel.get("yanked_day"),
                "requires": [
                    {
                        "package": req["package"],
                        "range": dict(req["range"]),
                    }
                    for req in rel.get("requires", ())
                ],
            })
        for adv_id, raw in doc["advisories"].items():
            events = []
            for event in raw["events"]:
                item = {"seq": event["seq"], "day": event["day"],
                        "t": event["t"]}
                if "ranges" in event:
                    item["ranges"] = [dict(r) for r in event["ranges"]]
                if "severity" in event:
                    item["severity"] = event["severity"]
                events.append(item)
            exploit = raw.get("exploit")
            self.advisories[adv_id] = {
                "advisory_id": adv_id,
                "ecosystem": raw.get("ecosystem", DEFAULT_ECOSYSTEM),
                "package": raw["package"],
                "ranges": [dict(r) for r in raw["ranges"]],
                "severity": raw["severity"],
                "likelihood": raw["likelihood"],
                "published_day": raw["published_day"],
                "events": events,
                "exploit": (
                    {
                        "seq": exploit["seq"],
                        "day": exploit["day"],
                        "since": exploit["since"],
                    }
                    if exploit is not None else None
                ),
            }
            self._range_version[adv_id] = 1
        for freeze in doc.get("freezes", ()):
            self.freezes.append(dict(freeze))
        for plan in doc["plans"]:
            self.plans[plan["day"]] = {
                "day": plan["day"],
                "slots": plan["slots"],
                "upgrades": [
                    {
                        "deployment_id": upgrade["deployment_id"],
                        "ecosystem": upgrade.get("ecosystem",
                                                  DEFAULT_ECOSYSTEM),
                        "package": upgrade["package"],
                        "version": upgrade["version"],
                    }
                    for upgrade in plan["upgrades"]
                ],
            }
        self.acceptances = [
            {
                "seq": acc["seq"],
                "day": acc["day"],
                "deployment_id": acc["deployment_id"],
                "advisory_id": acc["advisory_id"],
                "from": acc["from"],
                "until": acc["until"],
            }
            for acc in doc.get("acceptances", ())
        ]
        self.tokens = dict(doc["tokens"])
        self.used_tokens = set(doc["used_tokens"])
        self.highest_day = doc["highest_day"]
        self.as_of_floor = doc.get("as_of_floor", 0)
        self.known_floor = doc.get("known_floor", self.as_of_floor)
        self.scan_floor = doc.get("scan_floor", self.known_floor)
        self.seq = doc.get("seq", 0)
        self.requests = [
            {"seq": request["seq"], "day": request["day"]}
            for request in doc.get("requests", ())
        ]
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
                "last_scan_seq": None,
                "max_scan_seq": 0,
                "scans": [],
            }
        self._rebuild_indexes()
        self._forget_views()
        self._rebuild_derived()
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
        self._forget_views()
        self._rebuild_derived()
        self.storage.replace_state(self._state_dict())

    # ------------------------------------------------------------------
    # events
    # ------------------------------------------------------------------
    def commit(self, events, idem_record=None):
        """Apply one request's events and append them durably.

        The whole transaction shares one acceptance sequence number, which
        orders it against every other accepted request of the same day.
        """
        self.seq += 1
        seq = self.seq
        day = events[0]["day"]
        request = {"t": "request", "seq": seq, "day": day}
        self._apply_event(request)
        tx = [request]
        touched_deps = set()
        touched_advs = set()
        for event in events:
            stamped = dict(event)
            stamped["seq"] = seq
            tx.append(stamped)
            self._apply_event(stamped)
            kind = stamped["t"]
            if kind == "scan":
                touched_deps.add(stamped["deployment_id"])
            elif kind == "advisory":
                touched_advs.add(stamped["advisory"]["advisory_id"])
            elif kind in ("amend", "withdraw"):
                touched_advs.add(stamped["advisory_id"])
        if idem_record is not None:
            tx.append({"t": "idem", "record": idem_record})
            self._store_idem(idem_record)
        self.storage.append_tx(tx)
        self._refresh(touched_deps, touched_advs)

    def record_idem(self, idem_record):
        """Durably remember a refusal response for an idempotency key."""
        self._store_idem(idem_record)
        self.storage.append_tx([{"t": "idem", "record": idem_record}])

    def _refresh(self, touched_deps, touched_advs):
        """Recompute the derived intervals of the pairs the request touched."""
        if not touched_deps and not touched_advs:
            return
        self._cut_cache = {}
        dirty = set()
        for dep_id in touched_deps:
            for key in self.dep_pkgs.get(dep_id, ()):
                for adv_id in self.advisories_by_pkg.get(key, ()):
                    dirty.add((dep_id, adv_id))
        for adv_id in touched_advs:
            adv = self.advisories.get(adv_id)
            if adv is None:
                continue
            key = (adv["ecosystem"], adv["package"])
            for dep_id in self.deps_by_pkg.get(key, ()):
                dirty.add((dep_id, adv_id))
        for pair in dirty:
            self.pairs.add(pair)
            self._pair_cache.pop(pair, None)
        for pair in dirty:
            self._pair_cache[pair] = self._derive_intervals(pair)

    def _apply_event(self, event):
        kind = event["t"]
        if kind == "request":
            if event["seq"] > self.seq:
                self.seq = event["seq"]
            self.requests.append({"seq": event["seq"], "day": event["day"]})
            return
        if kind == "release":
            self._remember_release({
                "ecosystem": event["ecosystem"],
                "package": event["package"],
                "version": event["version"],
                "day": event["day"],
                "yanked_day": None,
                "requires": [
                    {"package": req["package"], "range": dict(req["range"])}
                    for req in event.get("requires") or ()
                ],
            })
            self._raise_day(event["day"])
        elif kind == "advisory":
            self._ev_advisory(event["advisory"], event["day"], event["seq"])
        elif kind == "amend":
            self._ev_amend(event)
        elif kind == "withdraw":
            self._ev_withdraw(event)
        elif kind == "exploited":
            adv = self.advisories[event["advisory_id"]]
            adv["exploit"] = {
                "seq": event["seq"],
                "day": event["day"],
                "since": event.get("since", event["day"]),
            }
            self._raise_day(event["day"])
        elif kind == "scan":
            self._ev_scan(event["deployment_id"], event["packages"],
                          event["day"], event["seq"])
        elif kind == "change":
            self._ev_change(
                event["deployment_id"], event["day"], event["seq"],
                event.get("criticality"), event.get("windows"),
            )
        elif kind == "acceptance":
            self._ev_acceptance(event)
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
    # advisories, scans, changes, acceptances
    # ------------------------------------------------------------------
    def _ev_advisory(self, advisory, day, seq):
        adv_id = advisory["advisory_id"]
        self.advisories[adv_id] = {
            "advisory_id": adv_id,
            "ecosystem": advisory.get("ecosystem", DEFAULT_ECOSYSTEM),
            "package": advisory["package"],
            "ranges": [dict(r) for r in advisory["ranges"]],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": day,
            "events": [
                {
                    "seq": seq,
                    "day": day,
                    "t": "publish",
                    "ranges": [dict(r) for r in advisory["ranges"]],
                    "severity": advisory["severity"],
                }
            ],
            "exploit": None,
        }
        self._range_version[adv_id] = 1
        self._range_cache.pop(adv_id, None)
        self._inside_cache = {}
        self._outside_cache.pop(adv_id, None)
        key = (
            self.advisories[adv_id]["ecosystem"],
            self.advisories[adv_id]["package"],
        )
        self.advisories_by_pkg.setdefault(key, set()).add(adv_id)
        for dep_id in self.deps_by_pkg.get(key, ()):
            self.pairs.add((dep_id, adv_id))
        self._raise_day(day)

    def _ev_amend(self, event):
        adv = self.advisories[event["advisory_id"]]
        item = {
            "seq": event["seq"],
            "day": event["day"],
            "t": "amend",
        }
        if "ranges" in event:
            ranges = [dict(r) for r in event["ranges"]]
            item["ranges"] = ranges
            adv["ranges"] = [dict(r) for r in ranges]
        if "severity" in event:
            item["severity"] = event["severity"]
            adv["severity"] = event["severity"]
        adv["events"].append(item)
        self._range_version[adv["advisory_id"]] = (
            self._range_version.get(adv["advisory_id"], 1) + 1
        )
        self._range_cache.pop(adv["advisory_id"], None)
        self._inside_cache = {}
        self._outside_cache.pop(adv["advisory_id"], None)
        self._raise_day(event["day"])

    def _ev_withdraw(self, event):
        adv = self.advisories[event["advisory_id"]]
        adv["events"].append(
            {"seq": event["seq"], "day": event["day"], "t": "withdraw"}
        )
        self._raise_day(event["day"])

    def _ev_scan(self, dep_id, packages, day, seq):
        dep = self.deployments[dep_id]
        new_packages = {
            (p["ecosystem"], p["package"]): p["version"] for p in packages
        }
        entry = {"day": day, "seq": seq, "packages": new_packages}
        scans = dep["scans"]
        position = len(scans)
        while position > 0 and (
            scans[position - 1]["day"], scans[position - 1]["seq"]
        ) > (day, seq):
            position -= 1
        scans.insert(position, entry)
        if (dep["last_scan_day"] is None
                or day > dep["last_scan_day"]
                or (day == dep["last_scan_day"]
                    and seq > (dep["last_scan_seq"] or 0))):
            dep["last_scan_day"] = day
            dep["last_scan_seq"] = seq
            dep["packages"] = new_packages
        if seq > dep["max_scan_seq"]:
            dep["max_scan_seq"] = seq
        for key in new_packages:
            self.dep_pkgs.setdefault(dep_id, set()).add(key)
            group = self.deps_by_pkg.setdefault(key, set())
            if dep_id not in group:
                group.add(dep_id)
                for adv_id in self.advisories_by_pkg.get(key, ()):
                    self.pairs.add((dep_id, adv_id))
        self._raise_day(day)

    def _ev_change(self, dep_id, day, seq, criticality, windows):
        dep = self.deployments[dep_id]
        old_crit, old_windows = self.values_at(dep_id, day)
        dep["history"].append(
            {
                "day": day,
                "seq": seq,
                "criticality": criticality if criticality is not None
                else old_crit,
                "windows": list(windows) if windows is not None
                else list(old_windows),
            }
        )
        self._raise_day(day)

    def _ev_acceptance(self, event):
        record = {
            "seq": event["seq"],
            "day": event["day"],
            "deployment_id": event["deployment_id"],
            "advisory_id": event["advisory_id"],
            "from": event["from"],
            "until": event["until"],
        }
        self.acceptances.append(record)
        self.acceptances_by_pair.setdefault(
            (record["deployment_id"], record["advisory_id"]), []
        ).append(record)
        self._raise_day(event["day"])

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
    # moments: exposures derived from scans, amendments and withdrawals
    # ------------------------------------------------------------------
    def _derive_intervals(self, pair, as_of=None, cutoff=None):
        """The intervals in which ``pair`` is exposed, in moment order.

        A moment is ``(day, seq)``.  An interval runs from the moment rule 2
        starts to hold until the moment it stops; it has no end while it still
        holds.  With ``as_of``/``cutoff`` the walk only sees the moments the
        view may know: ``day <= as_of`` and ``seq < cutoff``.
        """
        dep_id, adv_id = pair
        dep = self.deployments.get(dep_id)
        adv = self.advisories.get(adv_id)
        if dep is None or adv is None:
            return []
        eco = adv["ecosystem"]
        pkg = (eco, adv["package"])
        moments = []
        for scan in dep["scans"]:
            if as_of is not None and scan["day"] > as_of:
                break
            if cutoff is not None and scan["seq"] >= cutoff:
                continue
            moments.append((scan["day"], scan["seq"], 0, scan))
        for event in adv["events"]:
            if as_of is not None and event["day"] > as_of:
                break
            if cutoff is not None and event["seq"] >= cutoff:
                continue
            moments.append((event["day"], event["seq"], 1, event))
        moments.sort(key=lambda item: (item[0], item[1]))
        version = None
        parsed = None
        ranges = None
        live = False
        holding = False
        start = None
        out = []
        for day, seq, kind, item in moments:
            if kind == 0:
                version = item["packages"].get(pkg)
                parsed = _parse(eco, version) if version is not None else None
            else:
                event = item["t"]
                if event == "publish":
                    live = True
                    ranges = _parsed_ranges(eco, _range_items(item["ranges"]))
                elif event == "amend":
                    if "ranges" in item:
                        ranges = _parsed_ranges(
                            eco, _range_items(item["ranges"])
                        )
                elif event == "withdraw":
                    live = False
            inside = live and _inside(ranges, parsed)
            if inside and not holding:
                start = (day, seq)
            elif holding and not inside:
                out.append({
                    "start_day": start[0],
                    "start_seq": start[1],
                    "end_day": day,
                    "end_seq": seq,
                })
                start = None
            holding = inside
        if holding:
            out.append({
                "start_day": start[0],
                "start_seq": start[1],
                "end_day": None,
                "end_seq": None,
            })
        return out

    def _intervals(self, pair):
        cached = self._pair_cache.get(pair)
        if cached is None:
            cached = self._derive_intervals(pair)
            self._pair_cache[pair] = cached
        return cached

    def _visible_intervals(self, pair, day, cutoff):
        cached = self._cut_cache.get((pair, day, cutoff))
        if cached is None:
            cached = self._derive_intervals(pair, as_of=day, cutoff=cutoff)
            self._cut_cache[(pair, day, cutoff)] = cached
        return cached

    def _interval_at(self, pair, day, cutoff=None):
        """The interval open at the end of ``day``, or None."""
        if cutoff is None:
            intervals = self._intervals(pair)
        else:
            intervals = self._visible_intervals(pair, day, cutoff)
        for interval in intervals:
            if interval["start_day"] <= day and (
                interval["end_day"] is None or interval["end_day"] > day
            ):
                return interval
        return None

    def cutoff_for(self, known):
        """The acceptance sequence of the first request with a day past known.

        ``None`` when every accepted request is at or before ``known``.
        """
        for request in self.requests:
            if request["day"] > known:
                return request["seq"]
        return None

    # ------------------------------------------------------------------
    # views
    # ------------------------------------------------------------------
    def values_at(self, dep_id, day, cutoff=None):
        dep = self.deployments[dep_id]
        for entry in reversed(dep["history"]):
            if cutoff is not None and entry["seq"] >= cutoff:
                continue
            if entry["day"] <= day:
                return entry["criticality"], entry["windows"]
        return dep["criticality"], dep["windows"]

    def _packages_at(self, dep_id, day, cutoff=None):
        """What the deployment ran at the end of ``day``: its latest scan."""
        dep = self.deployments[dep_id]
        if cutoff is None and day >= self.highest_day:
            return dep["packages"]
        for scan in reversed(dep["scans"]):
            if scan["day"] > day:
                continue
            if cutoff is not None and scan["seq"] >= cutoff:
                continue
            return scan["packages"]
        return {}

    def _last_scan_day_at(self, dep_id, day, cutoff=None):
        dep = self.deployments[dep_id]
        if cutoff is None and day >= self.highest_day:
            return dep["last_scan_day"]
        for scan in reversed(dep["scans"]):
            if scan["day"] > day:
                continue
            if cutoff is not None and scan["seq"] >= cutoff:
                continue
            return scan["day"]
        return None

    def _severity_at(self, adv_id, day, cutoff=None):
        adv = self.advisories[adv_id]
        severity = None
        for event in adv["events"]:
            if event["day"] > day:
                break
            if cutoff is not None and event["seq"] >= cutoff:
                continue
            if "severity" in event:
                severity = event["severity"]
        if severity is None:
            return adv["severity"]
        return severity

    def _exploited_day(self, adv_id, cutoff=None):
        exploit = self.advisories[adv_id]["exploit"]
        if exploit is None:
            return None
        if cutoff is not None and exploit["seq"] >= cutoff:
            return None
        return exploit["since"]

    def accepted_until(self, pair, day, cutoff=None):
        """The highest ``until`` covering ``day``, or None."""
        best = None
        for acc in self.acceptances_by_pair.get(pair, ()):
            if cutoff is not None and acc["seq"] >= cutoff:
                continue
            if acc["from"] <= day <= acc["until"]:
                if best is None or acc["until"] > best:
                    best = acc["until"]
        return best

    def _accepted_on(self, pair, day):
        for acc in self.acceptances_by_pair.get(pair, ()):
            if acc["from"] <= day <= acc["until"]:
                return True
        return False

    def _fix_by(self, interval, severity):
        return interval["start_day"] + fix_window(severity)

    def exposure_view(self, pair, interval, day, cutoff=None,
                      packages=None, via_map=None):
        """One exposure, as it stands at the end of ``day``."""
        dep_id, adv_id = pair
        adv = self.advisories[adv_id]
        pkg = (adv["ecosystem"], adv["package"])
        if packages is None:
            packages = self._packages_at(dep_id, day, cutoff)
        if via_map is None:
            via_map = self._via_map(packages)
        severity = self._severity_at(adv_id, day, cutoff)
        fix_by = self._fix_by(interval, severity)
        exploited_day = self._exploited_day(adv_id, cutoff)
        accepted_until = self.accepted_until(pair, day, cutoff)
        return {
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "version": packages.get(pkg),
            "via": list(via_map.get(pkg, ())),
            "opened_day": interval["start_day"],
            "fix_by": fix_by,
            "exploited": exploited_day is not None and exploited_day <= day,
            "overdue": accepted_until is None and day > fix_by,
            "accepted_until": accepted_until,
        }

    # ------------------------------------------------------------------
    # requirements and top-level packages
    # ------------------------------------------------------------------
    def _requirements_of(self, key, version_text):
        record = self.release_text(key[0], key[1], version_text)
        if record is None:
            return ()
        return record.get("requires") or ()

    def _package_graph(self, packages):
        """Edges between packages the deployment runs, from their releases."""
        graph = {}
        for key in packages:
            targets = set()
            for req in self._requirements_of(key, packages[key]):
                rkey = (key[0], req["package"])
                if rkey in packages:
                    targets.add(rkey)
            graph[key] = targets
        return graph

    def _via_map(self, packages):
        """For each package, the top-level packages that reach it (§3)."""
        graph = self._package_graph(packages)
        required = set()
        for targets in graph.values():
            required |= targets
        reached = {}
        for root in packages:
            if root in required:
                continue
            seen = {root}
            stack = [root]
            while stack:
                node = stack.pop()
                for target in graph.get(node, ()):
                    if target not in seen:
                        seen.add(target)
                        stack.append(target)
            for node in seen:
                reached.setdefault(node, set()).add(root[1])
        return {key: sorted(names) for key, names in reached.items()}

    # ------------------------------------------------------------------
    # deployment and advisory views
    # ------------------------------------------------------------------
    def deployment_view(self, dep_id, as_of=None):
        dep = self.deployments[dep_id]
        if as_of is None:
            day = self.highest_day
            packages = dep["packages"]
            last_scan_day = dep["last_scan_day"]
        else:
            day = as_of
            packages = self._packages_at(dep_id, as_of)
            last_scan_day = self._last_scan_day_at(dep_id, as_of)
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
                    "version": packages[key],
                }
                for key in sorted(packages)
            ],
            "last_scan_day": last_scan_day,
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
            "exploited_day": (
                adv["exploit"]["since"] if adv["exploit"] is not None else None
            ),
            "amended_day": self._last_event_day(adv, "amend"),
            "withdrawn_day": self._last_event_day(adv, "withdraw"),
        }

    # ------------------------------------------------------------------
    # ranges, versions, weights
    # ------------------------------------------------------------------
    def _ranges_now(self, adv_id):
        adv = self.advisories[adv_id]
        stamp = self._range_version.get(adv_id, 1)
        cached = self._range_cache.get(adv_id)
        if cached is not None and cached[0] == stamp:
            return cached[1]
        parsed = _parsed_ranges(
            adv["ecosystem"], _range_items(adv["ranges"])
        )
        self._range_cache[adv_id] = (stamp, parsed)
        return parsed

    def version_inside(self, adv_id, version_text):
        adv = self.advisories[adv_id]
        stamp = self._range_version.get(adv_id, 1)
        cache_key = (adv_id, stamp, version_text)
        cached = self._inside_cache.get(cache_key)
        if cached is not None:
            return cached
        version = _parse(adv["ecosystem"], version_text)
        result = _inside(self._ranges_now(adv_id), version)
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

    def _weight(self, pair, interval, day, cutoff, values_map, severity_cache):
        dep_id, adv_id = pair
        severity = severity_cache.get(adv_id)
        if severity is None:
            severity = self._severity_at(adv_id, day, cutoff)
            severity_cache[adv_id] = severity
        if self.accepted_until(pair, day, cutoff) is not None:
            return 0
        weight = values_map[dep_id][0] * severity
        exploited_day = self._exploited_day(adv_id, cutoff)
        if exploited_day is not None and exploited_day <= day:
            weight *= 10
        if day > self._fix_by(interval, severity):
            weight *= 5
        return weight

    def _values_map(self, day, cutoff=None):
        return {
            dep_id: self.values_at(dep_id, day, cutoff)
            for dep_id in self.deployments
        }

    def summary(self, as_of=None, known=None):
        day = self.highest_day if as_of is None else as_of
        cutoff = None if known is None else self.cutoff_for(known)
        values_map = self._values_map(day, cutoff)
        severity_cache = {}
        open_exposures = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for pair in self.pairs:
            interval = self._interval_at(pair, day, cutoff)
            if interval is None:
                continue
            open_exposures += 1
            adv_id = pair[1]
            severity = severity_cache.get(adv_id)
            if severity is None:
                severity = self._severity_at(adv_id, day, cutoff)
                severity_cache[adv_id] = severity
            exploited_day = self._exploited_day(adv_id, cutoff)
            exploited = exploited_day is not None and exploited_day <= day
            if exploited:
                exploited_open += 1
            weight = self._weight(
                pair, interval, day, cutoff, values_map, severity_cache
            )
            if weight:
                if day > self._fix_by(interval, severity):
                    overdue += 1
                risk += weight
            elif self.accepted_until(pair, day, cutoff) is None:
                if day > self._fix_by(interval, severity):
                    overdue += 1
        return {
            "day": day,
            "open_exposures": open_exposures,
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

    def _upgrade_candidates(self, key, current_text):
        """Non-yanked releases of a package newer than what it runs, oldest first."""
        current_key = _parse(key[0], current_text)
        if current_key is None:
            return []
        out = []
        for version_key, text in self._versions_of(key):
            if version_key <= current_key:
                continue
            record = self.release_records.get((key, version_key))
            if record is not None and record["yanked_day"] is not None:
                continue
            out.append((version_key, text))
        return out

    def _requires_of_release(self, key, text):
        record = self.release_text(key[0], key[1], text)
        if record is None:
            return ()
        return record.get("requires") or ()

    def _package_requires(self, key, text):
        """Requirement targets the release of ``key`` at ``text`` lists."""
        return self._requires_of_release(key, text)

    def _dep_upgrades_legal(self, cur, upgraded):
        """Rule 3's requirement clause for one deployment's upgrades together.

        ``cur`` maps package keys to current versions; ``upgraded`` maps
        package keys to (version_key, text) for every upgrade of the
        deployment in the plan.  Only requirements of upgraded packages and
        requirements on them are checked; un-upgraded packages keep their
        existing relations.
        """
        after = {key: text for key, text in cur.items()}
        for key, (_, text) in upgraded.items():
            after[key] = text
        for key in upgraded:
            ecosystem = key[0]
            # every requirement of an upgraded package holds
            for req in self._requires_of_release(key, after[key]):
                target = (ecosystem, req["package"])
                version = after.get(target)
                if version is None or not version_in_ranges(
                    [req["range"]], version, ecosystem
                ):
                    return False
            # every requirement on an upgraded package holds
            for other_key, other_version in after.items():
                if other_key == key:
                    continue
                for req in self._requires_of_release(
                    other_key, other_version
                ):
                    if (other_key[0], req["package"]) != key:
                        continue
                    if not version_in_ranges(
                        [req["range"]], after[key], other_key[0]
                    ):
                        return False
        return True

    def _slot_keys_for(self, dep_id, upgrades):
        return {
            self._slot_key(key[0], dep_id, key[1], version_key)
            for key, (version_key, _) in upgrades.items()
        }

    def _plan_slot_ok(self, dep_id, plan_for_dep, additions,
                      other_slot_keys, slots):
        combined = dict(plan_for_dep)
        combined.update(additions)
        slots_used = set(other_slot_keys)
        for key, (version_key, _) in combined.items():
            slots_used.add(
                self._slot_key(key[0], dep_id, key[1], version_key)
            )
        return len(slots_used) <= slots

    def _plan_add_legal(self, dep_id, cur, plan_for_dep, additions,
                        other_slot_keys, slots):
        """Rule 3 allows adding these upgrades to the plan together."""
        for key, (version_key, text) in additions.items():
            if key in plan_for_dep:
                return False
            if key not in cur:
                return False
            current_key = _parse(key[0], cur[key])
            if current_key is None or version_key <= current_key:
                return False
            record = self.release_text(key[0], key[1], text)
            if record is None or record["yanked_day"] is not None:
                return False
        combined = dict(plan_for_dep)
        combined.update(additions)
        if not self._dep_upgrades_legal(cur, combined):
            return False
        return self._plan_slot_ok(
            dep_id, plan_for_dep, additions, other_slot_keys, slots
        )

    def _solve_upgrade_set(self, dep_id, cur, plan_for_dep, p_key,
                           p_version, other_slot_keys, slots, limit):
        """Smallest set of new upgrades of one deployment that closes p.

        Returns ``{key: (version_key, text)}`` of the new upgrades (always
        including the exposure's package) or None.  ``cur`` maps every package
        the deployment runs to what it runs; ``plan_for_dep`` maps the
        deployment's existing plan upgrades; ``p_version`` is a (version key,
        text) that closes the exposure's advisory.
        """
        plan_keys = set(plan_for_dep)
        options = {}
        for key in cur:
            options[key] = self._upgrade_candidates(key, cur[key])

        chosen0 = dict(plan_for_dep)
        if p_key in chosen0:
            return None
        chosen0[p_key] = p_version

        def reqs(key, text):
            return self._requires_of_release(key, text)

        def in_range(ecosystem, version_text, req):
            return version_in_ranges([req["range"]], version_text, ecosystem)

        def slot_ok(chosen):
            used = set(other_slot_keys)
            for key, (version_key, _) in chosen.items():
                used.add(self._slot_key(
                    key[0], dep_id, key[1], version_key
                ))
            return len(used) <= slots

        def too_costly(chosen):
            added = sum(1 for key in chosen if key not in plan_keys)
            return added > limit

        def extend(chosen, key, option):
            branch = dict(chosen)
            branch[key] = option
            return branch

        def search(chosen):
            if slot_ok(chosen) is False or too_costly(chosen):
                return None
            eff = dict(cur)
            for key, (_, text) in chosen.items():
                eff[key] = text

            # Requirement of an upgraded package must hold.
            for x in chosen:
                for req in reqs(x, eff[x]):
                    target = (x[0], req["package"])
                    if target not in eff:
                        return None
                    if in_range(x[0], eff[target], req):
                        continue
                    if target in chosen:
                        return None
                    usable = [
                        option for option in options[target]
                        if in_range(x[0], option[1], req)
                    ]
                    if not usable:
                        return None
                    for option in usable:
                        solution = search(extend(chosen, target, option))
                        if solution is not None:
                            return solution
                    return None

            # Requirement on an upgraded package must hold.
            for x in chosen:
                for y in eff:
                    for req in reqs(y, eff[y]):
                        if (y[0], req["package"]) != x:
                            continue
                        if in_range(y[0], eff[x], req):
                            continue
                        if y in chosen:
                            return None
                        usable = [
                            option for option in options[y]
                            if all(
                                in_range(y[0], eff[x], other)
                                for other in reqs(y, option[1])
                                if (y[0], other["package"]) == x
                            )
                        ]
                        if not usable:
                            return None
                        for option in usable:
                            solution = search(extend(chosen, y, option))
                            if solution is not None:
                                return solution
                        return None
            return chosen

        solution = search(chosen0)
        if solution is None:
            return None
        return {
            key: value
            for key, value in solution.items()
            if key not in plan_keys
        }

    def build_plan(self, day, slots):
        if slots <= 0:
            return []
        weekday = day % 7
        values_map = self._values_map(day)
        severity_cache = {}
        candidates = []
        for pair in self.pairs:
            dep_id, adv_id = pair
            interval = self._interval_at(pair, day)
            if interval is None:
                continue
            if self._accepted_on(pair, day):
                # Rule 4 does not count an exposure accepted on the plan's day.
                continue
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
            weight = self._weight(
                pair, interval, day, None, values_map, severity_cache
            )
            candidates.append((-weight, dep_id, adv_id))
        candidates.sort()

        plan_up = {}          # dep_id -> {key: (version_key, text)}
        outcome = {}          # dep_id -> list of upgrade dicts, in plan order
        all_slots = set()

        def refresh_slots():
            all_slots.clear()
            for dep_id, upgrades in plan_up.items():
                all_slots.update(self._slot_keys_for(dep_id, upgrades))

        def add_upgrades(dep_id, additions):
            plan_up.setdefault(dep_id, {}).update(additions)
            refresh_slots()
            for key in sorted(additions):
                version_key, text = additions[key]
                outcome.setdefault(dep_id, []).append((key, text))

        def current_packages(dep_id):
            return self.deployments[dep_id]["packages"]

        def can_add(dep_id, additions):
            other_slots = set(all_slots)
            plan_for_dep = plan_up.get(dep_id, {})
            for key, (version_key, _) in plan_for_dep.items():
                other_slots.discard(
                    self._slot_key(key[0], dep_id, key[1], version_key)
                )
            return self._plan_add_legal(
                dep_id, current_packages(dep_id), plan_for_dep, additions,
                other_slots, slots,
            )

        while True:
            # Single-upgrade walk: restart the list after each addition.
            added = False
            for _, dep_id, adv_id in candidates:
                adv = self.advisories[adv_id]
                ecosystem = adv["ecosystem"]
                package = adv["package"]
                pkey = (ecosystem, package)
                cur = current_packages(dep_id)
                plan_for_dep = plan_up.get(dep_id, {})
                if pkey in plan_for_dep:
                    continue
                current = cur.get(pkey)
                if current is None:
                    continue
                current_key = _parse(ecosystem, current)
                if current_key is None:
                    continue
                chosen = None
                for version_key, text in self._closing_versions(
                    adv_id, current_key
                ):
                    additions = {pkey: (version_key, text)}
                    if can_add(dep_id, additions):
                        chosen = additions
                        break
                if chosen is not None:
                    add_upgrades(dep_id, chosen)
                    added = True
                    break
            if added:
                continue

            # No single upgrade fits: try the first exposure on the list that
            # a set of one deployment's upgrades would close.
            found = None
            for _, dep_id, adv_id in candidates:
                adv = self.advisories[adv_id]
                ecosystem = adv["ecosystem"]
                pkey = (ecosystem, adv["package"])
                cur = current_packages(dep_id)
                plan_for_dep = plan_up.get(dep_id, {})
                if pkey in plan_for_dep:
                    continue
                current = cur.get(pkey)
                if current is None:
                    continue
                current_key = _parse(ecosystem, current)
                if current_key is None:
                    continue
                closing = list(self._closing_versions(adv_id, current_key))
                if not closing:
                    continue
                other_slots = set(all_slots)
                for key, (version_key, _) in plan_for_dep.items():
                    other_slots.discard(
                        self._slot_key(key[0], dep_id, key[1], version_key)
                    )
                max_new = len(cur) - len(plan_for_dep)
                solution = None
                for limit in range(1, max_new + 1):
                    for version_key, text in closing:
                        additions = self._solve_upgrade_set(
                            dep_id, cur, plan_for_dep, pkey,
                            (version_key, text), other_slots, slots, limit,
                        )
                        if additions is not None:
                            solution = additions
                            break
                    if solution is not None:
                        break
                if solution is not None:
                    found = (dep_id, solution)
                    break
            if found is None:
                break
            add_upgrades(found[0], found[1])

        upgrades = []
        for dep_id, entries in outcome.items():
            for key, text in entries:
                upgrades.append({
                    "deployment_id": dep_id,
                    "ecosystem": key[0],
                    "package": key[1],
                    "version": text,
                })
        return upgrades

    # ------------------------------------------------------------------
    # exposure listing
    # ------------------------------------------------------------------
    def list_exposures(self, team_id, deployment_id, ecosystem, after, limit,
                       as_of=None, known=None):
        day = self.highest_day if as_of is None else as_of
        cutoff = None if known is None else self.cutoff_for(known)
        items = []
        for pair in self.pairs:
            dep_id, adv_id = pair
            if deployment_id is not None and dep_id != deployment_id:
                continue
            if team_id is not None:
                if self.deployments[dep_id]["team_id"] != team_id:
                    continue
            if ecosystem is not None:
                if self.advisories[adv_id]["ecosystem"] != ecosystem:
                    continue
            if after is not None and pair <= after:
                continue
            interval = self._interval_at(pair, day, cutoff)
            if interval is None:
                continue
            items.append((pair, interval))
        items.sort(key=lambda item: item[0])
        page = items[:limit]
        packages_cache = {}
        via_cache = {}
        out = []
        for pair, interval in page:
            dep_id = pair[0]
            if dep_id not in packages_cache:
                packages_cache[dep_id] = self._packages_at(
                    dep_id, day, cutoff
                )
            if dep_id not in via_cache:
                via_cache[dep_id] = self._via_map(packages_cache[dep_id])
            out.append(self.exposure_view(
                pair, interval, day, cutoff,
                packages=packages_cache[dep_id],
                via_map=via_cache[dep_id],
            ))
        return out, len(items) > limit
