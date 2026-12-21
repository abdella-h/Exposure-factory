# Exposure — Stage 4

An HTTP service that tracks what each deployment runs across four package
ecosystems, which advisories that software is exposed to, which upgrades to
plan each day, package requirements between releases, which releases are
yanked or deployments frozen, how advisories were amended, withdrawn or found
to be exploited later, what the fleet knew on a day at an earlier moment, and
which exposures a team has accepted. It also serves a small self-contained
dashboard page and can answer how the fleet stood at the end of any accepted
day.

Python 3 standard library only: no pip install, no runtime network access.

## Build and run without manual setup

```sh
docker build -t exposure-stage-4 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```

The service is ready when `curl -s http://localhost:8080/health` returns
`200` with `{"status":"ok"}`, and `GET /dashboard` returns the HTML page.

State is written to `/data` inside the container. To keep it across container
replacement, mount a volume:

```sh
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-4
```

State also survives an abrupt kill of the process without a volume, as long as
the same container filesystem is reused (for example `docker restart`).

## Layout

| File | Purpose |
|---|---|
| `app.py` | HTTP routing, request validation, error mapping, dashboard page |
| `domain.py` | state model, moments, exposures, plans, advisories, acceptances, history, summary, replay |
| `storage.py` | durable snapshot + fsynced append-only event log |
| `validation.py` | ecosystem version grammars/ordering, validators, export/import checks |

## Ecosystems and versions

A package is identified by `(ecosystem, package)` where ecosystem is one of
`plain`, `wren`, `heron`, `crane`. An omitted `"ecosystem"` field defaults to
`plain`; any other value is `422 validation_failed`. The same package name in
two ecosystems is two distinct packages.

Each ecosystem has its own version grammar and order:

- `plain` — the stage-1 dotted numeric versions.
- `wren` — numeric versions with optional pre-release and build metadata;
  build metadata is ignored and no pre-release is newer than a pre-release.
- `heron` — epoch, zero-padded release numbers and a suffix rank
  `dev < a < b < rc < none < post`.
- `crane` — epoch, upstream version and revision, with `~`, end-of-run,
  letters, `.` and `+` ordering.

Version text longer than 64 characters or not valid for the chosen ecosystem
is `422`. Two version strings are "the same version" when they compare equal
under their ecosystem's order; records keep the text given by the request
that created them.

## Requirements between packages

`POST /releases` accepts an optional `"requires"` list of up to 10 entries.
Each entry names another package of the same ecosystem (never the release's
own package, never the same package twice) and a range of its versions with
`introduced`/`fixed` bounds in that ecosystem's order; the named package need
not have been released yet. Violations are `422 validation_failed`. A release
record (and its response) always shows `requires`, `[]` when absent.

A package *requires* another on a deployment when the release of the version
the deployment runs lists it; the requirement *holds* when the deployment runs
the required package at a version inside the range.

A package a deployment runs is **top-level** when no other package it runs
requires it. Every exposure row carries `via`: the top-level packages that
reach the exposure's package by following requirements between packages the
deployment runs, including the package itself when top-level, in package
order with no repeats, and `[]` when nothing reaches it.

## Durability

Every mutating request appends one JSON line holding the whole transaction to
`/data/events.<generation>.log`, then `fsync`s the file before the response is
sent. A response already sent therefore survives a `SIGKILL`. On startup the
service loads `/data/state.json` and replays the log of the current generation,
truncating any partial trailing line left by an abrupt kill.
`POST /_test/reset` atomically replaces the snapshot
(temp file, `fsync`, `rename`, directory `fsync`) and rotates to a fresh log.

The state keeps the history the past views read: every scan a deployment
received with its acceptance order, its change history, advisory publication,
amendment and withdrawal moments, exploit flags with their `since`, every
acceptance with its `from`/`until`, and the accepted-request log that orders
same-day requests.

## Endpoints

| Method | Path | Caller |
|---|---|---|
| GET | `/health` | none |
| GET | `/dashboard` | none |
| POST | `/_test/reset` | none |
| GET | `/_test/export` | none |
| POST | `/_test/import` | none |
| POST | `/tokens` | ops |
| POST | `/releases` | feed |
| POST | `/yanks` | feed |
| POST | `/freezes` | team (own), ops |
| POST | `/advisories` | feed |
| POST | `/advisories/{id}/amendments` | feed |
| POST | `/advisories/{id}/withdrawal` | feed |
| POST | `/advisories/{id}/exploited` | feed |
| GET | `/advisories/{id}` | ops |
| POST | `/acceptances` | team (own deployments), ops |
| POST | `/deployments/{id}/scans` | scanner |
| POST | `/deployments/{id}/changes` | ops |
| GET | `/deployments/{id}` | team (own), ops |
| GET | `/exposures` | team, ops |
| POST | `/plans` | ops |
| GET | `/summary` | ops |

All endpoints except `/health`, `/dashboard` and `/_test/*` need
`Authorization: Bearer <token>`. The mutating endpoints above (`/tokens`,
`/releases`, `/yanks`, `/freezes`, `/advisories`,
`/advisories/{id}/amendments`, `/advisories/{id}/withdrawal`,
`/advisories/{id}/exploited`, `/acceptances`, `/deployments/{id}/scans`,
`/deployments/{id}/changes`, `/plans`) also need an `Idempotency-Key` header of
1 to 200 characters, sent exactly once.

`GET /exposures` accepts optional `deployment_id`, `ecosystem`, `after`,
`limit`, `as_of` and `known` query parameters. An unknown or repeated
`ecosystem` is `422`.

## Moments

Requests are ordered by their `day`, and requests with the same `day` by the
order the service accepted them (an internal, strictly increasing sequence
number that every accepted request receives, including ones that only record a
token, a yank or a freeze).

- A deployment runs, at a moment, what its last scan up to that moment
  reported.
- An advisory has, at a moment, the `ranges` and `severity` of its last
  amendment up to that moment, or those it was published with. It covers
  nothing before its publication or after its withdrawal.
- An exposure of a deployment to an advisory runs from the moment the
  deployment runs an affected version while the advisory covers it, until the
  moment that stops. Its `opened_day` is the day of its first moment; an open
  exposure is one that holds now.

An exposure's `fix_by` is its `opened_day` plus the days of §9 for the
advisory's `severity` on the day read (the highest accepted `day`, or `as_of`).
A late scan, an amendment or a withdrawal therefore reshape what every day
looks like now.

## Amendments, withdrawals and late exploits

`POST /advisories/{id}/amendments` carries `day` and at least one of `ranges`
(1 to 10 ranges) and `severity`, each as in §7; the advisory takes the new
values from that day on. `POST /advisories/{id}/withdrawal` carries `day` only;
the advisory exposes nothing from that day on. Both answer
`200 {"advisory": {...}}` and are idempotent as in §12. Amending, withdrawing
or flagging a withdrawn advisory is `409 withdrawn`. The advisory record always
shows `amended_day` (the day of its last amendment, or `null`) and
`withdrawn_day` (or `null`).

`POST /advisories/{id}/exploited` may carry `since`, an integer from 0 to the
flag's `day`: the day from which the advisory has been exploited. Anything else
is `422 validation_failed`; a `since` before the advisory's `published_day` is
`409 before_publication`. The advisory's `exploited_day` becomes `since`, or the
flag's `day` without it. A second flag is `409 already_exploited`.

## Late scans

A scan's `day` may be up to 14 lower than `max(highest accepted day, imported
scan floor)`; any lower is `409 stale_time`. Every other request keeps §3's
rule that its `day` may not be lower than the highest accepted `day`. A scan
whose `day` is lower than another scan of the same deployment changes what that
deployment runs only until the later scan; `last_scan_day` is the highest `day`
among the deployment's scans.

## Reading the past with `as_of` and `known`

`GET /exposures`, `GET /summary` and `GET /deployments/{deployment_id}` accept
an optional `as_of` query parameter: an integer from 0 (or the imported floor)
to the highest accepted day. Anything else is `422 validation_failed`; on
`GET /exposures` it is checked after `limit` and `after`. With `as_of` the
answer is the fleet as it stood at the end of that day:

- exposures open then, with the `version` and `via` they had then,
  `exploited` when `exploited_day <= as_of`, `overdue` when `as_of > fix_by`
  and it is not accepted on that day, and `accepted_until` as it stood then;
- the summary's `day` is `as_of`, with counts and `risk` from those exposures
  using weights on that day;
- the deployment record carries the criticality and windows it had then, and
  the latest scan up to that day (its `day` as `last_scan_day`, `null` when
  none).

`GET /exposures` and `GET /summary` also accept `known` together with `as_of`,
a day from `as_of` (or the imported floor) to the highest accepted day.
Anything else, `known` without `as_of`, or a `known` below `as_of`, is `422`
checked after `as_of`. With `known` the answer shows day `as_of` as the service
knew it at the end of day `known`: only the requests it accepted before it
first accepted a request with a `day` greater than `known` are considered, so a
later-arriving late scan or amendment is invisible while one accepted earlier
is visible.

## Accepted risk

`POST /acceptances` (team for its own deployments, ops) carries `deployment_id`,
`advisory_id`, `until` and `day`, answers
`201 {"acceptance": {"deployment_id", "advisory_id", "from", "until"}}` with
`from` equal to `day`, and is idempotent as in §12. `until` below `day` is
`422`. An unknown deployment, or another team's deployment to a team, is
`404 not_found`. An advisory to which the deployment has no open exposure,
including an unknown one, is `409 not_exposed`.

An exposure is accepted on a day when an acceptance of its deployment and
advisory has `from` at most that day and `until` at least that day. Every
exposure record carries `accepted_until`: the highest `until` among the
acceptances covering the day read, or `null`. On a day it is accepted an
exposure is not `overdue` and its weight (§11) is 0. Rule 4 does not count an
exposure accepted on the plan's day, and the starting policy leaves such an
exposure off the list entirely.

## Notes on behaviour

- Requests are checked in the order §4 fixes: token, permission, path ids,
  body, repeated idempotency key, `stale_time`, then the required state.
- An idempotency record stores the first response (including refusals) and the
  canonical request body, so a retry with the same key and body replays it and
  a retry with a different body or path is `409 idempotency_key_reuse`.
- `POST /yanks` records a yank day for a released version: `200` names the
  release as released, an unknown release is `409 unknown_release` and an
  already yanked release is `409 already_yanked`. Yanked releases are excluded
  from plan targets but scans may still report them.
- `POST /freezes` records a freeze window (`from`..`until`, both inclusive) for
  a deployment: `201`, unknown or other-team deployment is `404 not_found`, and
  a deployment frozen on the plan day gets no upgrade in that plan.
- Plan slots: upgrades of a non-`plain` package to the same version share one
  slot across deployments; each `plain` upgrade takes its own slot. Rules 3 and
  4 of §1 still count slots.
- Plans follow amended rules 3 and 4 of §1: after a deployment's upgrades are
  carried out together every requirement of an upgraded package holds and
  every requirement on an upgraded package holds (a deployment's upgrades on
  one day happen together); a plan takes fewer than `slots` slots only when no
  set of upgrades of one deployment, which rule 3 allows to be added together,
  would close an open exposure.
- The starting policy of §14 with the stage-4 change: every open exposure
  accepted on the plan's day is left off the list before the walk starts.
- A team may fail to carry out an upgrade of a plan: nothing changes what the
  deployment runs until a scan says so (§8), and no change is recorded on its
  behalf.
- `GET /dashboard` returns a single self-contained HTML page (no external
  resources). The page asks for a token, then fetches same-origin `/summary`
  and `/exposures` (first 50 rows) with that bearer token; a bad token shows
  the error region and no fleet data. It includes an ecosystem filter and
  exposes the response as data for each field. Its rows still show
  `GET /exposures` data.
- `GET /_test/export` returns a self-identifying document (`format`,
  `version`, `digest`, `payload`) holding everything a later request can
  observe, including ecosystems, yanks, freezes, plans, `requires`, advisory
  events and exploit records, acceptances, the accepted-request order, and the
  history the past views read, plus the §12 response store.
  `POST /_test/import` accepts a document this service produced (stage-4
  format), a document exported by the stage-3 service (its advisories were
  never amended or withdrawn and it has no acceptances; a scan before the
  highest `day` it records is `409 stale_time` and `known` must also be at
  least that day), a document exported by the stage-2 service (its releases
  require nothing, its packages keep their ecosystems, and `as_of` must be at
  least the highest `day` the document records), and a document exported by the
  stage-1 service (its packages are imported as `plain`). Recorded responses
  replay identically. Anything else is `422 validation_failed` and leaves the
  state untouched. A successful import is written to disk before the `204` is
  sent.
