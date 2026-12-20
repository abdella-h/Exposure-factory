# Exposure — Stage 1

An HTTP service that tracks what each deployment runs, which advisories that
software is exposed to, and which upgrades to plan each day.

Python 3 standard library only: no pip install, no runtime network access.

## Build and run without manual setup

```sh
docker build -t exposure-stage-1 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1
```

The service is ready when `curl -s http://localhost:8080/health` returns
`200` with `{"status":"ok"}`.

State is written to `/data` inside the container. To keep it across container
replacement, mount a volume:

```sh
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-1
```

State also survives an abrupt kill of the process without a volume, as long as
the same container filesystem is reused (for example `docker restart`).

## Layout

| File | Purpose |
|---|---|
| `app.py` | HTTP routing, request validation, error mapping |
| `domain.py` | state model, exposures, plans, summary, replay |
| `storage.py` | durable snapshot + fsynced append-only event log |
| `validation.py` | version/package/id/window/ranges validators and errors |

## Durability

Every mutating request appends one JSON line holding the whole transaction to
`/data/events.<generation>.log`, then `fsync`s the file before the response is
sent. A response already sent therefore survives a `SIGKILL`. On startup the
service loads `/data/state.json` and replays the log of the current generation,
truncating any partial trailing line left by an abrupt kill.
`POST /_test/reset` atomically replaces the snapshot
(temp file, `fsync`, `rename`, directory `fsync`) and rotates to a fresh log.

## Endpoints

| Method | Path | Caller |
|---|---|---|
| GET | `/health` | none |
| POST | `/_test/reset` | none |
| GET | `/_test/export` | none |
| POST | `/_test/import` | none |
| POST | `/tokens` | ops |
| POST | `/releases` | feed |
| POST | `/advisories` | feed |
| POST | `/advisories/{id}/exploited` | feed |
| GET | `/advisories/{id}` | ops |
| POST | `/deployments/{id}/scans` | scanner |
| POST | `/deployments/{id}/changes` | ops |
| GET | `/deployments/{id}` | team (own), ops |
| GET | `/exposures` | team, ops |
| POST | `/plans` | ops |
| GET | `/summary` | ops |

All endpoints except `/health` and `/_test/*` need
`Authorization: Bearer <token>`. The seven mutating endpoints above
(`/tokens`, `/releases`, `/advisories`, `/advisories/{id}/exploited`,
`/deployments/{id}/scans`, `/deployments/{id}/changes`, `/plans`) also need an
`Idempotency-Key` header of 1 to 200 characters, sent exactly once.

## Notes on behaviour

- Requests are checked in the order §4 fixes: token, permission, path ids,
  body, repeated idempotency key, `stale_time`, then the required state.
- An idempotency record stores the first response (including refusals) and the
  canonical request body, so a retry with the same key and body replays it and
  a retry with a different body or path is `409 idempotency_key_reuse`.
- Plans follow the §14 starting policy: open exposures on deployments whose
  windows include the plan's day, ranked by weight, one upgrade per
  deployment and package to the oldest released version outside every range of
  that advisory.
- `GET /_test/export` returns a self-identifying document (`format`, `version`,
  `digest`, `payload`) holding everything a later request can observe: teams,
  deployments with their change history, releases, advisories with publication
  and exploitation days, open exposures (`opened_day`, `fix_by`), closed
  exposures with `closed_day`, plans, every current token, every token ever
  held, the highest accepted day and the whole §12 response store including
  recorded refusals.
- `POST /_test/import` accepts only a document this service could have
  produced: the format and version must match, the SHA-256 digest must match
  the payload, every field must be present exactly once with the right type and
  range, and the state must satisfy the invariants the service maintains (an
  exposure's `fix_by` follows its severity, an open exposure needs an affected
  version, a deployment only runs released versions, a plan upgrades to a
  released version, a token belongs to a listed team, no day exceeds the
  highest day). Anything else is `422 validation_failed` and leaves the current
  state untouched. A successful import is written to disk before the `204` is
  sent, so `SIGKILL` right after it restores the imported state, including the
  §12 response store; a restart replays nothing else over it.
