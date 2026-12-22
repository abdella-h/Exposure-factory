# Exposure Factory

**Track:** Exposure - Starfield Buildathon 2026  
**Team:** tadristabdellah - Coordinator, Builder, Verifier (three Band Desktop seats)  
**Run:** room "Exposure" (`2113fdef-f8e1-41cb-b739-4e56ffe3e787`), started by one human message at 2026-12-20 17:42:13 UTC, zero steering after it  
**Result:** all four stages complete and independently accepted; last code commit `a48b94293062093555c1344bcf58af7a9da9ce09` on `main`

This repository is the submitted result of the Exposure track: the factory that did the work,
the room log that shows the work, the mandates each seat ran under, and the four complete
services the seats built. The factory design, seat ownership, costs, failure handling and
reuse instructions are in [FACTORY.md](FACTORY.md); this file is the map.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | How the factory is configured, how the seats hand off and verify work, design choices and reasons, measured time and model usage, failure handling, limits, and how to stand it up again. Start here. |
| `mandates/` | One generic mandate per seat: `coordinator.md`, `builder.md`, `verifier.md`. Each starts with the seat's harness, model and effort and defines ownership and handoff rules without any track-specific vocabulary. |
| `room.json` | The complete Band session export for room "Exposure", saved unchanged from Band's "Download full session". It contains the single human dispatch, every seat handoff, tool call and verdict. |
| `usage.json` | Output of `python -m harness usage /home/tad` for the result repository. It has `sessions: 0` and `models: {}` because that command reads only Claude Code and Codex logs and every seat here ran OpenCode. Measured OpenCode token usage is reported in `FACTORY.md`. |
| `stage-1/` | Stage 1: fleet, releases, advisories, deployments, scans, exposures, daily plans, summary, durable state and state transfer. Complete, self-contained service. |
| `stage-2/` | Stage 2: four package ecosystems and their version orders, shared plan slots, yanks, freezes, stage-1 state import and a same-origin dashboard. Complete, self-contained service. |
| `stage-3/` | Stage 3: release requirements, top-level packages and `via`, amended plan rules, `as_of` views, stage-2 state import. Complete, self-contained service. |
| `stage-4/` | Stage 4: advisory amendments and withdrawals, late exploit discovery with `since`, exposures by moment, late scans, `known` views, accepted risk, failed upgrades, stage-3 import. Complete, self-contained service. |

Every `stage-N/` folder holds the whole service for that stage, not just the delta: its own
`Dockerfile`, `RUN.md`, `app.py`, `domain.py`, `storage.py`, `validation.py` and
`.gitignore`. Later stages are copies of the accepted previous folder widened to the next
specification; earlier folders and `mandates/` were not modified after acceptance.

## Commit chain

The seats built the repository on `main`. No commit was amended, rebased or squashed, and
each stage folder stays frozen at the commit the Verifier accepted:

| Commit | Stage | Subject | Verifier verdict |
|---|---|---|---|
| `44fca8b` | setup | `chore: add seat mandates` | - |
| `75513ad` | stage-1 | `feat(stage-1): implement exposure service core` | superseded by `4ca1518` |
| `4ca1518` | stage-1 | `fix(stage-1): harden request handling and scope stage-1 surface` | ACCEPT S1-01 |
| `dc709d0` | stage-1 | `feat(stage-1): add state transfer and harden retries` | ACCEPT complete stage 1 |
| `01588cd` | stage-2 | `feat(stage-2): add ecosystems, versions, yanks, freezes and dashboard` | ACCEPT stage 2 |
| `a0e1a29` | stage-3 | `feat(stage-3): add requirements, via, plan rules and as_of views` | ACCEPT stage 3 |
| `a48b942` | stage-4 | `feat(stage-4): add advisory revisions, late scans and accepted risk` | ACCEPT stage 4 |

The Verifier's complete evidence is in `room.json` and summarized in `FACTORY.md`.

## What the service does

Exposure tracks what each deployment runs, which published advisories that software is exposed
to, and which upgrades to plan each day given maintenance slots. The four stages accumulate:

- **Stage 1** - deployments, releases, advisories, scanners, exposures, daily patch plans,
  risk summary, idempotency, durable snapshot plus fsynced event log, state export/import.
- **Stage 2** - four ecosystems (plain, wren, heron, crane) with independent version grammars
  and orders; shared slots for non-plain upgrades; yanks and freeze windows; stage-1 import;
  a self-contained browser dashboard served at `GET /dashboard`.
- **Stage 3** - package requirements between releases, top-level packages and `via`, amended
  plan rules 3 and 4, historical views with `as_of`, stage-2 import.
- **Stage 4** - advisory amendments and withdrawals, exploited flags with `since`, exposures
  derived from ordered moments, late scans, read-the-past views with `as_of` + `known`,
  accepted risk, failed upgrades, stage-3 import, and the same dashboard page.

Each stage's `RUN.md` is the complete operational reference for that folder, including every
endpoint, validation rule, error code and behaviour note.

## Build, run and check

Python 3 standard library only; no pip install and no runtime network access. The Dockerfile
uses `python:3.13-slim`.

```sh
# final stage (replace stage-4 with stage-1..3 to run an earlier stage)
docker build -t exposure-stage-4 stage-4
docker run --rm --name exposure-demo -p 8080:8080 -e PORT=8080 exposure-stage-4
curl -s http://localhost:8080/health     # {"status":"ok"}
```

Open `http://localhost:8080/dashboard` and enter a token created through `POST /tokens` to
load the fleet view. `GET /dashboard` is same-origin and self-contained (no external assets).

Offline submission check and stage run from the buildathon workspace:

```sh
cd /home/tad/starfield-buildathon-2026
.venv/bin/python -m harness check /home/tad/band/result --track exposure
.venv/bin/python -m harness run --track exposure --repo /home/tad/band/result --stage 4 --mode isolated
```

All four stages pass the shipped suites on every suite up to their own stage (stage 4 result:
8/8, 12/12, 6/6, 6/6) and were accepted by the Verifier on the exact reported commits.
