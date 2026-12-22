# Exposure Factory

This is the factory that built the four Exposure services in this repository: three agent
seats in one Band Desktop room, one human dispatch, no later human steering, and independent
verification before every stage was frozen.

- **Track:** Exposure, Starfield Buildathon 2026
- **Room:** `Exposure` (`2113fdef-f8e1-41cb-b739-4e56ffe3e787`)
- **Result repository:** `/home/tad/band/result`, branch `main`, final code commit
  `a48b94293062093555c1344bcf58af7a9da9ce09`
- **Outcome:** stages 1, 2, 3 and 4 complete and accepted by the Verifier; no failed
  requirement; no human message in the room after the dispatch.

## 1. Seats and ownership

Three Band Desktop seats, three generic mandates. Every seat runs OpenCode with DeepSeek
V4.1 Flash at medium effort through a local LiteLLM gateway.

| Seat | Mandate | Harness / model / effort | Owns | Does not do |
|---|---|---|---|---|
| **Coordinator** | `mandates/coordinator.md` | OpenCode / DeepSeek V4.1 Flash / medium | Plan, work-item breakdown, complete handoff briefs, progress and final report, routing rejections | Writes no implementation files; never commits implementation code |
| **Builder** | `mandates/builder.md` | OpenCode / DeepSeek V4.1 Flash / medium | All implementation inside the assigned `stage-N/` folder, one commit per work item or corrected revision | Does not edit mandates, another seat's files, repository-level documents or future stages |
| **Verifier** | `mandates/verifier.md` | OpenCode / DeepSeek V4.1 Flash / medium | Independent rebuild and verification of the exact reported commit; ACCEPT or REJECT with evidence | Never edits, commits or rewrites the deliverable; checks and notes stay outside the repository |

The mandates are deliberately generic: no endpoint paths, field names, error codes or
Exposure vocabulary appear in them. They describe ownership, handoff content, commit rules
and the acceptance gate, so the same three files work for another problem. In this run
`harness check` reports no gate-1 or gate-4 mandate problem.

Band's Instructions tab is how each seat receives its mandate. The ACP route was considered
and rejected: ACP has no Instructions tab, so seat mandates could not be configured with it.

## 2. How the factory runs

1. **Configure the room.** Create a Band Desktop room with three seats named Coordinator,
   Builder and Verifier (the `mandates/*.md` filenames match the seat names). Point each
   seat at the same repository workspace. Give each seat its mandate through Band's
   Instructions tab.
2. **Dispatch once.** The human sends the task and the complete specifications in one
   message, with the instruction not to ask for clarification or approval. In this run that
   was the only human message, at `2026-12-20 17:42:13 UTC`.
3. **Coordinator plans and hands off.** The Coordinator breaks the work into small items
   (`S1-01`, `S1-02`, `S2-01`, `S3-01`, `S4-01`), checks each delivered commit, and sends
   the Builder a brief containing the full task, the complete applicable specification,
   workspace paths, the exact starting revision, what "done" means and the exact check
   command/mode. Handoffs paste the full specification rather than pointing at a message or
   file. The Coordinator also opens the next stage only after the Verifier has accepted the
   current stage.
4. **Builder implements and commits.** The Builder reads the brief and full specification
   before touching code, works only inside the named stage folder, preserves the previous
   stage folder, builds to the specification rather than only the shipped checks, and
   commits. A report to Coordinator and Verifier gives the exact commit hash, paths,
   commands and observed results. A new commit follows a fix; a reported commit is never
   rewritten.
5. **Verifier independently checks.** The Verifier materialises the exact reported commit
   from its own archive and clean clone, byte-compares the files, builds the container, runs
   the required harness checks one at a time, then runs its own probes for requirements the
   shipped checks do not cover (including the dashboard in headless Chromium over CDP).
   It posts a clear ACCEPT or REJECT in the room. On REJECT it names every failed
   requirement with command and error output, and the Coordinator routes those failures back
   to the Builder; a corrected commit is verified again from scratch.
6. **Freeze and continue.** Once accepted, that stage folder stays untouched. The Builder
   copies the accepted folder forward for the next stage and extends the copy. The
   Coordinator's final report and the Verifier's acknowledgement close the run.

Nothing in the room after the dispatch was written by the human account. There are no
interim approvals, no debugging hints and no reruns. A seat that is blocked must report the
blocker and evidence rather than wait for a human.

## 3. Design choices and why

### Repository and work shape

- **One complete, self-contained folder per stage.** Each `stage-N/` has its own
  `Dockerfile`, `RUN.md` and source, so it can be built and graded alone. The cost is some
  duplication between folders; the benefit is that a passing stage can never depend on a
  later folder, and the commit chain proves each stage's scope.
- **Small work items on `main`, one commit each.** The Builder reports every commit hash
  and the Verifier checks that hash, not the working tree. No branches, merges, rebases,
  amends or squashes are allowed, so the room discussion, commit and tested revision stay
  one-to-one.
- **Copy forward only after acceptance.** `git diff` between stages touches only the new
  stage folder and leaves `mandates/` and earlier stage folders unchanged.

### Service architecture (stage 4; stages 1-3 are the same shape at their scope)

- **Standard library only, `python:3.13-slim`.** No pip install and no runtime network
  access; the container builds and starts offline. The trade-off is a small custom HTTP
  server and validation layer instead of a framework, which is acceptable for the load the
  service targets and keeps the build reproducible.
- **Four modules with clear seams.** `app.py` owns HTTP routing, authentication,
  validation order and error mapping; `domain.py` owns the state model, moments,
  exposures, plans, views and replay; `storage.py` owns durability; `validation.py` owns
  ecosystem version grammars and input validation. Each stage carries all four.
- **Event-sourced moments instead of mutable current views.** Every accepted state-changing
  request is recorded as a moment ordered by its `day` and an acceptance sequence number.
  Exposures at a day, and views with `as_of` and `known`, are derived from those moments.
  This is what makes late scans, advisory amendments and withdrawals, exploit discovery
  with `since`, and "the fleet as it stood then" answerable retroactively without bespoke
  fixup paths. Cost: more computation per read and a careful replay path; benefit: one
  consistent history model across all four stages.
- **Durability by snapshot plus fsynced append-only transaction log.** Every mutation
  appends one JSON line containing its transaction events, `fsync`s it before responding,
  and startup loads the snapshot and replays the log, truncating any partial trailing line.
  Snapshots are replaced atomically (temp file, fsync, rename, directory fsync) and a
  generation number keeps rotations from replaying an old log. This survived repeated
  `SIGKILL` tests.
- **One global request lock.** Requests are serialised around state changes so concurrent
  callers see a consistent snapshot and idempotency records cannot race. Cost: write
  concurrency is serialised; benefit: simple, deterministic correctness under the
  concurrent and restart tests.
- **Idempotency records include refusals.** A repeated key with the same canonical body
  replays the first response (including an error); a different body or path is
  `409 idempotency_key_reuse`; check order is fixed as token, permission, path ids, body,
  repeated key, `stale_time`, state. This makes retries after crashes safe.
- **Self-contained dashboard.** `GET /dashboard` is one HTML page with no external assets;
  it asks for a token and fetches same-origin `/summary` and `/exposures` with that bearer
  token. It shows an explicit error region and no fleet data for a bad or missing token,
  trims a padded token, keeps token and ecosystem filter on refresh, and stays same-origin.
- **Versioned export/import across stages.** Stage 4 imports real stage-1, stage-2 and
  stage-3 exports as well as its own format; malformed, foreign or tampered documents fail
  with `422 validation_failed` and leave state untouched.

### Verification design

- **Independence is structural.** The Verifier does not edit code. It materialises the
  reported commit itself, byte-compares files to `git show`, rebuilds from its archive, and
  runs the shipped harness plus its own client probes and browser checks. The Coordinator
  separately verifies the commit scope (`git diff`, tree clean, earlier folders untouched).
- **Build to the specification, not the supplied checks.** The mandates explicitly forbid
  writing to the tests and require reading the full specification. The Verifier therefore
  tests requirements the shipped harness never asks, such as error ordering, idempotent
  refusal replay, concurrency, crash durability, cross-version imports and dashboard states.
- **Evidence belongs outside the deliverable.** Check output and notes live under
  `/home/tad/band/checks/` and `/home/tad/band/verify/`, never in the submitted repository;
  a clean tree is part of acceptance.

### What was tried and rejected

- **ACP for seat setup - rejected.** It has no Instructions tab, so the three mandates could
  not be configured. Band Desktop's Instructions tab plus the repository mandates was used.
- **Relying only on the shipped checks - rejected as sufficient.** The Verifier wrote
  independent suites for each stage and ran real-browser dashboard checks; shipped checks
  alone do not exercise every written requirement.
- **Specifications referenced by link instead of pasted - not used.** Every handoff carries
  the whole applicable specification so a seat never has to search the room or file system
  for requirements. This makes handoffs large, but the Builder can work from its brief
  alone, which is what the autonomy rule requires.
- **One shared free-model account - failed overnight and was replaced by failover.** See
  the next section.

## 4. Failure handling and recovery

### Caught and changed during review

The submitted run had no REJECT verdicts, but review was not a rubber stamp:

- After S1-01, the Verifier recorded non-blocking observations (the permissive `POST /tokens`
  interpretation, deployment current-day fields, and where idempotency refusal records
  begin). These were passed to the Builder and folded into S1-02 together with the
  stage-1 state-transfer work and retry hardening (`dc709d0`), then re-verified.
- Each later stage was tested against regressions of all earlier stages, not just the new
  suite. Stage 4's Verifier re-ran 608 stage-1-3 probes and imported real stage-1, stage-2
  and stage-3 exports built from its own archived sources.
- The Verifier ran a headless Chromium dashboard suite at stages 2, 3 and 4: 2,298 checks
  with 0 failures and 0 JavaScript exceptions at each stage, covering missing/bad tokens,
  error visibility, dashboard rows matching the API, filtering, refresh and same-origin
  behaviour.

### Overnight quota exhaustion

The seats run on a free DeepSeek V4.1 Flash quota through the local LiteLLM gateway. In the
overnight window of December 20-21 the free quota ran out:

- The gateway was configured with `seek-1` (DeepSeek V4.1 Flash free) and one fallback,
  `hcn-1`, carrying the same model. The gateway spend log records 15 failed `seek-1`
  attempts in the run window and 29 successful `hcn-1` fallback calls.
- Seat messages stop at `2026-12-20 22:00:59 UTC` and resume at
  `2026-12-21 09:45:15 UTC`, when the Coordinator posts: "The seek quota has reset.
  Continue Stage 3 from where you left off and process your pending messages." The Builder
  then completed stage 3 at `a0e1a29`; no human message was posted in the room.
- The pause cost 11 h 44 min of wall-clock time. Total wall time is reported with and
  without it below.

### Verifier rejection loop

The mandates define the loop for bad work: the Verifier names every failed requirement with
command and error output in a message addressed to Coordinator and Builder; the Coordinator
sends the specific failures back to the Builder; the Builder fixes the cause, commits a new
revision and reports its hash; the Verifier re-runs from the new revision. No stage was
accepted while a requirement failed. The room log and commit history are the evidence; the
judges should read both rather than rely on this summary.

## 5. Measured time and model usage

All times are UTC. Commit times are commit times, not push times; report times are room
messages from the seats.

| Stage | Handoff | Builder delivery (commit) | Verifier ACCEPT | Handoff to ACCEPT |
|---|---|---|---|---|
| Stage 1 | S1-01 `17:48:09` Dec 20; S1-02 brief `18:40:15` | `4ca1518` `18:33:22` (S1-01); `dc709d0` `19:19:25` (S1-02) | S1-01 `19:20:05`; complete stage 1 `19:49:56` | 2 h 01 m 47 s |
| Stage 2 | `19:55:07` Dec 20 | `01588cd` `20:51:41` | `21:53:33` Dec 20 | 1 h 58 m 26 s |
| Stage 3 | `21:59:04` Dec 20 | `a0e1a29` `11:12:24` Dec 21 | `12:50:55` Dec 21 | 14 h 51 m 51 s (includes 11 h 44 m quota pause) |
| Stage 4 | `13:11:52` Dec 21 | `a48b942` `18:45:12` | `20:54:19` | 7 h 42 m 27 s |

- **Human dispatch to final Verifier sign-off:** `2026-12-20 17:42:13` to
  `2026-12-21 21:02:36` = **27 h 20 m 23 s** wall clock.
- **Delivery time as defined by the guide (first to last seat message):** `17:48:09` Dec 20
  to `21:02:36` Dec 21 = **27 h 14 m 27 s**.
- **Time excluding the overnight quota pause:** **15 h 30 m 11 s**.
- **Final report to sign-off:** Coordinator final report at `21:01:37`, Verifier
  acknowledgement at `21:02:36`.

### Tokens and spend

`usage.json` contains the output of the required `harness usage` command for this
workspace. That command reads Claude Code and Codex logs only, and every seat here ran
OpenCode, so it reports `sessions: 0` and `models: {}`. The measured seat usage below comes
from the local LiteLLM gateway spend log, filtered to the run window
(`2026-12-20 17:42:13` to `2026-12-21 21:05:00 UTC`) and the OpenCode gateway key's
DeepSeek model groups (`seek-1` and its fallback `hcn-1`); host probes and unrelated model
groups on the shared gateway are excluded.

| Model group | Model | Outcome | Calls | Prompt tokens | Completion tokens | Total tokens | Spend recorded |
|---|---|---|---:|---:|---:|---:|---:|
| `seek-1` | DeepSeek V4.1 Flash (free) | success | 2,624 | 150,631,870 | 5,146,666 | 155,778,536 | $0.00 |
| `hcn-1` | DeepSeek V4.1 Flash (fallback) | success | 29 | 2,546,980 | 28,614 | 2,575,594 | $0.00 |
| **Successful total** | | | **2,653** | **153,178,850** | **5,175,280** | **158,354,130** | **$0.00** |
| `seek-1` | DeepSeek V4.1 Flash (free) | failure | 15 | 1,101,663 | 148,584 | 1,250,247 | $0.00 |

The gateway recorded zero spend because the seats ran on free DeepSeek V4.1 Flash tiers;
the fallback used the same model. Costs in money were therefore $0.00, with the real cost
being wall time and 158.4 million successful tokens. The three seats shared the OpenCode
gateway key, so the log cannot split tokens per seat.

## 6. Verification results by stage

All checks were run one at a time on the exact accepted commit, from the Verifier's own
archive/clean clone unless stated. Verdicts were posted in the room and are in `room.json`.

| Stage | Accepted commit | Shipped harness | Independent verification |
|---|---|---|---|
| Stage 1 | `dc709d0` | stage 1: 8/8 (isolated and clean clone) | S1-01: ~600 assertions, 0 failures, 50-way concurrency, volume and SIGKILL; S1-02: 103/0 plus 61/0 §12 hardening assertions, ~3,000-release/300-deployment volume, import/export round-trip; 0 failed requirements |
| Stage 2 | `01588cd` | stages 1-2: 8/8, 12/12 | 536 independent API checks, 62 scale checks, 2,298 Chromium dashboard checks; 0 failures; 0 failed requirements |
| Stage 3 | `a0e1a29` | stages 1-3: 8/8, 12/12, 6/6 | 664 independent API probes, 2,298 browser checks; 0 failures; 0 failed requirements |
| Stage 4 | `a48b942` | stages 1-4: 8/8, 12/12, 6/6, 6/6 (archive isolated, host and clean detached clone) | 1,220 independent API probes (612 stage-4 + 608 stage-1-3 regressions), SIGKILL durability (2/0 before, 35/0 after), 17/0 concurrency, imports of real stage-1/2/3 exports, 2,298 browser checks; 0 failures; 0 failed requirements |

Every accepted stage also confirmed that earlier stage folders and `mandates/` were
unchanged and that no logs, JSON, SQLite files, images, caches or credentials were
committed. The Verifier removed its own containers and images; the verifier evidence lives
under `/home/tad/band/checks/` and notes under `/home/tad/band/verify/`.

### Open risks and limits

- The dashboard was verified in Chromium only, not in another browser engine.
- No soak test beyond the 50-concurrent burst and a single SIGKILL restart per state.
- Cross-version import tests cover stage-1, stage-2 and stage-3 documents because no later
  stage exists.
- A duplicate-row wording nit in stage-4 `RUN.md` and the permissive `POST /tokens`
  superset reading were recorded as Coordinator rulings, not failures.
- The run's human dispatch was a single message; changing the task or specification for a
  different problem is done by changing that dispatch, not by editing the mandates.

## 7. Stand the factory up again

1. Copy `mandates/` into the new result workspace and create a git repository on `main`.
   Leave the result repository clean; stage folders will be added by the Builder.
2. In Band Desktop, create a room with three seats named `Coordinator`, `Builder` and
   `Verifier`. Configure each seat with harness **OpenCode**, model **DeepSeek V4.1 Flash**,
   effort **medium**. Route OpenCode through a LiteLLM gateway with a primary DeepSeek
   group and one fallback to the same model (the run used `seek-1 -> hcn-1`).
3. Paste `mandates/coordinator.md`, `mandates/builder.md` and `mandates/verifier.md` into
   the respective seats' Instructions tab in Band. Do not add track-specific details to
   the mandates.
4. Send the room **one** human message: the task, the ordered stages, the specification
   files (or their full text), the repository path, and the instruction not to ask for
   clarification or approval. Do not send follow-ups, approvals, hints or reruns.
5. Let the seats run the loop: Coordinator handoff -> Builder commit -> Verifier
   independent ACCEPT/REJECT -> Coordinator freeze/next stage. Download the full room as
   `room.json` after the final report, generate `usage.json` with `harness usage`, then run
   the offline check:

   ```sh
   cd /home/tad/starfield-buildathon-2026
   .venv/bin/python -m harness check /home/tad/band/result --track exposure
   .venv/bin/python -m harness run --track exposure --repo /home/tad/band/result --stage 4 --mode isolated
   ```

To reuse the factory on another problem, keep the three mandates unchanged and replace only
the single dispatch's task and specifications. That is the point of keeping the mandates
generic.
