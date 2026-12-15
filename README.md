# Nightshift Patchline

**One dispatch. Three agents. Four stages in about 40 minutes — 32/32 shipped
isolated checks, independently re-run after the room went quiet.**

| | |
|---|---|
| Human input in the submitted run | **1 message** (2026-12-14 17:17:08 UTC), naming four spec files |
| Final report in the room | 2026-12-14 17:57:31 UTC — **40m 23s** after dispatch |
| Shipped harness, `--mode isolated`, all folders | **32/32** (8 + 12 + 6 + 6); 0 failed, 0 errors, 0 skipped, 0 leaks, 0 fabrications |
| Band's own container suites | 52 / 77 / 107 / **132** tests, reported in the room |
| Commits | **36** — astra2 17, neon2 10, deep2 8, factory 1 (mandates) |
| Steering, approvals, clarifications | **None** |

Nightshift Patchline is the Exposure service built by a three-agent BAND
factory for the Dark Factory Hackathon: it tracks the software an
organisation runs, the security advisories that hit it, and the patch plan
for each day — then keeps that picture correct when history itself changes.

The shipped checks are only part of the official score, and we do not claim
otherwise. What this repository proves is the run: a generic factory, a
single dispatch, four stages built in order, each accepted by a seat that
did not build it, and a clean independent re-run afterwards.

## Run it

Each stage folder stands alone. For the final service:

```sh
cd stage-4
docker build -t exposure-s4 . && docker run -d --name exposure-s4 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-s4
curl -fsS http://127.0.0.1:8080/health
```

`/health` returns HTTP 200 once journal recovery is complete. The image
needs no outbound network to start or serve. Open
`http://127.0.0.1:8080/dashboard` with the operations token after seeding
teams, deployments and tokens with `POST /_test/reset`. Full instructions,
including persistence, imports and `as_of` reads, are in each folder's
`RUN.md` — written by the band, and cold-tested by the checker seat.

Python standard library only. No runtime dependencies, no internet.

## What each stage adds

- **Stage 1 — the ledger.** Deployments, versions, advisories, scans,
  exposures with fix-by days, and a daily patch plan. Commands and their
  original responses are committed to a SQLite journal before the service
  replies, so restarts and retries replay exactly.
- **Stage 2 — ecosystems and a face.** Four package ecosystems, each with
  its own version rules; upgrades to the same release share one maintenance
  slot; a browser dashboard shows fleet day, open / overdue / exploited
  exposures and total risk, filterable by ecosystem.
- **Stage 3 — dependencies and time.** Versions can require other packages;
  the planner reasons about incoming and outgoing requirements under
  simultaneous upgrades. Exposures can be read as of an earlier day.
- **Stage 4 — history fights back.** Amended and withdrawn advisories,
  scans up to 14 days late, accepted risk (visible, zero weight, no patch
  required) and failed upgrades. `/summary?as_of=20&known=25` shows day 20
  using only what was known through day 25; omitting `known` includes later
  corrections.

The planner excludes frozen deployments and yanked targets, evaluates the
releases where the applicable advisory set changes, and ranks the net
reduction in exposure cost — priority, exploitation likelihood, upcoming
deadlines and the wait to the next maintenance window. Only a later scan
changes installed inventory.

## How it was built

Three independent seats, generic mandates, no task-specific instructions:

| Seat | Harness | Model | Role |
|---|---|---|---|
| astra2 | Codex | gpt-6.3-astra (max) | Lead and builder |
| deep2 | OpenCode | deepseek-flash | Builder and tester |
| neon2 | Antigravity ACP | gemini-4-neon (high) | Checker and builder |

No seat approved its own work. A stage closed only after a different seat
re-ran the checks from a clean state and reported command, exit code and
counts in the room. Later specs were opened only at their stage, and
finished folders were never changed again (stage-1/2/3 diffs to HEAD: 0
lines). The full, unflattering account — including the abandoned truncated
development attempt, a 9-second-late ACCEPT message, and the usage numbers
we could not retrieve — is in [FACTORY.md](FACTORY.md).

## Repository

```
mandates/    astra2.md  deep2.md  neon2.md   (generic, task-free)
room.json    full BAND session, unmodified
usage.json   measured Codex usage (see FACTORY.md for the other seats)
stage-1/ … stage-4/   Dockerfile, RUN.md, source, band tests
```

Final revision `872db5f3b46fdcd55d060b7f281ecd34ff298fb7`. Stage revisions:
`14dfc35` · `6ac7e0a` · `9d495eb` · `872db5f`. No credentials anywhere in
the tree, the room, or git history (scanned; 0 hits).
