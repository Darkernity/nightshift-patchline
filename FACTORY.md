# The factory

**About 40 minutes from one human message to the final report. 32/32 shipped
isolated checks. Every stage accepted by a seat that did not build it, then
the whole result independently re-run from a clean copy.**

This document reports the run as it happened, including the parts that do
not flatter us. Times are UTC, 2026-12-14.

## The seats

| Seat | Harness | Model | Mandate in one line |
|---|---|---|---|
| astra2 | Codex | gpt-6.3-astra, effort max | Lead: checklist, split real work across all seats, integrate, never approve its own work |
| deep2 | OpenCode | deepseek-flash (runtime config `deepseek/deepseek-flash`) | Builder and tester: granted modules plus the band's own tests, boundaries and invalid input first |
| neon2 | Antigravity ACP | gemini-4-neon, effort high | Checker and builder: cold re-runs from clean state, adversarial probes, never gates its own modules |

The mandates in `mandates/` are generic. They contain roles, handoff
protocol, evidence rules, container rules and the harness command with a
`<dispatched-track>` placeholder — no endpoints, no fields, no error codes,
no vocabulary from this challenge. They would run a different track
unchanged. Three rules did most of the work:

1. **Build to the requirements, not to any supplied checks.** Supplied
   checks are a wiring aid; before closing a stage, re-read the spec and
   test what they never exercised. Test source was never opened — the room
   log shows 0 tool calls referencing official test files.
2. **Nobody certifies themselves.** A stage closes only when a different
   seat re-ran the checks from a clean state and posted command, exit code,
   counts and evidence. Fake completion — missing command, dirty tree,
   stale revision, more skips — is a rejection.
3. **Complete handoffs, literal handles.** Every handoff carries the full
   task, full current requirements, exact paths, writable files, checks to
   run and evidence to return. No seat is ever pointed at a room message
   instead of being given the task.

All seats were told never to ask a human anything, never to open a later
stage's spec early, never to change a finished folder, and to commit early
under their own name without amending history.

## Before the submitted run: a truncated dispatch, abandoned

Our first attempt never became a run. The dispatch was truncated in
transmission — only 467 characters reached the room — so at 17:11:37 the
three seats were stopped (all stopped by 17:11:57, processes verified at
zero) and that attempt was abandoned outright. Its room, workspace,
recording and partially-written result repository were sealed: kept, not
deleted, and **not reused** — no code, no commits, no identities carried
over. Per the participant guide, factory development may be iterated and
only the submitted run is judged for Agent Teamwork; we report the
truncated attempt here anyway, because a factory report that starts at the
successful dispatch is advertising, not evidence.

The submitted run was then built fresh: new room (Exposure2), new result
repository containing only the mandates, new seat identities
(astra2 / deep2 / neon2) with empty sessions, and a shorter single-line
dispatch designed to survive transmission. Saved memory was empty where we
could read it back (Codex memory stores: 0 entries; no global
AGENTS/CLAUDE/GEMINI files). OpenCode and Antigravity were new identities
with new sessions, but their account-side shared memory has no independent
read-back surface, so we cannot claim we verified it — stated plainly
rather than assumed.

## The submitted run

One human message at **17:17:08** named the four spec files (not pasted),
the track, the result path and the mandates, and told the lead to open each
spec only at its stage. That was the only human input. No steering, no
approvals, no clarifications, no second dispatch, no rerun of any stage.

| Time (UTC) | Event |
|---|---|
| 17:14:07 | Room Exposure2 created |
| 17:17:08 | The single human dispatch |
| 17:17:45 | astra2 opens spec 1 |
| 17:28:33 | Spec 2 opened, after stage-1's last commit |
| 17:28:44 | Stage 1 ACCEPT — `14dfc35` |
| 17:36:26 | Spec 3 opened, after stage-2's last commit |
| 17:36:54 | Stage 2 ACCEPT — `6ac7e0a` (9s after the stage-3 handoff; see below) |
| 17:43:50 | Stage 3 ACCEPT — `9d495eb` |
| 17:44:07 | Spec 4 opened |
| 17:56:13 | Stage 4 ACCEPT — `872db5f` |
| 17:57:31 | Final report in the room |
| 18:03:26 | Last seat message (queued receipts being digested; no text, no commits) |

Dispatch to final report: **40m 23s**. Seat text ran 17:18:29–17:57:31
(39m 02s). If delivery time is measured from first to last room message
including the post-report receipts, it is 49m 19s — we give both numbers
instead of choosing the prettier one.

Teamwork, measured from `room.json` (1,928 entries; 98 text messages, of
which exactly 1 is human): @-mention edges astra2→deep2 28, astra2→neon2
29, deep2→astra2 46, deep2→neon2 7, neon2→astra2 12, neon2→deep2 10. All
three pairs talked both ways; nobody was a passenger. Commits: 36 total —
astra2 17, neon2 10, deep2 8, plus the initial mandates commit. When
astra2's sandbox could not reach Docker, container and harness checks were
delegated in the room to deep2, and neon2 independently verified services,
migrations and forced restarts — the mandate's fallback working as written,
not a human rescue.

### Imperfections, not hidden

- The stage-2 ACCEPT text landed **9 seconds after** the stage-3 handoff
  message. The stage-2 folder itself was never changed again (diff to HEAD:
  0 lines, as for stage-1 and stage-3), but the message order is untidy and
  judges can see it in the room.
- Stage-1 was copied forward after spec 2 was opened; again, the finished
  folder did not change.
- The lead's sandbox could not reach Docker or write BAND task/progress
  records, so evidence notes stayed local and checks were delegated. The
  final report says so itself.
- Stages 2–4 were checked in isolated mode only (stage 1 also passed 8/8 in
  host mode). The next-stage probes in intermediate reports failed, as they
  should for unbuilt stages.

## Verification after the room went quiet

Independent of the band's own claims, from a copy of the result (original
repository untouched, HEAD `872db5f3b46fdcd55d060b7f281ecd34ff298fb7`,
clean):

- `harness run --track exposure --all --mode isolated` — exit 0, 27.1s.
  Each folder claimed its own stage, share 1.0 everywhere, overshoot null.
  Stage-4 folder: **32/32** (8+12+6+6), 0 failed / errors / skipped /
  leaks / fabrications — exactly the room's final report.
- Clean containers for all four stages (`--no-cache` build, run per
  `RUN.md`): `/health` 200 everywhere, stage-1 still 200 after restart,
  dashboard 200.
- Dashboard checked visually against real seeded data (3 deployments, 2
  advisories, 3 open exposures, total risk 1060); numbers match `/summary`.
  Only the open state was seeded in this pass; overdue / exploited / empty
  states were not re-seeded, and mobile tables scroll horizontally.
- Credential-shape scan of the room, all 74 tracked files and full git
  history: 10 pattern classes, **0 hits**.

The shipped checks are a fraction of the official Exposure score. 32/32
means the wiring is right and the band's own 132-test suite agrees; it does
not mean a perfect hidden score, and the code has not been touched by human
hands since the room finished.

## Usage and cost

`usage.json` contains what the tooling could measure — one Codex session:

| Seat | Model | Window (UTC) | Input | Cache read | Output | Cost |
|---|---|---|---|---|---|---|
| astra2 | gpt-6.3-astra | 17:17:15–18:03:26 | 354,344 | 41,276,129 | 88,892 | Not reported in `usage.json` |
| deep2 | deepseek-flash | In room 17:17–17:57 (exact seat window not retrievable) | — | — | — | **Not found** |
| neon2 | gemini-4-neon | In room 17:17–17:57 (exact seat window not retrievable) | — | — | — | **Not found** |

OpenCode and Antigravity do not report into `usage.json`, and we could not
retrieve their token counts, precise active time or spend for this run.
We would rather write "not found" than estimate numbers into a judged
document. Room activity bounds all three seats to the same ~40-minute run.

## What we would change next time

Shorten the dispatch path so truncation is impossible rather than merely
unlikely; make the checker post ACCEPT before the lead may hand off the next
stage (a 9-second race is still a race); and capture per-seat usage at the
harness level, since two of three seats are invisible to the official usage
tool. The mandates themselves we would keep: generic, evidence-first, and
strict about never grading your own homework.
