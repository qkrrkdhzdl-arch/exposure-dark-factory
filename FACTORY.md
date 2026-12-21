# The Exposure factory

A three-seat band — Coordinator, Implementer, Reviewer — that took the Exposure specifications from
stage 1 to stage 4 in one Band room, one result repository and one continuous run on 2026-12-21.
This file is written to stand the factory up again on another problem: seats, setup, handoff and
review protocol, why the protocol is shaped this way and what that cost, measured time and model
spend, and the bad results it caught.

Everything below is from the submitted run, room `Exposure` (`room.json`), commits in this
repository, and the runner's relay usage log.

## The three seats

| Seat | Harness | Model | Effort | Owns | Never does |
|---|---|---|---|---|---|
| Coordinator | OpenCode 1.18.4 | `gpt-6.1-sol` | high | the work plan, every handoff in the room, acceptance confirmation, the stage outcome report | write production code |
| Implementer | OpenCode 1.18.4 | `gpt-6.1-sol` | high | one scoped work item at a time: code, tests, commits, push, evidence | accept its own work; touch the provided checks to make them pass |
| Reviewer | OpenCode 1.18.4 | `gpt-6.1-sol` | high | independent verification of the exact committed revision; ACCEPTED or REJECTED with named defects | edit implementation files |

All three seats ran the same harness and model; the guide allows that, and the separation in the
mandates is what makes one seat check another. The seats' standing instructions are
`mandates/coordinator.md`, `mandates/implementer.md`, `mandates/reviewer.md`. Each begins with the
`Harness:` / `Model:` / `Effort:` lines above and says nothing about Exposure — the track lives in
the task the human dispatches, not in the mandates.

## Standing the factory up

- **Room.** One Band room with the three agent seats and the submitter. The Coordinator is the only
  seat the human addresses (`@Coordinator`); the seats address each other by their literal Band
  `@handle`s.
- **Runner.** `factory/run_seats.py` starts the three seats as Band agents (official Band Python
  SDK `band-sdk` 9.3.1, `OpencodeAdapter`) against a local `opencode serve` (OpenCode 1.18.4,
  pinned because the SDK adapter and newer OpenCode disagreed about session handling). Each seat's
  Band API key is its own secret; keys are GitHub Actions secrets and never enter the repository.
- **Model relay.** OpenCode talks OpenAI-compatible chat completions to `factory/relay_proxy.py`
  on `127.0.0.1:18080`, which forwards to the hosted relay and appends one line per response to a
  usage log. `factory/opencode.json` defines the provider (`relay`) and caps each response at
  2,000 output tokens. The relay credential is a secret, not in the repo.
- **Where it ran.** `.github/workflows/factory.yml` on an `ubuntu-latest` runner (4 vCPU, 16 GB,
  355-minute job limit): one step installs Python, the harness requirements, Playwright Chromium
  and OpenCode; one starts the relay proxy, OpenCode and the three seats; one keeps them online
  and prints the usage summary every 50 s. The challenge checkout is `/home/runner/factory/
  starfield-buildathon-2026`; the result repository is the job's own checkout, so every seat's
  `git push` lands on `main` and the harness runs against the same tree.
- **Dispatch.** The human sends one message per stage to `@Coordinator`: "Stage N-1 is accepted and
  frozen at `<commit>`. Build stage N…", the spec path, the working folders, and how the band
  works (every handoff carries the complete task and complete spec text; numbered messages; one
  check at a time). Nothing else is sent by the human until the next stage is dispatched.
- **You need:** a Band account with three agent seats, a model provider reachable through the
  relay proxy (any OpenAI-compatible endpoint), a GitHub repository with Actions enabled, and the
  harness requirements installed on the runner.

## The protocol in the room

1. **Dispatch → plan.** The Coordinator reads the spec, checks the repository, and sends the
   Implementer a numbered work plan and handoff (`1/N … N/N`). Every handoff carries the complete
   task, the complete relevant specification text verbatim (the room limit is 4,000 characters per
   message), where to work, the evidence to bring back, and the acceptance criteria.
2. **Implement → commit → report.** The Implementer implements the work item in the stage folder,
   runs the checks it can, **commits and pushes first**, then posts the full commit hash, the files
   changed, the exact commands and their results, anything not verified, and any ambiguity it
   resolved with the reading it chose.
3. **Hand the revision to the Reviewer.** The Coordinator sends the Reviewer the exact committed
   revision with the complete requirements text again. The Reviewer pins a clean detached snapshot
   of that exact SHA (never the working tree), reads the spec itself, lists what the spec requires
   including what the shipped checks never exercise, builds the folder and runs the harness in
   isolated mode, and runs its own probes outside the production tree.
4. **ACCEPTED or REJECTED.** A rejection lists every defect with the requirement it violates, the
   input, the expected and the actual result (or file and line), and what would make it pass. The
   Coordinator passes the rejection to the Implementer verbatim as a new work item — no softening.
5. **Ownership tokens.** Only one seat runs the heavy checks at a time. The Implementer explicitly
   releases check ownership after its harness finishes; the Coordinator transfers it to the
   Reviewer; the Reviewer releases it with its verdict. This keeps a 2 vCPU / 3 GiB harness run
   from colliding with a model turn on the same runner.
6. **Stage acceptance.** When the Reviewer accepts, the Coordinator confirms the acceptance in the
   room, checks that `HEAD == origin/main` and earlier folders are unchanged, posts a **Stage N
   Outcome** (delivered revision, checks and results, rejections and fixes, open limits), and the
   next dispatch is the human's. Between dispatches the human sends nothing.

## Design choices and what they cost

| Choice | Why | What it cost |
|---|---|---|
| Three separate seats with non-overlapping ownership | The Reviewer cannot quietly fix; the Implementer cannot accept its own work; the Coordinator cannot write code and so must make the requirements carry the task | More room traffic (145 Coordinator messages), but every decision has an author |
| Handoffs carry the complete spec verbatim, split into numbered messages | The Implementer/Reviewer never need to ask the human anything; the room is the whole task record | The Coordinator re-pastes long specs each stage (the stage-3/4 handoffs are 2–3 messages each) and those tokens are the bulk of the spend |
| Reviewer pins a clean detached snapshot of the exact committed SHA | Review tests what was committed, not what is in someone's working tree; a force-pushed or uncommitted change cannot pass | Extra checkout + build time each review (5–15 min), and the snapshot has to be cleaned between reviews |
| Reviewer builds its own probes from the spec, not just the shipped checks | The shipped checks are 3–9 % of the graded suite; the rest is in the spec | The Reviewer wrote ~5 probe scripts (volume, timeline, migration, crash, dashboard); it found defects the shipped checks passed |
| Explicit check ownership transfer | One runner, 2 vCPU/3 GiB per isolated harness run — two runs at once time out and fail on timing alone | Adds bookkeeping messages; a review cannot start until the Implementer releases |
| Output cap 2,000 tokens per response | The relay stalled a request for 180 s at a time when a response ran long; a cap keeps every call inside the relay's window | Longer turns split across more calls (1,590 relay calls for the run) |
| Model `gpt-6.1-sol` instead of `claude-sonnet-5-5` | The relay held any Claude/Gemini request whose prompt contained the word "exploit" for 180 s — a word the Exposure spec uses throughout. The first attempt with Claude stalled on the stage-1 spec | Switched model and room before the submitted run (the earlier rooms are not submitted) |
| All state in SQLite with WAL and synchronous FULL, mutations serialized | The service must survive SIGKILL, restarts and state transfer; the stage folders use only the Python standard library | Planning must stay under 1 s at the allowed volume; the stage-1 rejection on planning time forced per-plan assessment reuse |
| Dashboard is one self-contained HTML file with no external assets | Isolated judging has no outbound network | All styles and scripts inline; the token and filters live in the URL/hash state |

## What the factory caught

The Reviewer did not accept on the first candidate of stages 1–3. Each rejection changed the code
and came back through the room:

| Stage | Revision | Verdict | Defect the Reviewer proved | Fix |
|---|---|---|---|---|
| 1 | `6dd0208` | REJECTED | (1) a keyed 404 refusal was not replayed after the advisory was published; (2) an import document with a non-ASCII signature crashed the connection instead of `422`; (3) an unauthenticated malformed request returned `422` instead of token-first `401` | `7637cf5` (refusal storage), `97fbb6c` (signature validation, auth before body framing) |
| 1 | `7637cf5` | REJECTED | The first two of the three (1 was verified fixed by this revision; 2 and 3 remained) | `97fbb6c` |
| 1 | `97fbb6c` | REJECTED | A plan at allowed volume (300 deployments, 600 advisories, 60 releases) took **10.45 s** against the 1 s limit | `10e66db` reuse per-plan assessment across deployments → accepted |
| 2 | `1fbbc7b` | REJECTED | (1) a format-tampered import (export → edit the format field to `exposure-1`) returned `204` and corrupted the ecosystem keys; (2) the dashboard trimmed a valid ops token with a leading space and showed "Access denied" | `83b46a1` bind the format into the integrity check, keep exact tokens → accepted |
| 3 | `cbca632` | REJECTED | A fresh, untouched service exported `history_base: null` and then rejected that same document with `422` on import | `47d90cd` initialise a coherent startup history and add a fresh-start regression → accepted |
| 4 | `74dd37a` | ACCEPTED | — | — |

That is five rejections over three stages; the room shows the numbered defect → fix → re-review
chain for each one, and the fixes are separate commits.

## Measured time and spend

Wall-clock per stage (UTC, 2026-12-21; dispatch → Coordinator's Stage Outcome):

| Stage | Dispatch | Outcome | Wall-clock | Accepted commit | Rejections |
|---|---|---|---|---|---|
| 1 | 05:49:51 | 06:26:57 | 37 m 06 s | `10e66db` | 3 |
| 2 | 06:31:26 | 07:06:37 | 35 m 11 s | `83b46a1` | 1 |
| 3 | 07:13:16 | 07:42:30 | 29 m 14 s | `47d90cd` | 1 |
| 4 | 07:44:56 | 08:15:47 | 30 m 51 s | `74dd37a` | 0 |

Delivery time read from the room log (first seat message 05:50:25 → last seat message 08:15:47):
**2 h 25 m 22 s**. Room activity: 229 seat text messages (Coordinator 145, Reviewer 51, Implementer
33), 1,071 tool calls (Coordinator 365, Reviewer 337, Implementer 369) and 4 human dispatches.
Three earlier rooms from cancelled trials (harness/runner bring-up) are not part of this
submission; the submitted run is the fourth room, one room for all four stages.

Model spend (the runner's relay log, `usage.json`):

- Model: `gpt-6.1-sol` only. **1,590** relay calls, 05:47:43 → 08:16:58 UTC.
- Input 2,382,111 tokens (uncached), cache read 138,610,977 tokens, cache write 0, output 330,744
  tokens.
- At the kickoff `harness/usage.py` list prices for `gpt-6.1-sol` ($2.00 / $0.10 / $10.00 per
  million input / cache read / output): **≈ $21.93** equivalent. The relay bills the account's own
  points, not dollars — the point figure is on the relay's dashboard.
- `usage.json` is written from the relay's per-response usage log in the `usage` layout (`workspace`,
  `sessions` = one per relay response, `models`). The kickoff `harness usage` reads Claude Code and
  Codex logs; these seats run on OpenCode, so that command would report no sessions — the relay
  log is the complete record here.

## An external blocker

During stage 4, the same three seat identities received leftover messages that had been queued in
an earlier, abandoned room from a cancelled trial (same track, our own earlier fail-over room). From
that leftover prompt the Implementer made two commits, `4ebc556` (07:51:27 UTC) and `7c3ae69`
(07:58:38 UTC), touching `stage-1/RUN.md`, `stage-1/server.py` and `stage-1/test_service.py`
(+249 / −4), and the old room's seats accepted them there.

The submitted room recorded this the moment the Implementer noticed the baseline conflict: the
Coordinator kept the concurrent commits (did not discard or revert the seats' own output), told the
Reviewer to verify stage 2/3 unchanged and stage 4 against its authoritative `47d90cd` source, and
marked full delivery as **blocked by an external freeze violation** rather than claiming the
earlier-folder freeze held. The Stage 4 Outcome says so explicitly. Both stage-1 versions build and
pass the stage-1 suite; `stage-2/` and `stage-3/` are unchanged since their acceptance; `stage-4/`
was committed from `47d90cd` and adds only `stage-4/`.

Nothing outside the three seats edited code in any stage folder: the two commits carry the same
seat commit identity (`Exposure Factory <factory@band.ai>`) as every other seat commit, and the
room shows the seats' own discussion of them.

## What was not verified

- The held-quarter Exposure score is not measured here; the held quarters ship with the judges, so
  the factory relied on the spec, the shipped checks and the Reviewer's own volume and timeline
  probes (plan at 300 deployments: 0.80 s; historical/known reads 0.70–0.84 s for 180,000 open
  exposures; all under the 1 s limit on the judged 2 vCPU / 3 GiB).
- Hard dependency graphs, a full 180-day maximal history, exhaustive non-plain-version volume and
  full 50-flight concurrent load were not measured.
- The room and the repository are the evidence; run logs for the harness checks exist only on the
  runner (`band-work/checks/…`), and their summaries are quoted in the room messages.
- The stage-1 freeze deviation described above remains open. No corrective commit was made after
  the Stage 4 Outcome.
