# Exposure — a three-seat dark factory

Team: Gaon Park (solo). Track: `exposure`. Event: Starfield × BAND Dark Factory Hackathon, December 2026.

This repository is the submission for the Exposure track: the factory (three band seats with generic
mandates), the room they worked in (`room.json`), and the four stage folders the factory built from
the published specifications.

## How to read this repository

| Path | What it is |
|---|---|
| `stage-1/` … `stage-4/` | The service the factory built, one complete and independently buildable folder per stage. Each has its own `Dockerfile`, `RUN.md` and source (Python 3.12 standard library only, SQLite). `stage-N/` is the previous stage carried forward and extended to the stage-N spec. |
| `mandates/` | One standing instruction per seat: `coordinator.md`, `implementer.md`, `reviewer.md`. Each starts with the harness, model and effort that seat ran. They describe how the factory works, not this track. |
| `factory/` | The runner that put the seats in the room: `run_seats.py` (the three seats on the official Band Python SDK), `relay_proxy.py` (local proxy fronting the model relay), `opencode.json` (OpenCode provider config), `usage_summary.py`. |
| `.github/workflows/factory.yml` | The workflow that ran `factory/` for the submitted run. `.github/workflows/verify.yml` runs `harness check` and an isolated `harness run --all` on the submitted commit. |
| `room.json` | The full Band room download of the submitted run ("Exposure"), saved unchanged from the Band console's Download full room transcript. |
| `video/exposure-dark-factory-demo.mp4` | The 2 m 39 s demo video submitted for the project: the Band room (dispatch, handoffs, reviewer verdicts, Stage Outcomes), the stage-4 dashboard and the run's numbers. |
| `usage.json` | Tokens per model reported by the model relay for the submitted run, in the kickoff `usage` layout. |
| `FACTORY.md` | Factory design: seats, handoff and review protocol, design choices and their cost, measured time and spend, what the factory caught, and what was not verified. |

## Running a stage by hand

```sh
cd stage-4                     # or stage-1, stage-2, stage-3
docker build -t exposure-stage-4 .
docker run --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
curl -s http://localhost:8080/health
```

Each stage's `RUN.md` has the details: readiness (`GET /health`), the bearer tokens created by
`POST /_test/reset`, the `Idempotency-Key` rules, state export/import, and the operations dashboard
at `/dashboard` (stage 2 onward).

## The submitted run at a glance

- One Band room, `Exposure` (`6fadf8b3-1fb2-46c9-b3b3-7ae0685d5cfe`), three seats: **Coordinator**,
  **Implementer**, **Reviewer** — all on OpenCode with model `gpt-6.1-sol`.
- Four dispatches from the human (one per stage, 05:49 → 07:44 UTC on 2026-12-21) and nothing else
  from the human inside the room. The seats ran the stages to completion on their own.
- Delivery time (first to last seat message): **2 h 25 m**. 229 seat text messages, 1,071 tool calls.
- Reviewer verdicts: stage 1 REJECTED three times then ACCEPTED; stage 2 REJECTED once then
  ACCEPTED; stage 3 REJECTED once then ACCEPTED; stage 4 ACCEPTED first time.
- Accepted commits: `10e66db` (stage 1), `83b46a1` (stage 2), `47d90cd` (stage 3), `74dd37a`
  (stage 4). `stage-2/` and `stage-3/` are unchanged since their acceptance.
- `stage-1/` also carries two later commits (`4ebc556`, `7c3ae69`) made by the same seats from a
  leftover prompt of an earlier cancelled room; the room records them as an external freeze blocker
  (see `FACTORY.md`, "An external blocker"). They are preserved, not reverted.
- Held-quarter Exposure score is not measured here (the held quarters ship with the judges).
