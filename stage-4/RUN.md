# Exposure Stage 4

From this folder, build and start without manual setup:

```sh
docker build -t exposure-stage-4 . && docker run --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
```

Readiness: `GET http://localhost:8080/health`. Runtime has no dependencies or outbound network calls.
The SQLite database in `/data/exposure.sqlite3` survives container process restarts, including SIGKILL.
For persistence when replacing the container, add `-v exposure-stage-4-data:/data` to `docker run`.
`PORT` selects the listening port; `EXPOSURE_DB` optionally selects a different database file.

For local development and regression verification:

```sh
python -m unittest discover -s . -p 'test_*.py' -v
PORT=8080 EXPOSURE_DB=./exposure.sqlite3 python server.py
```

Initialize callers and deployments with `POST /_test/reset` using the specified reset schema.
All regular endpoints use Bearer authentication; mutations also require `Idempotency-Key`.
Export/import is an authenticated-by-integrity, versioned opaque transfer document; it includes
token history, event history, exposure deadlines, plans and completed retry responses.

Mutations are serialized and SQLite commits with WAL and synchronous FULL before responses.
Only scans change installed versions. Plans choose one eligible upgrade per deployment/package,
maximizing immediate total exposure weight removed, then number of closures, with deterministic
deployment/package and numeric-version tie breaks. Plans do not mutate scans or exposures.

Open `/dashboard` for the self-contained operations console. Supply the ops token and open
the fleet; filtering and refresh preserve the token and selected ecosystem. No external
assets or runtime network access are used.

Packages are identified by ecosystem and name. Version orders are implemented directly in
`versions.py` from Exposure's specification. Non-plain equivalent target versions share a
plan slot; plain upgrades each use one. Yanked targets and frozen deployments are excluded.
Imports accept this service's exports and actual frozen stage-1/2/3 exports, converting
stage-1 package records to plain while retaining historical completed responses exactly.

Optional browser verification (with Playwright installed in the development environment):
`python check_dashboard.py http://127.0.0.1:18349` against the populated volume fixture.
The migration regressions launch frozen sibling services for actual exports;
this is a development check only, not a build or runtime dependency.

Releases accept `requires` and always return it. Exposures include installed-graph `via`.
The planner evaluates simultaneous dependency-compatible support bundles, with exact search
and no node/depth correctness cutoff. Historical reads accept `as_of` and reconstruct sparse
successful events from a reset/import baseline; history and baseline are durable and exported.
Legacy stage-1/stage-2 imports retain exact completion responses and set the history floor
to the imported highest day. Stage-4 exports bind their format and state together.

Advisory amendments and withdrawals reconcile exposure episodes; read-day severity sets
deadlines. Exploitation flags can include `since`. Scans may arrive up to 14 days late;
arrival order is retained separately from effective day/order, and the highest day never falls.
Historical exposure/summary reads optionally use `known` with `as_of` to select the arrival
prefix before the first accepted request beyond `known`. Failed/replayed requests add no events.
Acceptances suppress overdue status and weight inclusively until their expiry, without closing
exposures or applying plans. Stage-3 imports retain history/dependencies/exact retries and set
scan/known floors at the imported highest day. All timeline state survives transfer and restart.
