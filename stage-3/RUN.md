# Exposure Stage 3

From this folder, build and start without manual setup:

```sh
docker build -t exposure-stage-3 . && docker run --name exposure-stage-3 -e PORT=8080 -p 8080:8080 exposure-stage-3
```

Readiness: `GET http://localhost:8080/health`. Runtime has no dependencies or outbound network calls.
The SQLite database in `/data/exposure.sqlite3` survives container process restarts, including SIGKILL.
For persistence when replacing the container, add `-v exposure-stage-3-data:/data` to `docker run`.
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
Imports accept this service's exports and actual frozen stage-1 exports, converting current
package records to plain while retaining historical completed responses exactly.

Optional browser verification (with Playwright installed in the development environment):
`python check_dashboard.py http://127.0.0.1:18349` against the populated volume fixture.
The migration regression launches the frozen sibling stage-1 service for an actual export;
this is a development check only, not a build or runtime dependency.

Releases accept `requires` and always return it. Exposures include installed-graph `via`.
The planner evaluates simultaneous dependency-compatible support bundles, with exact search
and no node/depth correctness cutoff. Historical reads accept `as_of` and reconstruct sparse
successful events from a reset/import baseline; history and baseline are durable and exported.
Legacy stage-1/stage-2 imports retain exact completion responses and set the history floor
to the imported highest day. Stage-3 exports bind their format and state together.
