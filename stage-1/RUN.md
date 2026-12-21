# Exposure Stage 1

From this folder, build and start without manual setup:

```sh
docker build -t exposure-stage-1 . && docker run --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Readiness: `GET http://localhost:8080/health`. Runtime has no dependencies or outbound network calls.
The SQLite database in `/data/exposure.sqlite3` survives container process restarts, including SIGKILL.
For persistence when replacing the container, add `-v exposure-stage-1-data:/data` to `docker run`.
`PORT` selects the listening port; `EXPOSURE_DB` optionally selects a different database file.

For local development and regression verification:

```sh
python -m unittest discover -s . -p 'test_*.py' -v
PORT=8080 EXPOSURE_DB=./exposure.sqlite3 python server.py
```

Initialize callers and deployments with `POST /_test/reset` using the specified reset schema.
All regular endpoints use Bearer authentication; mutations also require `Idempotency-Key`.
For `POST /tokens`, the selector is exactly one of `role` (the string `feed` or `scanner`)
and `team_id`, alongside `token` and `day`. This is the reading of the ambiguous selector
sentence in section 5; separate `feed` or `scanner` fields are not accepted.
Export/import is an authenticated-by-integrity, versioned opaque transfer document; it includes
token history, event history, exposure deadlines, plans and completed retry responses.

Mutations are serialized and SQLite commits with WAL and synchronous FULL before responses.
Reset/import write a checkpoint; normal mutations journal only touched records together with
their completed retry responses. Startup applies the journal before becoming healthy.
Only scans change installed versions. Plans choose one eligible upgrade per deployment/package,
maximizing immediate total exposure weight removed, then number of closures, with deterministic
deployment/package and numeric-version tie breaks. Plans do not mutate scans or exposures.

The regression suite exercises SIGKILL/restart with the same database, 50 simultaneous
distinct writes and repeated writes, failure precedence, rotated-token retry history,
exposure reopening and deadline boundaries, pagination, and atomic invalid imports.
The maximum-volume test seeds 300 deployments and 600 advisories (180,000 open exposures),
then requires all 50 concurrent deployment changes to finish within one second and verifies
their state and idempotent responses after SIGKILL. Run it alone with:

```sh
python -m unittest test_service.ServiceTest.test_maximum_volume_concurrent_changes_survive_sigkill -v
```
