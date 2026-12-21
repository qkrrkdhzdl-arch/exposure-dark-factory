"""Exposure stage 1: standard-library HTTP and durable transactional state."""
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit, unquote

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
TRANSFER_KEY = b"exposure-stage-1-state-transfer-v1"


class Failure(Exception):
    def __init__(self, status, code):
        self.status = status
        self.body = {"error": {"code": code, "message": code.replace("_", " ")}}


def fail(code="validation_failed", status=422):
    raise Failure(status, code)


def obj(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        fail()


def integer(value, low=0, high=None):
    if type(value) is not int or value < low or (high is not None and value > high):
        fail()


def text(value, pattern=None):
    if not isinstance(value, str) or not value or (pattern and not pattern.fullmatch(value)):
        fail()


def version(value):
    text(value, VERSION)
    return tuple(map(int, value.split(".")))


def windows(value):
    if not isinstance(value, list) or not value:
        fail()
    for day in value:
        integer(day, 0, 6)
    if len(set(value)) != len(value):
        fail()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def empty_state():
    return {"teams": {}, "deployments": {}, "tokens": {}, "token_history": [], "day": 0,
            "releases": {}, "advisories": {}, "exposures": {}, "plans": {}, "retries": {}, "events": []}


def reset_state(body):
    obj(body, ["teams", "deployments", "feed_token", "scanner_token", "ops_token"])
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        fail()
    state = empty_state()
    for team in body["teams"]:
        obj(team, ["team_id", "token"])
        text(team["team_id"], ID)
        text(team["token"])
        if team["team_id"] in state["teams"] or team["token"] in state["tokens"]:
            fail()
        state["teams"][team["team_id"]] = team.copy()
        state["tokens"][team["token"]] = "team:" + team["team_id"]
    for role in ("feed", "scanner", "ops"):
        token = body[role + "_token"]
        text(token)
        if token in state["tokens"]:
            fail()
        state["tokens"][token] = role
    state["token_history"] = list(state["tokens"])
    for dep in body["deployments"]:
        obj(dep, ["deployment_id", "team_id", "criticality", "windows"])
        text(dep["deployment_id"], ID)
        text(dep["team_id"], ID)
        integer(dep["criticality"], 1, 5)
        windows(dep["windows"])
        if dep["deployment_id"] in state["deployments"] or dep["team_id"] not in state["teams"]:
            fail()
        state["deployments"][dep["deployment_id"]] = dict(dep, packages=[], last_scan_day=None)
    return state


def affected(advisory, ver):
    v = version(ver)
    return any((r["introduced"] is None or v >= version(r["introduced"])) and
               (r["fixed"] is None or v < version(r["fixed"])) for r in advisory["ranges"])


def refresh(state, dep, advisory, day):
    key = dep["deployment_id"] + "/" + advisory["advisory_id"]
    ver = next((p["version"] for p in dep["packages"] if p["package"] == advisory["package"]), None)
    if ver is not None and affected(advisory, ver):
        if key not in state["exposures"]:
            sev = advisory["severity"]
            deadline = 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180
            state["exposures"][key] = {"deployment_id": dep["deployment_id"],
                "advisory_id": advisory["advisory_id"], "package": advisory["package"],
                "version": ver, "opened_day": day, "fix_by": day + deadline}
        else:
            state["exposures"][key]["version"] = ver
    else:
        state["exposures"].pop(key, None)


def exposure_record(state, exposure):
    return dict(exposure, exploited=state["advisories"][exposure["advisory_id"]]["exploited_day"] is not None,
                overdue=state["day"] > exposure["fix_by"])


def weight(state, exposure, day):
    advisory = state["advisories"][exposure["advisory_id"]]
    exploited = advisory["exploited_day"]
    return (state["deployments"][exposure["deployment_id"]]["criticality"] * advisory["severity"] *
            (10 if exploited is not None and exploited <= day else 1) *
            (5 if day > exposure["fix_by"] else 1))


def make_plan(state, day, slots):
    groups = {}
    for exposure in state["exposures"].values():
        dep = state["deployments"][exposure["deployment_id"]]
        if day % 7 in dep["windows"]:
            groups.setdefault((dep["deployment_id"], exposure["package"]), []).append(exposure)
    release_options = {}
    rankings = {}
    candidates = []
    for (dep_id, package), exposures in groups.items():
        current = version(exposures[0]["version"])
        if package not in release_options:
            ranges = {a["advisory_id"]: [(version(r["introduced"]) if r["introduced"] is not None else None,
                version(r["fixed"]) if r["fixed"] is not None else None) for r in a["ranges"]]
                for a in state["advisories"].values() if a["package"] == package}
            options = []
            for ver in sorted(state["releases"].get(package, {}), key=version):
                numeric = version(ver)
                closed = frozenset(aid for aid, intervals in ranges.items() if not any(
                    (low is None or numeric >= low) and (high is None or numeric < high)
                    for low, high in intervals))
                options.append((numeric, ver, closed))
            release_options[package] = options
        # Reuse assessments and rankings only inside this plan; deadlines and weights remain current.
        weighted = tuple(sorted((e["advisory_id"], weight(state, e, day)) for e in exposures))
        signature = (package, current, weighted)
        if signature not in rankings:
            best = None
            for numeric, ver, closed in release_options[package]:
                if numeric <= current:
                    continue
                weights = [w for aid, w in weighted if aid in closed]
                if not weights:
                    continue
                rank = (sum(weights), len(weights))
                if best is None or rank > best[0]:
                    best = (rank, ver)
            rankings[signature] = best
        best = rankings[signature]
        if best is not None:
            candidates.append((-best[0][0], -best[0][1], dep_id, package, best[1]))
    candidates.sort()
    return {"day": day, "slots": slots, "upgrades": [
        {"deployment_id": dep_id, "package": package, "version": ver}
        for _, _, dep_id, package, ver in candidates[:slots]]}


def validate_body(route, body):
    fields = {"releases": (["package", "version", "day"], []),
              "advisories": (["advisory_id", "package", "ranges", "severity", "likelihood", "day"], []),
              "exploited": (["day"], []), "scans": (["day", "packages"], []),
              "changes": (["day"], ["criticality", "windows"]),
              "plans": (["day", "slots"], []), "tokens": (["day", "token"], ["role", "team_id"])}
    obj(body, *fields[route])
    integer(body["day"])
    if route in ("releases", "advisories"):
        text(body["package"], PACKAGE)
    if route == "releases":
        version(body["version"])
    elif route == "advisories":
        text(body["advisory_id"], ID)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        if not isinstance(body["ranges"], list) or not 1 <= len(body["ranges"]) <= 10:
            fail()
        for r in body["ranges"]:
            obj(r, ["introduced", "fixed"])
            for field in ("introduced", "fixed"):
                if r[field] is not None:
                    version(r[field])
            if r["introduced"] is not None and r["fixed"] is not None and version(r["introduced"]) >= version(r["fixed"]):
                fail()
    elif route == "scans":
        if not isinstance(body["packages"], list):
            fail()
        names = set()
        for package in body["packages"]:
            obj(package, ["package", "version"])
            text(package["package"], PACKAGE)
            version(package["version"])
            if package["package"] in names:
                fail()
            names.add(package["package"])
    elif route == "changes":
        if len(body) < 2:
            fail()
        if "criticality" in body:
            integer(body["criticality"], 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif route == "plans":
        integer(body["slots"], 0, 1000)
    elif route == "tokens":
        text(body["token"])
        if ("role" in body) == ("team_id" in body):
            fail()
        if "role" in body:
            if body["role"] not in ("feed", "scanner"):
                fail()
        else:
            text(body["team_id"], ID)


def mutate(state, route, identifier, body):
    day = body["day"]
    if day < state["day"]:
        fail("stale_time", 409)
    if route == "releases":
        releases = state["releases"].get(body["package"], {})
        if body["version"] in releases:
            fail("already_released", 409)
        state["releases"].setdefault(body["package"], {})[body["version"]] = day
        result = (201, {"release": body})
    elif route == "advisories":
        if body["advisory_id"] in state["advisories"]:
            fail("already_exists", 409)
        advisory = {k: v for k, v in body.items() if k != "day"}
        advisory.update(published_day=day, exploited_day=None)
        state["advisories"][body["advisory_id"]] = advisory
        for dep in state["deployments"].values():
            refresh(state, dep, advisory, day)
        result = (201, {"advisory": advisory})
    elif route == "exploited":
        advisory = state["advisories"][identifier]
        if advisory["exploited_day"] is not None:
            fail("already_exploited", 409)
        advisory["exploited_day"] = day
        result = (200, {"advisory": advisory})
    elif route in ("scans", "changes"):
        dep = state["deployments"][identifier]
        if route == "scans":
            for package in body["packages"]:
                if package["version"] not in state["releases"].get(package["package"], {}):
                    fail("unknown_release", 409)
            dep["packages"] = sorted(body["packages"], key=lambda p: p["package"])
            dep["last_scan_day"] = day
            for advisory in state["advisories"].values():
                refresh(state, dep, advisory, day)
        else:
            dep.update({k: v for k, v in body.items() if k != "day"})
        result = (200, {"deployment": dep})
    elif route == "tokens":
        if "team_id" in body and body["team_id"] not in state["teams"]:
            fail("not_found", 404)
        if body["token"] in state["token_history"]:
            fail("token_taken", 409)
        caller = body.get("role") or "team:" + body["team_id"]
        state["tokens"] = {t: c for t, c in state["tokens"].items() if c != caller}
        state["tokens"][body["token"]] = caller
        state["token_history"].append(body["token"])
        if "team_id" in body:
            state["teams"][body["team_id"]]["token"] = body["token"]
        result = (200, {"token": dict({k: body[k] for k in ("role", "team_id") if k in body}, day=day)})
    else:
        if str(day) in state["plans"]:
            fail("already_planned", 409)
        planned = make_plan(state, day, body["slots"])
        state["plans"][str(day)] = planned
        result = (201, {"plan": planned})
    state["day"] = day
    state["events"].append({"route": route, "id": identifier, "body": body})
    return result


class Store:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS retries (caller TEXT, key TEXT, data TEXT, PRIMARY KEY(caller,key))")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, data TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS journal (id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
        self.db.execute("INSERT OR IGNORE INTO state VALUES (1, ?)", (canonical(empty_state()).decode(),))
        self.db.commit()
        self.state = json.loads(self.db.execute("SELECT data FROM state WHERE id=1").fetchone()[0])
        for row in self.db.execute("SELECT data FROM journal ORDER BY id"):
            for field, value in json.loads(row[0]).items():
                if field in ("releases", "advisories", "deployments", "exposures", "plans", "teams"):
                    for identifier, record in value.items():
                        if record is None:
                            self.state[field].pop(identifier, None)
                        else:
                            self.state[field][identifier] = record
                else:
                    self.state[field] = value
        for caller, key, data in self.db.execute("SELECT caller,key,data FROM retries"):
            self.state["retries"].setdefault(caller, {})[key] = json.loads(data)
        self.state["events"] = [json.loads(row[0]) for row in self.db.execute("SELECT data FROM events ORDER BY id")]
        self.event_count = len(self.state["events"])

    def save(self, state, caller=None, key=None, replace=False):
        # Checkpoints are only for reset/import; normal commits journal the touched records.
        # Existing databases remain checkpoints with an initially empty journal.
        checkpoint = replace or caller is None
        delta = {"day": state["day"]}
        new_events = state["events"][self.event_count:]
        if not checkpoint and new_events:
            event = new_events[-1]
            route, identifier, body = event["route"], event["id"], event["body"]
            if route == "releases":
                delta["releases"] = {body["package"]: state["releases"][body["package"]]}
            elif route in ("advisories", "exploited"):
                aid = body["advisory_id"] if route == "advisories" else identifier
                delta["advisories"] = {aid: state["advisories"][aid]}
                if route == "advisories":
                    delta["exposures"] = {did + "/" + aid: state["exposures"].get(did + "/" + aid)
                                          for did in state["deployments"]}
            elif route in ("scans", "changes"):
                delta["deployments"] = {identifier: state["deployments"][identifier]}
                if route == "scans":
                    delta["exposures"] = {identifier + "/" + aid: state["exposures"].get(identifier + "/" + aid)
                                          for aid in state["advisories"]}
            elif route == "tokens":
                delta.update(tokens=state["tokens"], token_history=state["token_history"])
                if "team_id" in body:
                    tid = body["team_id"]
                    delta["teams"] = {tid: state["teams"][tid]}
            else:
                delta["plans"] = {str(body["day"]): state["plans"][str(body["day"])]}
        with self.db:
            if checkpoint:
                self.db.execute("UPDATE state SET data=? WHERE id=1", (canonical(dict(state, retries={}, events=[])).decode(),))
                self.db.execute("DELETE FROM journal")
                self.db.execute("DELETE FROM retries")
                self.db.execute("DELETE FROM events")
                self.db.executemany("INSERT INTO retries VALUES (?,?,?)", [
                    (c, k, canonical(r).decode()) for c, records in state["retries"].items() for k, r in records.items()])
                start = 0
            else:
                start = self.event_count
                if new_events:
                    self.db.execute("INSERT INTO journal(data) VALUES (?)", (canonical(delta).decode(),))
                if caller is not None:
                    self.db.execute("INSERT INTO retries VALUES (?,?,?)", (caller, key, canonical(state["retries"][caller][key]).decode()))
            self.db.executemany("INSERT INTO events(data) VALUES (?)", [
                (canonical(e).decode(),) for e in state["events"][start:]])
        self.state = state
        self.event_count = len(state["events"])


def decode_body(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                fail()
            value[key] = item
        return value
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: fail())
    except (ValueError, UnicodeError, RecursionError):
        fail()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        try:
            with self.server.store.lock:
                status, body = self.dispatch()
                # Serialize while locked so later mutations cannot alter an acknowledged response.
                encoded = b"" if status == 204 else canonical(body)
        except Failure as error:
            status, encoded = error.status, canonical(error.body)
        except (ValueError, OverflowError):
            status, encoded = 422, canonical(Failure(422, "validation_failed").body)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        # Early authorization errors may leave an unconsumed or malformed request body.
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self.wfile.write(encoded)

    def read_body(self):
        length_text = self.headers.get("Content-Length", "0")
        if not re.fullmatch(r"[0-9]+", length_text):
            fail()
        length = int(length_text)
        if length > 100_000_000:
            fail()
        return self.rfile.read(length)

    def dispatch(self):
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        state = self.server.store.state
        if self.command == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if path.startswith("/_test/"):
            if self.command == "GET" and path == "/_test/export":
                digest = hmac.new(TRANSFER_KEY, canonical(state), hashlib.sha256).hexdigest()
                return 200, {"format": "exposure-1", "state": state, "signature": digest}
            if self.command == "POST" and path in ("/_test/reset", "/_test/import"):
                body = decode_body(self.read_body())
                if path.endswith("reset"):
                    replacement = reset_state(body)
                else:
                    obj(body, ["format", "state", "signature"])
                    if body["format"] != "exposure-1" or not isinstance(body["state"], dict) or not isinstance(body["signature"], str):
                        fail()
                    if not re.fullmatch(r"[0-9a-f]{64}", body["signature"]):
                        fail()
                    expected = hmac.new(TRANSFER_KEY, canonical(body["state"]), hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(expected, body["signature"]):
                        fail()
                    replacement = body["state"]
                self.server.store.save(replacement, replace=True)
                return 204, None
            fail("not_found", 404)
        auth = self.headers.get("Authorization", "")
        caller = state["tokens"].get(auth[7:]) if auth.startswith("Bearer ") else None
        if caller is None:
            fail("unauthenticated", 401)
        identifier = None
        route = None
        if path in ("/releases", "/advisories", "/tokens", "/plans") and self.command == "POST":
            route = path[1:]
        elif path in ("/exposures", "/summary") and self.command == "GET":
            route = path[1:]
        else:
            match = re.fullmatch(r"/deployments/([^/]+)(?:/(scans|changes))?", path)
            if match and ((match[2] and self.command == "POST") or (not match[2] and self.command == "GET")):
                identifier, route = match[1], match[2] or "deployment"
            else:
                match = re.fullmatch(r"/advisories/([^/]+)(/exploited)?", path)
                if match and ((match[2] and self.command == "POST") or (not match[2] and self.command == "GET")):
                    identifier, route = match[1], "exploited" if match[2] else "advisory"
        allowed = {"releases": ["feed"], "advisories": ["feed"], "exploited": ["feed"],
                   "scans": ["scanner"], "changes": ["ops"], "tokens": ["ops"],
                   "plans": ["ops"], "summary": ["ops"], "advisory": ["ops"],
                   "deployment": ["ops", "team"], "exposures": ["ops", "team"]}
        if route is None:
            fail("not_found", 404)
        role = "team" if caller.startswith("team:") else caller
        if role not in allowed[route]:
            fail("forbidden", 403)
        path_error = None
        if identifier is not None:
            collection = state["deployments"] if route in ("deployment", "scans", "changes") else state["advisories"]
            if identifier not in collection or (role == "team" and collection[identifier]["team_id"] != caller[5:]):
                path_error = Failure(404, "not_found")
        if self.command == "GET":
            if path_error:
                raise path_error
            return self.read(state, route, identifier, caller, parts.query)
        key = self.headers.get("Idempotency-Key")
        valid_key = isinstance(key, str) and 1 <= len(key) <= 200
        try:
            raw = self.read_body()
        except (Failure, ValueError):
            if path_error:
                raise path_error
            fail()
        try:
            body = decode_body(raw)
            fingerprint = canonical(body).decode()
        except Failure as error:
            body, fingerprint = None, "raw:" + raw.hex()
            parse_error = error
        else:
            parse_error = None
        retries = state["retries"].get(caller, {})
        previous = retries.get(key) if valid_key else None
        try:
            if path_error:
                raise path_error
            if parse_error:
                raise parse_error
            validate_body(route, body)
            if not valid_key:
                fail()
            if previous:
                if previous["path"] != path or previous["body"] != fingerprint:
                    fail("idempotency_key_reuse", 409)
                return previous["status"], previous["response"]
            status, response = mutate(state, route, identifier, body)
        except Failure as error:
            status, response = error.status, error.body
            if previous:
                if previous["path"] != path or previous["body"] != fingerprint:
                    return status, response
                return previous["status"], previous["response"]
        if valid_key:
            state["retries"].setdefault(caller, {})[key] = {"path": path, "body": fingerprint,
                "status": status, "response": json.loads(canonical(response))}
            self.server.store.save(state, caller, key)
        return status, response

    def read(self, state, route, identifier, caller, query):
        if route == "deployment":
            return 200, {"deployment": state["deployments"][identifier]}
        if route == "advisory":
            return 200, {"advisory": state["advisories"][identifier]}
        if route == "summary":
            exposures = list(state["exposures"].values())
            return 200, {"day": state["day"], "open_exposures": len(exposures),
                "overdue": sum(state["day"] > e["fix_by"] for e in exposures),
                "exploited_open": sum(state["advisories"][e["advisory_id"]]["exploited_day"] is not None for e in exposures),
                "risk": sum(weight(state, e, state["day"]) for e in exposures)}
        params = parse_qs(query, keep_blank_values=True)
        if params.keys() - {"deployment_id", "limit", "after"} or any(len(v) != 1 for v in params.values()):
            fail()
        dep_id = params.get("deployment_id", [None])[0]
        if dep_id is not None:
            dep = state["deployments"].get(dep_id)
            if dep is None or (caller.startswith("team:") and dep["team_id"] != caller[5:]):
                fail("not_found", 404)
        limit_text = params.get("limit", ["100"])[0]
        if not re.fullmatch(r"[0-9]+", limit_text):
            fail()
        limit = int(limit_text)
        integer(limit, 1, 500)
        after = params.get("after", [None])[0]
        cursor = None
        if after is not None:
            ids = after.split("/")
            if len(ids) != 2 or any(not ID.fullmatch(i) for i in ids):
                fail()
            cursor = tuple(ids)
        exposures = []
        for e in state["exposures"].values():
            if dep_id is not None and e["deployment_id"] != dep_id:
                continue
            if caller.startswith("team:") and state["deployments"][e["deployment_id"]]["team_id"] != caller[5:]:
                continue
            if cursor is not None and (e["deployment_id"], e["advisory_id"]) <= cursor:
                continue
            exposures.append(e)
        exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
        return 200, {"exposures": [exposure_record(state, e) for e in exposures[:limit]],
                     "has_more": len(exposures) > limit}


class Server(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True


if __name__ == "__main__":
    server = Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler)
    server.store = Store(os.environ.get("EXPOSURE_DB", "/data/exposure.sqlite3"))
    server.serve_forever()
