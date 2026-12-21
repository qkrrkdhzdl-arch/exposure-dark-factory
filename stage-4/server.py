"""Exposure stage 4: effective timelines, revisions and accepted risk."""
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit, unquote
from versions import parse, ECOSYSTEMS
from planner import make_plan as dependency_plan
import copy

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


def version(value, ecosystem="plain"):
    try:
        return parse(value, ecosystem)
    except ValueError:
        fail()


def package_key(record):
    return record.get("ecosystem", "plain") + "/" + record["package"]


def released(state, record):
    target = version(record["version"], record.get("ecosystem", "plain"))
    return next((v for v in state["releases"].get(package_key(record), {})
                 if version(v, record.get("ecosystem", "plain")) == target), None)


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
    state = {"teams": {}, "deployments": {}, "tokens": {}, "token_history": [], "day": 0,
            "releases": {}, "advisories": {}, "exposures": {}, "plans": {}, "retries": {}, "events": [],
            "yanks": {}, "freezes": [], "requirements": {}, "history_floor": 0,
            "history_base": None, "history_start": 0, "scan_floor": 0, "known_floor": 0,
            "acceptances": []}
    state["history_base"] = history_base(state)
    return state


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
    state["history_base"] = history_base(state)
    return state


def history_base(state):
    return copy.deepcopy({k: v for k, v in state.items() if k not in ("history_base", "events", "retries")})


def historical(state, day, known=None, deployment=None):
    if day < state["history_floor"] or day > state["day"]:
        fail()
    if known is not None and (known < max(day, state["known_floor"]) or known > state["day"]):
        fail()
    past = copy.deepcopy(state["history_base"])
    if past is None:
        past = history_base(state)
    past.update(events=[], retries={}, history_base=None)
    if deployment is not None:
        past["deployments"] = {deployment: past["deployments"][deployment]}
        past["exposures"] = {k: e for k, e in past["exposures"].items() if e["deployment_id"] == deployment}
    events = []
    for sequence, event in enumerate(state["events"][state["history_start"]:]):
        if known is not None and event["body"]["day"] > known:
            break
        events.append((event["body"]["day"], sequence, event))
    for effective_day, _, event in sorted(events, key=lambda item: item[:2]):
        if effective_day > day:
            break
        apply_event(past, event["route"], event["id"], event["body"])
    # Later knowledge can establish exploitation at an earlier effective day.
    for _, _, event in events:
        if event["route"] == "exploited" and event["id"] in past["advisories"]:
            past["advisories"][event["id"]]["exploited_day"] = event["body"].get("since", event["body"]["day"])
    past["day"] = day
    deadlines(past)
    return past


def apply_event(state, route, identifier, body):
    day = body["day"]
    if route == "releases":
        state["releases"].setdefault(package_key(body), {})[body["version"]] = day
        state["requirements"].setdefault(package_key(body), {})[body["version"]] = body.get("requires", [])
    elif route == "advisories":
        advisory = {k: v for k, v in body.items() if k != "day"}
        advisory.update(ecosystem=body.get("ecosystem", "plain"), published_day=day,
                        exploited_day=None, amended_day=None, withdrawn_day=None)
        state["advisories"][body["advisory_id"]] = advisory
        for dep in state["deployments"].values():
            refresh(state, dep, advisory, day)
    elif route in ("amendments", "withdrawal"):
        advisory = state["advisories"][identifier]
        if route == "amendments":
            advisory.update({k: v for k, v in body.items() if k != "day"})
            advisory["amended_day"] = day
        else:
            advisory["withdrawn_day"] = day
        for dep in state["deployments"].values():
            refresh(state, dep, advisory, day)
    elif route in ("scans", "changes") and identifier in state["deployments"]:
        dep = state["deployments"][identifier]
        if route == "scans":
            dep["packages"] = sorted([dict(p, ecosystem=p.get("ecosystem", "plain")) for p in body["packages"]], key=package_key)
            dep["last_scan_day"] = day
            for advisory in state["advisories"].values():
                refresh(state, dep, advisory, day)
        else:
            dep.update({k: v for k, v in body.items() if k != "day"})
    elif route == "acceptances":
        state["acceptances"].append({"deployment_id": body["deployment_id"], "advisory_id": body["advisory_id"],
                                     "from": day, "until": body["until"]})
    elif route == "freezes":
        state["freezes"].append(body)
    elif route == "yanks":
        state["yanks"].setdefault(package_key(body), {})[body["version"]] = day


def accepted_until(state, exposure, day):
    return max((a["until"] for a in state["acceptances"] if a["deployment_id"] == exposure["deployment_id"]
                and a["advisory_id"] == exposure["advisory_id"] and a["from"] <= day <= a["until"]), default=None)


def deadlines(state):
    for exposure in state["exposures"].values():
        severity = state["advisories"][exposure["advisory_id"]]["severity"]
        exposure["fix_by"] = exposure["opened_day"] + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)


def provenance(state, dep):
    packages = {package_key(p): p for p in dep["packages"]}
    edges = {}
    incoming = set()
    for key, package in packages.items():
        spelling = released(state, package)
        eco = package.get("ecosystem", "plain")
        edges[key] = [eco + "/" + r["package"] for r in state["requirements"].get(key, {}).get(spelling, [])
                      if eco + "/" + r["package"] in packages]
        incoming.update(edges[key])
    via = {key: [] for key in packages}
    for root in sorted(packages.keys() - incoming):
        todo, seen = [root], set()
        while todo:
            key = todo.pop()
            if key in seen:
                continue
            seen.add(key)
            via[key].append(root.split("/", 1)[1])
            todo.extend(edges[key])
    return via


def affected(advisory, ver):
    if advisory.get("withdrawn_day") is not None:
        return False
    eco = advisory.get("ecosystem", "plain")
    v = version(ver, eco)
    return any((r["introduced"] is None or v >= version(r["introduced"], eco)) and
               (r["fixed"] is None or v < version(r["fixed"], eco)) for r in advisory["ranges"])


def refresh(state, dep, advisory, day):
    key = dep["deployment_id"] + "/" + advisory["advisory_id"]
    ver = next((p["version"] for p in dep["packages"] if package_key(p) == package_key(advisory)), None)
    if ver is not None and affected(advisory, ver):
        if key not in state["exposures"]:
            sev = advisory["severity"]
            deadline = 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180
            state["exposures"][key] = {"deployment_id": dep["deployment_id"],
                "advisory_id": advisory["advisory_id"], "package": advisory["package"],
                "ecosystem": advisory.get("ecosystem", "plain"), "version": ver, "opened_day": day, "fix_by": day + deadline}
        else:
            state["exposures"][key]["version"] = ver
    else:
        state["exposures"].pop(key, None)


def exposure_record(state, exposure):
    via = provenance(state, state["deployments"][exposure["deployment_id"]])
    until = accepted_until(state, exposure, state["day"])
    exploited = state["advisories"][exposure["advisory_id"]]["exploited_day"]
    return dict(exposure, via=via.get(package_key(exposure), []), exploited=exploited is not None and exploited <= state["day"],
                accepted_until=until, overdue=until is None and state["day"] > exposure["fix_by"])


def weight(state, exposure, day):
    if accepted_until(state, exposure, day) is not None:
        return 0
    advisory = state["advisories"][exposure["advisory_id"]]
    exploited = advisory["exploited_day"]
    return (state["deployments"][exposure["deployment_id"]]["criticality"] * advisory["severity"] *
            (10 if exploited is not None and exploited <= day else 1) *
            (5 if day > exposure["fix_by"] else 1))


def make_plan(state, day, slots):
    groups = {}
    frozen = {f["deployment_id"] for f in state["freezes"] if f["from"] <= day <= f["until"]}
    for exposure in state["exposures"].values():
        dep = state["deployments"][exposure["deployment_id"]]
        if day % 7 in dep["windows"] and dep["deployment_id"] not in frozen:
            groups.setdefault((dep["deployment_id"], package_key(exposure)), []).append(exposure)
    release_options = {}
    rankings = {}
    candidates = []
    for (dep_id, package), exposures in groups.items():
        eco, name = package.split("/", 1)
        current = version(exposures[0]["version"], eco)
        if package not in release_options:
            ranges = {a["advisory_id"]: [(version(r["introduced"], eco) if r["introduced"] is not None else None,
                version(r["fixed"], eco) if r["fixed"] is not None else None) for r in a["ranges"]]
                for a in state["advisories"].values() if package_key(a) == package}
            options = []
            for ver in sorted(state["releases"].get(package, {}), key=lambda v: version(v, eco)):
                if ver in state["yanks"].get(package, {}):
                    continue
                numeric = version(ver, eco)
                closed = frozenset(aid for aid, intervals in ranges.items() if not any(
                    (low is None or numeric >= low) and (high is None or numeric < high)
                    for low, high in intervals))
                options.append((numeric, ver, closed))
            release_options[package] = options
        # Reuse assessments and rankings only inside this plan; deadlines and weights remain current.
        weighted = tuple(sorted((e["advisory_id"], weight(state, e, day)) for e in exposures))
        signature = (package, current, weighted)
        if signature not in rankings:
            choices = []
            for numeric, ver, closed in release_options[package]:
                if numeric <= current:
                    continue
                weights = [w for aid, w in weighted if aid in closed]
                if not weights:
                    continue
                rank = (sum(weights), len(weights))
                choices.append((-rank[0], -rank[1], numeric, ver))
            rankings[signature] = sorted(choices)
        for score, count, numeric, ver in (rankings[signature][:1] if eco == "plain" else rankings[signature]):
            candidates.append((score, count, dep_id, package, numeric, ver))
    candidates.sort()
    upgrades, used, selected = [], set(), set()
    for _, _, dep_id, package, numeric, ver in candidates:
        if (dep_id, package) in selected:
            continue
        eco, name = package.split("/", 1)
        slot = (eco, name, dep_id) if eco == "plain" else (eco, name, numeric)
        if slot not in used and len(used) >= slots:
            continue
        used.add(slot)
        selected.add((dep_id, package))
        upgrades.append({"deployment_id": dep_id, "ecosystem": eco, "package": name, "version": ver})
    return {"day": day, "slots": slots, "upgrades": upgrades}


def validate_body(route, body, ecosystem="plain"):
    fields = {"releases": (["package", "version", "day"], []),
              "advisories": (["advisory_id", "package", "ranges", "severity", "likelihood", "day"], []),
               "exploited": (["day"], ["since"]), "scans": (["day", "packages"], []),
               "amendments": (["day"], ["ranges", "severity"]), "withdrawal": (["day"], []),
               "acceptances": (["deployment_id", "advisory_id", "until", "day"], []),
              "changes": (["day"], ["criticality", "windows"]),
              "plans": (["day", "slots"], []), "tokens": (["day", "token"], ["role", "team_id"]),
              "yanks": (["package", "version", "day"], ["ecosystem"]),
              "freezes": (["deployment_id", "from", "until", "day"], [])}
    if route in ("releases", "advisories"):
        fields[route][1].append("ecosystem")
    if route == "releases":
        fields[route][1].append("requires")
    obj(body, *fields[route])
    integer(body["day"])
    eco = body.get("ecosystem", ecosystem)
    if route in ("releases", "advisories", "yanks"):
        if eco not in ECOSYSTEMS:
            fail()
        text(body["package"], PACKAGE)
    if route in ("releases", "yanks"):
        version(body["version"], eco)
        if route == "releases":
            requirements = body.get("requires", [])
            if not isinstance(requirements, list) or len(requirements) > 10:
                fail()
            names = set()
            for requirement in requirements:
                obj(requirement, ["package", "range"])
                text(requirement["package"], PACKAGE)
                if requirement["package"] == body["package"] or requirement["package"] in names:
                    fail()
                names.add(requirement["package"])
                interval = requirement["range"]
                obj(interval, ["introduced", "fixed"])
                for bound in interval.values():
                    if bound is not None:
                        version(bound, eco)
                if interval["introduced"] is not None and interval["fixed"] is not None and version(interval["introduced"], eco) >= version(interval["fixed"], eco):
                    fail()
    elif route in ("advisories", "amendments"):
        if route == "advisories":
            text(body["advisory_id"], ID)
            integer(body["likelihood"], 0, 1000)
        elif len(body) < 2:
            fail()
        if "severity" in body:
            integer(body["severity"], 0, 100)
        if "ranges" not in body:
            return
        if not isinstance(body["ranges"], list) or not 1 <= len(body["ranges"]) <= 10:
            fail()
        for r in body["ranges"]:
            obj(r, ["introduced", "fixed"])
            for field in ("introduced", "fixed"):
                if r[field] is not None:
                    version(r[field], eco)
            if r["introduced"] is not None and r["fixed"] is not None and version(r["introduced"], eco) >= version(r["fixed"], eco):
                fail()
    elif route == "scans":
        if not isinstance(body["packages"], list):
            fail()
        names = set()
        for package in body["packages"]:
            obj(package, ["package", "version"], ["ecosystem"])
            text(package["package"], PACKAGE)
            version(package["version"], package.get("ecosystem", "plain"))
            if package_key(package) in names:
                fail()
            names.add(package_key(package))
    elif route == "changes":
        if len(body) < 2:
            fail()
        if "criticality" in body:
            integer(body["criticality"], 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif route == "plans":
        integer(body["slots"], 0, 1000)
    elif route == "exploited" and "since" in body:
        integer(body["since"], 0, body["day"])
    elif route == "acceptances":
        text(body["deployment_id"], ID)
        text(body["advisory_id"], ID)
        integer(body["until"], body["day"])
    elif route == "freezes":
        text(body["deployment_id"], ID)
        integer(body["from"], body["day"])
        integer(body["until"], body["from"])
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
    late = route == "scans" and day < state["day"]
    minimum = max(state["scan_floor"], state["day"] - 14) if route == "scans" else state["day"]
    if day < minimum:
        fail("stale_time", 409)
    if route == "releases":
        if released(state, body) is not None:
            fail("already_released", 409)
        state["releases"].setdefault(package_key(body), {})[body["version"]] = day
        state["requirements"].setdefault(package_key(body), {})[body["version"]] = body.get("requires", [])
        result = (201, {"release": dict(body, ecosystem=body.get("ecosystem", "plain"), requires=body.get("requires", []))})
    elif route == "yanks":
        spelling = released(state, body)
        if spelling is None:
            fail("unknown_release", 409)
        if spelling in state["yanks"].get(package_key(body), {}):
            fail("already_yanked", 409)
        state["yanks"].setdefault(package_key(body), {})[spelling] = day
        result = (200, {"yank": dict(body, ecosystem=body.get("ecosystem", "plain"), version=spelling)})
    elif route == "freezes":
        dep = state["deployments"].get(body["deployment_id"])
        if dep is None:
            fail("not_found", 404)
        state["freezes"].append(body)
        result = (201, {"freeze": body})
    elif route == "advisories":
        if body["advisory_id"] in state["advisories"]:
            fail("already_exists", 409)
        advisory = {k: v for k, v in body.items() if k != "day"}
        advisory["ecosystem"] = body.get("ecosystem", "plain")
        advisory.update(published_day=day, exploited_day=None, amended_day=None, withdrawn_day=None)
        state["advisories"][body["advisory_id"]] = advisory
        for dep in state["deployments"].values():
            refresh(state, dep, advisory, day)
        result = (201, {"advisory": advisory})
    elif route in ("exploited", "amendments", "withdrawal"):
        advisory = state["advisories"][identifier]
        if advisory["withdrawn_day"] is not None:
            fail("withdrawn", 409)
        if route == "exploited":
            if advisory["exploited_day"] is not None:
                fail("already_exploited", 409)
            since = body.get("since", day)
            if since < advisory["published_day"]:
                fail("before_publication", 409)
            advisory["exploited_day"] = since
        else:
            apply_event(state, route, identifier, body)
        result = (200, {"advisory": advisory})
    elif route == "acceptances":
        if body["deployment_id"] + "/" + body["advisory_id"] not in state["exposures"]:
            fail("not_exposed", 409)
        apply_event(state, route, identifier, body)
        result = (201, {"acceptance": state["acceptances"][-1]})
    elif route in ("scans", "changes"):
        dep = state["deployments"][identifier]
        if route == "scans":
            for package in body["packages"]:
                if released(state, package) is None:
                    fail("unknown_release", 409)
            if not late:
                apply_event(state, route, identifier, body)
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
        planned = dependency_plan(state, day, body["slots"])
        state["plans"][str(day)] = planned
        result = (201, {"plan": planned})
    state["day"] = max(state["day"], day)
    state["events"].append({"route": route, "id": identifier, "body": body})
    if late:
        rebuilt = historical(state, state["day"], deployment=identifier)
        state["deployments"][identifier] = rebuilt["deployments"][identifier]
        state["exposures"] = {k: e for k, e in state["exposures"].items() if e["deployment_id"] != identifier}
        state["exposures"].update(rebuilt["exposures"])
        result = (200, {"deployment": state["deployments"][identifier]})
    if route == "amendments":
        deadlines(state)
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
        self.db.execute("INSERT OR IGNORE INTO state VALUES (1, ?)", (canonical(empty_state()).decode(),))
        self.db.commit()
        self.state = json.loads(self.db.execute("SELECT data FROM state WHERE id=1").fetchone()[0])
        for caller, key, data in self.db.execute("SELECT caller,key,data FROM retries"):
            self.state["retries"].setdefault(caller, {})[key] = json.loads(data)
        self.state["events"] = [json.loads(row[0]) for row in self.db.execute("SELECT data FROM events ORDER BY id")]
        self.event_count = len(self.state["events"])

    def save(self, state, caller=None, key=None, replace=False):
        # History grows throughout a quarter; persist only new history, not its entire prefix.
        core = dict(state, retries={}, events=[])
        with self.db:
            self.db.execute("UPDATE state SET data=? WHERE id=1", (canonical(core).decode(),))
            if replace:
                self.db.execute("DELETE FROM retries")
                self.db.execute("DELETE FROM events")
                self.db.executemany("INSERT INTO retries VALUES (?,?,?)", [
                    (c, k, canonical(r).decode()) for c, records in state["retries"].items() for k, r in records.items()])
                start = 0
            else:
                start = self.event_count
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


def migrate(state):
    state["releases"] = {"plain/" + name: records for name, records in state["releases"].items()}
    for dep in state["deployments"].values():
        for package in dep["packages"]:
            package["ecosystem"] = "plain"
    for collection in ("advisories", "exposures"):
        for record in state[collection].values():
            record["ecosystem"] = "plain"
    for planned in state["plans"].values():
        for upgrade in planned["upgrades"]:
            upgrade["ecosystem"] = "plain"
    state.update(yanks={}, freezes=[])
    return state


def transfer_signature(state, format_name):
    payload = state if format_name == "exposure-1" else {"format": format_name, "state": state}
    return hmac.new(TRANSFER_KEY, canonical(payload), hashlib.sha256).hexdigest()


def recognize_state(state, legacy):
    required = set(empty_state()) - {"requirements", "history_floor", "history_base", "history_start", "acceptances", "scan_floor", "known_floor"} - ({"yanks", "freezes"} if legacy else set())
    obj(state, required)
    integer(state["day"])
    for name in ("teams", "deployments", "tokens", "releases", "advisories", "exposures", "plans", "retries"):
        if not isinstance(state[name], dict):
            fail()
    for name in ("token_history", "events") + (() if legacy else ("freezes",)):
        if not isinstance(state[name], list):
            fail()
    if not legacy and not isinstance(state["yanks"], dict):
        fail()
    for name, releases in state["releases"].items():
        if legacy:
            text(name, PACKAGE)
            eco = "plain"
        else:
            parts = name.split("/")
            if len(parts) != 2 or parts[0] not in ECOSYSTEMS:
                fail()
            eco, package = parts
            text(package, PACKAGE)
        if not isinstance(releases, dict):
            fail()
        for ver, day in releases.items():
            version(ver, eco)
            integer(day)
    def package_record(record):
        if not isinstance(record, dict) or ("ecosystem" in record) == legacy:
            fail()
        eco = record.get("ecosystem", "plain")
        if eco not in ECOSYSTEMS:
            fail()
        text(record.get("package"), PACKAGE)
        if "version" in record:
            version(record["version"], eco)
    for dep in state["deployments"].values():
        obj(dep, ["deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"])
        text(dep["deployment_id"], ID)
        text(dep["team_id"], ID)
        integer(dep["criticality"], 1, 5)
        windows(dep["windows"])
        if not isinstance(dep["packages"], list):
            fail()
        for record in dep["packages"]:
            obj(record, ["package", "version"] + ([] if legacy else ["ecosystem"]))
            package_record(record)
    for advisory in state["advisories"].values():
        obj(advisory, ["advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"] +
            ([] if legacy else ["ecosystem"]))
        package_record(advisory)
        validate_body("advisories", {k: v for k, v in dict(advisory, day=advisory["published_day"]).items()
                                    if k not in ("published_day", "exploited_day")})
    for exposure in state["exposures"].values():
        obj(exposure, ["deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"] +
            ([] if legacy else ["ecosystem"]))
        package_record(exposure)
        integer(exposure["opened_day"])
        integer(exposure["fix_by"])
    for planned in state["plans"].values():
        obj(planned, ["day", "slots", "upgrades"])
        integer(planned["day"])
        integer(planned["slots"], 0, 1000)
        if not isinstance(planned["upgrades"], list):
            fail()
        for upgrade in planned["upgrades"]:
            obj(upgrade, ["deployment_id", "package", "version"] + ([] if legacy else ["ecosystem"]))
            package_record(upgrade)
    for records in state["retries"].values():
        if not isinstance(records, dict):
            fail()
        for record in records.values():
            obj(record, ["path", "body", "status", "response"])
            text(record["path"])
            text(record["body"])
            integer(record["status"], 100, 599)
    if not legacy:
        for freeze in state["freezes"]:
            validate_body("freezes", freeze)


def import_state(document):
    state, format_name = document["state"], document["format"]
    if format_name in ("exposure-3", "exposure-4"):
        obj(state, set(empty_state()) - ({"acceptances", "scan_floor", "known_floor"} if format_name == "exposure-3" else set()))
        core = {k: v for k, v in state.items() if k not in ("requirements", "history_floor", "history_base", "history_start", "acceptances", "scan_floor", "known_floor")}
        if format_name == "exposure-4":
            core["advisories"] = {k: {field: value for field, value in a.items() if field not in ("amended_day", "withdrawn_day")}
                                  for k, a in state["advisories"].items()}
            integer(state["scan_floor"], 0, state["day"])
            integer(state["known_floor"], 0, state["day"])
            if not isinstance(state["acceptances"], list):
                fail()
            for acceptance in state["acceptances"]:
                obj(acceptance, ["deployment_id", "advisory_id", "from", "until"])
                validate_body("acceptances", {"deployment_id": acceptance["deployment_id"], "advisory_id": acceptance["advisory_id"],
                                              "day": acceptance["from"], "until": acceptance["until"]})
            for advisory in state["advisories"].values():
                for field in ("amended_day", "withdrawn_day"):
                    if field not in advisory:
                        fail()
                    if advisory[field] is not None:
                        integer(advisory[field], advisory["published_day"], state["day"])
        recognize_state(core, False)
        integer(state["history_floor"], 0, state["day"])
        integer(state["history_start"], 0, len(state["events"]))
        if not isinstance(state["history_base"], dict) or not isinstance(state["requirements"], dict):
            fail()
    else:
        recognize_state(state, format_name == "exposure-1")
        if format_name == "exposure-1":
            state = migrate(state)
        state.update(requirements={}, history_floor=state["day"], history_start=len(state["events"]), history_base=None)
        state["history_base"] = history_base(state)
    if format_name != "exposure-4":
        state.update(acceptances=[], scan_floor=state["day"], known_floor=state["day"])
        for target in (state, state["history_base"]):
            target.update(acceptances=[], scan_floor=state["day"], known_floor=state["day"])
            for advisory in target["advisories"].values():
                advisory.update(amended_day=None, withdrawn_day=None)
        deadlines(state)
    return state


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        body = None
        try:
            with self.server.store.lock:
                status, body = self.dispatch()
                # Serialize while locked so later mutations cannot alter an acknowledged response.
                encoded = body if isinstance(body, bytes) else b"" if status == 204 else canonical(body)
        except Failure as error:
            status, encoded = error.status, canonical(error.body)
        except (ValueError, OverflowError):
            status, encoded = 422, canonical(Failure(422, "validation_failed").body)
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if isinstance(body, bytes) else "application/json")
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
        if self.command == "GET" and path == "/dashboard":
            with open(os.path.join(os.path.dirname(__file__), "dashboard.html"), "rb") as page:
                return 200, page.read()
        if self.command == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if path.startswith("/_test/"):
            if self.command == "GET" and path == "/_test/export":
                digest = transfer_signature(state, "exposure-4")
                return 200, {"format": "exposure-4", "state": state, "signature": digest}
            if self.command == "POST" and path in ("/_test/reset", "/_test/import"):
                body = decode_body(self.read_body())
                if path.endswith("reset"):
                    replacement = reset_state(body)
                else:
                    obj(body, ["format", "state", "signature"])
                    if body["format"] not in ("exposure-1", "exposure-2", "exposure-3", "exposure-4") or not isinstance(body["state"], dict) or not isinstance(body["signature"], str):
                        fail()
                    if not re.fullmatch(r"[0-9a-f]{64}", body["signature"]):
                        fail()
                    expected = transfer_signature(body["state"], body["format"])
                    if not hmac.compare_digest(expected, body["signature"]):
                        fail()
                    replacement = import_state(body)
                self.server.store.save(replacement, replace=True)
                return 204, None
            fail("not_found", 404)
        auth = self.headers.get("Authorization", "")
        caller = state["tokens"].get(auth[7:]) if auth.startswith("Bearer ") else None
        if caller is None:
            fail("unauthenticated", 401)
        identifier = None
        route = None
        if path in ("/releases", "/advisories", "/tokens", "/plans", "/yanks", "/freezes", "/acceptances") and self.command == "POST":
            route = path[1:]
        elif path in ("/exposures", "/summary") and self.command == "GET":
            route = path[1:]
        else:
            match = re.fullmatch(r"/deployments/([^/]+)(?:/(scans|changes))?", path)
            if match and ((match[2] and self.command == "POST") or (not match[2] and self.command == "GET")):
                identifier, route = match[1], match[2] or "deployment"
            else:
                match = re.fullmatch(r"/advisories/([^/]+)(?:/(exploited|amendments|withdrawal))?", path)
                if match and ((match[2] and self.command == "POST") or (not match[2] and self.command == "GET")):
                    identifier, route = match[1], match[2] or "advisory"
        allowed = {"releases": ["feed"], "advisories": ["feed"], "exploited": ["feed"],
                   "amendments": ["feed"], "withdrawal": ["feed"], "acceptances": ["team", "ops"],
                   "yanks": ["feed"], "freezes": ["team", "ops"],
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
            validate_body(route, body, state["advisories"][identifier]["ecosystem"] if route == "amendments" else "plain")
            if route in ("freezes", "acceptances"):
                dep = state["deployments"].get(body["deployment_id"])
                if dep is None or (role == "team" and dep["team_id"] != caller[5:]):
                    fail("not_found", 404)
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
        params = parse_qs(query, keep_blank_values=True)
        if route in ("deployment", "summary"):
            if params.keys() - ({"as_of", "known"} if route == "summary" else {"as_of"}) or any(len(v) != 1 for v in params.values()):
                fail()
            if "as_of" in params:
                value = params["as_of"][0]
                if not re.fullmatch(r"[0-9]+", value):
                    fail()
                day = int(value)
                integer(day, state["history_floor"], state["day"])
                known = None
                if "known" in params:
                    if not re.fullmatch(r"[0-9]+", params["known"][0]):
                        fail()
                    known = int(params["known"][0])
                state = historical(state, day, known)
            elif "known" in params:
                fail()
        if route == "deployment":
            return 200, {"deployment": state["deployments"][identifier]}
        if route == "advisory":
            return 200, {"advisory": state["advisories"][identifier]}
        if route == "summary":
            exposures = list(state["exposures"].values())
            return 200, {"day": state["day"], "open_exposures": len(exposures),
                "overdue": sum(state["day"] > e["fix_by"] and accepted_until(state, e, state["day"]) is None for e in exposures),
                "exploited_open": sum(state["advisories"][e["advisory_id"]]["exploited_day"] is not None and
                                      state["advisories"][e["advisory_id"]]["exploited_day"] <= state["day"] for e in exposures),
                "risk": sum(weight(state, e, state["day"]) for e in exposures)}
        if params.keys() - {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"} or any(len(v) != 1 for v in params.values()):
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
        eco = params.get("ecosystem", [None])[0]
        if eco is not None and eco not in ECOSYSTEMS:
            fail()
        after = params.get("after", [None])[0]
        cursor = None
        if after is not None:
            ids = after.split("/")
            if len(ids) != 2 or any(not ID.fullmatch(i) for i in ids):
                fail()
            cursor = tuple(ids)
        if "as_of" in params:
            value = params["as_of"][0]
            if not re.fullmatch(r"[0-9]+", value):
                fail()
            day = int(value)
            integer(day, state["history_floor"], state["day"])
            known = None
            if "known" in params:
                if not re.fullmatch(r"[0-9]+", params["known"][0]):
                    fail()
                known = int(params["known"][0])
            state = historical(state, day, known)
        elif "known" in params:
            fail()
        exposures = []
        for e in state["exposures"].values():
            if eco is not None and e["ecosystem"] != eco:
                continue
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
