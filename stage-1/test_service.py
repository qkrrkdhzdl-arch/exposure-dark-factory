import concurrent.futures
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import server


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.start()
        self.assertEqual(self.request("/_test/reset", {"teams": [
            {"team_id": "t1", "token": "team1"}, {"team_id": "t2", "token": "team2"}],
            "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0]}],
            "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"})[0], 204)

    def start(self):
        self.process = subprocess.Popen([sys.executable, "server.py"], cwd=os.path.dirname(__file__),
            env=dict(os.environ, PORT=str(self.port), EXPOSURE_DB=self.temp.name + "/state.db"))
        for _ in range(100):
            try:
                self.request("/health")
                return
            except OSError:
                time.sleep(.02)
        self.fail("service did not start")

    def tearDown(self):
        self.process.kill()
        self.process.wait()
        self.temp.cleanup()

    def request(self, path, body=None, token="ops", key="key", raw=None):
        data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}" + path, data=data,
            headers={"Authorization": "Bearer " + token, "Idempotency-Key": key})
        try:
            response = urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            content = response.read()
            return response.status, json.loads(content) if content else None

    def release(self, ver, day=0):
        result = self.request("/releases", {"package": "libz", "version": ver, "day": day}, "feed", ver)
        self.assertEqual(result[0], 201)

    def advisory(self):
        self.assertEqual(self.request("/advisories", {"advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.10.0"}], "severity": 90,
            "likelihood": 120, "day": 0}, "feed", "advisory")[0], 201)

    def scan(self, ver, day, key):
        packages = [] if ver is None else [{"package": "libz", "version": ver}]
        return self.request("/deployments/d1/scans", {"day": day, "packages": packages}, "scanner", key)

    def test_exposure_lifecycle_and_plan(self):
        for ver in ("1.0.0", "1.9.0", "1.10.0"):
            self.release(ver)
        self.advisory()
        self.assertEqual(self.scan("1.0.0", 0, "scan0")[0], 200)
        self.scan("1.9.0", 3, "scan3")
        exposure = self.request("/exposures")[1]["exposures"][0]
        self.assertEqual((exposure["opened_day"], exposure["fix_by"], exposure["version"]), (0, 7, "1.9.0"))
        self.request("/deployments/d1/changes", {"day": 8, "criticality": 5}, key="change")
        self.request("/advisories/A1/exploited", {"day": 8}, "feed", "exploited")
        self.assertEqual(self.request("/summary")[1]["risk"], 22500)
        planned = self.request("/plans", {"day": 8, "slots": 10}, key="plan")[1]["plan"]
        self.assertEqual(planned["upgrades"], [{"deployment_id": "d1", "package": "libz", "version": "1.10.0"}])
        self.assertEqual(len(self.request("/exposures")[1]["exposures"]), 1)
        self.scan("1.10.0", 8, "fix")
        self.assertEqual(self.request("/summary")[1]["open_exposures"], 0)
        self.scan("1.0.0", 9, "reopen")
        self.assertEqual(self.request("/exposures")[1]["exposures"][0]["fix_by"], 16)

    def test_retry_rotation_transfer_and_crash(self):
        self.release("1.0.0")
        refused = self.scan("2.0.0", 0, "refused")
        self.assertEqual(refused[1]["error"]["code"], "unknown_release")
        self.release("2.0.0", 1)
        self.assertEqual(self.scan("2.0.0", 0, "refused"), refused)
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        old = self.request("/releases", body, "feed", "1.0.0")
        self.request("/tokens", {"role": "feed", "token": "newfeed", "day": 1}, key="rotate")
        self.assertEqual(self.request("/releases", dict(reversed(list(body.items()))), "newfeed", "1.0.0"), old)
        self.assertEqual(self.request("/releases", {}, "feed")[0], 401)
        taken = self.request("/tokens", {"role": "scanner", "token": "feed", "day": 1}, key="taken")
        self.assertEqual(taken[1]["error"]["code"], "token_taken")
        exported = self.request("/_test/export")[1]
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/_test/export")[1], exported)
        self.assertEqual(self.request("/_test/import", exported)[0], 204)
        exported["state"]["day"] = 99
        self.assertEqual(self.request("/_test/import", exported)[0], 422)
        self.assertEqual(self.request("/summary")[1]["day"], 1)

    def test_validation_order_and_concurrency(self):
        self.assertEqual(self.request("/deployments/unknown/scans", {}, "ops")[0], 403)
        self.assertEqual(self.request("/deployments/unknown/scans", {}, "scanner")[0], 404)
        self.assertEqual(self.request("/deployments/d2", token="team1")[0], 404)
        for i, ver in enumerate(("01.0.0", "1.0", "1.0.0-beta", "1000000000.0.0")):
            self.assertEqual(self.request("/releases", {"package": "libz", "version": ver, "day": 0}, "feed", str(i))[0], 422)
        self.assertEqual(self.request("/releases", raw=b'{"day":0,"day":1}', token="feed", key="raw")[0], 422)
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(lambda _: self.request("/releases", body, "feed", "parallel"), range(50)))
        self.assertTrue(all(r == results[0] and r[0] == 201 for r in results))
        self.assertEqual(self.request("/releases", dict(body, day=1), "feed", "parallel")[1]["error"]["code"], "idempotency_key_reuse")
        self.assertEqual(self.request("/summary")[1]["day"], 0)
        self.assertEqual(self.request("/exposures?limit=0")[0], 422)
        self.assertEqual(self.request("/exposures?after=d1/not/valid")[0], 422)
        self.assertEqual(self.request("/_test/reset", {"teams": []})[0], 422)
        self.assertEqual(self.request("/deployments/d1")[0], 200)

    def test_shared_assessments_match_original_policy(self):
        state = server.empty_state()
        state["releases"] = {"p": {v: 0 for v in ("1.0.0", "1.9.0", "1.10.0", "2.0.0")}}
        for aid, severity, exploited, ranges in (
            ("A", 90, 0, [{"introduced": None, "fixed": "1.10.0"}]),
            ("B", 0, None, [{"introduced": None, "fixed": "1.9.0"},
                             {"introduced": "1.10.0", "fixed": "2.0.0"}]),
            ("C", 50, None, [{"introduced": None, "fixed": None}])):
            state["advisories"][aid] = {"advisory_id": aid, "package": "p", "severity": severity,
                "exploited_day": exploited, "ranges": ranges}
        for i in range(6):
            dep = {"deployment_id": str(i), "criticality": i % 5 + 1, "windows": [0] if i != 5 else [1],
                   "packages": [{"package": "p", "version": "1.0.0"}]}
            state["deployments"][str(i)] = dep
            for advisory in state["advisories"].values():
                server.refresh(state, dep, advisory, i)
        expected = []
        for dep in state["deployments"].values():
            if 0 not in dep["windows"]:
                continue
            exposures = [e for e in state["exposures"].values() if e["deployment_id"] == dep["deployment_id"]]
            best = None
            for ver in sorted(state["releases"]["p"], key=server.version):
                if server.version(ver) <= server.version("1.0.0"):
                    continue
                closed = [e for e in exposures if not server.affected(state["advisories"][e["advisory_id"]], ver)]
                if not closed:
                    continue
                rank = (sum(server.weight(state, e, 14) for e in closed), len(closed))
                if best is None or rank > best[0]:
                    best = (rank, ver)
            if best:
                expected.append((-best[0][0], -best[0][1], dep["deployment_id"], "p", best[1]))
        expected.sort()
        for slots in (0, 1, 3, 1000):
            planned = server.make_plan(state, 14, slots)
            self.assertEqual(planned["upgrades"], [{"deployment_id": d, "package": p, "version": v}
                for _, _, d, p, v in expected[:slots]])

    def test_unknown_path_refusal_replays_after_creation_and_restart(self):
        original = self.request("/advisories/A1/exploited", {"day": 0}, "feed", "missing")
        self.assertEqual(original[0], 404)
        self.advisory()
        self.assertEqual(self.request("/advisories/A1/exploited", {"day": 0}, "feed", "missing"), original)
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/advisories/A1/exploited", {"day": 0}, "feed", "missing"), original)
        self.assertIsNone(self.request("/advisories/A1")[1]["advisory"]["exploited_day"])

    def test_adversarial_import_signatures_do_not_mutate(self):
        exported = self.request("/_test/export")[1]
        for signature in ("\u00e9", "", "a" * 63, "g" * 64, "0" * 64, 0, None, []):
            result = self.request("/_test/import", dict(exported, signature=signature))
            self.assertEqual(result[0], 422)
            self.assertEqual(result[1]["error"]["code"], "validation_failed")
            self.assertEqual(self.request("/_test/export")[1], exported)
        self.assertEqual(self.request("/_test/import", exported)[0], 204)

    def test_framing_validation_follows_authorization_and_path(self):
        for token, path, expected in ((None, "/releases", 401), ("unknown", "/releases", 401),
                ("scanner", "/releases", 403), ("feed", "/releases", 422),
                ("scanner", "/deployments/unknown/scans", 404)):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            headers = {"Content-Length": "invalid", "Idempotency-Key": "framing"}
            if token is not None:
                headers["Authorization"] = "Bearer " + token
            connection.request("POST", path, headers=headers)
            response = connection.getresponse()
            self.assertEqual(response.status, expected)
            self.assertIn("error", json.loads(response.read()))
            connection.close()
        self.assertEqual(self.request("/summary")[1]["day"], 0)

    def test_failure_precedence_and_cached_refusals(self):
        original = {"package": "libz", "version": "1.0.0", "day": 0}
        accepted = self.request("/releases", original, "feed", "ordered")
        self.assertEqual(accepted[0], 201)
        self.release("2.0.0", 5)
        for path, body, token, key, expected in (
                ("/releases", {}, "unknown", "ordered", "unauthenticated"),
                ("/releases", {}, "scanner", "ordered", "forbidden"),
                ("/advisories/missing/exploited", {}, "feed", "ordered", "not_found"),
                ("/releases", dict(original, version="01.0.0"), "feed", "ordered", "validation_failed"),
                ("/releases", dict(original, day=1), "feed", "ordered", "idempotency_key_reuse"),
                ("/releases", original, "feed", "new", "stale_time")):
            result = self.request(path, body, token, key)
            self.assertEqual(result[1]["error"]["code"], expected)
        self.assertEqual(self.request("/releases", original, "feed", "ordered"), accepted)
        refused_body = {"day": 5, "packages": [{"package": "libz", "version": "3.0.0"}]}
        refused = self.request("/deployments/d1/scans", refused_body, "scanner", "refusal")
        self.assertEqual(refused[1]["error"]["code"], "unknown_release")
        self.assertEqual(self.request("/tokens", {"day": 5, "role": "scanner", "token": "scanner2"},
                                      key="rotation")[0], 200)
        self.release("3.0.0", 6)
        exported = self.request("/_test/export")[1]
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/deployments/d1/scans", refused_body, "scanner2", "refusal"), refused)
        self.assertEqual(self.request("/deployments/d1/scans", refused_body, "scanner", "refusal")[0], 401)
        self.assertEqual(self.request("/_test/import", exported)[0], 204)
        self.assertEqual(self.request("/deployments/d1/scans", refused_body, "scanner2", "refusal"), refused)
        self.assertIsNone(self.request("/deployments/d1")[1]["deployment"]["last_scan_day"])
        self.assertEqual(self.request("/summary")[1]["day"], 6)

    def test_publication_deadlines_pagination_and_windows(self):
        self.release("1.0.0")
        self.release("2.0.0")
        self.assertEqual(self.scan("1.0.0", 0, "installed")[0], 200)
        for aid, severity in (("A", 90), ("B", 70), ("C", 40), ("D", 0)):
            body = {"advisory_id": aid, "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                    "severity": severity, "likelihood": 0, "day": 0}
            self.assertEqual(self.request("/advisories", body, "feed", aid)[0], 201)
        records = self.request("/exposures")[1]["exposures"]
        self.assertEqual([(e["opened_day"], e["fix_by"]) for e in records],
                         [(0, 7), (0, 30), (0, 90), (0, 180)])
        first = self.request("/exposures?limit=2", token="team1")[1]
        self.assertEqual([e["advisory_id"] for e in first["exposures"]], ["A", "B"])
        self.assertTrue(first["has_more"])
        last = self.request("/exposures?after=d1/B&limit=2")[1]
        self.assertEqual([e["advisory_id"] for e in last["exposures"]], ["C", "D"])
        self.assertFalse(last["has_more"])
        self.assertEqual(self.request("/exposures", token="team2")[1]["exposures"], [])
        self.request("/deployments/d1/changes", {"day": 7, "criticality": 5}, key="boundary")
        self.assertFalse(self.request("/exposures?limit=1")[1]["exposures"][0]["overdue"])
        self.request("/deployments/d1/changes", {"day": 8, "windows": [0]}, key="windows")
        exposure = self.request("/exposures?limit=1")[1]["exposures"][0]
        self.assertTrue(exposure["overdue"])
        self.assertEqual(exposure["fix_by"], 7)
        self.assertEqual(self.request("/plans", {"day": 8, "slots": 10}, key="closed-window")[1]["plan"]["upgrades"], [])
        planned = self.request("/plans", {"day": 14, "slots": 10}, key="open-window")[1]["plan"]
        self.assertEqual(planned["upgrades"], [{"deployment_id": "d1", "package": "libz", "version": "2.0.0"}])
        self.assertEqual(self.request("/deployments/d1")[1]["deployment"]["packages"][0]["version"], "1.0.0")
        duplicate = self.request("/plans", {"day": 14, "slots": 10}, key="another-plan")
        self.assertEqual(duplicate[1]["error"]["code"], "already_planned")

    def test_token_selectors_and_missing_keys(self):
        for i, body in enumerate((
                {"feed": True}, {"scanner": "new"}, {"role": "ops"},
                {"role": "feed", "team_id": "t1"}, {})):
            result = self.request("/tokens", dict(body, token="new", day=0), key=f"invalid-selector-{i}")
            self.assertEqual(result[0], 422)
        result = self.request("/tokens", {"team_id": "missing", "token": "new", "day": 0}, key="missing-team")
        self.assertEqual(result[0], 404)
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        for key in ("", "x" * 201):
            self.assertEqual(self.request("/releases", body, "feed", key)[0], 422)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("POST", "/releases", body=json.dumps(body), headers={"Authorization": "Bearer feed"})
        response = connection.getresponse()
        self.assertEqual(response.status, 422)
        response.read()
        connection.close()
        self.assertEqual(self.request("/tokens", {"team_id": "t1", "token": "newteam", "day": 0}, key="team-rotate"),
                         (200, {"token": {"team_id": "t1", "day": 0}}))
        self.assertEqual(self.request("/deployments/d1", token="newteam")[0], 200)
        self.assertEqual(self.request("/deployments/d1", token="team1")[0], 401)

    def test_all_journal_routes_replay_and_import_checkpoints(self):
        self.release("1.0.0")
        self.release("1.10.0")
        self.assertEqual(self.scan("1.0.0", 0, "before-publication")[0], 200)
        self.advisory()
        self.assertEqual(self.request("/advisories/A1/exploited", {"day": 0}, "feed", "exploited")[0], 200)
        self.assertEqual(self.request("/deployments/d1/changes", {"day": 0, "criticality": 4}, key="changed")[0], 200)
        self.assertEqual(self.request("/tokens", {"day": 0, "team_id": "t1", "token": "team-new"}, key="rotated")[0], 200)
        plan_body = {"day": 0, "slots": 1}
        plan = self.request("/plans", plan_body, key="planned")
        self.assertEqual(plan[0], 201)
        self.assertEqual(self.scan("1.10.0", 0, "closed")[0], 200)
        self.assertEqual(self.scan("1.0.0", 1, "reopened")[0], 200)
        exported = self.request("/_test/export")[1]
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/_test/export")[1], exported)
        self.assertEqual(self.request("/plans", plan_body, key="planned"), plan)
        self.assertEqual(self.request("/_test/import", exported)[0], 204)
        self.assertEqual(self.scan(None, 2, "removed-after-import")[0], 200)
        after_import = self.request("/_test/export")[1]
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/_test/export")[1], after_import)
        self.assertEqual(self.request("/summary")[1]["open_exposures"], 0)

    def test_maximum_volume_concurrent_changes_survive_sigkill(self):
        self.process.kill()
        self.process.wait()
        state = server.reset_state({"teams": [{"team_id": "t1", "token": "team1"}],
            "deployments": [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3,
                             "windows": [0]} for i in range(300)],
            "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"})
        state["releases"] = {"libz": {"1.0.0": 0, "2.0.0": 0}}
        for i in range(600):
            aid = f"A{i}"
            state["advisories"][aid] = {"advisory_id": aid, "package": "libz",
                "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90,
                "likelihood": 100, "published_day": 0, "exploited_day": None}
        for dep in state["deployments"].values():
            dep.update(packages=[{"package": "libz", "version": "1.0.0"}], last_scan_day=0)
            for advisory in state["advisories"].values():
                server.refresh(state, dep, advisory, 0)
        self.assertEqual(len(state["exposures"]), 180000)
        store = server.Store(self.temp.name + "/state.db")
        store.save(state, replace=True)
        store.db.close()
        del store, state
        self.start()
        barrier = threading.Barrier(50)

        def change(i):
            barrier.wait(timeout=5)
            started = time.monotonic()
            result = self.request(f"/deployments/d{i}/changes", {"day": 0, "criticality": 4},
                                  key=f"max-volume-{i}")
            return result, time.monotonic() - started

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(change, range(50)))
        self.assertTrue(all(result[0] == 200 for result, _ in results))
        maximum = max(elapsed for _, elapsed in results)
        print(f"maximum-volume: 180000 exposures, 50 changes, slowest {maximum:.3f}s", flush=True)
        self.assertLess(maximum, 1)
        summary = self.request("/summary")[1]
        self.assertEqual(summary["open_exposures"], 180000)
        self.assertEqual(summary["risk"], (250 * 3 + 50 * 4) * 600 * 90)
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/summary")[1], summary)
        for i, (result, _) in enumerate(results):
            self.assertEqual(self.request(f"/deployments/d{i}/changes", {"day": 0, "criticality": 4},
                                         key=f"max-volume-{i}"), result)
            self.assertEqual(self.request(f"/deployments/d{i}")[1]["deployment"]["criticality"], 4)

    def test_fifty_distinct_concurrent_writes_survive_sigkill(self):
        barrier = threading.Barrier(50)

        def publish(i):
            barrier.wait(timeout=5)
            started = time.monotonic()
            result = self.request("/releases", {"package": "libz", "version": f"1.0.{i}", "day": 0},
                                  "feed", f"concurrent-{i}")
            return result, time.monotonic() - started

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(publish, range(50)))
        self.assertTrue(all(result[0] == 201 for result, _ in results))
        self.assertLess(max(elapsed for _, elapsed in results), 1)
        before = self.request("/_test/export")[1]
        self.assertEqual(len(before["state"]["releases"]["libz"]), 50)
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/_test/export")[1], before)
        for i, (result, _) in enumerate(results):
            self.assertEqual(self.request("/releases", {"package": "libz", "version": f"1.0.{i}", "day": 0},
                                         "feed", f"concurrent-{i}"), result)


if __name__ == "__main__":
    unittest.main()
