import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

import test_service
import test_stage2


class Stage4Test(test_service.ServiceTest):
    def test_frozen_stage1_import_remains_supported(self):
        test_stage2.Stage2Test.test_actual_frozen_stage1_export_migration(self)
        advisory = self.request("/advisories/A")[1]["advisory"]
        self.assertIsNone(advisory["amended_day"])
        self.assertIsNone(advisory["withdrawn_day"])
        self.assertIsNone(self.exposures()[0]["accepted_until"])

    def test_frozen_stage2_import_remains_supported(self):
        test_stage2.Stage2Test.test_actual_frozen_stage2_export_migration(self)
        self.assertEqual(self.request("/summary?as_of=3&known=2")[0], 422)
        self.assertEqual(self.request("/summary?as_of=3&known=3")[0], 200)

    def seed(self, severity=90, published=0):
        for ver in ("1.0.0", "1.9.0", "2.0.0"):
            self.release(ver)
        result = self.request("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "2.0.0"}],
            "severity": severity, "likelihood": 1, "day": published,
        }, "feed", "stage4-advisory")
        self.assertEqual(result[0], 201)
        return result[1]["advisory"]

    def exposures(self, query=""):
        status, body = self.request("/exposures" + query)
        self.assertEqual(status, 200)
        return body["exposures"]

    def summary(self, query=""):
        status, body = self.request("/summary" + query)
        self.assertEqual(status, 200)
        return body

    def amend(self, day, **fields):
        result = self.request("/advisories/A1/amendments", dict(fields, day=day),
                              "feed", "amend-" + str(day))
        self.assertEqual(result[0], 200)
        return result[1]["advisory"]

    def accept(self, day, until, token="team1", key=None):
        result = self.request("/acceptances", {
            "deployment_id": "d1", "advisory_id": "A1", "day": day, "until": until,
        }, token, key or "accept-" + str(day))
        self.assertEqual(result, (201, {"acceptance": {
            "deployment_id": "d1", "advisory_id": "A1", "from": day, "until": until,
        }}))
        return result

    def test_amendment_validation_and_read_day_deadlines(self):
        advisory = self.seed(severity=39)
        self.assertIsNone(advisory["amended_day"])
        self.assertIsNone(advisory["withdrawn_day"])
        self.assertEqual(self.scan("1.0.0", 1, "open")[0], 200)
        self.assertEqual(self.exposures()[0]["fix_by"], 181)
        invalid = ({}, {"day": 1}, {"day": 1, "severity": -1},
                   {"day": 1, "severity": 101}, {"day": 1, "severity": True},
                   {"day": 1, "ranges": []}, {"day": 1, "likelihood": 2},
                   {"severity": 40}, {"day": 1, "ranges": [
                       {"introduced": "2.0.0", "fixed": "1.0.0"}]})
        for i, body in enumerate(invalid):
            with self.subTest(body=body):
                self.assertEqual(self.request("/advisories/A1/amendments", body,
                    "feed", "invalid-amend-" + str(i))[0], 422)
        self.assertEqual(self.request("/advisories/A1/amendments", {"day": 1, "severity": 40},
                                      "ops", "wrong-role")[0], 403)
        self.assertEqual(self.request("/advisories/missing/amendments", {"day": 1, "severity": 40},
                                      "feed", "missing-amend")[0], 404)
        for day, severity, threshold in ((2, 40, 90), (3, 69, 90), (4, 70, 30),
                (5, 89, 30), (6, 90, 7), (9, 100, 7), (10, 0, 180)):
            with self.subTest(severity=severity):
                revised = self.amend(day, severity=severity)
                self.assertEqual((revised["severity"], revised["amended_day"]), (severity, day))
                exposure = self.exposures()[0]
                self.assertEqual((exposure["opened_day"], exposure["fix_by"]), (1, 1 + threshold))
                self.assertEqual(exposure["overdue"], day > 1 + threshold)
                self.assertEqual(self.exposures("?as_of=" + str(day))[0]["fix_by"], 1 + threshold)
        self.assertEqual(self.exposures("?as_of=1")[0]["fix_by"], 181)
        self.assertTrue(self.exposures("?as_of=9")[0]["overdue"])
        current = self.request("/advisories/A1")[1]["advisory"]
        self.assertEqual(current["amended_day"], 10)
        self.assertIsNone(current["withdrawn_day"])

    def test_range_revisions_preserve_close_and_reopen_episodes(self):
        self.seed()
        self.assertEqual(self.scan("1.0.0", 1, "open")[0], 200)
        self.amend(2, ranges=[{"introduced": "1.0.0", "fixed": "1.9.0"}])
        self.assertEqual(self.exposures()[0]["opened_day"], 1)
        self.amend(3, ranges=[{"introduced": "1.9.0", "fixed": "2.0.0"}])
        self.assertEqual(self.exposures(), [])
        self.amend(4, severity=70, ranges=[{"introduced": None, "fixed": "2.0.0"}])
        self.assertEqual((self.exposures()[0]["opened_day"], self.exposures()[0]["fix_by"]), (4, 34))
        # Insert before the revisions rather than applying a scan to current state.
        self.assertEqual(self.scan("2.0.0", 2, "late-fixed")[0], 200)
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.exposures("?as_of=1")[0]["opened_day"], 1)
        self.assertEqual(self.exposures("?as_of=2"), [])
        self.assertEqual(self.scan("1.0.0", 3, "late-vulnerable")[0], 200)
        self.assertEqual(self.exposures("?as_of=3"), [])
        self.assertEqual((self.exposures()[0]["opened_day"], self.exposures()[0]["fix_by"]), (4, 34))

    def test_withdrawal_closes_and_rejects_further_mutations(self):
        self.seed()
        self.assertEqual(self.scan("1.0.0", 0, "open")[0], 200)
        self.amend(1, severity=70)
        result = self.request("/advisories/A1/withdrawal", {"day": 2}, "feed", "withdraw")
        self.assertEqual(result[0], 200)
        advisory = self.request("/advisories/A1")[1]["advisory"]
        self.assertEqual((advisory["amended_day"], advisory["withdrawn_day"]), (1, 2))
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.summary()["open_exposures"], 0)
        self.assertEqual(len(self.exposures("?as_of=1")), 1)
        self.assertEqual(self.exposures("?as_of=2"), [])
        for route, body in (("amendments", {"day": 2, "severity": 90}),
                            ("withdrawal", {"day": 2}), ("exploited", {"day": 2})):
            with self.subTest(route=route):
                status, response = self.request("/advisories/A1/" + route, body,
                                                "feed", "after-withdraw-" + route)
                self.assertEqual(status, 409)
                self.assertEqual(response["error"]["code"], "withdrawn")
        self.assertEqual(self.scan("1.9.0", 3, "withdrawn-scan")[0], 200)
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.request("/advisories/A1/withdrawal", {"day": 2}, "feed", "withdraw"), result)
        exported = self.request("/_test/export")[1]
        self.assertEqual(self.request("/_test/import", exported), (204, None))
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/_test/export")[1], exported)
        self.assertEqual(self.request("/advisories/A1")[1]["advisory"], advisory)
        self.assertEqual(self.exposures("?as_of=1")[0]["fix_by"], 30)
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.request("/advisories/A1/withdrawal", {"day": 2}, "feed", "withdraw"), result)

    def test_exploited_since_validation_and_retrospective_knowledge(self):
        self.seed(published=2)
        self.assertEqual(self.scan("1.0.0", 2, "open")[0], 200)
        for i, since in enumerate((-1, 11, True, "3", None)):
            self.assertEqual(self.request("/advisories/A1/exploited", {"day": 10, "since": since},
                                          "feed", "bad-since-" + str(i))[0], 422)
        status, body = self.request("/advisories/A1/exploited", {"day": 10, "since": 1},
                                    "feed", "before-publication")
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "before_publication")
        self.assertEqual(self.summary()["day"], 2)
        result = self.request("/advisories/A1/exploited", {"day": 10, "since": 3}, "feed", "flag")
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["advisory"]["exploited_day"], 3)
        self.assertFalse(self.exposures("?as_of=2")[0]["exploited"])
        self.assertTrue(self.exposures("?as_of=3")[0]["exploited"])
        self.assertEqual(self.summary("?as_of=3")["risk"], 2700)
        self.assertEqual(self.summary("?as_of=3&known=3")["risk"], 270)
        self.assertFalse(self.exposures("?as_of=3&known=3")[0]["exploited"])
        self.assertTrue(self.exposures("?as_of=3&known=10")[0]["exploited"])

    def test_exploited_default_since_and_zero_boundary(self):
        self.seed()
        self.assertEqual(self.scan("1.0.0", 0, "open")[0], 200)
        result = self.request("/advisories/A1/exploited", {"day": 4}, "feed", "default-since")
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["advisory"]["exploited_day"], 4)
        self.assertFalse(self.exposures("?as_of=3")[0]["exploited"])
        self.assertTrue(self.exposures("?as_of=4")[0]["exploited"])
        self.assertEqual(self.request("/advisories", {"advisory_id": "A0", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90,
            "likelihood": 1, "day": 4}, "feed", "second-advisory")[0], 201)
        status, body = self.request("/advisories/A0/exploited", {"day": 4, "since": 0}, "feed", "zero-late")
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "before_publication")

    def test_exploited_since_zero_at_publication(self):
        self.seed()
        self.assertEqual(self.scan("1.0.0", 0, "open")[0], 200)
        result = self.request("/advisories/A1/exploited", {"day": 5, "since": 0}, "feed", "zero")
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["advisory"]["exploited_day"], 0)
        self.assertTrue(self.exposures("?as_of=0")[0]["exploited"])
        self.assertFalse(self.exposures("?as_of=0&known=0")[0]["exploited"])

    def test_late_scans_open_close_reopen_and_latest_installed(self):
        self.seed()
        self.assertEqual(self.scan("1.9.0", 20, "latest")[0], 200)
        self.assertEqual(self.scan("1.0.0", 10, "late-open")[0], 200)
        exposure = self.exposures()[0]
        self.assertEqual((exposure["opened_day"], exposure["fix_by"], exposure["version"]),
                         (10, 17, "1.9.0"))
        self.assertEqual(self.exposures("?as_of=10")[0]["version"], "1.0.0")
        self.assertEqual(self.scan("2.0.0", 12, "late-close")[0], 200)
        self.assertEqual(self.exposures("?as_of=12"), [])
        self.assertEqual(self.exposures()[0]["opened_day"], 20)
        self.assertEqual(self.scan("1.0.0", 15, "late-reopen")[0], 200)
        self.assertEqual((self.exposures()[0]["opened_day"], self.exposures()[0]["fix_by"]), (15, 22))
        dep = self.request("/deployments/d1")[1]["deployment"]
        self.assertEqual((dep["last_scan_day"], dep["packages"][0]["version"]), (20, "1.9.0"))
        self.assertEqual(self.summary()["day"], 20)
        self.assertEqual(self.scan("2.0.0", 20, "same-day-close")[0], 200)
        self.assertEqual(self.exposures(), [])
        reopened = self.scan("1.0.0", 20, "same-day-reopen")
        self.assertEqual(reopened[0], 200)
        self.assertEqual(self.exposures()[0]["opened_day"], 20)
        self.assertEqual(self.scan("2.0.0", 20, "same-day-close")[0], 200)
        self.assertEqual(self.exposures()[0]["version"], "1.0.0")

    def test_late_scan_fourteen_day_boundary_does_not_lower_highest(self):
        self.seed()
        self.assertEqual(self.scan(None, 20, "high")[0], 200)
        self.assertEqual(self.scan("1.0.0", 6, "fourteen")[0], 200)
        self.assertEqual(self.exposures("?as_of=6")[0]["opened_day"], 6)
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.scan("1.0.0", 5, "fifteen")[0], 409)
        self.assertEqual(self.summary()["day"], 20)
        self.assertEqual(self.request("/deployments/d1")[1]["deployment"]["last_scan_day"], 20)
        self.assertEqual(self.request("/deployments/d1/changes", {"day": 19, "criticality": 4},
                                      key="late-change")[0], 409)

    def test_late_scan_can_use_a_release_received_after_its_day(self):
        self.seed()
        self.release("3.0.0", 20)
        self.assertEqual(self.scan("3.0.0", 10, "late-new-release")[0], 200)
        self.assertEqual(self.request("/deployments/d1?as_of=10")[1]["deployment"]["packages"][0]["version"], "3.0.0")
        self.assertEqual(self.summary()["day"], 20)

    def test_late_scan_before_publication_opens_at_publication(self):
        self.seed(published=12)
        self.assertEqual(self.request("/deployments/d1/changes", {"day": 20, "criticality": 5},
                                      key="later-criticality")[0], 200)
        self.assertEqual(self.scan("1.0.0", 10, "before-publication-scan")[0], 200)
        self.assertEqual(self.exposures("?as_of=10"), [])
        exposure = self.exposures("?as_of=12")[0]
        self.assertEqual((exposure["opened_day"], exposure["fix_by"]), (12, 19))
        self.assertEqual(self.summary("?as_of=12")["risk"], 270)
        self.assertEqual(self.summary()["risk"], 2250)

    def test_known_arrival_cutoff_and_current_transfer(self):
        self.seed()
        failed = self.scan("9.0.0", 30, "failed-future")
        self.assertEqual(failed[0], 409)
        first = self.scan("1.0.0", 10, "first-ten")
        self.assertEqual(first[0], 200)
        self.assertEqual(self.scan("9.0.0", 30, "failed-future"), failed)
        self.assertEqual(self.scan("1.0.0", 10, "first-ten"), first)
        self.assertEqual(len(self.exposures("?as_of=10&known=10")), 1)
        self.assertEqual(self.scan(None, 20, "cutoff")[0], 200)
        # Same-day arrival after the first successful event whose day exceeds known.
        self.assertEqual(self.scan("2.0.0", 10, "late-ten")[0], 200)
        self.assertEqual(self.exposures("?as_of=10"), [])
        self.assertEqual(len(self.exposures("?as_of=10&known=10")), 1)
        self.assertEqual(self.exposures("?as_of=10&known=20"), [])
        self.assertEqual(self.summary("?as_of=10&known=10")["open_exposures"], 1)
        self.assertEqual(self.summary("?as_of=10&known=20")["open_exposures"], 0)
        paths = ("/exposures?as_of=10", "/exposures?as_of=10&known=10",
                 "/exposures?as_of=10&known=20", "/summary?as_of=10&known=10",
                 "/summary?as_of=10&known=20", "/deployments/d1")
        before = {path: self.request(path) for path in paths}
        exported = self.request("/_test/export")[1]
        self.assertEqual(self.request("/_test/import", exported), (204, None))
        self.assertEqual(self.request("/_test/export")[1], exported)
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/_test/export")[1], exported)
        self.assertEqual({path: self.request(path) for path in paths}, before)
        self.assertEqual(self.scan("1.0.0", 10, "first-ten"), first)
        self.assertEqual({path: self.request(path) for path in paths}, before)

    def test_day_twenty_then_late_ten_known_ten_and_twenty(self):
        self.seed()
        self.assertEqual(self.scan(None, 20, "twenty-first")[0], 200)
        self.assertEqual(self.scan("1.0.0", 10, "ten-later")[0], 200)
        self.assertEqual(self.exposures("?as_of=10")[0]["opened_day"], 10)
        self.assertEqual(self.exposures("?as_of=10&known=10"), [])
        self.assertEqual(self.exposures("?as_of=10&known=20")[0]["opened_day"], 10)
        self.assertEqual(self.summary("?as_of=10&known=10")["open_exposures"], 0)
        self.assertEqual(self.summary("?as_of=10&known=20")["open_exposures"], 1)
        self.assertEqual(self.exposures(), [])
        for endpoint in ("/summary", "/exposures"):
            for query in ("?known=10", "?as_of=10&known=9", "?as_of=10&known=21",
                          "?as_of=10&known=-1", "?as_of=10&known=x",
                          "?as_of=10&known=10&known=20"):
                with self.subTest(endpoint=endpoint, query=query):
                    self.assertEqual(self.request(endpoint + query)[0], 422)

    def test_acceptance_authorization_validation_and_not_exposed(self):
        self.seed()
        self.assertEqual(self.scan("1.0.0", 0, "open")[0], 200)
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 2, "day": 0}
        for token in ("feed", "scanner"):
            self.assertEqual(self.request("/acceptances", body, token, "wrong-role")[0], 403)
        self.assertEqual(self.request("/acceptances", body, "team2", "foreign")[0], 404)
        for deployment in ("missing", "d2"):
            self.assertEqual(self.request("/acceptances", dict(body, deployment_id=deployment),
                                          "team1", "dep-" + deployment)[0], 404)
        self.assertEqual(self.request("/acceptances", dict(body, deployment_id="missing"),
                                      "ops", "unknown-dep")[0], 404)
        for i, changes in enumerate(({"advisory_id": "missing"}, {"deployment_id": "d2"})):
            status, response = self.request("/acceptances", dict(body, **changes),
                                            "ops", "not-exposed-" + str(i))
            self.assertEqual(status, 409)
            self.assertEqual(response["error"]["code"], "not_exposed")
        invalid = (dict(body, until=-1), dict(body, until=True), dict(body, until="2"),
                   {k: v for k, v in body.items() if k != "day"})
        for i, value in enumerate(invalid):
            self.assertEqual(self.request("/acceptances", value, "team1", "bad-accept-" + str(i))[0], 422)
        self.assertIsNone(self.exposures()[0]["accepted_until"])
        accepted = self.accept(0, 2)
        self.assertEqual(self.request("/acceptances", body, "team1", "accept-0"), accepted)
        self.accept(0, 3, "ops", "ops-accept")
        self.assertEqual(self.exposures()[0]["accepted_until"], 3)

    def test_acceptance_overlap_expiry_reopen_and_plan_failure_without_scan(self):
        self.seed()
        self.assertEqual(self.scan("1.0.0", 0, "open")[0], 200)
        self.assertEqual(self.request("/advisories/A1/exploited", {"day": 8}, "feed", "flag")[0], 200)
        self.assertTrue(self.exposures()[0]["overdue"])
        self.accept(8, 12)
        self.accept(9, 10)
        self.assertEqual(self.exposures()[0]["accepted_until"], 12)
        self.assertFalse(self.exposures()[0]["overdue"])
        self.assertEqual(self.summary(), {"day": 9, "open_exposures": 1, "overdue": 0,
                                         "exploited_open": 1, "risk": 0})
        plan = self.request("/plans", {"day": 9, "slots": 1}, key="accepted-plan")
        self.assertEqual(plan[0], 201)
        self.assertEqual(plan[1]["plan"]["upgrades"], [])
        dep_before = self.request("/deployments/d1")
        failed = self.request("/plans", {"day": 9, "slots": 1}, key="duplicate-plan")
        self.assertEqual(failed[0], 409)
        self.assertEqual(self.request("/deployments/d1"), dep_before)
        self.assertEqual(self.scan("2.0.0", 10, "close")[0], 200)
        self.assertEqual(self.exposures(), [])
        self.assertEqual(self.scan("1.0.0", 11, "reopen")[0], 200)
        exposure = self.exposures()[0]
        self.assertEqual((exposure["opened_day"], exposure["accepted_until"]), (11, 12))
        self.assertEqual(self.request("/deployments/d1/changes", {"day": 12, "criticality": 3},
                                      key="inclusive-end")[0], 200)
        self.assertEqual(self.exposures()[0]["accepted_until"], 12)
        self.assertEqual(self.summary()["risk"], 0)
        expired_plan = self.request("/plans", {"day": 13, "slots": 1}, key="expired-plan")
        self.assertEqual(expired_plan[0], 201)
        self.assertEqual(expired_plan[1]["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}])
        self.assertIsNone(self.exposures()[0]["accepted_until"])
        self.assertEqual(self.summary()["risk"], 2700)
        dep = self.request("/deployments/d1")[1]["deployment"]
        self.assertEqual((dep["last_scan_day"], dep["packages"][0]["version"]), (11, "1.0.0"))
        self.assertEqual(self.summary("?as_of=7")["risk"], 270)
        self.assertEqual(self.summary("?as_of=8")["risk"], 0)
        self.assertEqual(self.exposures("?as_of=12")[0]["accepted_until"], 12)
        self.assertEqual(self.request("/plans", {"day": 9, "slots": 1}, key="duplicate-plan"), failed)
        exported = self.request("/_test/export")[1]
        self.assertEqual(self.request("/_test/import", exported), (204, None))
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/_test/export")[1], exported)
        self.assertEqual(self.exposures("?as_of=12")[0]["accepted_until"], 12)
        self.assertIsNone(self.exposures()[0]["accepted_until"])

    def test_acceptance_expiry_restores_overdue_and_single_day_interval(self):
        self.seed()
        self.assertEqual(self.scan("1.0.0", 0, "open")[0], 200)
        self.accept(8, 8)
        self.assertFalse(self.exposures()[0]["overdue"])
        self.assertEqual(self.summary()["risk"], 0)
        self.assertEqual(self.request("/deployments/d1/changes", {"day": 9, "criticality": 3},
                                      key="expire")[0], 200)
        exposure = self.exposures()[0]
        self.assertIsNone(exposure["accepted_until"])
        self.assertTrue(exposure["overdue"])
        self.assertEqual(self.summary()["risk"], 1350)

    def test_accepted_exposure_can_still_receive_a_support_upgrade(self):
        self.seed()
        for ver, introduced, fixed in (("1.0.0", None, "2.0.0"), ("2.0.0", "2.0.0", None)):
            self.assertEqual(self.request("/releases", {"package": "api", "version": ver,
                "requires": [{"package": "libz", "range": {
                    "introduced": introduced, "fixed": fixed}}], "day": 0},
                "feed", "api-" + ver)[0], 201)
        self.assertEqual(self.request("/advisories", {"advisory_id": "API", "package": "api",
            "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 70,
            "likelihood": 1, "day": 0}, "feed", "api-advisory")[0], 201)
        self.assertEqual(self.request("/deployments/d1/scans", {"day": 0, "packages": [
            {"package": "api", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]},
            "scanner", "bundle-scan")[0], 200)
        self.accept(0, 10)
        too_small = self.request("/plans", {"day": 0, "slots": 1}, key="one-slot")
        self.assertEqual(too_small[0], 201)
        self.assertEqual(too_small[1]["plan"]["upgrades"], [])
        before = self.request("/deployments/d1")
        plan = self.request("/plans", {"day": 1, "slots": 2}, key="support-bundle")
        self.assertEqual(plan[0], 201)
        self.assertEqual(plan[1]["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "api", "version": "2.0.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}])
        self.assertEqual(self.request("/deployments/d1"), before)
        self.assertEqual(self.summary()["open_exposures"], 2)
        self.assertEqual(self.summary()["risk"], 210)

    def test_actual_frozen_stage3_migration_retries_dependencies_and_floors(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        old_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../stage-3"))
        with tempfile.TemporaryDirectory() as temp:
            process = subprocess.Popen([sys.executable, os.path.join(old_dir, "server.py")],
                cwd=old_dir, env=dict(os.environ, PORT=str(port), EXPOSURE_DB=temp + "/old.db"))

            def old_request(path, body=None, token="ops", key="legacy"):
                request = urllib.request.Request(f"http://127.0.0.1:{port}" + path,
                    data=json.dumps(body).encode() if body is not None else None,
                    headers={"Authorization": "Bearer " + token, "Idempotency-Key": key})
                try:
                    response = urllib.request.urlopen(request, timeout=5)
                except urllib.error.HTTPError as error:
                    response = error
                with response:
                    content = response.read()
                    return response.status, json.loads(content) if content else None

            try:
                for _ in range(100):
                    try:
                        self.assertEqual(old_request("/health")[0], 200)
                        break
                    except OSError:
                        time.sleep(.02)
                else:
                    self.fail("frozen stage-3 service did not start")
                self.assertEqual(old_request("/_test/reset", {
                    "teams": [{"team_id": "t1", "token": "team1"}], "deployments": [
                        {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                         "windows": list(range(7))}],
                    "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"}), (204, None))
                mutations = []
                for package, ver, requires in (
                        ("libz", "1.0.0", []), ("libz", "2.0.0", []),
                        ("api", "1.0.0", [{"package": "libz", "range": {
                            "introduced": None, "fixed": "2.0.0"}}]),
                        ("api", "2.0.0", [{"package": "libz", "range": {
                            "introduced": "2.0.0", "fixed": None}}])):
                    mutations.append(("/releases", {"package": package, "version": ver,
                        "requires": requires, "day": 0}, "feed", package + ver, 201))
                advisory_body = {"advisory_id": "A1", "package": "libz", "ranges": [
                    {"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 1, "day": 0}
                scan_body = {"day": 1, "packages": [
                    {"package": "api", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]}
                mutations.extend([
                    ("/advisories", advisory_body, "feed", "old-advisory", 201),
                    ("/deployments/d1/scans", scan_body, "scanner", "old-scan", 200),
                    ("/deployments/d1/scans", {"day": 2, "packages": [
                        {"package": "libz", "version": "9.0.0"}]}, "scanner", "old-failure", 409),
                    ("/deployments/d1/changes", {"day": 20, "criticality": 4}, "ops", "old-high", 200)])
                completed = []
                for path, body, token, key, expected in mutations:
                    result = old_request(path, body, token, key)
                    self.assertEqual(result[0], expected)
                    completed.append((path, body, token, key, result))
                old_summaries = {day: old_request("/summary?as_of=" + str(day)) for day in (0, 1, 19, 20)}
                old_exposure = old_request("/exposures?as_of=1")[1]["exposures"][0]
                old_deployment = old_request("/deployments/d1")[1]
                exported = old_request("/_test/export")[1]
                self.assertEqual(exported["format"], "exposure-3")
                self.assertNotIn("acceptances", exported["state"])
                self.assertEqual(self.request("/_test/import", exported), (204, None))
            finally:
                process.kill()
                process.wait()
        advisory = self.request("/advisories/A1")[1]["advisory"]
        self.assertIsNone(advisory["amended_day"])
        self.assertIsNone(advisory["withdrawn_day"])
        exposure = self.exposures("?as_of=1")[0]
        self.assertEqual({key: exposure[key] for key in old_exposure}, old_exposure)
        self.assertIsNone(exposure["accepted_until"])
        self.assertEqual(self.request("/deployments/d1")[1], old_deployment)
        for day, expected in old_summaries.items():
            self.assertEqual(self.request("/summary?as_of=" + str(day)), expected)
        for path, body, token, key, expected in completed:
            self.assertEqual(self.request(path, body, token, key), expected)
        # Stage-3 history survives, but its arrival knowledge starts at import day.
        for endpoint in ("/exposures", "/summary"):
            self.assertEqual(self.request(endpoint + "?as_of=1&known=19")[0], 422)
            self.assertEqual(self.request(endpoint + "?as_of=1&known=20")[0], 200)
            self.assertEqual(self.request(endpoint + "?as_of=0")[0], 200)
        self.assertEqual(self.scan("1.0.0", 19, "below-import-highest")[0], 409)
        self.assertEqual(self.scan("1.0.0", 6, "import-fourteen")[0], 409)
        migrated = self.request("/_test/export")[1]
        self.assertEqual(migrated["state"]["acceptances"], [])
        self.assertEqual(self.request("/_test/import", migrated), (204, None))
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/_test/export")[1], migrated)
        self.assertEqual(self.request("/summary?as_of=1"), old_summaries[1])
        self.assertEqual(self.request("/summary?as_of=1&known=19")[0], 422)
        self.assertEqual(self.scan("1.0.0", 19, "below-floor-after-restart")[0], 409)
        for path, body, token, key, expected in completed:
            self.assertEqual(self.request(path, body, token, key), expected)
        floor_scan = dict(scan_body, day=20)
        self.assertEqual(self.request("/deployments/d1/scans", floor_scan,
                                      "scanner", "at-import-floor")[0], 200)
        self.assertEqual(self.request("/deployments/d1/changes", {"day": 21, "criticality": 4},
                                      key="new-high")[0], 200)
        self.assertEqual(self.request("/deployments/d1/scans", floor_scan,
                                      "scanner", "late-at-import-floor")[0], 200)
        planned = self.request("/plans", {"day": 21, "slots": 2}, key="migrated-bundle")
        self.assertEqual(planned[0], 201)
        self.assertEqual(planned[1]["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "api", "version": "2.0.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}])


if __name__ == "__main__":
    unittest.main()
