import copy
import tempfile
import unittest
import test_service


class Stage3Test(test_service.ServiceTest):
    def test_fresh_start_transfer_before_reset_and_after_restart(self):
        self.process.kill()
        self.process.wait()
        self.temp.cleanup()
        self.temp = tempfile.TemporaryDirectory()
        self.start()
        exported = self.request("/_test/export")[1]
        self.assertIsInstance(exported["state"]["history_base"], dict)
        before = {path: self.request(path) for path in ("/health", "/summary", "/summary?as_of=0", "/exposures")}
        for _ in range(2):
            self.assertEqual(self.request("/_test/import", exported), (204, None))
            self.assertEqual(self.request("/_test/export")[1], exported)
            self.assertEqual({path: self.request(path) for path in before}, before)
            self.process.kill()
            self.process.wait()
            self.start()
            self.assertEqual(self.request("/_test/export")[1], exported)
        for invalid in (dict(exported, format="unknown"), dict(exported, state={}),
                        dict(exported, state=dict(exported["state"], history_base=None))):
            self.assertEqual(self.request("/_test/import", invalid),
                             (422, {"error": {"code": "validation_failed", "message": "validation failed"}}))
            self.assertEqual(self.request("/_test/export")[1], exported)

    def publish(self, package, ver, requirements=()):
        result = self.request("/releases", {"package": package, "version": ver, "requires": list(requirements), "day": 0},
                              "feed", package + ver)
        self.assertEqual(result[0], 201)
        self.assertEqual(result[1]["release"]["requires"], list(requirements))

    def requirement(self, package, introduced=None, fixed=None):
        return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}

    def test_simultaneous_bundle_and_via(self):
        for package in ("api", "worker"):
            self.publish(package, "1.0.0", [self.requirement("libz", fixed="1.1.0")])
        self.publish("api", "2.0.0", [self.requirement("libz", introduced="1.1.0")])
        self.publish("worker", "2.0.0", [self.requirement("libz", "1.1.0", "2.0.0")])
        for ver in ("1.0.0", "1.1.0", "2.0.0"):
            self.publish("libz", ver)
        self.request("/advisories", {"advisory_id": "A", "package": "libz", "ranges": [
            {"introduced": None, "fixed": "1.1.0"}], "severity": 90, "likelihood": 1, "day": 0}, "feed", "adv")
        self.request("/deployments/d1/scans", {"day": 0, "packages": [
            {"package": p, "version": "1.0.0"} for p in ("api", "worker", "libz")]}, "scanner", "scan")
        self.assertEqual(self.request("/exposures")[1]["exposures"][0]["via"], ["api", "worker"])
        self.assertEqual(self.request("/plans", {"day": 0, "slots": 2}, key="two")[1]["plan"]["upgrades"], [])
        planned = self.request("/plans", {"day": 1, "slots": 3}, key="three")[1]["plan"]["upgrades"]
        self.assertEqual({u["package"]: u["version"] for u in planned}, {"api": "2.0.0", "worker": "2.0.0", "libz": "1.1.0"})
        self.assertEqual(self.request("/exposures")[1]["exposures"][0]["version"], "1.0.0")

    def test_history_same_day_mutations_crash_and_roundtrip(self):
        self.publish("libz", "1.0.0")
        self.publish("libz", "2.0.0")
        self.request("/advisories", {"advisory_id": "A", "package": "libz", "ranges": [
            {"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 1, "day": 0}, "feed", "adv")
        self.request("/deployments/d1/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scanner", "s1")
        self.request("/deployments/d1/changes", {"day": 2, "criticality": 5}, key="c2")
        self.request("/advisories/A/exploited", {"day": 2}, "feed", "e2")
        self.request("/deployments/d1/scans", {"day": 3, "packages": []}, "scanner", "s3")
        self.assertEqual(self.request("/summary?as_of=1")[1], {"day": 1, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270})
        self.assertEqual(self.request("/summary?as_of=2")[1]["risk"], 4500)
        self.assertEqual(self.request("/exposures?as_of=2")[1]["exposures"][0]["via"], ["libz"])
        self.assertEqual(self.request("/deployments/d1?as_of=1")[1]["deployment"]["criticality"], 3)
        self.assertEqual(self.request("/deployments/d1?as_of=2")[1]["deployment"]["last_scan_day"], 1)
        self.assertEqual(self.request("/summary?as_of=4")[0], 422)
        exported = self.request("/_test/export")[1]
        self.assertEqual(self.request("/_test/import", exported)[0], 204)
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/summary?as_of=2")[1]["risk"], 4500)

    def test_cycle_and_unsatisfied_declared_via(self):
        self.publish("api", "1.0.0", [self.requirement("libz", introduced="2.0.0")])
        self.publish("libz", "1.0.0", [self.requirement("api")])
        self.request("/advisories", {"advisory_id": "A", "package": "libz", "ranges": [
            {"introduced": None, "fixed": None}], "severity": 90, "likelihood": 1, "day": 0}, "feed", "adv")
        self.request("/deployments/d1/scans", {"day": 0, "packages": [
            {"package": p, "version": "1.0.0"} for p in ("api", "libz")]}, "scanner", "cycle")
        self.assertEqual(self.request("/exposures")[1]["exposures"][0]["via"], [])

    def test_declared_unsatisfied_edges_and_historical_via(self):
        self.publish("api", "1.0.0", [self.requirement("libz", introduced="2.0.0")])
        self.publish("worker", "1.0.0", [self.requirement("libz")])
        self.publish("libz", "1.0.0")
        self.request("/advisories", {"advisory_id": "A", "package": "libz", "ranges": [
            {"introduced": None, "fixed": None}], "severity": 90, "likelihood": 1, "day": 0}, "feed", "adv")
        self.request("/deployments/d1/scans", {"day": 0, "packages": [
            {"package": p, "version": "1.0.0"} for p in ("api", "worker", "libz")]}, "scanner", "roots")
        self.request("/deployments/d1/scans", {"day": 1, "packages": [
            {"package": "libz", "version": "1.0.0"}]}, "scanner", "alone")
        self.assertEqual(self.request("/exposures?as_of=0")[1]["exposures"][0]["via"], ["api", "worker"])
        current = self.request("/exposures")[1]["exposures"][0]
        self.assertEqual(current["via"], ["libz"])
        self.assertEqual((current["opened_day"], current["fix_by"]), (0, 7))

    def test_missing_requirement_blocks_upgrade_but_unrelated_violation_does_not(self):
        self.publish("libz", "1.0.0")
        self.publish("libz", "2.0.0", [self.requirement("missing")])
        self.publish("libz", "3.0.0")
        self.publish("api", "1.0.0", [self.requirement("absent")])
        self.request("/advisories", {"advisory_id": "A", "package": "libz", "ranges": [
            {"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 1, "day": 0}, "feed", "adv")
        self.request("/deployments/d1/scans", {"day": 0, "packages": [
            {"package": p, "version": "1.0.0"} for p in ("api", "libz")]}, "scanner", "scan")
        self.assertEqual(self.request("/plans", {"day": 0, "slots": 1}, key="plan")[1]["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "3.0.0"}])
