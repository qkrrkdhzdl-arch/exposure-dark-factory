import hashlib
import hmac
import unittest
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import server
from versions import parse
import test_service


class VersionsTest(unittest.TestCase):
    def test_orders_and_aliases(self):
        for eco, older, newer in (("wren", "1.0.0-rc", "1.0.0-1"),
                ("wren", "1.0.0-1", "1.0.0"), ("heron", "1.dev0", "1a0"),
                ("heron", "1rc1", "1"), ("heron", "1", "1.post0"),
                ("crane", "1~rc1", "1"), ("crane", "1a", "1."), ("crane", "1.", "1+")):
            self.assertLess(parse(older, eco), parse(newer, eco))
        for eco, left, right in (("wren", "1.0.0+a", "1.0.0+b"),
                ("heron", "1.0", "0!1.0.0"), ("crane", "1.02", "0:1.2-00")):
            self.assertEqual(parse(left, eco), parse(right, eco))
        for eco, ver in (("wren", "1.0.0-01"), ("heron", "1.01"), ("crane", "1-1000000000")):
            with self.assertRaises(ValueError):
                parse(ver, eco)


class Stage2Test(test_service.ServiceTest):
    def test_transfer_format_tampering_and_unrecognized_state(self):
        self.assertEqual(self.request("/releases", {"ecosystem": "heron", "package": "p", "version": "1.0", "day": 0},
            "feed", "integrity")[0], 201)
        current = self.request("/_test/export")[1]
        for document in (dict(current, format="exposure-1"), dict(current, format="unknown"),
                {"format": "exposure-2", "state": {}, "signature": server.transfer_signature({}, "exposure-2")},
                {"format": "exposure-1", "state": current["state"], "signature": server.transfer_signature(current["state"], "exposure-1")}):
            self.assertEqual(self.request("/_test/import", document)[0], 422)
            self.assertEqual(self.request("/_test/export")[1], current)
        legacy = server.empty_state()
        legacy.pop("yanks")
        legacy.pop("freezes")
        document = {"format": "exposure-1", "state": legacy,
                    "signature": server.transfer_signature(legacy, "exposure-1")}
        self.assertEqual(self.request("/_test/import", dict(document, format="exposure-2"))[0], 422)
        self.assertEqual(self.request("/_test/export")[1], current)
        self.assertEqual(self.request("/_test/import", current)[0], 204)
        self.assertEqual(self.request("/_test/export")[1], current)

    def test_same_name_mixed_ecosystems_and_spelling(self):
        for eco, ver in (("plain", "1.0.0"), ("wren", "1.0.0+released"),
                         ("heron", "1.0"), ("crane", "1.02")):
            self.assertEqual(self.request("/releases", {"ecosystem": eco, "package": "same", "version": ver,
                "day": 0}, "feed", eco)[0], 201)
        packages = [{"ecosystem": eco, "package": "same", "version": ver} for eco, ver in (
            ("wren", "1.0.0+scan"), ("plain", "1.0.0"), ("heron", "0!1.0.0"), ("crane", "0:1.2-0"))]
        result = self.request("/deployments/d1/scans", {"day": 0, "packages": packages}, "scanner", "mixed")
        self.assertEqual(result[0], 200)
        self.assertEqual([p["ecosystem"] for p in result[1]["deployment"]["packages"]], ["crane", "heron", "plain", "wren"])
        self.assertEqual(result[1]["deployment"]["packages"][-1]["version"], "1.0.0+scan")
        self.assertEqual(self.request("/deployments/d1/scans", {"day": 0, "packages": packages + [packages[0]]},
            "scanner", "duplicate")[0], 422)

    def test_ecosystems_grouped_slots_yanks_and_freezes(self):
        self.request("/deployments/d2/changes", {"day": 0, "windows": list(range(7))}, key="windows")
        for ver in ("1.0", "2.0", "3.0"):
            self.assertEqual(self.request("/releases", {"ecosystem": "heron", "package": "libz", "version": ver, "day": 0}, "feed", "h"+ver)[0], 201)
        self.assertEqual(self.request("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}, "feed", "alias")[1]["error"]["code"], "already_released")
        self.request("/advisories", {"advisory_id": "H", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "2"}], "severity": 90, "likelihood": 1, "day": 0}, "feed", "hadv")
        for dep in ("d1", "d2"):
            self.assertEqual(self.request("/deployments/"+dep+"/scans", {"day": 0, "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]}, "scanner", dep)[0], 200)
        planned = self.request("/plans", {"day": 0, "slots": 1}, key="group")[1]["plan"]
        self.assertEqual(len(planned["upgrades"]), 2)
        self.assertTrue(all(u["version"] == "2.0" for u in planned["upgrades"]))
        self.assertEqual(self.request("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 1}, "feed", "yank")[1]["yank"]["version"], "2.0")
        self.assertEqual(self.request("/freezes", {"deployment_id": "d2", "from": 1, "until": 2, "day": 1}, "team1", "foreign")[0], 404)
        self.assertEqual(self.request("/freezes", {"deployment_id": "d1", "from": 1, "until": 2, "day": 1}, "team1", "freeze")[0], 201)
        planned = self.request("/plans", {"day": 1, "slots": 1}, key="frozen")[1]["plan"]
        self.assertEqual(planned["upgrades"], [{"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "3.0"}])
        exported = self.request("/_test/export")[1]
        self.assertEqual(self.request("/_test/import", exported)[0], 204)
        self.assertEqual(self.request("/_test/export")[1], exported)
        self.assertEqual(len(self.request("/exposures?ecosystem=heron")[1]["exposures"]), 2)
        self.process.kill()
        self.process.wait()
        self.start()
        self.assertEqual(self.request("/_test/export")[1], exported)

    def test_stage1_migration_preserves_completed_shapes(self):
        old = server.reset_state({"teams": [{"team_id": "t1", "token": "team1"}], "deployments": [],
            "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"})
        old.pop("yanks")
        old.pop("freezes")
        for name in ("requirements", "history_floor", "history_base", "history_start", "acceptances", "scan_floor", "known_floor"):
            old.pop(name)
        old["releases"] = {"p": {"1.0.0": 0}}
        body = {"package": "p", "version": "1.0.0", "day": 0}
        response = {"release": body}
        old["retries"] = {"feed": {"legacy": {"path": "/releases", "body": server.canonical(body).decode(), "status": 201, "response": response}}}
        signature = hmac.new(server.TRANSFER_KEY, server.canonical(old), hashlib.sha256).hexdigest()
        self.assertEqual(self.request("/_test/import", {"format": "exposure-1", "state": old, "signature": signature})[0], 204)
        self.assertEqual(self.request("/releases", body, "feed", "legacy"), (201, response))
        self.assertEqual(self.request("/releases", body, "feed", "new")[1]["error"]["code"], "already_released")

    def test_actual_frozen_stage1_export_migration(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with tempfile.TemporaryDirectory() as temp:
            process = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "../stage-1/server.py")],
                env=dict(os.environ, PORT=str(port), EXPOSURE_DB=temp + "/old.db"))
            def old_request(path, body=None, token="ops", key="legacy"):
                request = urllib.request.Request(f"http://127.0.0.1:{port}" + path,
                    data=server.canonical(body) if body is not None else None,
                    headers={"Authorization": "Bearer " + token, "Idempotency-Key": key})
                with urllib.request.urlopen(request, timeout=5) as response:
                    data = response.read()
                    return response.status, server.json.loads(data) if data else None
            try:
                for _ in range(100):
                    try:
                        old_request("/health")
                        break
                    except OSError:
                        time.sleep(.02)
                reset = {"teams": [{"team_id": "t", "token": "team"}], "deployments": [
                    {"deployment_id": "d", "team_id": "t", "criticality": 5, "windows": [0]}],
                    "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"}
                old_request("/_test/reset", reset)
                release = {"package": "p", "version": "1.0.0", "day": 0}
                original = old_request("/releases", release, "feed")
                old_request("/advisories", {"advisory_id": "A", "package": "p", "ranges": [
                    {"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 1, "day": 0}, "feed", "adv")
                old_request("/deployments/d/scans", {"day": 0, "packages": [
                    {"package": "p", "version": "1.0.0"}]}, "scanner", "scan")
                exported = old_request("/_test/export")[1]
                self.assertEqual(self.request("/_test/import", exported)[0], 204)
                self.assertEqual(self.request("/releases", release, "feed", "legacy"), original)
                exposure = self.request("/exposures")[1]["exposures"][0]
                self.assertEqual((exposure["ecosystem"], exposure["opened_day"], exposure["fix_by"]), ("plain", 0, 7))
                self.assertEqual(self.request("/deployments/d")[1]["deployment"]["packages"][0]["ecosystem"], "plain")
                current = self.request("/_test/export")[1]
                self.assertEqual(self.request("/_test/import", current)[0], 204)
                self.assertEqual(self.request("/releases", release, "feed", "legacy"), original)
            finally:
                process.kill()
                process.wait()

    def test_actual_frozen_stage2_export_migration(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with tempfile.TemporaryDirectory() as temp:
            process = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "../stage-2/server.py")],
                env=dict(os.environ, PORT=str(port), EXPOSURE_DB=temp + "/old.db"))
            def old_request(path, body=None, token="ops", key="legacy"):
                request = urllib.request.Request(f"http://127.0.0.1:{port}" + path,
                    data=server.canonical(body) if body is not None else None,
                    headers={"Authorization": "Bearer " + token, "Idempotency-Key": key})
                with urllib.request.urlopen(request, timeout=5) as response:
                    data = response.read()
                    return response.status, server.json.loads(data) if data else None
            try:
                for _ in range(100):
                    try:
                        old_request("/health")
                        break
                    except OSError:
                        time.sleep(.02)
                old_request("/_test/reset", {"teams": [], "deployments": [], "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"})
                release = {"ecosystem": "heron", "package": "p", "version": "1.0", "day": 3}
                original = old_request("/releases", release, "feed")
                exported = old_request("/_test/export")[1]
                self.assertEqual(self.request("/_test/import", exported)[0], 204)
                self.assertEqual(self.request("/releases", release, "feed", "legacy"), original)
                self.assertEqual(self.request("/summary?as_of=2")[0], 422)
                self.assertEqual(self.request("/summary?as_of=3")[1]["day"], 3)
                current = self.request("/_test/export")[1]
                self.assertEqual(self.request("/_test/import", current)[0], 204)
                self.assertEqual(self.request("/summary?as_of=2")[0], 422)
            finally:
                process.kill()
                process.wait()
