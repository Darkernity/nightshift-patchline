"""Integration checks independent of the HTTP transport and external harness."""
import hashlib
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from service import Service, encode, snapshot_digest


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = self.temp.name + "/journal"
        self.server = Service(self.path)
        self.addCleanup(lambda: self.server.db.close())
        self.seed = {
            "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
            "teams": [{"team_id": "T", "token": "T"}],
            "deployments": [{"deployment_id": d, "team_id": "T", "criticality": 1,
                             "windows": [0] if d == "A" else [1]} for d in ("A", "B")],
        }
        self.reset()

    def call(self, path, data=None, user="ops", key="", want=200):
        status, text = self.server.handle("GET" if data is None else "POST", path,
                                          "Bearer " + user, key, encode(data).encode())
        self.assertEqual(status, want, (path, text))
        return json.loads(text) if text else None

    def reset(self):
        self.call("/_test/reset", self.seed, want=204)

    def restart(self):
        self.server.db.close()
        self.server = Service(self.path)

    def release(self, v, day=0):
        return self.call("/releases", {"package": "pkg", "version": v, "day": day},
                         "feed", v, 201)

    def test_failure_and_success_survive_token_change_restart_and_import(self):
        path = "/deployments/A/scans"
        body = {"packages": [{"package": "pkg", "version": "1.0.0"}], "day": 0}
        error = self.call(path, body, "scanner", "s", 409)
        self.assertEqual(error["error"]["code"], "unknown_release")
        self.release("1.0.0")
        record = self.call(path, body, "scanner", "t")
        self.call("/tokens", {"role": "scanner", "token": "new", "day": 1}, key="k")
        self.call(path, {"packages": [], "day": 2}, "new", "u")
        exported = self.call("/_test/export")
        for recover in ("restart", "transfer"):
            if recover == "transfer":
                self.reset()
                self.call("/_test/import", exported, want=204)
            self.restart()
            self.assertEqual(self.call(path, body, "new", "s", 409), error)
            self.assertEqual(self.call(path, body, "new", "t"), record)
            self.call(path, body, "scanner", "t", 401)
            self.assertEqual(self.call("/deployments/A")["deployment"]["packages"], [])
            self.assertEqual(self.call("/summary")["day"], 2)
            self.assertEqual(self.call("/_test/export"), exported)

    def test_stage_one_transfer_keeps_the_old_receipt(self):
        # The first service stored a compact JSON request and the exact reply.
        release = {"package": "legacy", "version": "1.0.0", "day": 0}
        reply = {"release": release}
        rows = [["", "", "reset", "", encode(self.seed), 204, ""],
                ["feed", "old", "releases", "", encode(release), 201, encode(reply)]]
        doc = {"format": "exposure-1", "events": rows,
               "sha256": hashlib.sha256(encode(rows).encode()).hexdigest()}
        self.call("/_test/import", doc, want=204)
        self.assertEqual(self.call("/releases", release, "feed", "old", 201), reply)
        self.call("/releases", release, "feed", "other", 409)
        scan = {"packages": [{"package": "legacy", "version": "1.0.0"}], "day": 1}
        dep = self.call("/deployments/A/scans", scan, "scanner", "scan")["deployment"]
        self.assertEqual(dep["packages"][0]["ecosystem"], "plain")
        self.call("/_test/import", self.call("/_test/export"), want=204)
        self.restart()
        self.assertEqual(self.call("/releases", release, "feed", "old", 201), reply)

    def test_stage_two_history_floor_survives_restart_and_another_transfer(self):
        release = {"ecosystem": "heron", "package": "old", "version": "1", "day": 10}
        reply = {"release": release}
        rows = [["", "", "reset", "", encode(self.seed), 204, ""],
                ["feed", "prior", "releases", "", encode(release), 201, encode(reply)]]
        doc = {"format": "exposure-2", "events": rows,
               "sha256": hashlib.sha256(encode(rows).encode()).hexdigest()}
        self.call("/_test/import", doc, want=204)
        self.call("/deployments/A/changes", {"day": 12, "criticality": 3}, key="change")
        self.call("/_test/import", self.call("/_test/export"), want=204)
        self.restart()
        for path in ("/deployments/A", "/exposures", "/summary"):
            self.call(path + "?as_of=9", want=422)
            self.call(path + "?as_of=10")
            self.call(path + "?as_of=13", want=422)
        self.assertEqual(self.call("/summary?as_of=11")["day"], 11)
        self.assertEqual(self.call("/deployments/A?as_of=11")["deployment"]["criticality"], 1)
        self.assertEqual(self.call("/releases", release, "feed", "prior", 201), reply)
        self.reset()
        self.call("/summary?as_of=0")

    def test_old_scans_and_knowledge_respect_distinct_import_cutoffs(self):
        release = {"package": "pkg", "version": "1.0.0", "day": 20}
        reply = {"release": {**release, "ecosystem": "plain", "requires": []}}
        refused = {"error": {"code": "stale_time", "message": "stale time"}}
        old_scan = {"day": 19, "packages": []}
        rows = [["", "", "reset", "", encode(self.seed), 204, ""],
                ["feed", "r", "releases", "", encode(release), 201, encode(reply)],
                ["scanner", "late", "scans", "A", encode(old_scan), 409, encode(refused)]]
        doc = {"format": "exposure-3", "floor": 2, "events": rows,
               "sha256": snapshot_digest(encode(rows), 2)}
        self.call("/_test/import", doc, want=204)
        self.call("/deployments/A/changes", {"day": 21, "windows": [1]}, key="c")
        self.call("/_test/import", self.call("/_test/export"), want=204)
        self.restart()
        for key in ("late", "new"):
            self.assertEqual(self.call("/deployments/A/scans", old_scan, "scanner", key, 409), refused)
        self.call("/deployments/A/scans", {**old_scan, "day": 20}, "scanner", "on-floor")
        self.call("/summary?as_of=1&known=20", want=422)
        self.call("/summary?as_of=2&known=19", want=422)
        self.call("/summary?as_of=2&known=20")
        self.call("/exposures?known=20", want=422)
        self.call("/summary?as_of=21&known=20", want=422)
        self.call("/exposures?as_of=20&known=22", want=422)
        self.assertEqual(self.call("/summary")["day"], 21)

    def test_late_gap_reopens_exposure_and_preserves_prior_knowledge(self):
        self.release("1.0.0")
        self.call("/advisories", {"package": "pkg", "advisory_id": "a", "severity": 90,
                                  "ranges": [{"introduced": None, "fixed": None}],
                                  "likelihood": 0, "day": 1}, "feed", "publish", 201)
        packages = [{"package": "pkg", "version": "1.0.0"}]
        for day in (1, 10):
            self.call("/deployments/A/scans", {"day": day, "packages": packages}, "scanner", str(day))
        self.call("/advisories/a/exploited", {"day": 20, "since": 8}, "feed", "flag")
        self.call("/deployments/A/scans", {"day": 5, "packages": []}, "scanner", "too-old", 409)
        self.call("/deployments/A/scans", {"day": 6, "packages": []}, "scanner", "late")
        self.call("/advisories/a/amendments", {"day": 21, "severity": 69}, "feed", "amend")
        self.call("/_test/import", self.call("/_test/export"), want=204)
        self.restart()
        self.assertEqual(self.call("/summary?as_of=12&known=12")["risk"], 450)
        self.assertEqual(self.call("/summary?as_of=12")["risk"], 900)
        self.assertEqual(self.call("/summary?as_of=8")["open_exposures"], 0)
        self.assertEqual(self.call("/summary?as_of=8&known=19")["open_exposures"], 1)
        self.assertEqual(self.call("/deployments/A")["deployment"]["last_scan_day"], 10)
        current = self.call("/exposures")["exposures"][0]
        self.assertEqual((current["opened_day"], current["fix_by"]), (10, 100))
        self.assertEqual(self.call("/exposures?as_of=12")["exposures"][0]["fix_by"], 17)
        self.assertEqual(self.call("/exposures?as_of=12&known=19")["exposures"][0]["fix_by"], 8)

    def test_failed_installation_and_expired_acceptance_restore_plan_eligibility(self):
        for v in ("1.0.0", "2.0.0"):
            self.release(v)
        self.call("/advisories", {"package": "pkg", "advisory_id": "a", "severity": 90,
                                  "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                                  "likelihood": 0, "day": 0}, "feed", "publish", 201)
        self.call("/deployments/A/scans",
                  {"day": 0, "packages": [{"package": "pkg", "version": "1.0.0"}]}, "scanner", "s")
        for i, until in enumerate((14, 7)):
            self.call("/acceptances", {"deployment_id": "A", "advisory_id": "a",
                                       "day": 0, "until": until}, "T", str(i), 201)
        for day in (7, 14, 21, 28):
            p = self.call("/plans", {"day": day, "slots": 1}, key=str(day), want=201)
            self.assertEqual(len(p["plan"]["upgrades"]), int(day > 14))
            entry = self.call("/exposures")["exposures"][0]
            self.assertEqual(entry["accepted_until"], 14 if day <= 14 else None)
            self.assertEqual(entry["overdue"], day > 14)
            self.assertEqual(self.call("/summary")["risk"], 450 if day > 14 else 0)

    def test_pagination_errors_precede_historical_day(self):
        for bad in ("limit=0", "after=missing-slash"):
            expected = self.call("/exposures?" + bad, want=422)
            self.assertEqual(self.call("/exposures?as_of=1&" + bad, want=422), expected)

    def test_freeze_and_shared_slot_survive_restart(self):
        package = {"ecosystem": "heron", "package": "p"}
        for v in ("1.0", "2", "3.0"):
            self.call("/releases", {**package, "day": 0, "version": v}, "feed", v, 201)
        self.call("/advisories", {**package, "advisory_id": "H", "day": 0, "severity": 80,
                                  "likelihood": 40, "ranges": [{"introduced": None, "fixed": "2.0"}]},
                  "feed", "adv", 201)
        self.call("/deployments/B/changes", {"day": 0, "windows": [0]}, key="change")
        for d in ("A", "B"):
            self.call(f"/deployments/{d}/scans", {"day": 0, "packages": [{**package, "version": "1"}]},
                      "scanner", d)
        freeze = {"deployment_id": "A", "from": 0, "until": 7, "day": 0}
        self.call("/freezes", freeze, "T", "hold", 201)
        self.call("/tokens", {"team_id": "T", "token": "T2", "day": 0}, key="changeTeam")
        self.call("/yanks", {**package, "version": "3", "day": 0}, "feed", "yank")
        self.call("/_test/import", self.call("/_test/export"), want=204)
        self.restart()
        for day in (0, 7, 14):
            result = self.call("/plans", {"day": day, "slots": 1}, key=str(day), want=201)
            upgrades = result["plan"]["upgrades"]
            self.assertEqual([u["deployment_id"] for u in upgrades], ["B"] if day <= 7 else ["A", "B"])
            self.assertTrue(all(u["version"] == "2" for u in upgrades))
        self.assertEqual(self.call("/freezes", freeze, "T2", "hold", 201), {"freeze": freeze})

    def test_order_and_identity(self):
        self.release("1.0.0", 15)
        for tok, want in [("bad", 401), ("feed", 403), ("scanner", 404)]:
            self.call("/deployments/missing/scans", {}, tok, "k", want)
        self.call("/releases", {}, "feed", "1.0.0", 422)
        body = {"day": 0, "version": "1.0.0", "package": "pkg"}
        self.assertEqual(self.call("/releases", body, "feed", "1.0.0", 409)["error"]["code"],
                         "idempotency_key_reuse")
        self.assertEqual(self.call("/releases", body, "feed", "x", 409)["error"]["code"],
                         "stale_time")
        self.call("/deployments/A/changes", {"day": 16, "criticality": 4}, key="x")
        self.assertEqual(self.call("/deployments/B/changes", {"day": 16, "criticality": 4},
                                   key="x", want=409)["error"]["code"], "idempotency_key_reuse")

    def test_corrupt_import_is_atomic_even_with_recomputed_checksum(self):
        self.release("1.0.0")
        before = self.call("/_test/export")
        corrupt = self.call("/_test/export")
        corrupt["events"][-1][-1] = "{}"
        self.call("/_test/import", corrupt, want=422)
        corrupt["sha256"] = snapshot_digest(encode(corrupt["events"]), corrupt["floor"],
                                            corrupt["known_floor"], corrupt["prefix"])
        self.call("/_test/import", corrupt, want=422)
        self.restart()
        self.assertEqual(before, self.call("/_test/export"))

    def test_fifty_concurrent_retries_commit_once(self):
        with ThreadPoolExecutor(50) as pool:
            responses = list(pool.map(self.release, ["1.2.3"] * 50))
        self.assertEqual(len(self.call("/_test/export")["events"]), 2)
        self.assertTrue(all(r == responses[0] for r in responses))

    def test_plan_respects_windows_and_skips_versions_with_new_risk(self):
        for v in ["1.9.0", "1.10.0", "2.0.0", "2.1.0"]:
            self.release(v)
        for name, start, end in [("a", None, "1.10.0"), ("b", "2.0.0", None)]:
            self.call("/advisories",
                      {"day": 0, "package": "pkg", "advisory_id": name, "severity": 92,
                       "likelihood": 1000, "ranges": [{"introduced": start, "fixed": end}] * 2},
                      "feed", name, 201)
        for d in ("A", "B"):
            self.call(f"/deployments/{d}/scans",
                      {"day": 0, "packages": [{"package": "pkg", "version": "1.9.0"}]},
                      "scanner", d)
        before = self.call("/exposures")
        request = {"day": 0, "slots": 1000}
        result = self.call("/plans", request, key="p", want=201)
        self.assertEqual(result["plan"]["upgrades"],
                         [{"deployment_id": "A", "ecosystem": "plain", "package": "pkg", "version": "1.10.0"}])
        self.assertEqual(self.call("/exposures"), before)
        self.restart()
        self.assertEqual(self.call("/plans", request, key="p", want=201), result)
        self.call("/plans", request, key="q", want=409)
        self.call("/_test/import", self.call("/_test/export"), want=204)
        self.assertEqual(self.call("/plans", request, key="p", want=201), result)


if __name__ == "__main__":
    unittest.main()
