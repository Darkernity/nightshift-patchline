"""End-to-end HTTP bitemporal and Stage 4 adversarial tests."""
import hashlib
import http.client
import json
import os
import tempfile
import threading
import unittest
from urllib.parse import urlparse

import server as srv
from service import Service


class _Client:
    def __init__(self, base_url):
        p = urlparse(base_url)
        self.host = p.hostname
        self.port = p.port

    def req(self, method, path, token=None, body=None, key=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        parsed = json.loads(raw.decode("utf-8")) if raw else None
        return status, parsed


class TemporalStage4Tests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls._db = os.path.join(cls._tmp.name, "temporal.sqlite3")
        cls._httpd = srv.Server(("127.0.0.1", 0), srv.Handler)
        cls._httpd.service = Service(cls._db)
        port = cls._httpd.server_address[1]
        cls._thread = threading.Thread(target=cls._httpd.serve_forever, daemon=True)
        cls._thread.start()
        cls.base_url = f"http://127.0.0.1:{port}"

    @classmethod
    def tearDownClass(cls):
        cls._httpd.shutdown()
        cls._httpd.server_close()
        cls._httpd.service.db.close()
        cls._tmp.cleanup()

    def setUp(self):
        self.client = _Client(self.base_url)
        self._seq = 0
        self.feed = "f-tok"
        self.scanner = "s-tok"
        self.ops = "o-tok"
        self.t1 = "t1-tok"
        self.t2 = "t2-tok"
        st, _ = self.client.req(
            "POST",
            "/_test/reset",
            body={
                "teams": [
                    {"team_id": "t1", "token": self.t1},
                    {"team_id": "t2", "token": self.t2},
                ],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                    {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                ],
                "feed_token": self.feed,
                "scanner_token": self.scanner,
                "ops_token": self.ops,
            },
        )
        self.assertEqual(st, 204)

    def key(self, prefix="k"):
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def assertErr(self, st, body, want_status, want_code):
        self.assertEqual(st, want_status, f"body={body!r}")
        self.assertEqual(body["error"]["code"], want_code)

    def test_amendments_withdrawals_and_dynamic_fix_by(self):
        for v in ("1.0", "1.5", "2.0"):
            st, _ = self.client.req(
                "POST", "/releases", token=self.feed,
                body={"ecosystem": "heron", "package": "libz", "version": v, "day": 0},
                key=self.key("r"),
            )
            self.assertEqual(st, 201)

        st, body = self.client.req(
            "POST", "/advisories", token=self.feed,
            body={
                "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "1.5"}],
                "severity": 50, "likelihood": 100, "day": 1,
            },
            key=self.key("a"),
        )
        self.assertEqual(st, 201)
        self.assertIsNone(body["advisory"]["amended_day"])
        self.assertIsNone(body["advisory"]["withdrawn_day"])

        # d1 runs 1.0 (exposed on day 2, sev 50 -> fix_by=92), d2 runs 1.5 (not exposed yet).
        self.assertEqual(
            self.client.req(
                "POST", "/deployments/d1/scans", token=self.scanner,
                body={"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
                key=self.key("s"),
            )[0],
            200,
        )
        self.assertEqual(
            self.client.req(
                "POST", "/deployments/d2/scans", token=self.scanner,
                body={"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.5"}]},
                key=self.key("s"),
            )[0],
            200,
        )

        # Validation: neither ranges nor severity -> 422; bad ecosystem version in ranges -> 422; non-feed -> 403.
        st, b = self.client.req("POST", "/advisories/A1/amendments", token=self.feed, body={"day": 10}, key=self.key("ba"))
        self.assertErr(st, b, 422, "validation_failed")
        st, b = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body={"day": 10, "ranges": [{"introduced": "bad-heron", "fixed": None}]},
            key=self.key("ba"),
        )
        self.assertErr(st, b, 422, "validation_failed")
        st, b = self.client.req("POST", "/advisories/A1/amendments", token=self.ops, body={"day": 10, "severity": 95}, key=self.key("ba"))
        self.assertErr(st, b, 403, "forbidden")

        # Day 10: amend A1 to widen range [1.0, 2.0) and raise severity to 95 (+7)!
        # d1 opened_day=2 -> fix_by becomes 2+7=9 -> OVERDUE on day 10!
        # d2 opens on day 10 -> fix_by becomes 10+7=17 -> NOT overdue on day 10!
        st, body = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body={"day": 10, "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 95},
            key=self.key("am"),
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["amended_day"], 10)
        self.assertEqual(body["advisory"]["severity"], 95)
        self.assertIsNone(body["advisory"]["withdrawn_day"])

        st, ex = self.client.req("GET", "/exposures", token=self.ops)
        self.assertEqual(st, 200)
        by_dep = {e["deployment_id"]: e for e in ex["exposures"]}
        self.assertEqual(set(by_dep), {"d1", "d2"})
        self.assertEqual(by_dep["d1"]["opened_day"], 2)
        self.assertEqual(by_dep["d1"]["fix_by"], 9)
        self.assertTrue(by_dep["d1"]["overdue"])
        self.assertEqual(by_dep["d2"]["opened_day"], 10)
        self.assertEqual(by_dep["d2"]["fix_by"], 17)
        self.assertFalse(by_dep["d2"]["overdue"])

        # Historical as_of=8 (before amendment): only d1 exposed, sev=50, fix_by=92, not overdue.
        st, ex8 = self.client.req("GET", "/exposures?as_of=8", token=self.ops)
        self.assertEqual(len(ex8["exposures"]), 1)
        self.assertEqual(ex8["exposures"][0]["fix_by"], 92)
        self.assertFalse(ex8["exposures"][0]["overdue"])

        # Day 14: withdraw A1 -> closes both d1 and d2!
        st, body = self.client.req(
            "POST", "/advisories/A1/withdrawal", token=self.feed, body={"day": 14}, key=self.key("wd")
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["withdrawn_day"], 14)

        st, ex14 = self.client.req("GET", "/exposures", token=self.ops)
        self.assertEqual(ex14["exposures"], [])

        # Amending, withdrawing, or flagging exploited after withdrawal -> 409 withdrawn!
        for path, b in (
            ("/advisories/A1/amendments", {"day": 14, "severity": 50}),
            ("/advisories/A1/withdrawal", {"day": 14}),
            ("/advisories/A1/exploited", {"day": 14}),
        ):
            st, err = self.client.req("POST", path, token=self.feed, body=b, key=self.key("werr"))
            self.assertErr(st, err, 409, "withdrawn")

        # Historical as_of=12 (between amend and withdrawal): both d1 and d2 were still exposed!
        st, ex12 = self.client.req("GET", "/exposures?as_of=12", token=self.ops)
        self.assertEqual(len(ex12["exposures"]), 2)

    def test_late_scans_14_day_window_and_two_time_known_queries(self):
        for v in ("1.0.0", "2.0.0"):
            self.assertEqual(
                self.client.req(
                    "POST", "/releases", token=self.feed,
                    body={"package": "libz", "version": v, "day": 0},
                    key=self.key("r"),
                )[0],
                201,
            )
        self.assertEqual(
            self.client.req(
                "POST", "/advisories", token=self.feed,
                body={
                    "advisory_id": "A1", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 90, "likelihood": 100, "day": 5,
                },
                key=self.key("a"),
            )[0],
            201,
        )
        # Scan d1 on day 20 with 1.0.0 -> high_day = 20, opened_day = 20.
        self.assertEqual(
            self.client.req(
                "POST", "/deployments/d1/scans", token=self.scanner,
                body={"day": 20, "packages": [{"package": "libz", "version": "1.0.0"}]},
                key=self.key("s"),
            )[0],
            200,
        )

        # Scan 15 days behind (day=5 < 20-14=6) -> 409 stale_time!
        st, b = self.client.req(
            "POST", "/deployments/d1/scans", token=self.scanner,
            body={"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
            key=self.key("stale-sc"),
        )
        self.assertErr(st, b, 409, "stale_time")

        # Non-scan 1 day behind (day=19) -> 409 stale_time!
        st, b = self.client.req(
            "POST", "/releases", token=self.feed,
            body={"package": "libz", "version": "3.0.0", "day": 19},
            key=self.key("stale-rel"),
        )
        self.assertErr(st, b, 409, "stale_time")

        # Scan exactly 14 days behind (day=6 == 20-14) -> 200!
        # Live d1 keeps last_scan_day=20, but opened_day shifts backward to 6, fix_by=13 (overdue on day 20!).
        st, body = self.client.req(
            "POST", "/deployments/d1/scans", token=self.scanner,
            body={"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
            key=self.key("late-ok"),
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["deployment"]["last_scan_day"], 20)

        # Advance to day 25, then report exploited on day 25 with since=10!
        st, b = self.client.req(
            "POST", "/advisories/A1/exploited", token=self.feed,
            body={"day": 25, "since": 4}, key=self.key("ebad"),
        )
        self.assertErr(st, b, 409, "before_publication")
        st, b = self.client.req(
            "POST", "/advisories/A1/exploited", token=self.feed,
            body={"day": 25, "since": 26}, key=self.key("ebad2"),
        )
        self.assertErr(st, b, 422, "validation_failed")
        st, body = self.client.req(
            "POST", "/advisories/A1/exploited", token=self.feed,
            body={"day": 25, "since": 10}, key=self.key("eok"),
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["exploited_day"], 10)

        # Check two-time (as_of, known) matrix!
        # as_of=12, known=19 (before day-20 late scan & before day-25 exploit): 0 exposures!
        st, s_12_19 = self.client.req("GET", "/summary?as_of=12&known=19", token=self.ops)
        self.assertEqual(st, 200)
        self.assertEqual(s_12_19, {"day": 12, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

        # as_of=12, known=20 (late scan known, exploit NOT known yet; opened=6, fix_by=13, not overdue): risk = 3*90 = 270!
        st, s_12_20 = self.client.req("GET", "/summary?as_of=12&known=20", token=self.ops)
        self.assertEqual(s_12_20, {"day": 12, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270})

        # as_of=12, known=25 (both late scan AND exploit since=10 known!): risk = 3*90*10 = 2700!
        st, s_12_25 = self.client.req("GET", "/summary?as_of=12&known=25", token=self.ops)
        self.assertEqual(s_12_25, {"day": 12, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 2700})

        # as_of=9, known=25 (before since=10!): exploited=0, risk=270!
        st, s_9_25 = self.client.req("GET", "/summary?as_of=9&known=25", token=self.ops)
        self.assertEqual(s_9_25, {"day": 9, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270})

        # Invalid known query params -> 422!
        for qs in ("known=20", "as_of=12&known=11", "as_of=12&known=26", "as_of=12&known=abc"):
            st, b = self.client.req("GET", f"/summary?{qs}", token=self.ops)
            self.assertErr(st, b, 422, "validation_failed")
            st, b = self.client.req("GET", f"/exposures?{qs}", token=self.ops)
            self.assertErr(st, b, 422, "validation_failed")

    def test_acceptances_risk_overdue_and_planning(self):
        for v in ("1.0.0", "2.0.0"):
            self.assertEqual(
                self.client.req(
                    "POST", "/releases", token=self.feed,
                    body={"package": "libz", "version": v, "day": 0},
                    key=self.key("r"),
                )[0],
                201,
            )
        self.assertEqual(
            self.client.req(
                "POST", "/advisories", token=self.feed,
                body={
                    "advisory_id": "A1", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 95, "likelihood": 500, "day": 1,
                },
                key=self.key("a"),
            )[0],
            201,
        )
        self.assertEqual(
            self.client.req(
                "POST", "/deployments/d1/scans", token=self.scanner,
                body={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                key=self.key("s"),
            )[0],
            200,
        )
        # d2 is NOT exposed -> 409 not_exposed; t1 accepting d2 -> 404 not_found; feed -> 403; until<day -> 422.
        st, b = self.client.req(
            "POST", "/acceptances", token=self.ops,
            body={"deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 5},
            key=self.key("acc"),
        )
        self.assertErr(st, b, 409, "not_exposed")
        st, b = self.client.req(
            "POST", "/acceptances", token=self.t1,
            body={"deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 5},
            key=self.key("acc"),
        )
        self.assertErr(st, b, 404, "not_found")
        st, b = self.client.req(
            "POST", "/acceptances", token=self.feed,
            body={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5},
            key=self.key("acc"),
        )
        self.assertErr(st, b, 403, "forbidden")
        st, b = self.client.req(
            "POST", "/acceptances", token=self.t1,
            body={"deployment_id": "d1", "advisory_id": "A1", "until": 4, "day": 5},
            key=self.key("acc"),
        )
        self.assertErr(st, b, 422, "validation_failed")

        # Team t1 accepts d1/A1 from day 5 until 12, then ops adds overlapping acceptance until 15!
        st, body = self.client.req(
            "POST", "/acceptances", token=self.t1,
            body={"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 5},
            key=self.key("acc"),
        )
        self.assertEqual(st, 201)
        self.assertEqual(body, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 5, "until": 12}})

        st, _ = self.client.req(
            "POST", "/acceptances", token=self.ops,
            body={"deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 10},
            key=self.key("acc"),
        )
        self.assertEqual(st, 201)

        # On day 10 (past fix_by=9, normally overdue!): accepted_until=15, overdue=False, risk=0, plan has 0 upgrades!
        st, ex = self.client.req("GET", "/exposures", token=self.ops)
        self.assertEqual(ex["exposures"][0]["accepted_until"], 15)
        self.assertFalse(ex["exposures"][0]["overdue"])
        st, sm = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual(sm, {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 0})
        st, pl = self.client.req("POST", "/plans", token=self.ops, body={"day": 10, "slots": 5}, key=self.key("pl"))
        self.assertEqual(st, 201)
        self.assertEqual(pl["plan"]["upgrades"], [])

        # On day 16 (after until=15 expired!): accepted_until=None, overdue=True, risk=3*95*5=1425, plan upgrades d1!
        st, pl16 = self.client.req("POST", "/plans", token=self.ops, body={"day": 16, "slots": 5}, key=self.key("pl"))
        self.assertEqual(st, 201)
        self.assertEqual(len(pl16["plan"]["upgrades"]), 1)
        st, ex16 = self.client.req("GET", "/exposures", token=self.ops)
        self.assertIsNone(ex16["exposures"][0]["accepted_until"])
        self.assertTrue(ex16["exposures"][0]["overdue"])
        st, sm16 = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual(sm16, {"day": 16, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 1425})

    def test_stage3_import_cutoffs_and_exact_receipt_replay(self):
        def enc(v):
            return json.dumps(v, separators=(",", ":"), sort_keys=True, allow_nan=False)

        seed = {
            "teams": [{"team_id": "t1", "token": "s3-t1"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}],
            "feed_token": "s3-f", "scanner_token": "s3-s", "ops_token": "s3-o",
        }
        rel_b = {"package": "libz", "version": "1.0.0", "day": 1}
        rel_r = enc({"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 1, "requires": []}})
        adv_b = {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 80, "likelihood": 100, "day": 20,
        }
        # Stage 3 advisory receipt lacked amended_day / withdrawn_day!
        adv_r = enc({
            "advisory": {
                "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80, "likelihood": 100,
                "published_day": 20, "exploited_day": None,
            }
        })
        events = [
            ["", "", "reset", "", enc(seed), 204, ""],
            ["feed", "k-rel", "releases", "", enc(rel_b), 201, rel_r],
            ["feed", "k-adv", "advisories", "", enc(adv_b), 201, adv_r],
        ]
        ev_json = enc(events)
        doc = {
            "format": "exposure-3",
            "floor": 0,
            "sha256": hashlib.sha256(("0\n" + ev_json).encode()).hexdigest(),
            "events": events,
        }
        st, body = self.client.req("POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, f"Stage 3 import failed: {st} {body!r}")

        # Exact Stage 3 receipt replay (no amended_day/withdrawn_day).
        st, rep = self.client.req("POST", "/advisories", token="s3-f", body=adv_b, key="k-adv")
        self.assertEqual(st, 201)
        self.assertNotIn("amended_day", rep["advisory"])
        self.assertNotIn("withdrawn_day", rep["advisory"])

        # After Stage 3 import (high=20): scan dated 19 (<20, even within 14 days!) -> 409 stale_time!
        st, err = self.client.req(
            "POST", "/deployments/d1/scans", token="s3-s",
            body={"day": 19, "packages": [{"package": "libz", "version": "1.0.0"}]},
            key="s4-pre-scan",
        )
        self.assertErr(st, err, 409, "stale_time")

        # known < 20 -> 422 validation_failed; known == 20 -> 200!
        st, err = self.client.req("GET", "/summary?as_of=10&known=19", token="s3-o")
        self.assertErr(st, err, 422, "validation_failed")
        st, sm = self.client.req("GET", "/summary?as_of=10&known=20", token="s3-o")
        self.assertEqual(st, 200)
        self.assertEqual(sm["day"], 10)


if __name__ == "__main__":
    unittest.main()
