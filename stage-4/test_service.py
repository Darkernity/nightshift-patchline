"""Independent adversarial API tests for Exposure Stage 1."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
import unittest
from urllib.parse import urlencode, urlparse


BASE_URL = os.environ.get("BASE_URL", "http://localhost:8080").rstrip("/")


class HTTPClient:
    """Minimal stdlib HTTP client preserving exact status, headers, and body."""

    def __init__(self, base_url=BASE_URL, timeout=10):
        parsed = urlparse(base_url)
        self.scheme = parsed.scheme or "http"
        self.host = parsed.hostname or "localhost"
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.prefix = parsed.path.rstrip("/")
        self.timeout = timeout

    def raw(self, method, path, body=None, headers=None):
        conn_cls = (
            http.client.HTTPSConnection
            if self.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(self.host, self.port, timeout=self.timeout)
        req_headers = dict(headers or {})
        if isinstance(body, (dict, list)):
            payload = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        elif isinstance(body, bytes):
            payload = body
        else:
            payload = None
        try:
            conn.request(method, self.prefix + path, body=payload, headers=req_headers)
            resp = conn.getresponse()
            data = resp.read()
            status = resp.status
            resp_headers = dict(resp.getheaders())
        finally:
            conn.close()
        parsed_body = None
        if data:
            try:
                parsed_body = json.loads(data.decode("utf-8"))
            except Exception:
                parsed_body = data.decode("utf-8", errors="replace")
        return status, parsed_body, data, resp_headers

    def req(self, method, path, token=None, body=None, key=None, extra_headers=None):
        headers = dict(extra_headers or {})
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        return self.raw(method, path, body=body, headers=headers)


class ExposureServiceTest(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.client = HTTPClient(BASE_URL)
        self._key_seq = 0
        self.feed = "tok-feed-init"
        self.scanner = "tok-scan-init"
        self.ops = "tok-ops-init"
        self.t1 = "tok-team-1"
        self.t2 = "tok-team-2"
        self.reset_default()

    def next_key(self, prefix="k"):
        self._key_seq += 1
        return f"{prefix}-{self._key_seq}"

    def assertError(self, status, body, expected_status, expected_code):
        self.assertEqual(status, expected_status, f"Unexpected response body: {body!r}")
        self.assertIsInstance(body, dict)
        self.assertEqual(set(body.keys()), {"error"})
        err = body["error"]
        self.assertIsInstance(err, dict)
        self.assertEqual(err.get("code"), expected_code)
        self.assertIsInstance(err.get("message"), str)
        self.assertTrue(len(err["message"]) > 0)

    def reset_default(self):
        payload = {
            "teams": [
                {"team_id": "t1", "token": self.t1},
                {"team_id": "t2", "token": self.t2},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1, 4]},
                {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 2, 5]},
            ],
            "feed_token": self.feed,
            "scanner_token": self.scanner,
            "ops_token": self.ops,
        }
        status, body, raw, _ = self.client.req("POST", "/_test/reset", body=payload)
        self.assertEqual(status, 204, f"reset failed: {status} {body!r}")
        self.assertEqual(raw, b"")

    def release(self, package, ver, day, key=None, token=None, ecosystem=None, requires=None):
        body = {"package": package, "version": ver, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        if requires is not None:
            body["requires"] = requires
        return self.client.req(
            "POST",
            "/releases",
            token=self.feed if token is None else token,
            body=body,
            key=self.next_key("rel") if key is None else key,
        )

    def advisory(
        self, aid, package, ranges, severity, likelihood, day, key=None, token=None, ecosystem=None
    ):
        body = {
            "advisory_id": aid,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "day": day,
        }
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.client.req(
            "POST",
            "/advisories",
            token=self.feed if token is None else token,
            body=body,
            key=self.next_key("adv") if key is None else key,
        )

    def scan(self, dep_id, day, packages, key=None, token=None):
        return self.client.req(
            "POST",
            f"/deployments/{dep_id}/scans",
            token=self.scanner if token is None else token,
            body={"day": day, "packages": packages},
            key=self.next_key("scn") if key is None else key,
        )

    def yank(self, package, ver, day, key=None, token=None, ecosystem=None):
        body = {"package": package, "version": ver, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.client.req(
            "POST",
            "/yanks",
            token=self.feed if token is None else token,
            body=body,
            key=self.next_key("ynk") if key is None else key,
        )

    def freeze(self, dep_id, frm, until, day, key=None, token=None):
        return self.client.req(
            "POST",
            "/freezes",
            token=self.ops if token is None else token,
            body={"deployment_id": dep_id, "from": frm, "until": until, "day": day},
            key=self.next_key("frz") if key is None else key,
        )

    def test_health_and_reset_validation(self):
        status, _, _, _ = self.client.req("GET", "/health")
        self.assertEqual(status, 200)

        # Create some state, then verify invalid resets do not mutate it.
        st, _, _, _ = self.release("libz", "1.0.0", 2)
        self.assertEqual(st, 201)

        bad_resets = [
            "not json",
            [],
            {},
            {
                "teams": [{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}],
                "deployments": [],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "dup"}],
                "deployments": [],
                "feed_token": "dup",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [],
                "deployments": [],
                "feed_token": "f",
                "scanner_token": "f",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "tt"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "missing", "criticality": 1, "windows": [0]}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "tt"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "tt"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 0]}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "tt"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [False]}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "tt", "extra": 1}],
                "deployments": [],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [],
                "deployments": [],
                "feed_token": "",
                "scanner_token": "s",
                "ops_token": "o",
            },
        ]
        for bad in bad_resets:
            st, body, _, _ = self.client.req("POST", "/_test/reset", body=bad)
            self.assertError(st, body, 422, "validation_failed")

        # Existing state and highest day=2 must remain intact.
        st, body, _, _ = self.release("libz", "1.1.0", 1)
        self.assertError(st, body, 409, "stale_time")
        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual(st, 200)
        self.assertEqual(body["day"], 2)

    def test_auth_roles_and_check_precedence(self):
        # 1. Missing/unknown token -> 401 before role/path/body/idempotency/stale_time.
        st, body, _, _ = self.client.raw("POST", "/deployments/unknown/scans", body="{bad")
        self.assertError(st, body, 401, "unauthenticated")

        st, body, _, _ = self.client.raw(
            "GET", "/summary", headers={"Authorization": "Basic abc"}
        )
        self.assertError(st, body, 401, "unauthenticated")

        st, body, _, _ = self.client.req("GET", "/summary", token="no-such-token")
        self.assertError(st, body, 401, "unauthenticated")

        # 2. Role check (403) before path id, body, idempotency key.
        st, body, _, _ = self.client.req(
            "POST", "/deployments/no-such/scans", token=self.ops, body="{bad"
        )
        self.assertError(st, body, 403, "forbidden")

        st, body, _, _ = self.client.req(
            "POST", "/releases", token=self.t1, body={"bad": True}
        )
        self.assertError(st, body, 403, "forbidden")

        st, body, _, _ = self.client.req("GET", "/summary", token=self.feed)
        self.assertError(st, body, 403, "forbidden")

        st, body, _, _ = self.client.req("GET", "/summary", token=self.t1)
        self.assertError(st, body, 403, "forbidden")

        st, body, _, _ = self.client.req("GET", "/advisories/missing", token=self.t1)
        self.assertError(st, body, 403, "forbidden")

        # 3. Path id check (404) before body and idempotency key.
        st, body, _, _ = self.client.req(
            "POST", "/deployments/no-such/scans", token=self.scanner, body="{bad"
        )
        self.assertError(st, body, 404, "not_found")

        st, body, _, _ = self.client.req(
            "POST", "/advisories/no-such/exploited", token=self.feed, body="{bad"
        )
        self.assertError(st, body, 404, "not_found")

        st, body, _, _ = self.client.req(
            "POST", "/deployments/no-such/changes", token=self.ops, body={"bad": 1}
        )
        self.assertError(st, body, 404, "not_found")

        # Another team's deployment is 404 to a team, not 403.
        st, body, _, _ = self.client.req("GET", "/deployments/d3", token=self.t1)
        self.assertError(st, body, 404, "not_found")
        st, body, _, _ = self.client.req("GET", "/deployments/d1", token=self.t1)
        self.assertEqual(st, 200)

        # Advance day to 10.
        st, _, _, _ = self.release("libz", "1.0.0", 10, key="rel-day10")
        self.assertEqual(st, 201)

        # 4. Body validation (422) before stale_time (409) and state.
        st, body, _, _ = self.client.req(
            "POST",
            "/releases",
            token=self.feed,
            body={"package": "libz", "version": "01.0.0", "day": 1},
            key="fresh-bad-ver",
        )
        self.assertError(st, body, 422, "validation_failed")

        # 5. Repeated idempotency key BEFORE stale_time.
        st, _, _, _ = self.release("libz", "1.1.0", 15, key="rel-day15")
        self.assertEqual(st, 201)
        # Replaying day=10 key when current day=15 returns original 201!
        st, body, _, _ = self.release("libz", "1.0.0", 10, key="rel-day10")
        self.assertEqual(st, 201)
        self.assertEqual(
            body["release"],
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 10, "requires": []},
        )
        # Reusing day=10 key with different body on stale day=10 returns 409 idempotency_key_reuse, not stale_time.
        st, body, _, _ = self.release("libz", "1.2.0", 10, key="rel-day10")
        self.assertError(st, body, 409, "idempotency_key_reuse")

        # 6. stale_time BEFORE state checks (already_released, unknown_release, unknown team).
        st, body, _, _ = self.release("libz", "1.0.0", 14, key="stale-dup-rel")
        self.assertError(st, body, 409, "stale_time")

        st, body, _, _ = self.scan(
            "d1", 0, [{"package": "libz", "version": "9.9.9"}], key="stale-unk-rel"
        )
        self.assertError(st, body, 409, "stale_time")

        st, body, _, _ = self.client.req(
            "POST",
            "/tokens",
            token=self.ops,
            body={"team_id": "no-such-team", "token": "new-tok", "day": 14},
            key="stale-unk-team",
        )
        self.assertError(st, body, 409, "stale_time")

        # 7. Refusal with higher day MUST NOT advance highest accepted day.
        st, body, _, _ = self.release("libz", "1.0.0", 99, key="refused-high-day")
        self.assertError(st, body, 409, "already_released")
        st, body, _, _ = self.release("libz", "1.2.0", 15, key="still-day15")
        self.assertEqual(st, 201)

    def test_idempotency_refusal_replay_and_token_rotation(self):
        # Missing, empty, and >200 char Idempotency-Key -> 422.
        for bad_key in (None, "", "x" * 201):
            st, body, _, _ = self.client.req(
                "POST",
                "/releases",
                token=self.feed,
                body={"package": "libz", "version": "1.0.0", "day": 1},
                key=bad_key,
            )
            self.assertError(st, body, 422, "validation_failed")

        # 200-char key succeeds.
        key200 = "k" * 200
        st, _, _, _ = self.release("libz", "1.0.0", 1, key=key200)
        self.assertEqual(st, 201)

        # Same key across different callers does not collide.
        st, _, _, _ = self.scan(
            "d1", 2, [{"package": "libz", "version": "1.0.0"}], key=key200
        )
        self.assertEqual(st, 200)

        # Same key on different path for same caller -> 409 idempotency_key_reuse.
        st, body, _, _ = self.advisory(
            "A1",
            "libz",
            [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            50,
            100,
            3,
            key=key200,
        )
        self.assertError(st, body, 409, "idempotency_key_reuse")

        # First response is a refusal (unknown_release); later release the version; replay still returns refusal!
        st, body1, _, _ = self.scan(
            "d1", 3, [{"package": "libz", "version": "2.0.0"}], key="scan-refusal"
        )
        self.assertError(st, body1, 409, "unknown_release")
        st, _, _, _ = self.release("libz", "2.0.0", 4)
        self.assertEqual(st, 201)
        st, body2, _, _ = self.scan(
            "d1", 3, [{"package": "libz", "version": "2.0.0"}], key="scan-refusal"
        )
        self.assertEqual(st, 409)
        self.assertEqual(body2, body1)

        # Rotate feed token; old token stops working; keys survive rotation; old token stays taken.
        st, body, _, _ = self.client.req(
            "POST",
            "/tokens",
            token=self.ops,
            body={"role": "feed", "token": "tok-feed-v2", "day": 5},
            key="rot-feed",
        )
        self.assertEqual(st, 200)
        self.assertEqual(body, {"token": {"role": "feed", "day": 5}})

        # Old feed token is 401.
        st, body, _, _ = self.release("libz", "3.0.0", 5, token=self.feed)
        self.assertError(st, body, 401, "unauthenticated")

        # New feed token replays pre-rotation key200 (day=1) even though current day=5!
        st, body, _, _ = self.release("libz", "1.0.0", 1, key=key200, token="tok-feed-v2")
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["version"], "1.0.0")

        # Reusing retired feed token for team -> 409 token_taken.
        st, body, _, _ = self.client.req(
            "POST",
            "/tokens",
            token=self.ops,
            body={"team_id": "t1", "token": self.feed, "day": 5},
            key="reuse-old-tok",
        )
        self.assertError(st, body, 409, "token_taken")

        # Invalid token bodies: both role and team_id, neither, role=ops, unknown team.
        for bad_tok_body in (
            {"role": "feed", "team_id": "t1", "token": "x1", "day": 5},
            {"token": "x2", "day": 5},
            {"role": "ops", "token": "x3", "day": 5},
        ):
            st, body, _, _ = self.client.req(
                "POST", "/tokens", token=self.ops, body=bad_tok_body, key=self.next_key("bt")
            )
            self.assertError(st, body, 422, "validation_failed")

        st, body, _, _ = self.client.req(
            "POST",
            "/tokens",
            token=self.ops,
            body={"team_id": "no-team", "token": "x4", "day": 5},
            key="unk-team",
        )
        self.assertError(st, body, 404, "not_found")

        # Team token rotation works and does not echo token.
        st, body, _, _ = self.client.req(
            "POST",
            "/tokens",
            token=self.ops,
            body={"team_id": "t1", "token": "tok-t1-v2", "day": 6},
            key="rot-t1",
        )
        self.assertEqual(st, 200)
        self.assertEqual(body, {"token": {"team_id": "t1", "day": 6}})
        st, _, _, _ = self.client.req("GET", "/deployments/d1", token=self.t1)
        self.assertEqual(st, 401)
        st, _, _, _ = self.client.req("GET", "/deployments/d1", token="tok-t1-v2")
        self.assertEqual(st, 200)

    def test_ranges_versions_exposures_sla_reopen_and_changes(self):
        # Publish releases including multi-digit version ordering 1.9.0 < 1.10.0.
        for ver in ("0.0.0", "1.0.0", "1.9.0", "1.10.0", "2.0.0", "3.0.0"):
            st, _, _, _ = self.release("libz", ver, 0)
            self.assertEqual(st, 201)
        st, _, _, _ = self.release("app-a", "0.1.0", 0)
        self.assertEqual(st, 201)

        # Advisory before/after scan, testing all 4 severity tiers and half-open ranges.
        # A-crit: sev 90 -> +7; range [1.0.0, 1.10.0)
        st, body, _, _ = self.advisory(
            "A-crit", "libz", [{"introduced": "1.0.0", "fixed": "1.10.0"}], 90, 500, 1
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["advisory"]["published_day"], 1)
        self.assertIsNone(body["advisory"]["exploited_day"])

        # A-high: sev 70 -> +30; multi-range [None, 1.0.0) and [1.9.0, 2.0.0)
        st, _, _, _ = self.advisory(
            "A-high",
            "libz",
            [
                {"introduced": None, "fixed": "1.0.0"},
                {"introduced": "1.9.0", "fixed": "2.0.0"},
            ],
            70,
            200,
            1,
        )
        self.assertEqual(st, 201)

        # A-med: sev 40 -> +90; range [1.0.0, None)
        st, _, _, _ = self.advisory(
            "A-med", "libz", [{"introduced": "1.0.0", "fixed": None}], 40, 100, 1
        )
        self.assertEqual(st, 201)

        # A-low: sev 39 -> +180; all versions [None, None)
        st, _, _, _ = self.advisory(
            "A-low", "libz", [{"introduced": None, "fixed": None}], 39, 0, 1
        )
        self.assertEqual(st, 201)

        # Scan d1 on day 2 with unsorted packages -> response packages sorted by package name.
        st, body, _, _ = self.scan(
            "d1",
            2,
            [
                {"package": "libz", "version": "1.0.0"},
                {"package": "app-a", "version": "0.1.0"},
            ],
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            body["deployment"]["packages"],
            [
                {"ecosystem": "plain", "package": "app-a", "version": "0.1.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            ],
        )
        self.assertEqual(body["deployment"]["last_scan_day"], 2)

        # On 1.0.0: exposed to A-crit, A-med, A-low (NOT A-high because fixed=1.0.0 is exclusive).
        st, body, _, _ = self.client.req("GET", "/exposures?deployment_id=d1", token=self.t1)
        self.assertEqual(st, 200)
        by_aid = {e["advisory_id"]: e for e in body["exposures"]}
        self.assertEqual(set(by_aid.keys()), {"A-crit", "A-med", "A-low"})
        self.assertEqual(by_aid["A-crit"]["fix_by"], 2 + 7)
        self.assertEqual(by_aid["A-med"]["fix_by"], 2 + 90)
        self.assertEqual(by_aid["A-low"]["fix_by"], 2 + 180)
        self.assertFalse(by_aid["A-crit"]["overdue"])

        # Upgrade d1 to 1.9.0 on day 5:
        # A-crit, A-med, A-low STAY OPEN (opened_day=2, fix_by UNCHANGED, version=1.9.0!).
        # A-high OPENS on day 5 (fix_by=35).
        st, _, _, _ = self.scan("d1", 5, [{"package": "libz", "version": "1.9.0"}])
        self.assertEqual(st, 200)
        st, body, _, _ = self.client.req("GET", "/exposures?deployment_id=d1", token=self.ops)
        by_aid = {e["advisory_id"]: e for e in body["exposures"]}
        self.assertEqual(set(by_aid.keys()), {"A-crit", "A-high", "A-med", "A-low"})
        self.assertEqual(by_aid["A-crit"]["opened_day"], 2)
        self.assertEqual(by_aid["A-crit"]["fix_by"], 9)
        self.assertEqual(by_aid["A-crit"]["version"], "1.9.0")
        self.assertEqual(by_aid["A-high"]["opened_day"], 5)
        self.assertEqual(by_aid["A-high"]["fix_by"], 35)

        # Change d1 criticality to 5 on day 9 (d == fix_by for A-crit -> NOT overdue yet!).
        st, body, _, _ = self.client.req(
            "POST",
            "/deployments/d1/changes",
            token=self.ops,
            body={"day": 9, "criticality": 5},
            key=self.next_key("chg"),
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["deployment"]["criticality"], 5)
        self.assertEqual(body["deployment"]["windows"], [0, 3])

        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual(st, 200)
        # day=9: none overdue (A-crit fix_by=9, overdue requires day > fix_by), none exploited.
        # risk = 5 * (90 + 70 + 40 + 39) = 5 * 239 = 1195
        self.assertEqual(
            body,
            {"day": 9, "open_exposures": 4, "overdue": 0, "exploited_open": 0, "risk": 1195},
        )

        # Flag A-crit exploited on day 10 -> now A-crit is BOTH exploited (x10) AND overdue (x5) = x50!
        st, body, _, _ = self.client.req(
            "POST",
            "/advisories/A-crit/exploited",
            token=self.feed,
            body={"day": 10},
            key=self.next_key("exp"),
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["exploited_day"], 10)
        # Re-flagging -> 409 already_exploited.
        st, body, _, _ = self.client.req(
            "POST",
            "/advisories/A-crit/exploited",
            token=self.feed,
            body={"day": 10},
            key=self.next_key("exp2"),
        )
        self.assertError(st, body, 409, "already_exploited")

        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        # A-crit weight = 5 * 90 * 10 * 5 = 22500
        # A-high + A-med + A-low = 5 * (70 + 40 + 39) = 745
        self.assertEqual(
            body,
            {"day": 10, "open_exposures": 4, "overdue": 1, "exploited_open": 1, "risk": 23245},
        )

        # Upgrade to 1.10.0 on day 11 closes A-crit (fixed=1.10.0); downgrade back to 1.0.0 on day 12 REOPENS A-crit!
        st, _, _, _ = self.scan("d1", 11, [{"package": "libz", "version": "1.10.0"}])
        self.assertEqual(st, 200)
        st, body, _, _ = self.client.req("GET", "/exposures?deployment_id=d1", token=self.ops)
        by_aid = {e["advisory_id"]: e for e in body["exposures"]}
        self.assertNotIn("A-crit", by_aid)
        self.assertIn("A-high", by_aid)  # 1.10.0 is still < 2.0.0

        st, _, _, _ = self.scan("d1", 12, [{"package": "libz", "version": "1.0.0"}])
        self.assertEqual(st, 200)
        st, body, _, _ = self.client.req("GET", "/exposures?deployment_id=d1", token=self.ops)
        by_aid = {e["advisory_id"]: e for e in body["exposures"]}
        self.assertIn("A-crit", by_aid)
        self.assertEqual(by_aid["A-crit"]["opened_day"], 12)
        self.assertEqual(by_aid["A-crit"]["fix_by"], 19)
        self.assertTrue(by_aid["A-crit"]["exploited"])
        self.assertFalse(by_aid["A-crit"]["overdue"])

        # Empty scan clears all exposures.
        st, _, _, _ = self.scan("d1", 13, [])
        self.assertEqual(st, 200)
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.ops)
        self.assertEqual(body, {"exposures": [], "has_more": False})

    def test_exposures_pagination_ordering_and_visibility(self):
        self.assertEqual(self.release("libz", "1.0.0", 0)[0], 201)
        for aid in ("A2", "A1", "A3"):
            st, _, _, _ = self.advisory(
                aid, "libz", [{"introduced": None, "fixed": None}], 50, 100, 0
            )
            self.assertEqual(st, 201)
        for dep in ("d3", "d1", "d2"):
            st, _, _, _ = self.scan(dep, 0, [{"package": "libz", "version": "1.0.0"}])
            self.assertEqual(st, 200)

        # Ops sees all 9 in (deployment_id, advisory_id) order, paginated by limit=4.
        seen = []
        after = None
        while True:
            params = {"limit": 4}
            if after is not None:
                params["after"] = after
            st, body, _, _ = self.client.req(
                "GET", f"/exposures?{urlencode(params)}", token=self.ops
            )
            self.assertEqual(st, 200)
            chunk = [(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]]
            seen.extend(chunk)
            if not body["has_more"]:
                break
            after = f"{chunk[-1][0]}/{chunk[-1][1]}"
        expected_all = [
            (d, a) for d in ("d1", "d2", "d3") for a in ("A1", "A2", "A3")
        ]
        self.assertEqual(seen, expected_all)

        # Exact-page boundary: limit=3 on 3 items for d1 -> has_more must be False.
        st, body, _, _ = self.client.req(
            "GET", "/exposures?deployment_id=d1&limit=3", token=self.t1
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(body["exposures"]), 3)
        self.assertFalse(body["has_more"])

        # Team t1 sees only d1 and d2 (6 items), and gets 404 for d3.
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.t1)
        self.assertEqual(st, 200)
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]],
            [(d, a) for d in ("d1", "d2") for a in ("A1", "A2", "A3")],
        )
        st, body, _, _ = self.client.req(
            "GET", "/exposures?deployment_id=d3", token=self.t1
        )
        self.assertError(st, body, 404, "not_found")

        # after works with non-existent cursor lexicographically.
        st, body, _, _ = self.client.req(
            "GET", "/exposures?after=d2/A1z", token=self.ops
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]],
            [("d2", "A2"), ("d2", "A3"), ("d3", "A1"), ("d3", "A2"), ("d3", "A3")],
        )

        # Invalid query parameters -> 422.
        for qs in (
            "limit=0",
            "limit=501",
            "limit=-1",
            "limit=abc",
            "limit=",
            "after=noslash",
            "after=a/b/c",
            "after=/A1",
            "after=d1/",
        ):
            st, body, _, _ = self.client.req("GET", f"/exposures?{qs}", token=self.ops)
            self.assertError(st, body, 422, "validation_failed")

    def test_plans_rules_and_invariants(self):
        # Packages & releases:
        # libz: 1.0.0 (vuln A1), 1.1.0 (fixes A1), 1.2.0 (also fixes A1)
        # unfix: 1.0.0, 2.0.0 (both vuln A-unfix, no fix exists!)
        for pkg, vers in (("libz", ("1.0.0", "1.1.0", "1.2.0")), ("unfix", ("1.0.0", "2.0.0"))):
            for ver in vers:
                self.assertEqual(self.release(pkg, ver, 0)[0], 201)
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 80, 100, 0)[0],
            201,
        )
        self.assertEqual(
            self.advisory("A-unfix", "unfix", [{"introduced": None, "fixed": None}], 95, 500, 0)[0],
            201,
        )
        # d1 (windows [0, 3]) runs libz 1.0.0 and unfix 1.0.0
        # d2 (windows [1, 4]) runs libz 1.0.0 (NOT in window on day 7 -> 7 % 7 == 0!)
        # d3 (windows [0, 2, 5]) runs libz 1.0.0
        for dep, pkgs in (
            ("d1", [{"package": "libz", "version": "1.0.0"}, {"package": "unfix", "version": "1.0.0"}]),
            ("d2", [{"package": "libz", "version": "1.0.0"}]),
            ("d3", [{"package": "libz", "version": "1.0.0"}]),
        ):
            self.assertEqual(self.scan(dep, 0, pkgs)[0], 200)

        # Day 7 (7 % 7 == 0): only d1 and d3 are in window; unfix has NO closing version -> exactly 2 upgrades!
        st, body, _, _ = self.client.req(
            "POST",
            "/plans",
            token=self.ops,
            body={"day": 7, "slots": 10},
            key=self.next_key("plan"),
        )
        self.assertEqual(st, 201)
        plan = body["plan"]
        self.assertEqual(plan["day"], 7)
        self.assertEqual(plan["slots"], 10)
        upgrades = plan["upgrades"]
        self.assertEqual(len(upgrades), 2)
        pairs = [(u["deployment_id"], u["package"]) for u in upgrades]
        self.assertEqual(set(pairs), {("d1", "libz"), ("d3", "libz")})
        for u in upgrades:
            self.assertIn(u["version"], ("1.1.0", "1.2.0"))

        # Asking for a second plan on day 7 -> 409 already_planned.
        st, body, _, _ = self.client.req(
            "POST",
            "/plans",
            token=self.ops,
            body={"day": 7, "slots": 1},
            key=self.next_key("plan-dup"),
        )
        self.assertError(st, body, 409, "already_planned")

        # Rule 1: plan did NOT change what deployments run!
        st, body, _, _ = self.client.req("GET", "/deployments/d1", token=self.ops)
        self.assertEqual(st, 200)
        self.assertEqual(
            body["deployment"]["packages"],
            [
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "unfix", "version": "1.0.0"},
            ],
        )

        # slots=0 on day 8 (8 % 7 == 1, d2 is in window) -> 0 upgrades, still recorded as planned.
        st, body, _, _ = self.client.req(
            "POST",
            "/plans",
            token=self.ops,
            body={"day": 8, "slots": 0},
            key=self.next_key("plan0"),
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["plan"]["upgrades"], [])
        st, body, _, _ = self.client.req(
            "POST",
            "/plans",
            token=self.ops,
            body={"day": 8, "slots": 1},
            key=self.next_key("plan0-dup"),
        )
        self.assertError(st, body, 409, "already_planned")

        # slots=1 on day 14 (14 % 7 == 0, both d1 and d3 eligible) -> exactly 1 upgrade.
        st, body, _, _ = self.client.req(
            "POST",
            "/plans",
            token=self.ops,
            body={"day": 14, "slots": 1},
            key=self.next_key("plan1"),
        )
        self.assertEqual(st, 201)
        self.assertEqual(len(body["plan"]["upgrades"]), 1)

    def test_export_and_import_full_state(self):
        self.assertEqual(self.release("libz", "1.0.0", 2, key="exp-rel-1")[0], 201)
        self.assertEqual(self.release("libz", "1.1.0", 3, key="exp-rel-2")[0], 201)
        self.assertEqual(
            self.advisory(
                "A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 85, 300, 4, key="exp-adv-1"
            )[0],
            201,
        )
        self.assertEqual(
            self.scan("d1", 5, [{"package": "libz", "version": "1.0.0"}], key="exp-scn-1")[0],
            200,
        )
        # Record a refusal under an idempotency key to verify refusal replay survives export/import.
        st, ref_body, _, _ = self.scan(
            "d1", 6, [{"package": "libz", "version": "9.9.9"}], key="exp-refusal"
        )
        self.assertError(st, ref_body, 409, "unknown_release")

        # Change deployment, rotate scanner token, flag exploited, create a plan.
        self.assertEqual(
            self.client.req(
                "POST",
                "/deployments/d1/changes",
                token=self.ops,
                body={"day": 6, "windows": [0, 6]},
                key="exp-chg-1",
            )[0],
            200,
        )
        self.assertEqual(
            self.client.req(
                "POST",
                "/tokens",
                token=self.ops,
                body={"role": "scanner", "token": "tok-scan-v2", "day": 6},
                key="exp-tok-1",
            )[0],
            200,
        )
        self.assertEqual(
            self.client.req(
                "POST",
                "/advisories/A1/exploited",
                token=self.feed,
                body={"day": 7},
                key="exp-flg-1",
            )[0],
            200,
        )
        self.assertEqual(
            self.client.req(
                "POST",
                "/plans",
                token=self.ops,
                body={"day": 7, "slots": 5},
                key="exp-pln-1",
            )[0],
            201,
        )

        st, summary_before, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual(st, 200)
        st, exposures_before, _, _ = self.client.req("GET", "/exposures", token=self.ops)
        self.assertEqual(st, 200)

        st, exported, _, _ = self.client.req("GET", "/_test/export")
        self.assertEqual(st, 200)
        self.assertIsInstance(exported, dict)

        # Reset to a blank state, then test invalid imports leave state untouched.
        self.reset_default()
        for bad_import in ("not json", [], {}, {"unknown": 1}):
            st, body, _, _ = self.client.req("POST", "/_test/import", body=bad_import)
            self.assertError(st, body, 422, "validation_failed")
        st, blank_sum, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual(st, 200)
        self.assertEqual(blank_sum["day"], 0)

        # Restore exported state.
        st, _, raw, _ = self.client.req("POST", "/_test/import", body=exported)
        self.assertEqual(st, 204)
        self.assertEqual(raw, b"")

        # Verify summary, exposures, rotated token, retired token, stale_time, plan, and cached refusal.
        st, summary_after, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual(st, 200)
        self.assertEqual(summary_after, summary_before)

        st, exposures_after, _, _ = self.client.req("GET", "/exposures", token=self.ops)
        self.assertEqual(st, 200)
        self.assertEqual(exposures_after, exposures_before)

        # Old scanner token still 401; new scanner token works and replays cached refusal!
        st, body, _, _ = self.scan("d1", 7, [], token=self.scanner)
        self.assertError(st, body, 401, "unauthenticated")
        st, body, _, _ = self.scan(
            "d1", 6, [{"package": "libz", "version": "9.9.9"}], key="exp-refusal", token="tok-scan-v2"
        )
        self.assertEqual(st, 409)
        self.assertEqual(body, ref_body)

        # Retired scanner token still cannot be reused.
        st, body, _, _ = self.client.req(
            "POST",
            "/tokens",
            token=self.ops,
            body={"role": "scanner", "token": self.scanner, "day": 7},
            key="reuse-retired",
        )
        self.assertError(st, body, 409, "token_taken")

        # Day 7 already planned.
        st, body, _, _ = self.client.req(
            "POST",
            "/plans",
            token=self.ops,
            body={"day": 7, "slots": 1},
            key="post-import-plan",
        )
        self.assertError(st, body, 409, "already_planned")

        # Stale day 6 rejected.
        st, body, _, _ = self.release("libz", "2.0.0", 6, key="post-import-stale")
        self.assertError(st, body, 409, "stale_time")

    def test_concurrent_retries_and_writes(self):
        # 16 concurrent identical retries with the same Idempotency-Key must all get 201 and create once.
        def do_retry(_):
            c = HTTPClient(BASE_URL)
            return c.req(
                "POST",
                "/releases",
                token=self.feed,
                body={"package": "libz", "version": "1.0.0", "day": 1},
                key="concurrent-same-key",
            )

        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(do_retry, range(16)))
        for st, body, _, _ in results:
            self.assertEqual(st, 201, f"unexpected status/body: {st} {body!r}")
            self.assertEqual(
                body,
                {
                    "release": {
                        "ecosystem": "plain",
                        "package": "libz",
                        "version": "1.0.0",
                        "day": 1,
                        "requires": [],
                    }
                },
            )

        # 20 concurrent distinct releases on the same day must all succeed with 201.
        def do_distinct(i):
            c = HTTPClient(BASE_URL)
            return c.req(
                "POST",
                "/releases",
                token=self.feed,
                body={"package": "libz", "version": f"1.{i}.0", "day": 2},
                key=f"concurrent-rel-{i}",
            )

        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(do_distinct, range(1, 21)))
        for st, body, _, _ in results:
            self.assertEqual(st, 201, f"unexpected status/body: {st} {body!r}")

        # Verify all 20 releases exist via scan.
        st, _, _, _ = self.scan("d1", 2, [{"package": "libz", "version": "1.20.0"}])
        self.assertEqual(st, 200)

    def test_http_framing_chunked_keepalive_and_json_strictness(self):
        # Duplicate JSON keys and NaN/Infinity must be 422 validation_failed.
        for bad_raw in (
            b'{"package":"libz","version":"1.0.0","day":1,"day":2}',
            b'{"package":"libz","version":"1.0.0","day":NaN}',
            b'{"package":"libz","version":"1.0.0","day":Infinity}',
        ):
            st, body, _, _ = self.client.req(
                "POST",
                "/releases",
                token=self.feed,
                body=bad_raw,
                key=self.next_key("badjson"),
                extra_headers={"Content-Type": "application/json"},
            )
            self.assertError(st, body, 422, "validation_failed")

        # Valid chunked Transfer-Encoding POST /releases.
        payload = json.dumps({"package": "libz", "version": "1.0.0", "day": 1}).encode("utf-8")
        part1, part2 = payload[:12], payload[12:]
        chunked = (
            f"{len(part1):x}\r\n".encode("ascii")
            + part1
            + b"\r\n"
            + f"{len(part2):x}\r\n".encode("ascii")
            + part2
            + b"\r\n0\r\n\r\n"
        )
        st, body, _, _ = self.client.req(
            "POST",
            "/releases",
            token=self.feed,
            body=chunked,
            key="chunked-rel-1",
            extra_headers={
                "Content-Type": "application/json",
                "Transfer-Encoding": "chunked",
            },
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["version"], "1.0.0")

        # HTTP/1.1 keep-alive connection reuse across multiple statuses (200, 422, 201).
        parsed = urlparse(BASE_URL)
        conn_cls = (
            http.client.HTTPSConnection
            if parsed.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(
            parsed.hostname or "localhost",
            parsed.port or (443 if parsed.scheme == "https" else 80),
            timeout=10,
        )
        try:
            conn.request("GET", "/health")
            r1 = conn.getresponse()
            r1.read()
            self.assertEqual(r1.status, 200)

            conn.request(
                "POST",
                "/releases",
                body=b"{bad",
                headers={
                    "Authorization": f"Bearer {self.feed}",
                    "Idempotency-Key": "ka-bad",
                    "Content-Type": "application/json",
                },
            )
            r2 = conn.getresponse()
            b2 = json.loads(r2.read().decode("utf-8"))
            self.assertError(r2.status, b2, 422, "validation_failed")

            good = json.dumps({"package": "libz", "version": "1.1.0", "day": 1}).encode("utf-8")
            conn.request(
                "POST",
                "/releases",
                body=good,
                headers={
                    "Authorization": f"Bearer {self.feed}",
                    "Idempotency-Key": "ka-good",
                    "Content-Type": "application/json",
                },
            )
            r3 = conn.getresponse()
            b3 = json.loads(r3.read().decode("utf-8"))
            self.assertEqual(r3.status, 201)
            self.assertEqual(b3["release"]["version"], "1.1.0")
        finally:
            conn.close()

    def test_special_ids_max_lengths_and_planner_tradeoffs(self):
        # Test max-length (64-char) IDs with all allowed chars [A-Za-z0-9_.:-] and 64-char package.
        tid = "T_1.:-" + ("a" * 58)
        did = "D_1.:-" + ("b" * 58)
        aid1 = "A_1.:-" + ("c" * 58)
        aid2 = "A_2.:-" + ("d" * 58)
        pkg = "p0-" + ("z" * 61)
        self.assertEqual(len(tid), 64)
        self.assertEqual(len(did), 64)
        self.assertEqual(len(aid1), 64)
        self.assertEqual(len(pkg), 64)

        st, _, _, _ = self.client.req(
            "POST",
            "/_test/reset",
            body={
                "teams": [{"team_id": tid, "token": "tok-spec-t"}],
                "deployments": [
                    {"deployment_id": did, "team_id": tid, "criticality": 4, "windows": [2]}
                ],
                "feed_token": self.feed,
                "scanner_token": self.scanner,
                "ops_token": self.ops,
            },
        )
        self.assertEqual(st, 204)

        for ver in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.release(pkg, ver, 0)[0], 201)
        # aid1 affects [1.0.0, 1.1.0) (sev 20); aid2 affects [1.1.0, 1.2.0) (sev 90).
        self.assertEqual(
            self.advisory(aid1, pkg, [{"introduced": "1.0.0", "fixed": "1.1.0"}], 20, 100, 0)[0],
            201,
        )
        self.assertEqual(
            self.advisory(aid2, pkg, [{"introduced": "1.1.0", "fixed": "1.2.0"}], 90, 500, 0)[0],
            201,
        )
        self.assertEqual(self.scan(did, 0, [{"package": pkg, "version": "1.0.0"}])[0], 200)

        # Percent-encoded path id and after cursor work cleanly.
        encoded_did = did.replace(":", "%3A")
        st, body, _, _ = self.client.req("GET", f"/deployments/{encoded_did}", token="tok-spec-t")
        self.assertEqual(st, 200)
        self.assertEqual(body["deployment"]["deployment_id"], did)

        # Day 2 is in windows [2]: planner must pick 1.2.0 (closes aid1 and avoids aid2), not 1.1.0.
        st, body, _, _ = self.client.req(
            "POST",
            "/plans",
            token=self.ops,
            body={"day": 2, "slots": 5},
            key=self.next_key("p-clean"),
        )
        self.assertEqual(st, 201)
        self.assertEqual(
            body["plan"]["upgrades"],
            [{"deployment_id": did, "ecosystem": "plain", "package": pkg, "version": "1.2.0"}],
        )

        # Change windows to [5] on day 3 -> day 9 (9%7==2) is no longer eligible; day 12 (12%7==5) is!
        st, _, _, _ = self.client.req(
            "POST",
            f"/deployments/{did}/changes",
            token=self.ops,
            body={"day": 3, "windows": [5]},
            key=self.next_key("chg-win"),
        )
        self.assertEqual(st, 200)
        st, body, _, _ = self.client.req(
            "POST",
            "/plans",
            token=self.ops,
            body={"day": 9, "slots": 5},
            key=self.next_key("p-miss"),
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["plan"]["upgrades"], [])

        st, body, _, _ = self.client.req(
            "POST",
            "/plans",
            token=self.ops,
            body={"day": 12, "slots": 5},
            key=self.next_key("p-hit"),
        )
        self.assertEqual(st, 201)
        self.assertEqual(len(body["plan"]["upgrades"]), 1)

    def test_ecosystems_aliases_and_exposure_filtering(self):
        # Release same package name 'libz' across all four ecosystems.
        st, body, _, _ = self.release("libz", "1.0.0", 0)
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["ecosystem"], "plain")

        st, body, _, _ = self.release("libz", "1.4.0-alpha+b1", 0, ecosystem="wren")
        self.assertEqual(st, 201)
        self.assertEqual(
            body["release"],
            {
                "ecosystem": "wren",
                "package": "libz",
                "version": "1.4.0-alpha+b1",
                "day": 0,
                "requires": [],
            },
        )
        # Alias release in wren (different build metadata) -> 409 already_released.
        st, body, _, _ = self.release("libz", "1.4.0-alpha+b2", 0, ecosystem="wren")
        self.assertError(st, body, 409, "already_released")
        self.assertEqual(self.release("libz", "1.4.0-0", 0, ecosystem="wren")[0], 201)

        st, body, _, _ = self.release("libz", "2.0", 0, ecosystem="heron")
        self.assertEqual(st, 201)
        # Alias release in heron ('2.0.0', '0!2') -> 409 already_released.
        st, body, _, _ = self.release("libz", "2.0.0", 0, ecosystem="heron")
        self.assertError(st, body, 409, "already_released")
        st, body, _, _ = self.release("libz", "0!2", 0, ecosystem="heron")
        self.assertError(st, body, 409, "already_released")
        self.assertEqual(self.release("libz", "2.1", 0, ecosystem="heron")[0], 201)

        st, body, _, _ = self.release("libz", "1.0~rc1", 0, ecosystem="crane")
        self.assertEqual(st, 201)
        st, body, _, _ = self.release("libz", "0:01.0~rc01-0", 0, ecosystem="crane")
        self.assertError(st, body, 409, "already_released")
        self.assertEqual(self.release("libz", "1.0", 0, ecosystem="crane")[0], 201)

        # Publish advisories in each ecosystem, testing wren numeric>alpha and crane tilde and heron alias ranges.
        st, body, _, _ = self.advisory(
            "A-wren", "libz", [{"introduced": "1.4.0-alpha", "fixed": "1.4.0-0"}], 75, 100, 1, ecosystem="wren"
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["advisory"]["ecosystem"], "wren")

        st, body, _, _ = self.advisory(
            "A-heron", "libz", [{"introduced": "2.0.0", "fixed": "2.1.0"}], 80, 100, 1, ecosystem="heron"
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["advisory"]["ranges"], [{"introduced": "2.0.0", "fixed": "2.1.0"}])

        st, body, _, _ = self.advisory(
            "A-crane", "libz", [{"introduced": "1.0~rc1", "fixed": "1.0"}], 85, 100, 1, ecosystem="crane"
        )
        self.assertEqual(st, 201)

        # Scan d1 with all 4 ecosystems using aliases where supported; packages must preserve written text and sort by (ecosystem, package).
        st, body, _, _ = self.scan(
            "d1",
            2,
            [
                {"ecosystem": "wren", "package": "libz", "version": "1.4.0-alpha+scan9"},
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "0:1.0~rc1-00"},
            ],
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            body["deployment"]["packages"],
            [
                {"ecosystem": "crane", "package": "libz", "version": "0:1.0~rc1-00"},
                {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.4.0-alpha+scan9"},
            ],
        )

        # GET /exposures ecosystem filter and version-as-scanned preservation.
        st, body, _, _ = self.client.req("GET", "/exposures?ecosystem=heron", token=self.ops)
        self.assertEqual(st, 200)
        self.assertEqual(len(body["exposures"]), 1)
        exp = body["exposures"][0]
        self.assertEqual(exp["ecosystem"], "heron")
        self.assertEqual(exp["advisory_id"], "A-heron")
        self.assertEqual(exp["version"], "2.0.0")

        st, body, _, _ = self.client.req("GET", "/exposures?ecosystem=wren", token=self.t1)
        self.assertEqual(st, 200)
        self.assertEqual([e["advisory_id"] for e in body["exposures"]], ["A-wren"])
        self.assertEqual(body["exposures"][0]["version"], "1.4.0-alpha+scan9")

        st, body, _, _ = self.client.req("GET", "/exposures?ecosystem=plain", token=self.ops)
        self.assertEqual(st, 200)
        self.assertEqual(body["exposures"], [])

        for bad_qs in ("ecosystem=npm", "ecosystem=", "ecosystem=PLAIN"):
            st, body, _, _ = self.client.req("GET", f"/exposures?{bad_qs}", token=self.ops)
            self.assertError(st, body, 422, "validation_failed")

        # Duplicate (plain, libz) in scan (one omitted ecosystem, one explicit plain) -> 422.
        st, body, _, _ = self.scan(
            "d1",
            2,
            [
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            ],
        )
        self.assertError(st, body, 422, "validation_failed")

    def test_shared_slot_plans_and_plain_isolation(self):
        # Set all 3 deployments to share window 0.
        st, _, _, _ = self.client.req(
            "POST",
            "/_test/reset",
            body={
                "teams": [{"team_id": "t1", "token": self.t1}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
                    {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [0]},
                    {"deployment_id": "d3", "team_id": "t1", "criticality": 5, "windows": [0]},
                ],
                "feed_token": self.feed,
                "scanner_token": self.scanner,
                "ops_token": self.ops,
            },
        )
        self.assertEqual(st, 204)

        # heron libz: 1.0 -> 2.0 (shared slot across d1, d2, d3!)
        self.assertEqual(self.release("libz", "1.0", 0, ecosystem="heron")[0], 201)
        self.assertEqual(self.release("libz", "2.0", 0, ecosystem="heron")[0], 201)
        self.assertEqual(
            self.advisory("A-h", "libz", [{"introduced": "1.0", "fixed": "2.0"}], 90, 500, 0, ecosystem="heron")[0],
            201,
        )
        # plain p1: 1.0.0 -> 2.0.0 (each deployment takes its own slot!)
        self.assertEqual(self.release("p1", "1.0.0", 0)[0], 201)
        self.assertEqual(self.release("p1", "2.0.0", 0)[0], 201)
        self.assertEqual(
            self.advisory("A-p", "p1", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 40, 100, 0)[0],
            201,
        )
        for dep in ("d1", "d2", "d3"):
            self.assertEqual(
                self.scan(
                    dep,
                    0,
                    [
                        {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
                        {"package": "p1", "version": "1.0.0"},
                    ],
                )[0],
                200,
            )

        # Day 7 with slots=1: shared heron upgrade should upgrade ALL 3 deployments in 1 slot, using release text '2.0'!
        st, body, _, _ = self.client.req(
            "POST", "/plans", token=self.ops, body={"day": 7, "slots": 1}, key=self.next_key("p-sh1")
        )
        self.assertEqual(st, 201)
        upgrades = body["plan"]["upgrades"]
        self.assertEqual(
            sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in upgrades),
            [
                ("d1", "heron", "libz", "2.0"),
                ("d2", "heron", "libz", "2.0"),
                ("d3", "heron", "libz", "2.0"),
            ],
        )

        # Day 14 with slots=2: 1 slot for shared heron (3 deps) + 1 slot for 1 plain deployment = 4 upgrades total!
        st, body, _, _ = self.client.req(
            "POST", "/plans", token=self.ops, body={"day": 14, "slots": 2}, key=self.next_key("p-sh2")
        )
        self.assertEqual(st, 201)
        upgrades = body["plan"]["upgrades"]
        heron_ups = [u for u in upgrades if u["ecosystem"] == "heron"]
        plain_ups = [u for u in upgrades if u["ecosystem"] == "plain"]
        self.assertEqual(len(heron_ups), 3)
        self.assertEqual(len(plain_ups), 1)

    def test_yanks_lifecycle_aliases_and_plans(self):
        self.assertEqual(self.release("libz", "1.0", 0, ecosystem="heron")[0], 201)
        self.assertEqual(self.release("libz", "2.0", 0, ecosystem="heron")[0], 201)
        self.assertEqual(self.release("libz", "2.1", 0, ecosystem="heron")[0], 201)
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0", "fixed": "2.0"}], 80, 100, 0, ecosystem="heron")[0],
            201,
        )
        self.assertEqual(
            self.scan("d1", 1, [{"ecosystem": "heron", "package": "libz", "version": "1.0"}])[0],
            200,
        )

        # Auth/role checks for POST /yanks (feed only).
        st, body, _, _ = self.yank("libz", "2.0", 2, token=self.ops, ecosystem="heron")
        self.assertError(st, body, 403, "forbidden")
        st, body, _, _ = self.yank("libz", "2.0", 2, token=self.t1, ecosystem="heron")
        self.assertError(st, body, 403, "forbidden")

        # Yanking unreleased version -> 409 unknown_release.
        st, body, _, _ = self.yank("libz", "9.9", 2, ecosystem="heron")
        self.assertError(st, body, 409, "unknown_release")

        # Yank 2.1 by alias '2.1.0' -> returns release text '2.1'!
        st, body, _, _ = self.yank("libz", "2.1.0", 2, ecosystem="heron")
        self.assertEqual(st, 200)
        self.assertEqual(
            body, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 2}}
        )
        # Re-yanking via another alias '0!2.1' -> 409 already_yanked.
        st, body, _, _ = self.yank("libz", "0!2.1", 2, ecosystem="heron")
        self.assertError(st, body, 409, "already_yanked")

        # Plan on day 3 (d1 window [0, 3]) must pick '2.0', NOT yanked '2.1'!
        st, body, _, _ = self.client.req(
            "POST", "/plans", token=self.ops, body={"day": 3, "slots": 5}, key=self.next_key("py1")
        )
        self.assertEqual(st, 201)
        self.assertEqual(
            body["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"}],
        )

        # Now yank '2.0' too -> plan on day 7 has NO valid upgrade!
        self.assertEqual(self.yank("libz", "2.0", 4, ecosystem="heron")[0], 200)
        st, body, _, _ = self.client.req(
            "POST", "/plans", token=self.ops, body={"day": 7, "slots": 5}, key=self.next_key("py2")
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["plan"]["upgrades"], [])

        # A scan MAY still report a yanked release!
        st, body, _, _ = self.scan(
            "d1", 8, [{"ecosystem": "heron", "package": "libz", "version": "2.1.0"}]
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            body["deployment"]["packages"],
            [{"ecosystem": "heron", "package": "libz", "version": "2.1.0"}],
        )

    def test_freezes_auth_precedence_and_inclusive_bounds(self):
        self.assertEqual(self.release("libz", "1.0.0", 5)[0], 201)
        self.assertEqual(self.release("libz", "1.1.0", 5)[0], 201)
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 80, 100, 5)[0],
            201,
        )
        # Put d1 in every weekday window [0..6] so only freeze controls eligibility.
        self.assertEqual(
            self.client.req(
                "POST",
                "/deployments/d1/changes",
                token=self.ops,
                body={"day": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                key=self.next_key("w-all"),
            )[0],
            200,
        )
        self.assertEqual(self.scan("d1", 5, [{"package": "libz", "version": "1.0.0"}])[0], 200)

        # Feed and scanner cannot create freezes -> 403 forbidden.
        st, body, _, _ = self.freeze("d1", 6, 8, 5, token=self.feed)
        self.assertError(st, body, 403, "forbidden")
        st, body, _, _ = self.freeze("d1", 6, 8, 5, token=self.scanner)
        self.assertError(st, body, 403, "forbidden")

        # Precedence: stale_time (day=4 < 5) checked BEFORE unknown deployment_id in body!
        st, body, _, _ = self.freeze("no-such-dep", 6, 8, 4, token=self.ops)
        self.assertError(st, body, 409, "stale_time")

        # Team t1 cannot freeze t2's deployment d3 -> 404 not_found.
        st, body, _, _ = self.freeze("d3", 6, 8, 5, token=self.t1)
        self.assertError(st, body, 404, "not_found")
        # Unknown deployment -> 404 not_found.
        st, body, _, _ = self.freeze("no-such-dep", 6, 8, 5, token=self.ops)
        self.assertError(st, body, 404, "not_found")

        # Invalid freeze bounds -> 422.
        st, body, _, _ = self.freeze("d1", 4, 8, 5, token=self.t1)
        self.assertError(st, body, 422, "validation_failed")
        st, body, _, _ = self.freeze("d1", 8, 7, 5, token=self.t1)
        self.assertError(st, body, 422, "validation_failed")

        # Team t1 freezes own deployment d1 for days [7, 9] inclusive on day 6.
        st, body, _, _ = self.freeze("d1", 7, 9, 6, token=self.t1, key="frz-d1")
        self.assertEqual(st, 201)
        self.assertEqual(body, {"freeze": {"deployment_id": "d1", "from": 7, "until": 9, "day": 6}})

        # Day 6 (before from=7): NOT frozen -> upgraded.
        st, body, _, _ = self.client.req(
            "POST", "/plans", token=self.ops, body={"day": 6, "slots": 5}, key=self.next_key("pf6")
        )
        self.assertEqual(st, 201)
        self.assertEqual(len(body["plan"]["upgrades"]), 1)

        # Days 7, 8, 9 (inclusive): FROZEN -> empty plan!
        for d in (7, 8, 9):
            st, body, _, _ = self.client.req(
                "POST", "/plans", token=self.ops, body={"day": d, "slots": 5}, key=self.next_key(f"pf{d}")
            )
            self.assertEqual(st, 201)
            self.assertEqual(body["plan"]["upgrades"], [], f"d1 should be frozen on day {d}")

        # Day 10 (after until=9): NOT frozen -> upgraded again!
        st, body, _, _ = self.client.req(
            "POST", "/plans", token=self.ops, body={"day": 10, "slots": 5}, key=self.next_key("pf10")
        )
        self.assertEqual(st, 201)
        self.assertEqual(len(body["plan"]["upgrades"]), 1)

    def test_stage1_export_import_upgrade_and_exact_replay(self):
        # Construct an authentic Stage 1 export document (format 'exposure-1', without 'ecosystem' in old replies).
        import hashlib

        def enc(v):
            return json.dumps(v, separators=(",", ":"), sort_keys=True, allow_nan=False)

        seed = {
            "teams": [{"team_id": "t1", "token": "s1-t1"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}
            ],
            "feed_token": "s1-feed",
            "scanner_token": "s1-scan",
            "ops_token": "s1-ops",
        }
        rel1_body = {"package": "libz", "version": "1.0.0", "day": 2}
        rel1_reply = enc({"release": {"package": "libz", "version": "1.0.0", "day": 2}})
        adv1_body = {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 80,
            "likelihood": 100,
            "day": 3,
        }
        adv1_reply = enc(
            {
                "advisory": {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "published_day": 3,
                    "exploited_day": None,
                }
            }
        )
        scan1_body = {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}
        scan1_reply = enc(
            {
                "deployment": {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0, 3],
                    "packages": [{"package": "libz", "version": "1.0.0"}],
                    "last_scan_day": 4,
                }
            }
        )
        events = [
            ["", "", "reset", "", enc(seed), 204, ""],
            ["feed", "s1-rel1", "releases", "", enc(rel1_body), 201, rel1_reply],
            ["feed", "s1-adv1", "advisories", "", enc(adv1_body), 201, adv1_reply],
            ["scanner", "s1-scan1", "scans", "d1", enc(scan1_body), 200, scan1_reply],
        ]
        doc = {
            "format": "exposure-1",
            "sha256": hashlib.sha256(enc(events).encode("utf-8")).hexdigest(),
            "events": events,
        }
        st, body, raw, _ = self.client.req("POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, f"Stage 1 import failed: {st} {body!r}")
        self.assertEqual(raw, b"")

        # Current Stage 2 reads expose ecosystem='plain' for imported packages and exposures.
        st, body, _, _ = self.client.req("GET", "/deployments/d1", token="s1-ops")
        self.assertEqual(st, 200)
        self.assertEqual(
            body["deployment"]["packages"],
            [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
        )
        st, body, _, _ = self.client.req("GET", "/exposures", token="s1-ops")
        self.assertEqual(st, 200)
        self.assertEqual(len(body["exposures"]), 1)
        self.assertEqual(body["exposures"][0]["ecosystem"], "plain")

        # Replaying pre-export Stage 1 idempotency key MUST return the EXACT original Stage 1 reply (without ecosystem)!
        st, body, _, _ = self.client.req(
            "POST", "/releases", token="s1-feed", body=rel1_body, key="s1-rel1"
        )
        self.assertEqual(st, 201)
        self.assertEqual(body, {"release": {"package": "libz", "version": "1.0.0", "day": 2}})
        self.assertNotIn("ecosystem", body["release"])

        # Continuing the quarter in Stage 2 works cleanly (day >= 4).
        st, body, _, _ = self.release("libz", "1.1.0", 5, token="s1-feed")
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["ecosystem"], "plain")

    def test_dashboard_markup_and_isolation(self):
        # GET /dashboard requires NO token and serves self-contained HTML with all required data-testid hooks.
        st, _, raw, headers = self.client.raw("GET", "/dashboard")
        self.assertEqual(st, 200)
        ct = {k.lower(): v for k, v in headers.items()}.get("content-type", "")
        self.assertIn("text/html", ct.lower())
        html = raw.decode("utf-8")
        # Must not load anything from an external host.
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        for tid in (
            "dashboard-token",
            "dashboard-open",
            "dashboard-refresh",
            "dashboard-error",
            "summary-day",
            "summary-open-exposures",
            "summary-overdue",
            "summary-exploited-open",
            "summary-risk",
            "exposures-ecosystem",
            "exposures",
        ):
            self.assertIn(tid, html, f"missing data-testid {tid!r} in /dashboard")
        for eco in ("plain", "wren", "heron", "crane"):
            self.assertIn(eco, html)

    def test_release_requires_and_exposure_via(self):
        # Release packages with dependency graph: api -> mid -> libz, worker -> mid, a <-> b (pure cycle).
        st, body, _, _ = self.release("libz", "1.0.0", 0, ecosystem="wren")
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["requires"], [])

        mid_reqs = [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]
        st, body, _, _ = self.release("mid", "1.0.0", 0, ecosystem="wren", requires=mid_reqs)
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["requires"], mid_reqs)

        self.assertEqual(
            self.release(
                "api",
                "1.0.0+rel",
                0,
                ecosystem="wren",
                requires=[{"package": "mid", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
            )[0],
            201,
        )
        self.assertEqual(
            self.release(
                "worker",
                "1.0.0",
                0,
                ecosystem="wren",
                requires=[{"package": "mid", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}}],
            )[0],
            201,
        )
        # Pure cycle a <-> b in plain
        self.assertEqual(
            self.release("pkg-a", "1.0.0", 0, requires=[{"package": "pkg-b", "range": {"introduced": None, "fixed": None}}])[0],
            201,
        )
        self.assertEqual(
            self.release("pkg-b", "1.0.0", 0, requires=[{"package": "pkg-a", "range": {"introduced": None, "fixed": None}}])[0],
            201,
        )
        # Same name 'libz' in crane stays independent and top-level
        self.assertEqual(self.release("libz", "1.0", 0, ecosystem="crane")[0], 201)

        # Advisories on wren libz, plain pkg-a, crane libz.
        self.assertEqual(
            self.advisory("A-wlib", "libz", [{"introduced": None, "fixed": None}], 80, 100, 1, ecosystem="wren")[0],
            201,
        )
        self.assertEqual(
            self.advisory("A-cyc", "pkg-a", [{"introduced": None, "fixed": None}], 70, 100, 1)[0],
            201,
        )
        self.assertEqual(
            self.advisory("A-clib", "libz", [{"introduced": None, "fixed": None}], 60, 100, 1, ecosystem="crane")[0],
            201,
        )

        # Scan d1 using alias '1.0.0+scan' for wren api; worker's range on mid FAILS (1.0.0 not in [2,3)), yet edge still counts!
        self.assertEqual(
            self.scan(
                "d1",
                2,
                [
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0+scan"},
                    {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "mid", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.0"},
                    {"package": "pkg-a", "version": "1.0.0"},
                    {"package": "pkg-b", "version": "1.0.0"},
                ],
            )[0],
            200,
        )
        st, body, _, _ = self.client.req("GET", "/exposures?deployment_id=d1", token=self.ops)
        self.assertEqual(st, 200)
        by_aid = {e["advisory_id"]: e for e in body["exposures"]}
        self.assertEqual(by_aid["A-wlib"]["via"], ["api", "worker"])
        self.assertEqual(by_aid["A-cyc"]["via"], [])
        self.assertEqual(by_aid["A-clib"]["via"], ["libz"])

    def test_dependency_compatible_plans_coupled_and_rules_3_4(self):
        # Exact spec coupled-upgrade scenario:
        # d1 runs libz 1.0.0, api 1.0.0 (req libz < 1.1.0), worker 1.0.0 (req libz < 1.1.0).
        # Advisory on libz < 1.1.0.
        # Releases: libz 1.1.0, libz 2.0.0; api 2.0.0 (req libz >= 1.1.0); worker 2.0.0 (req libz [1.1.0, 2.0.0)).
        for ver in ("1.0.0", "1.1.0", "2.0.0"):
            self.assertEqual(self.release("libz", ver, 0)[0], 201)
        self.assertEqual(
            self.release("api", "1.0.0", 0, requires=[{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])[0],
            201,
        )
        self.assertEqual(
            self.release("api", "2.0.0", 0, requires=[{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}])[0],
            201,
        )
        self.assertEqual(
            self.release("worker", "1.0.0", 0, requires=[{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])[0],
            201,
        )
        self.assertEqual(
            self.release("worker", "2.0.0", 0, requires=[{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}])[0],
            201,
        )
        self.assertEqual(
            self.advisory("A-libz", "libz", [{"introduced": None, "fixed": "1.1.0"}], 90, 500, 0)[0],
            201,
        )
        self.assertEqual(
            self.scan(
                "d1",
                0,
                [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "api", "version": "1.0.0"},
                    {"package": "worker", "version": "1.0.0"},
                ],
            )[0],
            200,
        )

        # Day 3 (d1 window [0, 3]) with slots=2: no compatible set fits -> must be empty!
        st, body, _, _ = self.client.req(
            "POST", "/plans", token=self.ops, body={"day": 3, "slots": 2}, key=self.next_key("p-c2")
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["plan"]["upgrades"], [])

        # Day 7 (7%7==0, d1 window [0, 3]) with slots=3: must upgrade api->2.0.0, worker->2.0.0, libz->1.1.0 (NOT 2.0.0!).
        st, body, _, _ = self.client.req(
            "POST", "/plans", token=self.ops, body={"day": 7, "slots": 3}, key=self.next_key("p-c3")
        )
        self.assertEqual(st, 201)
        got = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in body["plan"]["upgrades"]}
        self.assertEqual(
            got,
            {
                ("d1", "plain", "api"): "2.0.0",
                ("d1", "plain", "worker"): "2.0.0",
                ("d1", "plain", "libz"): "1.1.0",
            },
        )

        # Uninstalled required package: app 2.0.0 requires 'uninstalled' (not installed on d3) -> CANNOT upgrade to app 2.0.0!
        self.assertEqual(self.release("app", "1.0.0", 8)[0], 201)
        self.assertEqual(
            self.release(
                "app",
                "2.0.0",
                8,
                requires=[{"package": "uninstalled", "range": {"introduced": "1.0.0", "fixed": None}}],
            )[0],
            201,
        )
        self.assertEqual(
            self.advisory("A-app", "app", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 95, 500, 8)[0],
            201,
        )
        self.assertEqual(self.scan("d3", 8, [{"package": "app", "version": "1.0.0"}])[0], 200)
        # Day 9 (9%7==2, d3 window [0, 2, 5]; d1 not in window): app 2.0.0 is invalid because 'uninstalled' is not run!
        st, body, _, _ = self.client.req(
            "POST", "/plans", token=self.ops, body={"day": 9, "slots": 5}, key=self.next_key("p-uninst")
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["plan"]["upgrades"], [])

    def test_as_of_reading_the_past(self):
        # Day 0: releases only (d1 has NOT been scanned yet).
        self.assertEqual(self.release("libz", "1.0.0", 0)[0], 201)
        self.assertEqual(self.release("libz", "1.1.0", 0)[0], 201)
        self.assertEqual(
            self.release("app", "1.0.0", 0, requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])[0],
            201,
        )
        # Day 2: scan d1 (app + libz 1.0.0) and publish advisory A1 (sev=90 -> fix_by=9).
        self.assertEqual(
            self.scan("d1", 2, [{"package": "app", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}])[0],
            200,
        )
        self.assertEqual(
            self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 90, 200, 2)[0],
            201,
        )
        # Day 4: two changes on the same day -> end of day 4 has criticality=5, windows=[1, 4].
        self.assertEqual(
            self.client.req(
                "POST", "/deployments/d1/changes", token=self.ops, body={"day": 4, "criticality": 4}, key=self.next_key("c4a")
            )[0],
            200,
        )
        self.assertEqual(
            self.client.req(
                "POST",
                "/deployments/d1/changes",
                token=self.ops,
                body={"day": 4, "criticality": 5, "windows": [1, 4]},
                key=self.next_key("c4b"),
            )[0],
            200,
        )
        # Day 6: flag A1 exploited.
        self.assertEqual(
            self.client.req(
                "POST", "/advisories/A1/exploited", token=self.feed, body={"day": 6}, key=self.next_key("e6")
            )[0],
            200,
        )
        # Day 10: A1 is overdue (10 > fix_by=9) AND exploited -> then on day 10 scan upgrades libz to 1.1.0 and drops app (closes A1 at end of day 10!).
        self.assertEqual(self.scan("d1", 10, [{"package": "libz", "version": "1.1.0"}])[0], 200)
        # Day 12: downgrade back to libz 1.0.0 -> reopens A1 with opened_day=12, fix_by=19, via=["libz"]!
        self.assertEqual(self.scan("d1", 12, [{"package": "libz", "version": "1.0.0"}])[0], 200)

        # Day 0: before first scan.
        st, body, _, _ = self.client.req("GET", "/deployments/d1?as_of=0", token=self.ops)
        self.assertEqual(st, 200)
        self.assertIsNone(body["deployment"]["last_scan_day"])
        self.assertEqual(body["deployment"]["packages"], [])
        self.assertEqual(body["deployment"]["criticality"], 3)
        st, body, _, _ = self.client.req("GET", "/summary?as_of=0", token=self.ops)
        self.assertEqual(body, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

        # Day 2: open=1, crit=3, not exploited, not overdue, via=["app"].
        st, body, _, _ = self.client.req("GET", "/summary?as_of=2", token=self.ops)
        self.assertEqual(body, {"day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270})
        st, body, _, _ = self.client.req("GET", "/exposures?as_of=2", token=self.t1)
        self.assertEqual(st, 200)
        self.assertEqual(len(body["exposures"]), 1)
        self.assertEqual(body["exposures"][0]["via"], ["app"])
        self.assertFalse(body["exposures"][0]["exploited"])

        # Day 4: end-of-day crit=5, windows=[1, 4], risk = 5 * 90 = 450.
        st, body, _, _ = self.client.req("GET", "/deployments/d1?as_of=4", token=self.ops)
        self.assertEqual(body["deployment"]["criticality"], 5)
        self.assertEqual(body["deployment"]["windows"], [1, 4])
        st, body, _, _ = self.client.req("GET", "/summary?as_of=4", token=self.ops)
        self.assertEqual(body, {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 450})

        # Day 9 (fix_by=9, NOT overdue yet, exploited=True): risk = 5 * 90 * 10 = 4500.
        st, body, _, _ = self.client.req("GET", "/summary?as_of=9", token=self.ops)
        self.assertEqual(body, {"day": 9, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 4500})

        # Day 10: scan closed A1 at end of day 10 -> 0 open exposures!
        st, body, _, _ = self.client.req("GET", "/summary?as_of=10", token=self.ops)
        self.assertEqual(body, {"day": 10, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        st, body, _, _ = self.client.req("GET", "/exposures?as_of=10", token=self.ops)
        self.assertEqual(body, {"exposures": [], "has_more": False})

        # Day 12: reopened A1 with opened_day=12, fix_by=19, via=["libz"].
        st, body, _, _ = self.client.req("GET", "/exposures?as_of=12", token=self.ops)
        self.assertEqual(len(body["exposures"]), 1)
        exp12 = body["exposures"][0]
        self.assertEqual(exp12["opened_day"], 12)
        self.assertEqual(exp12["fix_by"], 19)
        self.assertEqual(exp12["via"], ["libz"])
        self.assertTrue(exp12["exploited"])
        self.assertFalse(exp12["overdue"])

        # Invalid as_of values -> 422.
        for bad in ("-1", "13", "abc", ""):
            for path in (f"/summary?as_of={bad}", f"/exposures?as_of={bad}", f"/deployments/d1?as_of={bad}"):
                st, body, _, _ = self.client.req("GET", path, token=self.ops)
                self.assertError(st, body, 422, "validation_failed")
        # Team reading another team's deployment with as_of -> 404.
        st, body, _, _ = self.client.req("GET", "/deployments/d3?as_of=2", token=self.t1)
        self.assertError(st, body, 404, "not_found")

    def test_stage2_export_import_upgrade_and_as_of_cutoff(self):
        import hashlib

        def enc(v):
            return json.dumps(v, separators=(",", ":"), sort_keys=True, allow_nan=False)

        seed = {
            "teams": [{"team_id": "t1", "token": "s2-t1"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}
            ],
            "feed_token": "s2-feed",
            "scanner_token": "s2-scan",
            "ops_token": "s2-ops",
        }
        rel_body = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 5}
        rel_reply = enc({"release": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 5}})
        adv_body = {
            "advisory_id": "A1",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "2.0", "fixed": "2.1"}],
            "severity": 80,
            "likelihood": 100,
            "day": 8,
        }
        adv_reply = enc(
            {
                "advisory": {
                    "advisory_id": "A1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "ranges": [{"introduced": "2.0", "fixed": "2.1"}],
                    "severity": 80,
                    "likelihood": 100,
                    "published_day": 8,
                    "exploited_day": None,
                }
            }
        )
        scan_body = {"day": 10, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}]}
        scan_reply = enc(
            {
                "deployment": {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0, 3],
                    "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}],
                    "last_scan_day": 10,
                }
            }
        )
        events = [
            ["", "", "reset", "", enc(seed), 204, ""],
            ["feed", "s2-rel1", "releases", "", enc(rel_body), 201, rel_reply],
            ["feed", "s2-adv1", "advisories", "", enc(adv_body), 201, adv_reply],
            ["scanner", "s2-scan1", "scans", "d1", enc(scan_body), 200, scan_reply],
        ]
        doc = {
            "format": "exposure-2",
            "sha256": hashlib.sha256(enc(events).encode("utf-8")).hexdigest(),
            "events": events,
        }
        st, body, _, _ = self.client.req("POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, f"Stage 2 import failed: {st} {body!r}")

        # Exact Stage 2 receipt replay (has ecosystem, does NOT have requires).
        st, body, _, _ = self.client.req(
            "POST", "/releases", token="s2-feed", body=rel_body, key="s2-rel1"
        )
        self.assertEqual(st, 201)
        self.assertEqual(body, {"release": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 5}})
        self.assertNotIn("requires", body["release"])

        # as_of cutoff: imported highest day is 10 -> as_of=10 OK, as_of=9 -> 422!
        for path in ("/summary?as_of=10", "/exposures?as_of=10", "/deployments/d1?as_of=10"):
            st, _, _, _ = self.client.req("GET", path, token="s2-ops")
            self.assertEqual(st, 200)
        for path in ("/summary?as_of=9", "/exposures?as_of=9", "/deployments/d1?as_of=9"):
            st, body, _, _ = self.client.req("GET", path, token="s2-ops")
            self.assertError(st, body, 422, "validation_failed")

        # Advance to day 15 -> as_of=10..15 work, as_of=9 STILL 422!
        st, body, _, _ = self.release("libz", "2.1", 15, token="s2-feed", ecosystem="heron")
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["requires"], [])
        st, _, _, _ = self.client.req("GET", "/summary?as_of=12", token="s2-ops")
        self.assertEqual(st, 200)
        st, body, _, _ = self.client.req("GET", "/summary?as_of=9", token="s2-ops")
        self.assertError(st, body, 422, "validation_failed")


    def test_amendments_withdrawal_exploit_since_and_idempotency(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", 1, [{"package": "libz", "version": "1.0.0"}])
        st, body, _, _ = self.advisory(
            "A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            75, 10, 2,
        )
        self.assertEqual(st, 201)
        self.assertIsNone(body["advisory"]["amended_day"])
        self.assertIsNone(body["advisory"]["withdrawn_day"])
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.scanner,
            body={"day": 3, "severity": 95}, key="amend-forbidden",
        )
        self.assertError(st, body, 403, "forbidden")
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body={"day": 3, "severity": 95},
        )
        self.assertError(st, body, 422, "validation_failed")
        st, body, _, _ = self.client.req(
            "POST", "/advisories/nope/amendments", token=self.feed,
            body="{bad", key="amend-missing",
        )
        self.assertError(st, body, 404, "not_found")
        for bad_body in (
            {"day": 3},
            {"day": 3, "severity": 101},
            {"day": 3, "severity": True},
            {"day": 3, "ranges": []},
            {"day": 3, "ranges": [{"introduced": "1.0",
                                   "fixed": "2.0.0"}]},
            {"day": 3, "ranges": [{"introduced": "1.0.0",
                                   "fixed": "1.0.0"}]},
            {"day": 3, "severity": 50, "extra": 1},
            {"day": -1, "severity": 50},
        ):
            st, body, _, _ = self.client.req(
                "POST", "/advisories/A1/amendments", token=self.feed,
                body=bad_body, key=self.next_key("amend-bad"),
            )
            self.assertError(st, body, 422, "validation_failed")

        amend_body = {"day": 3, "severity": 95}
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body=amend_body, key="amend-1",
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["severity"], 95)
        self.assertEqual(body["advisory"]["ranges"], [
            {"introduced": "1.0.0", "fixed": "1.2.0"}])
        self.assertEqual(body["advisory"]["amended_day"], 3)
        self.assertIsNone(body["advisory"]["withdrawn_day"])
        st2, body2, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body=amend_body, key="amend-1",
        )
        self.assertEqual((st2, body2), (200, body))
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body={"day": 3, "severity": 90}, key="amend-1",
        )
        self.assertError(st, body, 409, "idempotency_key_reuse")
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.t1)
        self.assertEqual(st, 200)
        row = body["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"],
                          row["overdue"], row["accepted_until"]),
                         (2, 9, False, None))
        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual(body["risk"], 3 * 95)
        self.assertEqual(body["open_exposures"], 1)

        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body={"day": 4, "ranges": [
                {"introduced": "1.2.0", "fixed": "2.0.0"}]},
            key="amend-close",
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["amended_day"], 4)
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.t1)
        self.assertEqual(body, {"exposures": [], "has_more": False})
        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual((body["open_exposures"], body["risk"]), (0, 0))

        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body={"day": 5, "severity": 50, "ranges": [
                {"introduced": "1.0.0", "fixed": "1.2.0"}]},
            key="amend-reopen",
        )
        self.assertEqual(st, 200)
        self.assertEqual((body["advisory"]["severity"],
                          body["advisory"]["amended_day"]), (50, 5))
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.t1)
        row = body["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (5, 95))

        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/exploited", token=self.feed,
            body={"day": 8, "since": 0}, key="exploit-before",
        )
        self.assertError(st, body, 409, "before_publication")
        for bad_body in (
            {"day": 8, "since": 9}, {"day": 8, "since": -1},
            {"day": 8, "since": True}, {"day": 8, "since": 5.0},
            {"day": 8, "since": 5, "extra": 1}, {"since": 5},
        ):
            st, body, _, _ = self.client.req(
                "POST", "/advisories/A1/exploited", token=self.feed,
                body=bad_body, key=self.next_key("exploit-bad"),
            )
            self.assertError(st, body, 422, "validation_failed")
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/exploited", token=self.feed,
            body={"day": 8, "since": 5},
        )
        self.assertError(st, body, 422, "validation_failed")
        exploit_body = {"day": 8, "since": 5}
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/exploited", token=self.feed,
            body=exploit_body, key="exploit-since",
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["exploited_day"], 5)
        st2, body2, _, _ = self.client.req(
            "POST", "/advisories/A1/exploited", token=self.feed,
            body=exploit_body, key="exploit-since",
        )
        self.assertEqual((st2, body2), (200, body))
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.t1)
        self.assertTrue(body["exposures"][0]["exploited"])
        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual((body["exploited_open"], body["risk"]),
                         (1, 3 * 50 * 10))

        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/withdrawal", token=self.feed,
            body={"day": 9}, key="withdraw-1",
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["withdrawn_day"], 9)
        self.assertEqual(body["advisory"]["amended_day"], 5)
        st2, body2, _, _ = self.client.req(
            "POST", "/advisories/A1/withdrawal", token=self.feed,
            body={"day": 9}, key="withdraw-1",
        )
        self.assertEqual((st2, body2), (200, body))
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.t1)
        self.assertEqual(body, {"exposures": [], "has_more": False})
        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual((body["open_exposures"], body["risk"]), (0, 0))
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body={"day": 8, "severity": 20}, key="amend-stale",
        )
        self.assertError(st, body, 409, "stale_time")
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/withdrawal", token=self.feed,
            body={"day": 10}, key="withdraw-again",
        )
        self.assertError(st, body, 409, "withdrawn")
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body={"day": 10, "severity": 20}, key="amend-withdrawn",
        )
        self.assertError(st, body, 409, "withdrawn")
        st2, body2, _, _ = self.client.req(
            "POST", "/advisories/A1/amendments", token=self.feed,
            body={"day": 10, "severity": 20}, key="amend-withdrawn",
        )
        self.assertEqual((st2, body2), (st, body))
        st, body, _, _ = self.client.req(
            "POST", "/advisories/A1/exploited", token=self.feed,
            body={"day": 10}, key="exploit-withdrawn",
        )
        self.assertError(st, body, 409, "withdrawn")
        st, body, _, _ = self.client.req(
            "POST", "/advisories/nope/withdrawal", token=self.feed,
            body={"day": 10}, key="withdraw-missing",
        )
        self.assertError(st, body, 404, "not_found")
        st, body, _, _ = self.client.req(
            "GET", "/advisories/A1", token=self.ops,
        )
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["withdrawn_day"], 9)
        # Known-time view of the late exploit flag: known 7 excludes the
        # day-8 flag, known 8 includes it; severity at as_of 6 is 50.
        for known, exploited, risk in ((7, False, 3 * 50),
                                       (8, True, 3 * 50 * 10)):
            st, body, _, _ = self.client.req(
                "GET", f"/exposures?as_of=6&known={known}", token=self.t1)
            self.assertEqual(st, 200)
            self.assertEqual(body["exposures"][0]["exploited"], exploited)
            st, body, _, _ = self.client.req(
                "GET", f"/summary?as_of=6&known={known}", token=self.ops)
            self.assertEqual(st, 200)
            self.assertEqual(body["day"], 6)
            self.assertEqual(body["exploited_open"], 1 if exploited else 0)
            self.assertEqual(body["risk"], risk)

    def test_late_scans_known_cutoff_and_as_of_validation(self):
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.release("libz", version, 0)
        self.advisory("A1", "libz", [
            {"introduced": "1.0.0", "fixed": "1.2.0"}], 90, 0, 1)
        self.scan("d1", 2, [{"package": "libz", "version": "1.0.0"}])
        self.scan("d1", 5, [{"package": "libz", "version": "1.2.0"}])
        st, body, _, _ = self.client.req(
            "POST", "/deployments/d2/changes", token=self.ops,
            body={"day": 10, "criticality": 4}, key="raise-day-10",
        )
        self.assertEqual(st, 200)
        st, body, _, _ = self.scan(
            "d1", 3, [{"package": "libz", "version": "1.1.0"}])
        self.assertEqual(st, 200)
        self.assertEqual(body["deployment"]["last_scan_day"], 5)
        self.assertEqual(body["deployment"]["packages"][0]["version"], "1.2.0")
        st, body, _, _ = self.client.req("GET", "/deployments/d1", token=self.ops)
        self.assertEqual(body["deployment"]["last_scan_day"], 5)
        self.assertEqual(body["deployment"]["packages"][0]["version"], "1.2.0")
        for as_of, expected_version in ((1, None), (2, "1.0.0"),
                                        (3, "1.1.0"), (4, "1.1.0"),
                                        (5, None)):
            st, body, _, _ = self.client.req(
                "GET", f"/exposures?deployment_id=d1&as_of={as_of}",
                token=self.ops)
            self.assertEqual(st, 200)
            rows = body["exposures"]
            if expected_version is None:
                self.assertEqual(rows, [], as_of)
            else:
                self.assertEqual(len(rows), 1, as_of)
                self.assertEqual(rows[0]["version"], expected_version, as_of)
                self.assertEqual((rows[0]["opened_day"], rows[0]["fix_by"]),
                                 (2, 9), as_of)
        st, body, _, _ = self.client.req(
            "GET", "/exposures?deployment_id=d1&as_of=3&known=4",
            token=self.ops)
        self.assertEqual(body["exposures"][0]["version"], "1.0.0")
        st, body, _, _ = self.client.req(
            "GET", "/exposures?deployment_id=d1&as_of=3&known=9",
            token=self.ops)
        self.assertEqual(body["exposures"][0]["version"], "1.0.0")
        st, body, _, _ = self.client.req(
            "GET", "/exposures?deployment_id=d1&as_of=3&known=10",
            token=self.ops)
        self.assertEqual(body["exposures"][0]["version"], "1.1.0")
        st, body, _, _ = self.client.req(
            "GET", "/deployments/d1?as_of=3", token=self.ops)
        self.assertEqual((body["deployment"]["last_scan_day"],
                          body["deployment"]["packages"][0]["version"]),
                         (3, "1.1.0"))
        st, body, _, _ = self.client.req(
            "GET", "/deployments/d1?as_of=3&known=4", token=self.ops)
        self.assertError(st, body, 422, "validation_failed")
        st, body, _, _ = self.client.req(
            "GET", "/summary?as_of=3&known=4", token=self.ops)
        self.assertEqual(st, 200)
        self.assertEqual((body["day"], body["open_exposures"],
                          body["risk"]), (3, 1, 3 * 90))

        # A late scan newer than earlier scans and below the high day becomes
        # the live scan for that deployment.
        self.scan("d2", 4, [{"package": "libz", "version": "1.0.0"}])
        st, body, _, _ = self.scan(
            "d2", 6, [{"package": "libz", "version": "1.1.0"}])
        self.assertEqual(st, 200)
        self.assertEqual((body["deployment"]["last_scan_day"],
                          body["deployment"]["packages"][0]["version"]),
                         (6, "1.1.0"))
        st, body, _, _ = self.client.req(
            "GET", "/exposures?deployment_id=d2", token=self.ops)
        row = body["exposures"][0]
        self.assertEqual((row["version"], row["opened_day"], row["fix_by"]),
                         ("1.1.0", 4, 11))
        # Stale scan boundary: high day 25 allows scans >= 11 only.
        self.client.req(
            "POST", "/deployments/d1/changes", token=self.ops,
            body={"day": 25, "criticality": 3}, key="raise-day-25",
        )
        st, body, _, _ = self.scan(
            "d2", 10, [{"package": "libz", "version": "1.2.0"}])
        self.assertError(st, body, 409, "stale_time")
        st, body, _, _ = self.scan(
            "d2", 11, [{"package": "libz", "version": "1.2.0"}])
        self.assertEqual(st, 200)
        self.assertEqual((body["deployment"]["last_scan_day"],
                          body["deployment"]["packages"][0]["version"]),
                         (11, "1.2.0"))
        st, body, _, _ = self.client.req(
            "GET", "/exposures?deployment_id=d2", token=self.ops)
        self.assertEqual(body["exposures"], [])

        # as_of / known syntax and bounds.
        for bad in (
            "/exposures?as_of=-1", "/exposures?as_of=26",
            "/exposures?as_of=x", "/exposures?as_of=",
            "/exposures?as_of=1.0", "/summary?as_of=abc",
            "/exposures?known=5", "/summary?known=5",
            "/exposures?as_of=5&known=4",
            "/exposures?as_of=5&known=26",
            "/exposures?as_of=5&known=",
            "/summary?as_of=5&known=x",
        ):
            st, body, _, _ = self.client.req("GET", bad, token=self.ops)
            self.assertError(st, body, 422, "validation_failed")
        for good in ("/exposures?as_of=0", "/exposures?as_of=25",
                     "/exposures?as_of=5&known=5",
                     "/summary?as_of=5&known=25",
                     "/deployments/d1?as_of=25"):
            st, _, _, _ = self.client.req("GET", good, token=self.ops)
            self.assertEqual(st, 200, good)

    def test_acceptances_http_and_accepted_risk(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", 1, [{"package": "libz", "version": "1.0.0"}])
        self.advisory("A1", "libz", [
            {"introduced": None, "fixed": None}], 75, 0, 1)
        for bad_body in (
            {"deployment_id": "d1", "advisory_id": "A1", "day": 2},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 40},
            {"deployment_id": "d1", "advisory_id": "A1",
             "until": 1, "day": 2},
            {"deployment_id": "bad id", "advisory_id": "A1",
             "until": 40, "day": 2},
            {"deployment_id": "d1", "advisory_id": "A1",
             "until": 40, "day": 2, "extra": 1},
        ):
            st, body, _, _ = self.client.req(
                "POST", "/acceptances", token=self.t1, body=bad_body,
                key=self.next_key("acc-bad"),
            )
            self.assertError(st, body, 422, "validation_failed")
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.scanner,
            body={"deployment_id": "d1", "advisory_id": "A1",
                  "until": 40, "day": 2}, key="acc-forbidden",
        )
        self.assertError(st, body, 403, "forbidden")
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.t1,
            body={"deployment_id": "d1", "advisory_id": "A1",
                  "until": 40, "day": 2},
        )
        self.assertError(st, body, 422, "validation_failed")
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.t1,
            body={"deployment_id": "d3", "advisory_id": "A1",
                  "until": 40, "day": 0}, key="acc-stale-other",
        )
        self.assertError(st, body, 409, "stale_time")
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.t1,
            body={"deployment_id": "d3", "advisory_id": "A1",
                  "until": 40, "day": 2}, key="acc-other-team",
        )
        self.assertError(st, body, 404, "not_found")
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.ops,
            body={"deployment_id": "missing", "advisory_id": "A1",
                  "until": 40, "day": 2}, key="acc-missing-dep",
        )
        self.assertError(st, body, 404, "not_found")
        for advisory_id in ("missing",):
            st, body, _, _ = self.client.req(
                "POST", "/acceptances", token=self.ops,
                body={"deployment_id": "d1", "advisory_id": advisory_id,
                      "until": 40, "day": 2}, key="acc-unknown-adv",
            )
            self.assertError(st, body, 409, "not_exposed")
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.ops,
            body={"deployment_id": "d2", "advisory_id": "A1",
                  "until": 40, "day": 2}, key="acc-not-open",
        )
        self.assertError(st, body, 409, "not_exposed")
        accept_body = {"deployment_id": "d1", "advisory_id": "A1",
                       "until": 40, "day": 2}
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.t1, body=accept_body,
            key="acc-1",
        )
        self.assertEqual(st, 201)
        self.assertEqual(body, {
            "acceptance": {"deployment_id": "d1", "advisory_id": "A1",
                           "from": 2, "until": 40},
        })
        st2, body2, _, _ = self.client.req(
            "POST", "/acceptances", token=self.t1, body=accept_body,
            key="acc-1",
        )
        self.assertEqual((st2, body2), (201, body))
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.t1,
            body={"deployment_id": "d1", "advisory_id": "A1",
                  "until": 41, "day": 2}, key="acc-1",
        )
        self.assertError(st, body, 409, "idempotency_key_reuse")
        refuse_body = {"deployment_id": "d2", "advisory_id": "A1",
                       "until": 40, "day": 2}
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.t1, body=refuse_body,
            key="acc-refuse",
        )
        self.assertError(st, body, 409, "not_exposed")
        st2, body2, _, _ = self.client.req(
            "POST", "/acceptances", token=self.t1, body=refuse_body,
            key="acc-refuse",
        )
        self.assertEqual((st2, body2), (st, body))

        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual((body["day"], body["open_exposures"],
                          body["overdue"], body["risk"]), (2, 1, 0, 0))
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.t1)
        row = body["exposures"][0]
        self.assertEqual((row["accepted_until"], row["overdue"],
                          row["fix_by"]), (40, False, 31))

        self.client.req(
            "POST", "/deployments/d1/changes", token=self.ops,
            body={"day": 35, "criticality": 3}, key="day35",
        )
        st, body, _, _ = self.client.req(
            "POST", "/acceptances", token=self.ops,
            body={"deployment_id": "d1", "advisory_id": "A1",
                  "until": 60, "day": 35}, key="acc-2",
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["acceptance"]["from"], 35)
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.t1)
        self.assertEqual((body["exposures"][0]["accepted_until"],
                          body["exposures"][0]["overdue"]), (60, False))
        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual((body["day"], body["risk"], body["overdue"]),
                         (35, 0, 0))

        # Historical acceptance intervals are filtered by day read.
        for as_of, expected_until in ((1, None), (2, 40), (34, 40),
                                      (35, 60)):
            st, body, _, _ = self.client.req(
                "GET", f"/exposures?as_of={as_of}", token=self.t1)
            self.assertEqual(st, 200)
            self.assertEqual(body["exposures"][0]["accepted_until"],
                             expected_until, as_of)
        st, body, _, _ = self.client.req(
            "GET", "/summary?as_of=1", token=self.ops)
        self.assertEqual((body["day"], body["overdue"], body["risk"]),
                         (1, 0, 3 * 75))
        st, body, _, _ = self.client.req(
            "GET", "/summary?as_of=2", token=self.ops)
        self.assertEqual((body["day"], body["risk"]), (2, 0))

        self.client.req(
            "POST", "/deployments/d1/changes", token=self.ops,
            body={"day": 61, "criticality": 3}, key="day61",
        )
        st, body, _, _ = self.client.req("GET", "/exposures", token=self.t1)
        row = body["exposures"][0]
        self.assertEqual((row["accepted_until"], row["overdue"]),
                         (None, True))
        st, body, _, _ = self.client.req("GET", "/summary", token=self.ops)
        self.assertEqual((body["day"], body["overdue"], body["risk"]),
                         (61, 1, 3 * 75 * 5))


if __name__ == "__main__":
    unittest.main()
