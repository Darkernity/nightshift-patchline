"""Unit tests for Stage 4 two-time history (history.ensure, history.record, history.at)."""
import random
import time
import unittest

import domain
import history
from validation import version


def _state(deployments=None):
    deps = deployments or {
        "d1": {
            "deployment_id": "d1",
            "team_id": "t1",
            "criticality": 3,
            "windows": [0, 3],
            "packages": [],
            "last_scan_day": None,
        },
        "d2": {
            "deployment_id": "d2",
            "team_id": "t1",
            "criticality": 2,
            "windows": [1, 4],
            "packages": [],
            "last_scan_day": None,
        },
    }
    return {
        "day": 0,
        "deployments": deps,
        "releases": {},
        "requirements": {},
        "advisories": {},
        "open": {},
        "yanked": set(),
        "freezes": {},
        "acceptances": {},
    }


def _apply(s, action, ident, body):
    res = domain.apply(s, action, ident, body)
    s["day"] = max(s["day"], body["day"])
    return res


class TwoTimeHistoryTests(unittest.TestCase):
    def test_late_scan_moves_opened_day_earlier_and_preserves_latest_scan(self):
        s = _state()
        _apply(s, "releases", "", {"package": "libz", "version": "1.0.0", "day": 0})
        _apply(s, "releases", "", {"package": "libz", "version": "1.1.0", "day": 0})
        _apply(
            s,
            "advisories",
            "",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 90,
                "likelihood": 100,
                "day": 2,
            },
        )
        # First scan arrives at day 10 reporting 1.0.0 -> initially opened_day=10.
        _apply(s, "scans", "d1", {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual(s["open"][("d1", "A1")], {"opened_day": 10, "fix_by": 17})

        # Advance to day 12, then late scan dated day 5 reports 1.0.0!
        _apply(s, "releases", "", {"package": "libz", "version": "2.0.0", "day": 12})
        resp = _apply(s, "scans", "d1", {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]})

        # Live deployment MUST still reflect day 10 scan (last_scan_day=10), NOT day 5!
        self.assertEqual(resp["deployment"]["last_scan_day"], 10)
        self.assertEqual(s["deployments"]["d1"]["last_scan_day"], 10)
        # Live exposure MUST have opened_day corrected to 5, fix_by=12!
        self.assertEqual(s["open"][("d1", "A1")], {"opened_day": 5, "fix_by": 12})

        # Reading as_of=6 with known=None (now=12): exposed since day 5!
        v_now = history.at(s, 6)
        self.assertEqual(v_now["open"][("d1", "A1")], {"opened_day": 5, "fix_by": 12})
        self.assertEqual(v_now["deployments"]["d1"]["last_scan_day"], 5)

        # Reading as_of=6 with known=11 (before late scan arrived on day 12): NOT exposed yet!
        v_old = history.at(s, 6, known=11)
        self.assertEqual(v_old["open"], {})
        self.assertIsNone(v_old["deployments"]["d1"]["last_scan_day"])

        # Reading as_of=10 with known=11: opened_day was still 10!
        v_10_old = history.at(s, 10, known=11)
        self.assertEqual(v_10_old["open"][("d1", "A1")], {"opened_day": 10, "fix_by": 17})
        # Reading as_of=10 with known=12: opened_day is 5!
        v_10_new = history.at(s, 10, known=12)
        self.assertEqual(v_10_new["open"][("d1", "A1")], {"opened_day": 5, "fix_by": 12})

    def test_late_safe_scan_between_two_vulnerable_scans_causes_reopen(self):
        s = _state()
        for v in ("1.0.0", "2.0.0"):
            _apply(s, "releases", "", {"package": "libz", "version": v, "day": 0})
        _apply(
            s,
            "advisories",
            "",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 75,
                "likelihood": 100,
                "day": 1,
            },
        )
        _apply(s, "scans", "d1", {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        _apply(s, "scans", "d1", {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual(s["open"][("d1", "A1")], {"opened_day": 4, "fix_by": 34})

        # Late scan on day 12 dated day 7 reports SAFE version 2.0.0!
        _apply(s, "releases", "", {"package": "libz", "version": "3.0.0", "day": 12})
        _apply(s, "scans", "d1", {"day": 7, "packages": [{"package": "libz", "version": "2.0.0"}]})

        # Live deployment still runs 1.0.0 (from day 10), but exposure REOPENED on day 10!
        self.assertEqual(s["deployments"]["d1"]["last_scan_day"], 10)
        self.assertEqual(s["deployments"]["d1"]["packages"][0]["version"], "1.0.0")
        self.assertEqual(s["open"][("d1", "A1")], {"opened_day": 10, "fix_by": 40})

        # At as_of=8, known=12: closed! At as_of=8, known=11: still open with opened_day=4!
        self.assertNotIn(("d1", "A1"), history.at(s, 8, known=12)["open"])
        self.assertEqual(history.at(s, 8, known=11)["open"][("d1", "A1")], {"opened_day": 4, "fix_by": 34})

    def test_first_scan_is_late_before_publication_amendment_and_withdrawal(self):
        s = _state()
        _apply(s, "releases", "", {"package": "libz", "version": "1.0.0", "day": 0})
        # A-pub published on day 7 (after late scan day 5).
        _apply(
            s,
            "advisories",
            "",
            {
                "advisory_id": "A-pub",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 90,
                "likelihood": 100,
                "day": 7,
            },
        )
        # A-amd published day 2 NOT covering 1.0.0, then amended day 8 TO cover 1.0.0!
        _apply(
            s,
            "advisories",
            "",
            {
                "advisory_id": "A-amd",
                "package": "libz",
                "ranges": [{"introduced": "2.0.0", "fixed": "3.0.0"}],
                "severity": 70,
                "likelihood": 100,
                "day": 2,
            },
        )
        _apply(
            s,
            "amendments",
            "A-amd",
            {"day": 8, "ranges": [{"introduced": "1.0.0", "fixed": "3.0.0"}]},
        )
        # A-wdr published day 2 covering 1.0.0, then withdrawn day 9!
        _apply(
            s,
            "advisories",
            "",
            {
                "advisory_id": "A-wdr",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 2,
            },
        )
        _apply(s, "withdrawal", "A-wdr", {"day": 9})

        # On day 10, d1's VERY FIRST scan arrives dated day 5!
        _apply(s, "releases", "", {"package": "libz", "version": "1.1.0", "day": 10})
        _apply(s, "scans", "d1", {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]})

        # Live open: A-pub opened on day 7, A-amd opened on day 8, A-wdr NOT open!
        self.assertEqual(s["open"][("d1", "A-pub")], {"opened_day": 7, "fix_by": 14})
        self.assertEqual(s["open"][("d1", "A-amd")], {"opened_day": 8, "fix_by": 38})
        self.assertNotIn(("d1", "A-wdr"), s["open"])

        # Historically at as_of=6, known=10: ONLY A-wdr was open (opened_day=5)!
        v6 = history.at(s, 6, known=10)
        self.assertEqual(set(v6["open"].keys()), {("d1", "A-wdr")})
        self.assertEqual(v6["open"][("d1", "A-wdr")], {"opened_day": 5, "fix_by": 95})

    def test_same_day_ordering_amendments_and_dynamic_fix_by(self):
        s = _state()
        for v in ("1.0.0", "2.0.0"):
            _apply(s, "releases", "", {"package": "libz", "version": v, "day": 0})
        _apply(s, "scans", "d1", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        _apply(
            s,
            "advisories",
            "",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,  # +90
                "likelihood": 100,
                "day": 2,
            },
        )
        # Day 5: amend range away from 1.0.0, then amend range back to 1.0.0 and raise severity to 95 (+7)!
        _apply(s, "amendments", "A1", {"day": 5, "ranges": [{"introduced": "2.0.0", "fixed": "3.0.0"}]})
        _apply(
            s,
            "amendments",
            "A1",
            {"day": 5, "ranges": [{"introduced": "1.0.0", "fixed": "3.0.0"}], "severity": 95},
        )
        # Same-day close + reopen -> opened_day becomes 5, fix_by=5+7=12!
        self.assertEqual(s["open"][("d1", "A1")], {"opened_day": 5, "fix_by": 12})

        # At as_of=4: opened_day=2, severity=50 -> fix_by=92!
        v4 = history.at(s, 4)
        self.assertEqual(v4["open"][("d1", "A1")], {"opened_day": 2, "fix_by": 92})
        self.assertEqual(v4["advisories"]["A1"]["severity"], 50)
        self.assertIsNone(v4["advisories"]["A1"]["amended_day"])

        # At as_of=5: opened_day=5, severity=95 -> fix_by=12!
        v5 = history.at(s, 5)
        self.assertEqual(v5["open"][("d1", "A1")], {"opened_day": 5, "fix_by": 12})
        self.assertEqual(v5["advisories"]["A1"]["severity"], 95)
        self.assertEqual(v5["advisories"]["A1"]["amended_day"], 5)

        # Late scan on same day (day 5) arriving on day 8 supersedes earlier day-5 state!
        _apply(s, "releases", "", {"package": "libz", "version": "3.0.0", "day": 8})
        _apply(s, "scans", "d1", {"day": 5, "packages": [{"package": "libz", "version": "2.0.0"}]})
        # Since 2.0.0 is still in [1.0.0, 3.0.0), exposure stays open with opened_day=5!
        self.assertEqual(s["deployments"]["d1"]["last_scan_day"], 5)
        self.assertEqual(s["deployments"]["d1"]["packages"][0]["version"], "2.0.0")
        self.assertEqual(s["open"][("d1", "A1")], {"opened_day": 5, "fix_by": 12})

    def test_retroactive_exploited_since_and_known_cutoff(self):
        s = _state()
        _apply(s, "releases", "", {"package": "libz", "version": "1.0.0", "day": 0})
        _apply(
            s,
            "advisories",
            "",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                "severity": 80,
                "likelihood": 100,
                "day": 5,
            },
        )
        _apply(s, "scans", "d1", {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]})
        # On day 20, learn advisory was exploited since day 12!
        _apply(s, "exploited", "A1", {"day": 20, "since": 12})

        # as_of=11, known=20 -> not exploited yet (11 < 12)
        self.assertIsNone(history.at(s, 11, known=20)["advisories"]["A1"]["exploited_day"])
        # as_of=12, known=20 -> exploited since 12!
        self.assertEqual(history.at(s, 12, known=20)["advisories"]["A1"]["exploited_day"], 12)
        # as_of=15, known=19 -> not known yet (reported on day 20 > 19)!
        self.assertIsNone(history.at(s, 15, known=19)["advisories"]["A1"]["exploited_day"])
        # as_of=15, known=None (now=20) -> exploited since 12!
        self.assertEqual(history.at(s, 15)["advisories"]["A1"]["exploited_day"], 12)

    def test_historical_criticality_via_and_acceptances(self):
        s = _state()
        _apply(s, "releases", "", {"package": "libz", "version": "1.0.0", "day": 0})
        _apply(
            s,
            "releases",
            "",
            {
                "package": "app",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}],
            },
        )
        _apply(
            s,
            "advisories",
            "",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                "severity": 90,
                "likelihood": 100,
                "day": 1,
            },
        )
        _apply(
            s,
            "scans",
            "d1",
            {"day": 2, "packages": [{"package": "app", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]},
        )
        _apply(s, "changes", "d1", {"day": 5, "criticality": 5, "windows": [2]})
        _apply(s, "acceptances", "", {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 6})
        _apply(s, "scans", "d1", {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]})

        # Day 4: crit=3, via=['app'], not accepted -> risk = 3*90 = 270.
        v4 = history.at(s, 4)
        self.assertEqual(domain.summary(v4)["risk"], 270)
        ex4 = domain.exposures(v4, None, {})["exposures"][0]
        self.assertEqual(ex4["via"], ["app"])
        self.assertIsNone(ex4["accepted_until"])

        # Day 5: crit=5, not accepted -> risk = 5*90 = 450.
        v5 = history.at(s, 5)
        self.assertEqual(domain.summary(v5)["risk"], 450)

        # Day 10: accepted (from=6..until=20), via=['libz'], risk=0, not overdue!
        v10 = history.at(s, 10)
        self.assertEqual(domain.summary(v10)["risk"], 0)
        self.assertEqual(domain.summary(v10)["overdue"], 0)
        ex10 = domain.exposures(v10, None, {})["exposures"][0]
        self.assertEqual(ex10["via"], ["libz"])
        self.assertEqual(ex10["accepted_until"], 20)
        self.assertFalse(ex10["overdue"])

    def test_high_volume_alternating_scans_latency_and_bounded_cache(self):
        s = {
            "day": 0,
            "deployments": {
                str(i): {
                    "deployment_id": str(i),
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0],
                    "packages": [],
                    "last_scan_day": None,
                }
                for i in range(100)
            },
            "releases": {("plain", "p"): {"1.0.0": 0, "1.0.1": 0}},
            "requirements": {},
            "advisories": {},
            "open": {},
            "yanked": set(),
            "freezes": {},
            "acceptances": {},
        }
        history.ensure(s)
        for i in range(300):
            domain.apply(
                s,
                "advisories",
                "",
                {
                    "advisory_id": f"A{i}",
                    "package": "p",
                    "ranges": [{"introduced": "1.0.0", "fixed": f"2.0.{i}"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 0,
                },
            )
        for d in range(100):
            for i in range(100):
                history.record(
                    s,
                    "scans",
                    str(i),
                    {"day": d, "packages": [{"package": "p", "version": f"1.0.{(i + d) % 2}"}]},
                )
            s["day"] = d

        t0 = time.perf_counter()
        view = history.at(s, 98, 99)
        sm = domain.summary(view)
        elapsed = time.perf_counter() - t0
        self.assertEqual(sm["open_exposures"], 30000)
        self.assertEqual(sm["risk"], 36000000)
        self.assertLess(elapsed, 0.5, f"cold history.at(98, 99)+summary too slow: {elapsed:.3f}s")

        # Repeated queries at distinct days must keep view_cache bounded by _MAX_CACHE_OPEN.
        for d in range(90, 98):
            history.at(s, d, 99)
        h = s["_history"]
        self.assertLessEqual(h["view_cache_open"], history._MAX_CACHE_OPEN)
        self.assertLessEqual(len(h["view_cache"]), history._MAX_CACHE_VIEWS)

    def test_randomized_oracle_equivalence_with_late_scans_and_amendments(self):
        rng = random.Random(404)
        s = _state()
        vers = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
        for v in vers:
            _apply(s, "releases", "", {"package": "p", "version": v, "day": 0})
        # Record exact event log for brute-force oracle: (day, seq, known_day, action, ident, body)
        log = []
        seq = 0
        published = set()
        withdrawn = set()
        for step in range(45):
            cur_high = s["day"]
            day = cur_high + rng.choice([0, 0, 1, 2])
            choice = rng.choice(["scan", "scan", "late_scan", "adv", "amend_sev", "amend_rng", "withdraw"])
            if choice == "adv" and len(published) < 4:
                aid = f"A{len(published)}"
                lo = rng.choice([None, "1.0.0", "1.1.0"])
                hi = rng.choice([None, "1.2.0", "2.0.0"])
                body = {
                    "advisory_id": aid,
                    "package": "p",
                    "ranges": [{"introduced": lo, "fixed": hi}],
                    "severity": rng.choice([30, 55, 80, 95]),
                    "likelihood": 100,
                    "day": day,
                }
                known = max(cur_high, day)
                _apply(s, "advisories", "", body)
                log.append((day, seq, known, "advisories", "", body))
                seq += 1
                published.add(aid)
            elif choice in ("amend_sev", "amend_rng") and (published - withdrawn):
                aid = rng.choice(sorted(published - withdrawn))
                body = {"day": day}
                if choice == "amend_sev":
                    body["severity"] = rng.choice([30, 55, 80, 95])
                else:
                    lo = rng.choice([None, "1.0.0", "1.1.0"])
                    hi = rng.choice([None, "1.2.0", "2.0.0"])
                    body["ranges"] = [{"introduced": lo, "fixed": hi}]
                known = max(cur_high, day)
                _apply(s, "amendments", aid, body)
                log.append((day, seq, known, "amendments", aid, body))
                seq += 1
            elif choice == "withdraw" and (published - withdrawn) and rng.random() < 0.3:
                aid = rng.choice(sorted(published - withdrawn))
                body = {"day": day}
                known = max(cur_high, day)
                _apply(s, "withdrawal", aid, body)
                log.append((day, seq, known, "withdrawal", aid, body))
                seq += 1
                withdrawn.add(aid)
            else:
                scan_day = max(0, cur_high - rng.randint(1, 14)) if choice == "late_scan" and cur_high > 0 else day
                v = rng.choice(vers + [None])
                pkgs = [] if v is None else [{"package": "p", "version": v}]
                body = {"day": scan_day, "packages": pkgs}
                known = max(cur_high, scan_day)
                _apply(s, "scans", "d1", body)
                log.append((scan_day, seq, known, "scans", "d1", body))
                seq += 1

        def oracle(as_of, known):
            evs = sorted(
                (e for e in log if e[0] <= as_of and e[2] <= known),
                key=lambda e: (e[0], e[1]),
            )
            cur_v = None
            advs = {}
            opened = {}
            for ev_day, _, _, act, ident, body in evs:
                if act == "scans":
                    cur_v = body["packages"][0]["version"] if body["packages"] else None
                elif act == "advisories":
                    advs[body["advisory_id"]] = {
                        "ecosystem": "plain",
                        "ranges": body["ranges"],
                        "severity": body["severity"],
                        "withdrawn": False,
                    }
                elif act == "amendments":
                    if "ranges" in body:
                        advs[ident]["ranges"] = body["ranges"]
                    if "severity" in body:
                        advs[ident]["severity"] = body["severity"]
                elif act == "withdrawal":
                    advs[ident]["withdrawn"] = True
                for aid, a in advs.items():
                    holds = (not a["withdrawn"]) and (cur_v is not None) and domain.contains(a, cur_v)
                    if holds and aid not in opened:
                        opened[aid] = ev_day
                    elif not holds and aid in opened:
                        del opened[aid]
            return {
                ("d1", aid): {"opened_day": od, "fix_by": domain._fix_by(advs[aid]["severity"], od)}
                for aid, od in opened.items()
            }

        # Verify live state AND sampled (as_of, known) grid against brute-force oracle!
        self.assertEqual(s["open"], oracle(s["day"], s["day"]))
        for k in range(0, s["day"] + 1, max(1, s["day"] // 6)):
            for d in range(0, k + 1, max(1, k // 4 or 1)):
                got = history.at(s, d, known=k)["open"]
                want = oracle(d, k)
                self.assertEqual(got, want, f"mismatch at as_of={d}, known={k}")


if __name__ == "__main__":
    unittest.main()
