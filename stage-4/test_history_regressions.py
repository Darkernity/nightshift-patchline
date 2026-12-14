"""Regression coverage for historical reads inherited from Stage 3."""
import copy
import unittest

from validation import Error
import domain


def new_state():
    return {
        "day": 0,
        "deployments": {},
        "releases": {},
        "advisories": {},
        "open": {},
        "yanked": set(),
        "freezes": {},
        "requirements": {},
    }


def add_deployment(s, deployment_id, team_id="t1", criticality=3,
                   windows=(0, 1, 2, 3, 4, 5, 6)):
    record = {
        "deployment_id": deployment_id,
        "team_id": team_id,
        "criticality": criticality,
        "windows": list(windows),
        "packages": [],
        "last_scan_day": None,
    }
    s["deployments"][deployment_id] = record
    s.setdefault("freezes", {})[deployment_id] = []
    return record


def apply(s, action, ident, body):
    result = domain.apply(s, action, ident, body)
    if "day" in body:
        s["day"] = max(s["day"], body["day"])
    return result


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.s = new_state()
        add_deployment(self.s, "d1", team_id="t1", criticality=3,
                       windows=(0, 3))
        add_deployment(self.s, "d2", team_id="t2", criticality=2)

    def release(self, package, text, day=0, ecosystem=None, requires=None):
        body = {"package": package, "version": text, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        if requires is not None:
            body["requires"] = requires
        return apply(self.s, "releases", None, body)

    def advisory(self, advisory_id, package="libz", ranges=None,
                 severity=75, likelihood=120, day=0, ecosystem=None):
        if ranges is None:
            ranges = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
        body = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "day": day,
        }
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return apply(self.s, "advisories", None, body)

    def scan(self, deployment_id, packages, day):
        items = []
        for entry in packages:
            if len(entry) == 2:
                package, version_text = entry
                items.append({"package": package, "version": version_text})
            else:
                ecosystem, package, version_text = entry
                items.append({
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version_text,
                })
        return apply(self.s, "scans", deployment_id, {
            "day": day, "packages": items,
        })

    def change(self, deployment_id, day, **fields):
        body = {"day": day}
        body.update(fields)
        return apply(self.s, "changes", deployment_id, body)

    def test_deployment_as_of_and_same_day_changes(self):
        self.s["deployments"]["d1"]["windows"] = [0, 3]
        view0 = domain.at(self.s, 0)
        record = domain.deployment(view0, "d1")
        self.assertEqual(record, {
            "deployment_id": "d1", "team_id": "t1", "criticality": 3,
            "windows": [0, 3], "packages": [], "last_scan_day": None,
        })
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 2)
        self.change("d1", 2, criticality=5)
        self.change("d1", 2, windows=[1, 4])
        record2 = domain.deployment(domain.at(self.s, 2), "d1")
        self.assertEqual(record2["criticality"], 5)
        self.assertEqual(record2["windows"], [1, 4])
        self.assertEqual(record2["last_scan_day"], 2)
        self.assertEqual(record2["packages"], [{
            "ecosystem": "plain", "package": "libz",
            "version": "1.0.0",
        }])
        record1 = domain.deployment(domain.at(self.s, 1), "d1")
        self.assertEqual(record1["criticality"], 3)
        self.assertEqual(record1["windows"], [0, 3])
        self.assertIsNone(record1["last_scan_day"])
        self.assertEqual(record1["packages"], [])
        self.change("d1", 3, criticality=2)
        self.assertEqual(
            domain.deployment(domain.at(self.s, 2), "d1")["criticality"], 5)
        self.assertEqual(
            domain.deployment(domain.at(self.s, 3), "d1")["criticality"], 2)
        self.scan("d1", [], 5)
        self.assertEqual(
            domain.deployment(domain.at(self.s, 4), "d1")["last_scan_day"], 2)
        self.assertEqual(
            domain.deployment(domain.at(self.s, 5), "d1")["last_scan_day"], 5)
        self.assertEqual(
            domain.deployment(domain.at(self.s, 5), "d1")["packages"], [])
        view2 = domain.at(self.s, 2)
        self.change("d1", 6, criticality=4, windows=[0])
        saved = domain.deployment(view2, "d1")
        self.assertEqual((saved["criticality"], saved["windows"],
                          saved["last_scan_day"]), (5, [1, 4], 2))
        latest = domain.deployment(domain.at(self.s, 6), "d1")
        self.assertEqual((latest["criticality"], latest["windows"],
                          latest["last_scan_day"]), (4, [0], 5))
        d2 = domain.deployment(domain.at(self.s, 4), "d2")
        self.assertEqual(d2["team_id"], "t2")
        self.assertIsNone(d2["last_scan_day"])
        with self.assertRaises(Error) as caught:
            domain.deployment(view2, "missing")
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))

    def test_exposures_publication_exploitation_deadline_reopen(self):
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.2.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 2)
        view2 = domain.at(self.s, 2)
        self.assertEqual(domain.exposures(view2, "t1", {}),
                         {"exposures": [], "has_more": False})
        self.assertEqual(domain.summary(view2), {
            "day": 2, "open_exposures": 0, "overdue": 0,
            "exploited_open": 0, "risk": 0,
        })
        self.advisory("A1", severity=90, likelihood=100, day=4)
        self.assertEqual(domain.exposures(domain.at(self.s, 3), "t1", {}),
                         {"exposures": [], "has_more": False})
        row = domain.exposures(domain.at(self.s, 4), "t1", {})["exposures"][0]
        self.assertEqual(row, {
            "deployment_id": "d1", "advisory_id": "A1",
            "ecosystem": "plain", "package": "libz", "version": "1.0.0",
            "opened_day": 4, "fix_by": 11, "exploited": False,
            "overdue": False, "accepted_until": None, "via": ["libz"],
        })
        self.assertEqual(domain.summary(domain.at(self.s, 4)), {
            "day": 4, "open_exposures": 1, "overdue": 0,
            "exploited_open": 0, "risk": 3 * 90,
        })
        apply(self.s, "exploited", "A1", {"day": 8})
        row7 = domain.exposures(domain.at(self.s, 7), "t1", {})["exposures"][0]
        self.assertFalse(row7["exploited"])
        self.assertEqual(domain.summary(domain.at(self.s, 7)), {
            "day": 7, "open_exposures": 1, "overdue": 0,
            "exploited_open": 0, "risk": 3 * 90,
        })
        row8 = domain.exposures(domain.at(self.s, 8), "t1", {})["exposures"][0]
        self.assertTrue(row8["exploited"])
        self.assertEqual(domain.summary(domain.at(self.s, 8)), {
            "day": 8, "open_exposures": 1, "overdue": 0,
            "exploited_open": 1, "risk": 3 * 90 * 10,
        })
        row11 = domain.exposures(domain.at(self.s, 11), "t1", {})["exposures"][0]
        self.assertFalse(row11["overdue"])
        self.assertEqual(domain.summary(domain.at(self.s, 11))["risk"],
                         3 * 90 * 10)
        row12 = domain.exposures(domain.at(self.s, 12), "t1", {})["exposures"][0]
        self.assertTrue(row12["overdue"])
        self.assertEqual(domain.summary(domain.at(self.s, 12)), {
            "day": 12, "open_exposures": 1, "overdue": 1,
            "exploited_open": 1, "risk": 3 * 90 * 10 * 5,
        })
        self.scan("d1", [("libz", "1.2.0")], 15)
        row14 = domain.exposures(domain.at(self.s, 14), "t1", {})["exposures"][0]
        self.assertEqual((row14["opened_day"], row14["fix_by"],
                          row14["version"], row14["overdue"]),
                         (4, 11, "1.0.0", True))
        self.assertEqual(domain.exposures(domain.at(self.s, 15), "t1", {}),
                         {"exposures": [], "has_more": False})
        self.assertEqual(domain.summary(domain.at(self.s, 15))["risk"], 0)
        self.scan("d1", [("libz", "1.0.0")], 18)
        self.assertEqual(domain.exposures(domain.at(self.s, 17), "t1", {}),
                         {"exposures": [], "has_more": False})
        row18 = domain.exposures(domain.at(self.s, 18), "t1", {})["exposures"][0]
        self.assertEqual((row18["opened_day"], row18["fix_by"],
                          row18["overdue"]), (18, 25, False))
        row25 = domain.exposures(domain.at(self.s, 25), "t1", {})["exposures"][0]
        self.assertFalse(row25["overdue"])
        self.assertEqual(domain.summary(domain.at(self.s, 25))["risk"],
                         3 * 90 * 10)
        row26 = domain.exposures(domain.at(self.s, 26), "t1", {})["exposures"][0]
        self.assertTrue(row26["overdue"])
        self.assertEqual(domain.summary(domain.at(self.s, 26))["risk"],
                         3 * 90 * 10 * 5)

    def test_same_day_open_close_and_reopen_history(self):
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.2.0", 0)
        self.release("pkg2", "1.0.0", 0)
        self.release("pkg3", "1.0.0", 0)
        add_deployment(self.s, "d3", team_id="t1")
        add_deployment(self.s, "d4", team_id="t1")
        self.scan("d1", [("libz", "1.0.0")], 2)
        self.scan("d3", [("pkg2", "1.0.0")], 2)
        self.scan("d4", [("pkg3", "1.0.0")], 2)
        self.advisory("A1", day=3, ranges=[
            {"introduced": "1.0.0", "fixed": "1.2.0"}])
        self.scan("d1", [("libz", "1.2.0")], 5)
        self.scan("d1", [("libz", "1.0.0")], 5)
        before = domain.exposures(domain.at(self.s, 4), "t1", {})["exposures"]
        a1_before = next(r for r in before
                         if r["deployment_id"] == "d1"
                         and r["advisory_id"] == "A1")
        self.assertEqual((a1_before["opened_day"], a1_before["fix_by"]),
                         (3, 33))
        after = domain.exposures(domain.at(self.s, 5), "t1", {})["exposures"]
        a1_after = next(r for r in after
                        if r["deployment_id"] == "d1"
                        and r["advisory_id"] == "A1")
        self.assertEqual((a1_after["opened_day"], a1_after["fix_by"],
                          a1_after["version"]), (5, 35, "1.0.0"))
        # Publish then close on the same day leaves no exposure that day.
        self.advisory("A2", package="pkg2", day=6, ranges=[
            {"introduced": None, "fixed": None}])
        self.scan("d3", [], 6)
        day5 = domain.exposures(domain.at(self.s, 5), "t1", {})["exposures"]
        self.assertEqual(
            [(r["deployment_id"], r["advisory_id"]) for r in day5],
            [("d1", "A1")])
        day6 = domain.exposures(domain.at(self.s, 6), "t1", {})["exposures"]
        self.assertEqual(
            [(r["deployment_id"], r["advisory_id"]) for r in day6
             if r["deployment_id"] == "d3"], [])
        # Publish, close, close, reopen on the same day ends open with day 7.
        self.advisory("A3", package="pkg3", day=7, ranges=[
            {"introduced": None, "fixed": None}])
        self.scan("d4", [], 7)
        self.scan("d4", [("pkg3", "1.0.0")], 7)
        self.assertEqual(
            [r for r in domain.exposures(
                domain.at(self.s, 6), "t1", {})["exposures"]
             if r["deployment_id"] == "d4"], [])
        d4 = [r for r in domain.exposures(
            domain.at(self.s, 7), "t1", {})["exposures"]
              if r["deployment_id"] == "d4"]
        self.assertEqual(len(d4), 1)
        self.assertEqual((d4[0]["advisory_id"], d4[0]["opened_day"]),
                         ("A3", 7))

    def test_history_alias_versions_and_via(self):
        self.release("libz", "1.0.0", 0)
        self.release("app", "1.0.0", 0, requires=[
            {"package": "libz",
             "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        self.release("worker", "1.0.0", 0, requires=[
            {"package": "libz",
             "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        self.release("app", "2.0.0", 0)
        self.scan("d1", [
            ("libz", "1.0.0"), ("worker", "1.0.0"), ("app", "1.0.0"),
        ], 1)
        self.advisory("A1", day=2)
        row2 = domain.exposures(domain.at(self.s, 2), "t1", {})["exposures"][0]
        self.assertEqual(row2["via"], ["app", "worker"])
        self.assertEqual(row2["version"], "1.0.0")
        self.scan("d1", [
            ("libz", "1.0.0"), ("worker", "1.0.0"), ("app", "2.0.0"),
        ], 4)
        row3 = domain.exposures(domain.at(self.s, 3), "t1", {})["exposures"][0]
        row4 = domain.exposures(domain.at(self.s, 4), "t1", {})["exposures"][0]
        self.assertEqual(row3["via"], ["app", "worker"])
        self.assertEqual(row4["via"], ["worker"])
        self.assertEqual((row4["opened_day"], row4["fix_by"]),
                         (row2["opened_day"], row2["fix_by"]))

        self.release("wapp", "1.0.0+build", 0, ecosystem="wren", requires=[
            {"package": "libz",
             "range": {"introduced": None, "fixed": None}}])
        self.release("libz", "1.0.0+orig", 0, ecosystem="wren")
        self.advisory("Aw", ecosystem="wren", day=1, severity=75,
                      ranges=[{"introduced": "0.9.0",
                               "fixed": "1.1.0"}])
        self.scan("d2", [
            ("wren", "wapp", "1.0.0"),
            ("wren", "libz", "1.0.0"),
        ], 2)
        row_w2 = domain.exposures(domain.at(self.s, 2), "t2", {})["exposures"][0]
        self.assertEqual((row_w2["version"], row_w2["via"],
                          row_w2["opened_day"], row_w2["fix_by"]),
                         ("1.0.0", ["wapp"], 2, 32))
        self.scan("d2", [
            ("wren", "wapp", "1.0.0"),
            ("wren", "libz", "1.0.0+other"),
        ], 4)
        row_w3 = domain.exposures(domain.at(self.s, 3), "t2", {})["exposures"][0]
        row_w4 = domain.exposures(domain.at(self.s, 4), "t2", {})["exposures"][0]
        self.assertEqual(row_w3["version"], "1.0.0")
        self.assertEqual(row_w4["version"], "1.0.0+other")
        self.assertEqual((row_w4["opened_day"], row_w4["fix_by"]),
                         (row_w2["opened_day"], row_w2["fix_by"]))
        dep_w3 = domain.deployment(domain.at(self.s, 3), "d2")
        versions = {(p["ecosystem"], p["package"]): p["version"]
                    for p in dep_w3["packages"]}
        self.assertEqual(versions[("wren", "libz")], "1.0.0")
        dep_w4 = domain.deployment(domain.at(self.s, 4), "d2")
        versions = {(p["ecosystem"], p["package"]): p["version"]
                    for p in dep_w4["packages"]}
        self.assertEqual(versions[("wren", "libz")], "1.0.0+other")

    def test_summary_history_weights_criticality_and_boundaries(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 2)
        self.scan("d2", [("libz", "1.0.0")], 2)
        self.advisory("A1", severity=75, likelihood=10, day=2,
                      ranges=[{"introduced": None, "fixed": None}])
        self.assertEqual(domain.summary(domain.at(self.s, 2)), {
            "day": 2, "open_exposures": 2, "overdue": 0,
            "exploited_open": 0, "risk": (3 + 2) * 75,
        })
        self.change("d1", 3, criticality=5)
        self.assertEqual(domain.summary(domain.at(self.s, 2))["risk"],
                         (3 + 2) * 75)
        self.assertEqual(domain.summary(domain.at(self.s, 3))["risk"],
                         (5 + 2) * 75)
        apply(self.s, "exploited", "A1", {"day": 4})
        self.assertEqual(domain.summary(domain.at(self.s, 3))["risk"],
                         (5 + 2) * 75)
        self.assertEqual(domain.summary(domain.at(self.s, 4)), {
            "day": 4, "open_exposures": 2, "overdue": 0,
            "exploited_open": 2, "risk": (5 + 2) * 75 * 10,
        })
        self.assertEqual(domain.summary(domain.at(self.s, 32)), {
            "day": 32, "open_exposures": 2, "overdue": 0,
            "exploited_open": 2, "risk": (5 + 2) * 75 * 10,
        })
        self.assertEqual(domain.summary(domain.at(self.s, 33)), {
            "day": 33, "open_exposures": 2, "overdue": 2,
            "exploited_open": 2, "risk": (5 + 2) * 75 * 10 * 5,
        })
        view = domain.at(self.s, 2)
        result = domain.summary(view)
        result["risk"] = 999999
        self.assertEqual(domain.summary(view)["risk"], (3 + 2) * 75)
        self.assertEqual(domain.summary(domain.at(self.s, 2))["risk"],
                         (3 + 2) * 75)

    def test_history_filters_pagination_and_later_advisory(self):
        add_deployment(self.s, "d3", team_id="t1")
        self.release("libz", "1.0.0", 0, ecosystem="plain")
        self.release("libz", "1.0.0", 0, ecosystem="wren")
        self.scan("d1", [("plain", "libz", "1.0.0"),
                         ("wren", "libz", "1.0.0")], 2)
        self.scan("d2", [("wren", "libz", "1.0.0")], 2)
        self.scan("d3", [("plain", "libz", "1.0.0")], 2)
        self.advisory("A1", ecosystem="plain", day=1,
                      ranges=[{"introduced": None, "fixed": None}])
        self.advisory("A2", ecosystem="wren", day=1,
                      ranges=[{"introduced": None, "fixed": None}])
        view2 = domain.at(self.s, 2)
        all_rows = domain.exposures(view2, None, {})["exposures"]
        self.assertEqual(
            [(r["deployment_id"], r["advisory_id"]) for r in all_rows],
            [("d1", "A1"), ("d1", "A2"), ("d2", "A2"), ("d3", "A1")])
        wren = domain.exposures(view2, None, {"ecosystem": ["wren"]})
        self.assertEqual(
            [(r["deployment_id"], r["advisory_id"])
             for r in wren["exposures"]],
            [("d1", "A2"), ("d2", "A2")])
        page = domain.exposures(
            view2, None, {"ecosystem": ["wren"], "limit": ["1"]})
        self.assertEqual([r["deployment_id"] for r in page["exposures"]],
                         ["d1"])
        self.assertTrue(page["has_more"])
        nxt = domain.exposures(
            view2, None, {"ecosystem": ["wren"], "limit": ["1"],
                          "after": ["d1/A2"]})
        self.assertEqual([r["deployment_id"] for r in nxt["exposures"]],
                         ["d2"])
        self.assertFalse(nxt["has_more"])
        team = domain.exposures(view2, "t1", {"deployment_id": ["d1"]})
        self.assertEqual(len(team["exposures"]), 2)
        self.assertEqual(
            domain.exposures(view2, "t2", {"ecosystem": ["plain"]}),
            {"exposures": [], "has_more": False})
        with self.assertRaises(Error) as caught:
            domain.exposures(view2, None, {"deployment_id": ["missing"]})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))
        with self.assertRaises(Error) as caught:
            domain.exposures(view2, None, {"ecosystem": ["rust"]})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (422, "validation_failed"))
        self.assertEqual(domain.summary(view2)["open_exposures"], 4)
        self.advisory("A3", ecosystem="plain", day=4,
                      package="libz",
                      ranges=[{"introduced": None, "fixed": None}])
        view3 = domain.at(self.s, 3)
        self.assertEqual(
            [r["advisory_id"] for r in domain.exposures(
                view3, None, {"deployment_id": ["d1"]})["exposures"]],
            ["A1", "A2"])
        view4 = domain.at(self.s, 4)
        self.assertEqual(
            [r["advisory_id"] for r in domain.exposures(
                view4, None, {"deployment_id": ["d1"]})["exposures"]],
            ["A1", "A2", "A3"])
        self.scan("d1", [], 5)
        self.assertEqual(domain.summary(domain.at(self.s, 4))["open_exposures"],
                         6)
        self.assertEqual(domain.summary(domain.at(self.s, 5))["open_exposures"],
                         3)

    def test_day_zero_events_and_empty_history(self):
        empty = new_state()
        add_deployment(empty, "d1", criticality=4, windows=[2])
        view = domain.at(empty, 0)
        self.assertEqual(
            domain.deployment(view, "d1")["criticality"], 4)
        self.assertEqual(domain.summary(view), {
            "day": 0, "open_exposures": 0, "overdue": 0,
            "exploited_open": 0, "risk": 0,
        })
        self.assertEqual(domain.exposures(view, "t1", {}),
                         {"exposures": [], "has_more": False})
        later = domain.at(empty, 17)
        self.assertEqual(domain.summary(later)["day"], 17)
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 0)
        self.advisory("A1", severity=90, day=0, ranges=[
            {"introduced": None, "fixed": None}])
        row = domain.exposures(domain.at(self.s, 0), "t1", {})["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (0, 7))
        self.assertEqual(domain.summary(domain.at(self.s, 0))["risk"],
                         3 * 90)
        self.assertEqual(domain.summary(domain.at(self.s, 7))["risk"],
                         3 * 90)
        self.assertEqual(domain.summary(domain.at(self.s, 8))["risk"],
                         3 * 90 * 5)

    def test_history_rebuild_by_replaying_events(self):
        actions = [
            ("releases", None, {"package": "libz", "version": "1.0.0",
                                "day": 0}),
            ("releases", None, {"package": "libz", "version": "1.2.0",
                                "day": 0}),
            ("releases", None, {
                "package": "app", "version": "1.0.0", "day": 0,
                "requires": [{"package": "libz",
                              "range": {"introduced": "0.0.0",
                                        "fixed": "2.0.0"}}],
            }),
            ("scans", "d1", {
                "day": 1,
                "packages": [
                    {"package": "app", "version": "1.0.0"},
                    {"package": "libz", "version": "1.0.0"},
                ],
            }),
            ("advisories", None, {
                "advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0",
                            "fixed": "1.2.0"}],
                "severity": 90, "likelihood": 10, "day": 2,
            }),
            ("changes", "d1", {"day": 3, "criticality": 5}),
            ("exploited", "A1", {"day": 4}),
            ("scans", "d1", {
                "day": 6,
                "packages": [{"package": "app", "version": "1.0.0"}],
            }),
            ("scans", "d1", {
                "day": 8,
                "packages": [
                    {"package": "app", "version": "1.0.0"},
                    {"package": "libz", "version": "1.0.0"},
                ],
            }),
            ("changes", "d1", {"day": 8, "windows": [0, 3]}),
            ("freezes", "", {
                "deployment_id": "d1", "from": 9, "until": 12,
                "day": 8,
            }),
            ("yanks", "", {"package": "libz", "version": "1.2.0",
                           "day": 9}),
        ]
        first = new_state()
        add_deployment(first, "d1", team_id="t1", criticality=3,
                       windows=[0, 3])
        add_deployment(first, "d2", team_id="t2", criticality=2)
        for action, ident, body in actions:
            apply(first, action, ident, copy.deepcopy(body))
        second = new_state()
        add_deployment(second, "d1", team_id="t1", criticality=3,
                       windows=[0, 3])
        add_deployment(second, "d2", team_id="t2", criticality=2)
        apply(second, "releases", None, {
            "package": "libz", "version": "1.0.0", "day": 0})
        apply(second, "releases", None, {
            "package": "libz", "version": "1.2.0", "day": 0})
        apply(second, "releases", None, copy.deepcopy(actions[2][2]))
        apply(second, "scans", "d1", copy.deepcopy(actions[3][2]))
        apply(second, "advisories", None, copy.deepcopy(actions[4][2]))
        apply(second, "changes", "d1", copy.deepcopy(actions[5][2]))
        apply(second, "exploited", "A1", copy.deepcopy(actions[6][2]))
        apply(second, "scans", "d1", copy.deepcopy(actions[7][2]))
        apply(second, "scans", "d1", copy.deepcopy(actions[8][2]))
        apply(second, "changes", "d1", copy.deepcopy(actions[9][2]))
        apply(second, "freezes", "", copy.deepcopy(actions[10][2]))
        apply(second, "yanks", "", copy.deepcopy(actions[11][2]))
        for day in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12):
            view_a = domain.at(first, day)
            view_b = domain.at(second, day)
            self.assertEqual(domain.summary(view_a), domain.summary(view_b),
                             day)
            for team in (None, "t1", "t2"):
                self.assertEqual(
                    domain.exposures(view_a, team, {}),
                    domain.exposures(view_b, team, {}), (day, team))
            for ident in ("d1", "d2"):
                self.assertEqual(
                    domain.deployment(view_a, ident),
                    domain.deployment(view_b, ident), (day, ident))
        # A reset-like fresh state does not inherit any prior history.
        fresh = new_state()
        add_deployment(fresh, "d1", team_id="t1", criticality=4,
                       windows=[1])
        apply(fresh, "releases", None, {
            "package": "libz", "version": "1.0.0", "day": 0})
        apply(fresh, "scans", "d1", {
            "day": 1,
            "packages": [{"package": "libz", "version": "1.0.0"}],
        })
        self.assertIsNone(
            domain.deployment(domain.at(fresh, 0), "d1")["last_scan_day"])
        self.assertEqual(
            domain.deployment(domain.at(fresh, 1), "d1")["last_scan_day"], 1)


if __name__ == "__main__":
    unittest.main()
