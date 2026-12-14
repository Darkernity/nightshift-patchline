"""Domain tests and independent validation gates for Exposure stage 1."""
import copy
import unittest

from validation import Error, check, valid_id, validate, version
import domain
import planner


def reset_body():
    return {
        "teams": [{"team_id": "t1", "token": "tok1"}],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 3],
            }
        ],
        "feed_token": "feedtok",
        "scanner_token": "scantok",
        "ops_token": "opstok",
    }


def empty_state():
    return {
        "day": 0,
        "deployments": {},
        "releases": {},
        "advisories": {},
        "open": {},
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
    return record


class ValidationGate(unittest.TestCase):
    def assertValidationError(self, action, body):
        with self.assertRaises(Error) as caught:
            validate(action, body)
        self.assertEqual(caught.exception.status, 422)
        self.assertEqual(caught.exception.code, "validation_failed")

    def test_error_and_check(self):
        err = Error(409, "conflict")
        self.assertEqual(err.status, 409)
        self.assertEqual(err.code, "conflict")
        self.assertTrue(err.message is None or isinstance(err.message, str))
        err = Error(400, "bad", "detail")
        self.assertEqual(err.message, "detail")
        self.assertIsNone(check(True))
        with self.assertRaises(Error) as caught:
            check(False)
        self.assertEqual(caught.exception.status, 422)
        self.assertEqual(caught.exception.code, "validation_failed")

    def test_valid_id_boundaries(self):
        for text in ("a", "Z", "0", "A_b-c.d:e", "x" * 64):
            self.assertTrue(valid_id(text), text)
        for text in ("", "x" * 65, "a b", "a/b", "a\n", "a$", "a\tb",
                     "caf\u00e9"):
            self.assertFalse(valid_id(text), repr(text))
        for value in (None, 5, True, ["a"]):
            self.assertFalse(valid_id(value), repr(value))

    def test_version_parses_and_compares(self):
        self.assertEqual(version("0.0.0"), (0, 0, 0))
        self.assertEqual(version("1.10.0"), (1, 10, 0))
        self.assertEqual(version("999999999.999999999.999999999"),
                         (999999999, 999999999, 999999999))
        self.assertGreater(version("1.10.0"), version("1.9.0"))
        self.assertGreater(version("2.0.0"), version("1.999999999.999999999"))
        for text in (
            "", "1", "1.2", "1.2.3.4", "01.0.0", "1.00.0", "1.0.00",
            "1..0", ".1.0", "1.0.", "1.-1.0", "1.+1.0", "1.0.a",
            " 1.0.0", "1.0.0 ", "1.0.0\n", "1.0.0\t", "1.0.0x",
            "1000000000.0.0", "0.1000000000.0", "0.0.1000000000",
            "\u0661.0.0", "1.0.0-beta",
        ):
            with self.assertRaises(Error, msg=repr(text)) as caught:
                version(text)
            self.assertEqual(caught.exception.status, 422)
            self.assertEqual(caught.exception.code, "validation_failed")
        for value in (None, 5, True, 1.0):
            with self.assertRaises(Error, msg=repr(value)) as caught:
                version(value)
            self.assertEqual(caught.exception.status, 422)

    def test_validate_rejects_non_object_bodies(self):
        for action in ("reset", "tokens", "releases", "advisories",
                       "exploited", "scans", "changes", "plans"):
            for body in (None, [], "x", 5, True):
                self.assertValidationError(action, body)

    def test_reset_valid_shapes(self):
        body = reset_body()
        self.assertIsNone(validate("reset", body))
        body = reset_body()
        body["teams"].append({"team_id": "t2", "token": "tok2"})
        body["deployments"].append({
            "deployment_id": "d2", "team_id": "t2",
            "criticality": 1, "windows": [6, 0],
        })
        body["deployments"][0]["windows"] = [3, 0]
        self.assertIsNone(validate("reset", body))
        empty = {
            "teams": [], "deployments": [],
            "feed_token": "f", "scanner_token": "s", "ops_token": "o",
        }
        self.assertIsNone(validate("reset", empty))

    def test_reset_rejects_bad_inputs(self):
        def check_bad(mutator):
            body = reset_body()
            mutator(body)
            self.assertValidationError("reset", body)

        check_bad(lambda b: b.__setitem__("teams", {}))
        check_bad(lambda b: b.__setitem__("deployments", {}))
        check_bad(lambda b: b.__setitem__("feed_token", ""))
        check_bad(lambda b: b.__setitem__("feed_token", 1))
        check_bad(lambda b: b.__setitem__("scanner_token", "feedtok"))
        check_bad(lambda b: b.__setitem__("ops_token", "tok1"))
        check_bad(lambda b: b.__setitem__("ops_token", "scantok"))
        check_bad(lambda b: b.__setitem__("extra", 1))
        check_bad(lambda b: b.pop("ops_token"))
        check_bad(lambda b: b.__setitem__("teams", [
            {"team_id": "t1", "token": "one"},
            {"team_id": "t1", "token": "two"},
        ]))
        check_bad(lambda b: b.__setitem__("teams", [
            {"team_id": "t1", "token": "same"},
            {"team_id": "t2", "token": "same"},
        ]))
        check_bad(lambda b: b["teams"][0].__setitem__("token", ""))
        check_bad(lambda b: b["teams"][0].__setitem__("token", 5))
        check_bad(lambda b: b["teams"][0].__setitem__("team_id", ""))
        check_bad(lambda b: b["teams"][0].__setitem__("team_id", "bad id"))
        check_bad(lambda b: b["teams"][0].__setitem__("team_id", "t" * 65))
        check_bad(lambda b: b["teams"][0].__setitem__("extra", 1))
        check_bad(lambda b: b["teams"][0].pop("team_id"))
        check_bad(lambda b: b.__setitem__("teams", [{
            "team_id": "t1", "token": "a",
            "extra": "x",
        }]))
        check_bad(lambda b: b["deployments"][0].__setitem__("team_id", "missing"))
        check_bad(lambda b: b["deployments"][0].__setitem__("team_id", "t1\n"))
        check_bad(lambda b: b["deployments"][0].__setitem__("criticality", 0))
        check_bad(lambda b: b["deployments"][0].__setitem__("criticality", 6))
        check_bad(lambda b: b["deployments"][0].__setitem__("criticality", True))
        check_bad(lambda b: b["deployments"][0].__setitem__("criticality", 3.0))
        check_bad(lambda b: b["deployments"][0].__setitem__("criticality", "3"))
        check_bad(lambda b: b["deployments"][0].__setitem__("windows", []))
        check_bad(lambda b: b["deployments"][0].__setitem__("windows", [0, 0]))
        check_bad(lambda b: b["deployments"][0].__setitem__("windows", [7]))
        check_bad(lambda b: b["deployments"][0].__setitem__("windows", [-1]))
        check_bad(lambda b: b["deployments"][0].__setitem__("windows", [True]))
        check_bad(lambda b: b["deployments"][0].__setitem__("windows", "0"))
        check_bad(lambda b: b["deployments"][0].__setitem__("extra", 1))
        check_bad(lambda b: b["deployments"][0].pop("windows"))
        check_bad(lambda b: b.__setitem__("deployments", [
            {"deployment_id": "d1", "team_id": "t1",
             "criticality": 3, "windows": [0]},
            {"deployment_id": "d1", "team_id": "t1",
             "criticality": 3, "windows": [1]},
        ]))
        check_bad(lambda b: b["deployments"][0].__setitem__(
            "deployment_id", "bad/id"))
        check_bad(lambda b: b["deployments"][0].pop("team_id"))
        check_bad(lambda b: b.__setitem__("deployments", [
            {"deployment_id": "d1", "team_id": "t1",
             "criticality": 3, "windows": [0], "extra": 1},
        ]))
        with self.assertRaises(Error) as caught:
            validate("reset", [])
        self.assertEqual(caught.exception.status, 422)

    def test_release_validation(self):
        valid = {"package": "libz", "version": "1.2.0", "day": 0}
        self.assertIsNone(validate("releases", valid))
        self.assertIsNone(validate("releases", {
            "package": "a", "version": "0.0.0", "day": 5,
        }))
        self.assertIsNone(validate("releases", {
            "package": "0a-", "version": "0.0.0", "day": 5,
        }))
        self.assertIsNone(validate("releases", {
            "package": "a" + "b" * 63,
            "version": "999999999.999999999.999999999",
            "day": 0,
        }))

        def bad(mutator):
            body = copy.deepcopy(valid)
            mutator(body)
            self.assertValidationError("releases", body)

        for name in ("a_b", "A", "", "-a", "a.b", "a b",
                     "a\n", "a" * 65, "libz\t"):
            bad(lambda b, n=name: b.__setitem__("package", n))
        for text in ("1.2", "01.2.0", "1.2.0\n", "", "x.y.z", 1):
            bad(lambda b, t=text: b.__setitem__("version", t))
        for day in (-1, True, 1.0, "0", None):
            bad(lambda b, d=day: b.__setitem__("day", d))
        bad(lambda b: b.pop("package"))
        bad(lambda b: b.pop("version"))
        bad(lambda b: b.pop("day"))
        bad(lambda b: b.__setitem__("extra", 1))

    def test_advisory_validation(self):
        valid = {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 120, "day": 3,
        }
        self.assertIsNone(validate("advisories", valid))
        both_nulls = copy.deepcopy(valid)
        both_nulls["ranges"] = [{"introduced": None, "fixed": None}]
        self.assertIsNone(validate("advisories", both_nulls))
        open_fixed = copy.deepcopy(valid)
        open_fixed["ranges"] = [
            {"introduced": None, "fixed": "1.0.0"},
            {"introduced": "2.0.0", "fixed": None},
        ]
        self.assertIsNone(validate("advisories", open_fixed))
        edges = copy.deepcopy(valid)
        edges["severity"] = 0
        edges["likelihood"] = 0
        edges["advisory_id"] = "a" * 64
        self.assertIsNone(validate("advisories", edges))
        edges["severity"] = 100
        edges["likelihood"] = 1000
        self.assertIsNone(validate("advisories", edges))
        ten = copy.deepcopy(valid)
        ten["ranges"] = [
            {"introduced": "1.0.%d" % i, "fixed": "2.0.%d" % i}
            for i in range(10)
        ]
        self.assertIsNone(validate("advisories", ten))

        def bad(mutator):
            body = copy.deepcopy(valid)
            mutator(body)
            self.assertValidationError("advisories", body)

        bad(lambda b: b.__setitem__("advisory_id", ""))
        bad(lambda b: b.__setitem__("advisory_id", "a/b"))
        bad(lambda b: b.__setitem__("advisory_id", "A" * 65))
        bad(lambda b: b.__setitem__("package", "Libz"))
        bad(lambda b: b.__setitem__("ranges", []))
        bad(lambda b: b.__setitem__("ranges", "x"))
        bad(lambda b: b.__setitem__("ranges", [None]))
        bad(lambda b: b.__setitem__("ranges", [
            {"introduced": "1.0.0", "fixed": "1.0.0"}]))
        bad(lambda b: b.__setitem__("ranges", [
            {"introduced": "2.0.0", "fixed": "1.0.0"}]))
        bad(lambda b: b.__setitem__("ranges", [
            {"introduced": "1.0.0", "fixed": "bad"}]))
        bad(lambda b: b.__setitem__("ranges", [
            {"introduced": "01.0.0", "fixed": "2.0.0"}]))
        bad(lambda b: b.__setitem__("ranges", [
            {"introduced": None}]))
        bad(lambda b: b.__setitem__("ranges", [
            {"introduced": "1.0.0", "fixed": None, "extra": 1}]))
        bad(lambda b: b.__setitem__("ranges", [
            {"introduced": "1.0.%d" % i, "fixed": "2.0.%d" % i}
            for i in range(11)
        ]))
        for sev in (-1, 101, True, 50.0, "50", None):
            bad(lambda b, x=sev: b.__setitem__("severity", x))
        for like in (-1, 1001, False, 12.0, "12", None):
            bad(lambda b, x=like: b.__setitem__("likelihood", x))
        for day in (-1, True, 1.0, "3"):
            bad(lambda b, x=day: b.__setitem__("day", x))
        bad(lambda b: b.pop("ranges"))
        bad(lambda b: b.__setitem__("exploited_day", None))
        bad(lambda b: b.__setitem__("extra", 1))

    def test_exploited_validation(self):
        self.assertIsNone(validate("exploited", {"day": 0}))
        self.assertIsNone(validate("exploited", {"day": 123}))
        for bad_body in (
            {}, {"day": -1}, {"day": True}, {"day": 1.0}, {"day": "9"},
            {"day": 0, "extra": 1}, {"advisory_id": "A1", "day": 0},
        ):
            self.assertValidationError("exploited", bad_body)

    def test_scan_validation(self):
        valid = {"day": 4, "packages": [
            {"package": "libz", "version": "1.0.0"}]}
        self.assertIsNone(validate("scans", valid))
        empty = {"day": 0, "packages": []}
        self.assertIsNone(validate("scans", empty))
        two = {"day": 4, "packages": [
            {"package": "libz", "version": "1.0.0"},
            {"package": "alpha", "version": "2.0.0"},
        ]}
        self.assertIsNone(validate("scans", two))

        def bad(mutator):
            body = copy.deepcopy(valid)
            mutator(body)
            self.assertValidationError("scans", body)

        bad(lambda b: b.__setitem__("day", -1))
        bad(lambda b: b.__setitem__("day", True))
        bad(lambda b: b.__setitem__("packages", "x"))
        bad(lambda b: b.__setitem__("packages", [None]))
        bad(lambda b: b.__setitem__("packages", [
            {"package": "libz", "version": "1.0.0"},
            {"package": "libz", "version": "1.0.0"},
        ]))
        bad(lambda b: b.__setitem__("packages", [
            {"package": "libz", "version": "1.0.0"},
            {"package": "libz", "version": "2.0.0"},
        ]))
        bad(lambda b: b["packages"][0].__setitem__("version", "1.0"))
        bad(lambda b: b["packages"][0].__setitem__("package", "Libz"))
        bad(lambda b: b["packages"][0].__setitem__("extra", 1))
        bad(lambda b: b["packages"][0].pop("package"))
        bad(lambda b: b.pop("day"))
        bad(lambda b: b.pop("packages"))
        bad(lambda b: b.__setitem__("extra", 1))

    def test_change_validation(self):
        self.assertIsNone(validate("changes", {"day": 20, "criticality": 1}))
        self.assertIsNone(validate("changes", {"day": 20, "windows": [0, 6]}))
        self.assertIsNone(validate("changes", {
            "day": 20, "criticality": 5, "windows": [1, 4],
        }))
        self.assertIsNone(validate("changes", {"day": 0, "criticality": 5}))

        for bad_body in (
            {"day": 20},
            {"criticality": 3},
            {"windows": [0]},
            {"day": 20, "criticality": 0},
            {"day": 20, "criticality": 6},
            {"day": 20, "criticality": True},
            {"day": 20, "criticality": 3.0},
            {"day": 20, "windows": []},
            {"day": 20, "windows": [0, 0]},
            {"day": 20, "windows": [7]},
            {"day": 20, "windows": [-1]},
            {"day": 20, "windows": [True]},
            {"day": 20, "windows": "0"},
            {"day": -1, "criticality": 3},
            {"day": True, "criticality": 3},
            {"day": 20, "criticality": 3, "extra": 1},
            {"day": 20, "criticality": 3, "windows": None},
        ):
            self.assertValidationError("changes", bad_body)

    def test_plan_validation(self):
        self.assertIsNone(validate("plans", {"day": 7, "slots": 12}))
        self.assertIsNone(validate("plans", {"day": 0, "slots": 0}))
        self.assertIsNone(validate("plans", {"day": 7, "slots": 1000}))
        for bad_body in (
            {"day": 7}, {"slots": 12}, {"day": 7, "slots": -1},
            {"day": 7, "slots": 1001}, {"day": 7, "slots": True},
            {"day": 7, "slots": 2.0}, {"day": 7, "slots": "2"},
            {"day": -1, "slots": 2}, {"day": True, "slots": 2},
            {"day": 7, "slots": 2, "extra": 1},
        ):
            self.assertValidationError("plans", bad_body)

    def test_token_validation(self):
        self.assertIsNone(validate("tokens", {
            "team_id": "t1", "token": "newtok", "day": 12,
        }))
        self.assertIsNone(validate("tokens", {
            "role": "feed", "token": "newtok", "day": 12,
        }))
        self.assertIsNone(validate("tokens", {
            "role": "scanner", "token": "newtok", "day": 0,
        }))
        for bad_body in (
            {"role": "ops", "token": "newtok", "day": 12},
            {"role": "team", "token": "newtok", "day": 12},
            {"role": 1, "token": "newtok", "day": 12},
            {"role": "feed", "team_id": "t1", "token": "newtok", "day": 12},
            {"role": "feed", "token": "newtok"},
            {"token": "newtok", "day": 12},
            {"team_id": "t1", "day": 12},
            {"team_id": "t1", "token": "newtok"},
            {"team_id": "t1", "token": "", "day": 12},
            {"team_id": "t1", "token": 5, "day": 12},
            {"team_id": "t1", "token": "newtok", "day": -1},
            {"team_id": "t1", "token": "newtok", "day": True},
            {"team_id": "t1", "token": "newtok", "day": 12, "extra": 1},
            {"team_id": "bad id", "token": "newtok", "day": 12},
            {"team_id": "", "token": "newtok", "day": 12},
            {"team_id": "t" * 65, "token": "newtok", "day": 12},
        ):
            self.assertValidationError("tokens", bad_body)


class DomainTests(unittest.TestCase):
    def setUp(self):
        self.s = empty_state()
        add_deployment(self.s, "d1", team_id="t1", criticality=3)
        add_deployment(self.s, "d2", team_id="t2", criticality=2)

    def release(self, package, text, day=0):
        return domain.apply(self.s, "releases", None, {
            "package": package, "version": text, "day": day,
        })

    def advisory(self, advisory_id, package="libz", ranges=None,
                 severity=75, likelihood=120, day=0):
        if ranges is None:
            ranges = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
        return domain.apply(self.s, "advisories", None, {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "day": day,
        })

    def scan(self, deployment_id, packages, day):
        return domain.apply(self.s, "scans", deployment_id, {
            "day": day,
            "packages": [
                {"package": package, "version": version_text}
                for package, version_text in packages
            ],
        })

    def test_contains(self):
        adv = {"ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}
        self.assertTrue(domain.contains(adv, "1.0.0"))
        self.assertTrue(domain.contains(adv, "1.1.9"))
        self.assertFalse(domain.contains(adv, "1.2.0"))
        self.assertFalse(domain.contains(adv, "0.9.9"))
        self.assertTrue(domain.contains(
            {"ranges": [{"introduced": None, "fixed": "2.0.0"}]},
            "0.0.0"))
        self.assertTrue(domain.contains(
            {"ranges": [{"introduced": "1.0.0", "fixed": None}]},
            "99.0.0"))
        self.assertTrue(domain.contains(
            {"ranges": [{"introduced": None, "fixed": None}]}, "0.0.1"))
        self.assertTrue(domain.contains(
            {"ranges": [
                {"introduced": "1.0.0", "fixed": "1.2.0"},
                {"introduced": "3.0.0", "fixed": "3.1.0"},
            ]}, "3.0.5"))
        self.assertFalse(domain.contains(
            {"ranges": [
                {"introduced": "1.0.0", "fixed": "1.2.0"},
                {"introduced": "3.0.0", "fixed": "3.1.0"},
            ]}, "2.0.0"))
        self.assertTrue(domain.contains(
            {"ranges": [{"introduced": "1.9.0", "fixed": "1.10.0"}]},
            "1.9.5"))
        self.assertFalse(domain.contains(
            {"ranges": [{"introduced": "1.9.0", "fixed": "1.10.0"}]},
            "1.10.0"))

    def test_release_and_duplicates(self):
        result = self.release("libz", "1.0.0", day=2)
        self.assertEqual(result, {
            "release": {"package": "libz", "version": "1.0.0", "day": 2},
        })
        self.release("libz", "1.2.0", day=3)
        self.assertEqual(self.s["releases"]["libz"],
                         {"1.0.0": 2, "1.2.0": 3})
        result["release"]["day"] = 99
        self.assertEqual(self.s["releases"]["libz"]["1.0.0"], 2)
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            self.release("libz", "1.0.0", day=4)
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "already_released"))
        self.assertEqual(self.s, before)

    def test_release_does_not_mutate_request(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        snapshot = copy.deepcopy(body)
        domain.apply(self.s, "releases", None, body)
        self.assertEqual(body, snapshot)

    def test_advisory_publish_and_duplicate(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 1)
        result = self.advisory(
            "A1", severity=75, likelihood=120, day=3,
            ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}],
        )
        self.assertEqual(result, {
            "advisory": {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 75,
                "likelihood": 120,
                "published_day": 3,
                "exploited_day": None,
            },
        })
        self.assertEqual(self.s["open"][("d1", "A1")],
                         {"opened_day": 3, "fix_by": 33})
        self.assertNotIn(("d2", "A1"), self.s["open"])
        result["advisory"]["ranges"][0]["fixed"] = "9.9.9"
        self.assertEqual(self.s["advisories"]["A1"]["ranges"][0]["fixed"],
                         "1.2.0")
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            self.advisory("A1", day=4)
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "already_exists"))
        self.assertEqual(self.s, before)

    def test_advisory_body_not_mutated(self):
        body = {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "2.0.0"}],
            "severity": 10, "likelihood": 0, "day": 4,
        }
        snapshot = copy.deepcopy(body)
        domain.apply(self.s, "advisories", None, body)
        self.assertEqual(body, snapshot)
        body["ranges"][0]["fixed"] = "9.0.0"
        self.assertEqual(self.s["advisories"]["A1"]["ranges"][0]["fixed"],
                         "2.0.0")

    def test_exploited_flag(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.advisory("A1", day=2)
        result = domain.apply(self.s, "exploited", "A1", {"day": 9})
        self.assertEqual(result["advisory"]["exploited_day"], 9)
        self.assertEqual(result["advisory"]["published_day"], 2)
        result["advisory"]["exploited_day"] = 100
        self.assertEqual(self.s["advisories"]["A1"]["exploited_day"], 9)
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "exploited", "A1", {"day": 10})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "already_exploited"))
        self.assertEqual(self.s, before)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "exploited", "missing", {"day": 10})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))

    def test_scan_preconditions_and_atomicity(self):
        self.release("libz", "1.0.0", 0)
        self.advisory("A1", day=0)
        with self.assertRaises(Error) as caught:
            self.scan("missing", [], 1)
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            self.scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")], 2)
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "unknown_release"))
        self.assertEqual(self.s, before)
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            self.scan("d1", [("libz", "1.0.0"), ("libz", "1.0.0")], 2)
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (422, "validation_failed"))
        self.assertEqual(self.s, before)
        self.assertTrue(self.s["open"] == {})

    def test_scan_sorting_and_empty(self):
        self.release("zeta", "1.0.0", 0)
        self.release("alpha", "2.0.0", 0)
        self.release("mid", "3.0.0", 0)
        result = self.scan("d1", [
            ("zeta", "1.0.0"), ("alpha", "2.0.0"), ("mid", "3.0.0"),
        ], 4)
        self.assertEqual(result["deployment"]["packages"], [
            {"package": "alpha", "version": "2.0.0"},
            {"package": "mid", "version": "3.0.0"},
            {"package": "zeta", "version": "1.0.0"},
        ])
        self.assertEqual(result["deployment"]["last_scan_day"], 4)
        self.assertEqual(result["deployment"]["deployment_id"], "d1")
        result["deployment"]["packages"].clear()
        self.assertEqual(len(self.s["deployments"]["d1"]["packages"]), 3)
        result = self.scan("d1", [], 5)
        self.assertEqual(result["deployment"]["packages"], [])
        self.assertEqual(result["deployment"]["last_scan_day"], 5)

    def test_deployment_get(self):
        record = domain.deployment(self.s, "d1")
        self.assertEqual(record["deployment_id"], "d1")
        self.assertIsNone(record["last_scan_day"])
        record["criticality"] = 99
        self.assertEqual(self.s["deployments"]["d1"]["criticality"], 3)
        with self.assertRaises(Error) as caught:
            domain.deployment(self.s, "missing")
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))

    def test_fix_by_thresholds(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 0)
        cases = [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90),
                 (40, 90), (39, 180), (0, 180)]
        for index, (severity, span) in enumerate(cases):
            aid = "A%d" % index
            self.advisory(aid, severity=severity, day=10)
            self.assertEqual(self.s["open"][("d1", aid)],
                             {"opened_day": 10, "fix_by": 10 + span},
                             severity)

    def test_exposure_open_close_reopen(self):
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.2.0", 0)
        self.release("libz", "1.1.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 2)
        self.advisory("A1", severity=75, day=2)
        self.assertEqual(self.s["open"][("d1", "A1")],
                         {"opened_day": 2, "fix_by": 32})
        self.scan("d1", [("libz", "1.1.0")], 4)
        self.assertEqual(self.s["open"][("d1", "A1")],
                         {"opened_day": 2, "fix_by": 32})
        self.scan("d1", [("libz", "1.2.0")], 6)
        self.assertNotIn(("d1", "A1"), self.s["open"])
        self.scan("d1", [("libz", "1.0.0")], 8)
        self.assertEqual(self.s["open"][("d1", "A1")],
                         {"opened_day": 8, "fix_by": 38})
        self.scan("d1", [], 9)
        self.assertNotIn(("d1", "A1"), self.s["open"])

    def test_exposure_after_advisory_published_later(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 2)
        self.advisory("A1", severity=95, day=5)
        self.assertEqual(self.s["open"][("d1", "A1")],
                         {"opened_day": 5, "fix_by": 12})

    def test_changes(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 0)
        self.advisory("A1", severity=75, day=1)
        result = domain.apply(self.s, "changes", "d1", {
            "day": 5, "criticality": 5,
        })
        self.assertEqual(result["deployment"]["criticality"], 5)
        self.assertEqual(result["deployment"]["windows"],
                         [0, 1, 2, 3, 4, 5, 6])
        self.assertEqual(self.s["open"][("d1", "A1")],
                         {"opened_day": 1, "fix_by": 31})
        result["deployment"]["windows"] = []
        result = domain.apply(self.s, "changes", "d1", {
            "day": 6, "windows": [1, 4],
        })
        self.assertEqual(result["deployment"]["criticality"], 5)
        self.assertEqual(result["deployment"]["windows"], [1, 4])
        self.assertEqual(self.s["deployments"]["d1"]["windows"], [1, 4])
        result = domain.apply(self.s, "changes", "d1", {
            "day": 7, "criticality": 2, "windows": [0, 3],
        })
        self.assertEqual(result["deployment"]["criticality"], 2)
        self.assertEqual(result["deployment"]["windows"], [0, 3])
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "changes", "missing", {
                "day": 8, "criticality": 4,
            })
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))
        self.assertEqual(self.s, before)

    def _seed_exposures(self):
        self.s = empty_state()
        for deployment_id, team_id in (("d2", "t1"), ("d10", "t2"),
                                       ("d1", "t1"), ("d9", "t2")):
            add_deployment(self.s, deployment_id, team_id=team_id)
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.scan("d2", [("libz", "1.0.0")], 1)
        self.scan("d9", [("libz", "1.0.0")], 1)
        self.scan("d10", [("libz", "1.0.0")], 1)
        self.advisory("B2", severity=75, likelihood=10, day=2)
        self.advisory("B10", severity=75, likelihood=10, day=2)
        self.advisory("a1", severity=50, likelihood=10, day=2)
        self.advisory("A1", severity=50, likelihood=10, day=2)
        self.s["day"] = 2

    def test_exposures_sorting_visibility_and_fields(self):
        self._seed_exposures()
        result = domain.exposures(self.s, None, {})
        keys = [(e["deployment_id"], e["advisory_id"])
                for e in result["exposures"]]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(keys, [
            ("d1", "A1"), ("d1", "B10"), ("d1", "B2"), ("d1", "a1"),
            ("d10", "A1"), ("d10", "B10"), ("d10", "B2"), ("d10", "a1"),
            ("d2", "A1"), ("d2", "B10"), ("d2", "B2"), ("d2", "a1"),
            ("d9", "A1"), ("d9", "B10"), ("d9", "B2"), ("d9", "a1"),
        ])
        self.assertFalse(result["has_more"])
        first = result["exposures"][0]
        self.assertEqual(first, {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "package": "libz",
            "version": "1.0.0",
            "opened_day": 2,
            "fix_by": 92,
            "exploited": False,
            "overdue": False,
        })
        team_result = domain.exposures(self.s, "t1", {})
        self.assertEqual(
            {(e["deployment_id"], e["advisory_id"])
             for e in team_result["exposures"]},
            {("d1", a) for a in ("A1", "B10", "B2", "a1")} |
            {("d2", a) for a in ("A1", "B10", "B2", "a1")})
        self.assertFalse(team_result["has_more"])

    def test_exposures_limit_after_and_has_more(self):
        self._seed_exposures()
        page = domain.exposures(self.s, None, {"limit": ["3"]})
        self.assertEqual(len(page["exposures"]), 3)
        self.assertTrue(page["has_more"])
        self.assertEqual(page["exposures"][-1]["advisory_id"], "B2")
        cursor = "d1/B2"
        rest = domain.exposures(self.s, None,
                                {"limit": ["3"], "after": [cursor]})
        self.assertEqual(
            [e["advisory_id"] for e in rest["exposures"]],
            ["a1", "A1", "B10"])
        self.assertTrue(rest["has_more"])
        last = domain.exposures(self.s, None, {"limit": ["500"]})
        self.assertEqual(len(last["exposures"]), 16)
        self.assertFalse(last["has_more"])
        end = domain.exposures(self.s, None,
                               {"after": ["d9/a1"], "limit": ["5"]})
        self.assertEqual(end, {"exposures": [], "has_more": False})
        exact = domain.exposures(self.s, None, {"limit": ["16"]})
        self.assertEqual(len(exact["exposures"]), 16)
        self.assertFalse(exact["has_more"])

    def test_exposures_deployment_filter(self):
        self._seed_exposures()
        result = domain.exposures(self.s, None,
                                  {"deployment_id": ["d2"]})
        self.assertEqual(
            [e["advisory_id"] for e in result["exposures"]],
            ["A1", "B10", "B2", "a1"])
        self.assertFalse(result["has_more"])
        page = domain.exposures(
            self.s, None,
            {"deployment_id": ["d2"], "limit": ["2"], "after": ["d2/A1"]})
        self.assertEqual([e["advisory_id"] for e in page["exposures"]],
                         ["B10", "B2"])
        self.assertTrue(page["has_more"])
        own = domain.exposures(self.s, "t1",
                               {"deployment_id": ["d1"]})
        self.assertTrue(own["exposures"])
        with self.assertRaises(Error) as caught:
            domain.exposures(self.s, "t1", {"deployment_id": ["d10"]})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))
        with self.assertRaises(Error) as caught:
            domain.exposures(self.s, None, {"deployment_id": ["missing"]})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))

    def test_exposures_query_validation(self):
        self._seed_exposures()
        for query in (
            {"limit": ["0"]}, {"limit": ["501"]}, {"limit": ["-1"]},
            {"limit": ["abc"]}, {"limit": [""]}, {"limit": ["1.5"]},
            {"limit": ["+5"]}, {"limit": [" 5"]}, {"limit": ["5", "6"]},
            {"after": ["d1"]}, {"after": ["d1/"]}, {"after": ["/A1"]},
            {"after": ["d1/A1/x"]}, {"after": [""]}, {"after": ["d1/A 1"]},
            {"after": ["d1/A1", "d1/A2"]},
            {"deployment_id": [""]}, {"deployment_id": ["bad id"]},
            {"deployment_id": ["d1", "d2"]},
            {"limit": ["9" * 5000]}, {"limit": ["1" + "0" * 5000]},
            {"unknown": ["1"]}, {"": ["1"]},
        ):
            with self.assertRaises(Error, msg=repr(query)) as caught:
                domain.exposures(self.s, None, query)
            self.assertEqual((caught.exception.status, caught.exception.code),
                             (422, "validation_failed"), repr(query))
        for query in ({}, {"limit": ["1"]}, {"limit": ["500"]},
                      {"after": ["missing/A1"]},
                      {"deployment_id": ["d1"], "limit": ["4"]}):
            domain.exposures(self.s, None, query)

    def test_exposures_default_limit_is_100(self):
        self.s = empty_state()
        for i in range(105):
            dep_id = "d%03d" % i
            add_deployment(self.s, dep_id, team_id="t1")
            self.s["deployments"][dep_id]["packages"] = [
                {"package": "libz", "version": "1.0.0"}]
        self.s["advisories"]["A1"] = {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 10,
            "published_day": 0, "exploited_day": None,
        }
        for i in range(105):
            dep_id = "d%03d" % i
            self.s["open"][(dep_id, "A1")] = {
                "opened_day": 0, "fix_by": 30}
        result = domain.exposures(self.s, "t1", {})
        self.assertEqual(len(result["exposures"]), 100)
        self.assertTrue(result["has_more"])
        self.assertEqual(result["exposures"][0]["deployment_id"], "d000")
        self.assertEqual(result["exposures"][-1]["deployment_id"], "d099")
        page = domain.exposures(self.s, "t1", {"after": ["d099/A1"]})
        self.assertEqual(len(page["exposures"]), 5)
        self.assertFalse(page["has_more"])
        self.assertEqual(page["exposures"][0]["deployment_id"], "d100")

    def test_caches_stay_consistent_across_mutations(self):
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.2.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.advisory("A1", severity=75, day=1)
        self.s["day"] = 1
        first = domain.exposures(self.s, "t1", {})["exposures"]
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["opened_day"], 1)
        first_summary = domain.summary(self.s)
        self.assertEqual(first_summary["open_exposures"], 1)
        self.s["day"] = 32
        self.assertEqual(domain.summary(self.s)["risk"], 3 * 75 * 5)
        self.scan("d1", [("libz", "1.2.0")], 33)
        self.s["day"] = 33
        self.assertEqual(
            domain.exposures(self.s, "t1", {}),
            {"exposures": [], "has_more": False})
        self.assertEqual(domain.summary(self.s)["open_exposures"], 0)
        self.assertEqual(domain.summary(self.s)["risk"], 0)
        self.scan("d1", [("libz", "1.0.0")], 34)
        self.s["day"] = 34
        rows = domain.exposures(self.s, "t1", {})["exposures"]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["opened_day"], rows[0]["fix_by"]),
                         (34, 64))
        self.assertFalse(rows[0]["overdue"])
        self.assertTrue(domain.exposures(self.s, "t2", {}) == {
            "exposures": [], "has_more": False})
        domain.apply(self.s, "exploited", "A1", {"day": 35})
        self.s["day"] = 35
        self.assertEqual(domain.summary(self.s)["exploited_open"], 1)
        self.assertEqual(domain.summary(self.s)["risk"], 3 * 75 * 10)
        domain.apply(self.s, "changes", "d1", {"day": 36, "criticality": 5})
        self.s["day"] = 36
        self.assertEqual(domain.summary(self.s)["risk"], 5 * 75 * 10)
        self.assertEqual(domain.exposures(
            self.s, "t1", {"after": ["d1/A1"]}),
            {"exposures": [], "has_more": False})

    def test_summary_result_is_a_copy(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 0)
        self.advisory("A1", severity=75, day=0)
        result = domain.summary(self.s)
        result["risk"] = 999999
        self.assertEqual(domain.summary(self.s)["risk"], 3 * 75)
        self.assertEqual(result["risk"], 999999)

    def test_exposures_overdue_and_exploited_flags(self):
        self._seed_exposures()
        self.s["day"] = 93
        result = domain.exposures(self.s, None, {"deployment_id": ["d1"]})
        row = next(e for e in result["exposures"] if e["advisory_id"] == "A1")
        self.assertTrue(row["overdue"])
        self.assertFalse(row["exploited"])
        self.s["day"] = 92
        result = domain.exposures(self.s, None, {"deployment_id": ["d1"]})
        row = next(e for e in result["exposures"] if e["advisory_id"] == "A1")
        self.assertFalse(row["overdue"])
        self.s["day"] = 3
        domain.apply(self.s, "exploited", "A1", {"day": 3})
        result = domain.exposures(self.s, None, {"deployment_id": ["d1"]})
        row = next(e for e in result["exposures"] if e["advisory_id"] == "A1")
        self.assertTrue(row["exploited"])
        self.assertFalse(row["overdue"])

    def test_summary_empty_and_weights(self):
        self.s = empty_state()
        self.assertEqual(domain.summary(self.s), {
            "day": 0, "open_exposures": 0, "overdue": 0,
            "exploited_open": 0, "risk": 0,
        })
        add_deployment(self.s, "d1", team_id="t1", criticality=3)
        add_deployment(self.s, "d2", team_id="t1", criticality=2)
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 0)
        self.scan("d2", [("libz", "1.0.0")], 0)
        self.advisory("A1", severity=75, day=0)
        self.s["day"] = 0
        self.assertEqual(domain.summary(self.s), {
            "day": 0, "open_exposures": 2, "overdue": 0,
            "exploited_open": 0, "risk": 3 * 75 + 2 * 75,
        })
        self.s["day"] = 30
        self.assertEqual(domain.summary(self.s), {
            "day": 30, "open_exposures": 2, "overdue": 0,
            "exploited_open": 0, "risk": 5 * 75,
        })
        self.s["day"] = 31
        self.assertEqual(domain.summary(self.s), {
            "day": 31, "open_exposures": 2, "overdue": 2,
            "exploited_open": 0, "risk": (3 + 2) * 75 * 5,
        })
        domain.apply(self.s, "exploited", "A1", {"day": 31})
        self.s["day"] = 31
        self.assertEqual(domain.summary(self.s), {
            "day": 31, "open_exposures": 2, "overdue": 2,
            "exploited_open": 2,
            "risk": (3 + 2) * 75 * 10 * 5,
        })
        domain.apply(self.s, "changes", "d1", {"day": 32, "criticality": 5})
        self.s["day"] = 32
        self.assertEqual(domain.summary(self.s), {
            "day": 32, "open_exposures": 2, "overdue": 2,
            "exploited_open": 2,
            "risk": (5 + 2) * 75 * 10 * 5,
        })

    def test_plan_does_not_change_state_scan_or_exposures(self):
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.2.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.advisory("A1", severity=75, day=1)
        self.s["day"] = 1
        before = copy.deepcopy(self.s)
        result = planner.plan(self.s, {"day": 2, "slots": 5})
        self.assertEqual(result["day"], 2)
        self.assertEqual(result["slots"], 5)
        self.assertEqual(result["upgrades"], [{
            "deployment_id": "d1", "package": "libz", "version": "1.2.0",
        }])
        self.assertEqual(self.s, before)
        record = domain.deployment(self.s, "d1")
        self.assertEqual(record["packages"],
                         [{"package": "libz", "version": "1.0.0"}])
        self.assertEqual(record["last_scan_day"], 1)
        rows = domain.exposures(self.s, "t1", {})["exposures"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["version"], "1.0.0")
        self.assertEqual((rows[0]["opened_day"], rows[0]["fix_by"]),
                         (1, 31))
        after_reads = copy.deepcopy(self.s)
        empty = planner.plan(self.s, {"day": 3, "slots": 0})
        self.assertEqual(empty["upgrades"], [])
        self.assertEqual(self.s, after_reads)

    def test_summary_exploited_day_not_yet_reached(self):
        add_deployment(self.s, "d1", team_id="t1", criticality=3)
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 0)
        self.advisory("A1", severity=50, day=0)
        self.s["advisories"]["A1"]["exploited_day"] = 10
        self.s["day"] = 5
        result = domain.summary(self.s)
        self.assertEqual(result["exploited_open"], 1)
        self.assertEqual(result["risk"], 3 * 50)


if __name__ == "__main__":
    unittest.main()
