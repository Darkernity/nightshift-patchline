"""Domain tests and independent validation gates for Exposure stage 3."""
import copy
import unittest

import validation
from validation import Error, check, valid_id, validate, version
import dependencies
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
        "yanked": set(),
        "freezes": {},
        "requirements": {},
        "acceptances": {},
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


    def test_ecosystems_collection_and_version_keys(self):
        self.assertEqual(set(validation.ECOSYSTEMS),
                         {"plain", "wren", "heron", "crane"})
        for bad_eco in ("rust", "Plain", "", None, 1):
            with self.assertRaises(Error, msg=repr(bad_eco)) as caught:
                version("1.0.0", bad_eco)
            self.assertEqual(caught.exception.status, 422)
            self.assertEqual(caught.exception.code, "validation_failed")
        self.assertEqual(version("1.2.3"), version("1.2.3", "plain"))
        self.assertEqual(version("1.2.3"), (1, 2, 3))
        samples = (
            ("plain", "1.2.3"),
            ("wren", "1.4.0-rc.2+exp.7"),
            ("heron", "1!0.3rc1"),
            ("crane", "2:0.9~rc1-1"),
        )
        for ecosystem, text in samples:
            key = version(text, ecosystem)
            self.assertEqual(hash(key), hash(version(text, ecosystem)))
            table = {key: text}
            self.assertEqual(table[version(text, ecosystem)], text)
        for ecosystem in ("plain", "wren", "heron", "crane"):
            for text in (None, 5, True, []):
                with self.assertRaises(Error, msg=(ecosystem, text)) as caught:
                    version(text, ecosystem)
                self.assertEqual(caught.exception.status, 422)
                self.assertEqual(caught.exception.code, "validation_failed")

    def test_wren_versions(self):
        valid = (
            "1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7",
            "0.0.0", "1.0.0-0", "1.0.0-10", "1.0.0-alpha-1.2+exp.7",
            "999999999.999999999.999999999", "1.0.0-" + "a" * 58,
        )
        for text in valid:
            key = version(text, "wren")
            hash(key)
        invalid = (
            "", "1", "1.4", "1.4.0.0", "01.0.0", "1.04.0", "1.4.0-",
            "1.4.0+", "1.4.0-a..b", "1.4.0-.a", "1.4.0-a.", "1.4.0-01",
            "1.4.0-00", "1.4.0-a_b", "1.4.0-a b", "1.4.0-", "1.4.0\n",
            "1.0.0-" + "a" * 59, "1000000000.0.0",
        )
        for text in invalid:
            with self.assertRaises(Error, msg=repr(text)) as caught:
                version(text, "wren")
            self.assertEqual(caught.exception.status, 422)
        self.assertLess(version("1.0.0-alpha", "wren"),
                        version("1.0.0", "wren"))
        self.assertLess(version("1.0.0-zzz", "wren"),
                        version("1.0.0", "wren"))
        self.assertLess(version("1.0.0", "wren"),
                        version("1.0.1-alpha", "wren"))
        self.assertLess(version("1.0.0-2", "wren"),
                        version("1.0.0-10", "wren"))
        self.assertGreater(version("1.0.0-2", "wren"),
                           version("1.0.0-1a", "wren"))
        self.assertGreater(version("1.0.0-0", "wren"),
                           version("1.0.0-a", "wren"))
        self.assertLess(version("1.0.0-alpha", "wren"),
                        version("1.0.0-beta", "wren"))
        self.assertLess(version("1.0.0-alpha", "wren"),
                        version("1.0.0-alpha.1", "wren"))
        self.assertLess(version("1.0.0-1", "wren"),
                        version("1.0.0-1.0", "wren"))
        self.assertEqual(version("1.4.0+exp.7", "wren"),
                         version("1.4.0+exp.7", "wren"))
        self.assertEqual(version("1.4.0+aaa", "wren"),
                         version("1.4.0+zzz", "wren"))
        self.assertEqual(version("1.4.0-rc.2+aaa", "wren"),
                         version("1.4.0-rc.2+zzz", "wren"))
        self.assertEqual(hash(version("1.4.0+aaa", "wren")),
                         hash(version("1.4.0+zzz", "wren")))
        self.assertLess(version("1.4.0-rc.2+zzz", "wren"),
                        version("1.4.0+aaa", "wren"))

    def test_heron_versions(self):
        valid = (
            "2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0",
            "1.2.3.4.5", "10!2.0a10", "0.0.dev0", "1.0.post0",
            "1!0.0.0.0.0b0", "0.0a0", "2", "1!2",
        )
        for text in valid:
            key = version(text, "heron")
            hash(key)
        invalid = (
            "", "2.0-1", "2.0alpha", "2.0a", "2.0rc", "2.0.post",
            "2.0.dev", "2.0a1.post2", "2.0post1", "01!1.0", "1!01.0",
            "1.0rc01", "1.0.post01", "1.2.3.4.5.6", "1..2", ".1.2",
            "1.2.", "1!2.0!", "V1.0", "1.0.0.0.0.0a0",
            "1!" + "1.111111111.222222222.333333333.444444444.555555555.post123456789",
        )
        for text in invalid:
            with self.assertRaises(Error, msg=repr(text)) as caught:
                version(text, "heron")
            self.assertEqual(caught.exception.status, 422)
        self.assertLess(version("0.0", "heron"), version("1!0.0", "heron"))
        self.assertEqual(version("2.0", "heron"), version("2.0.0", "heron"))
        self.assertEqual(version("2", "heron"), version("2.0", "heron"))
        self.assertEqual(version("2.0", "heron"),
                         version("2.0.0.0.0", "heron"))
        self.assertEqual(hash(version("2.0", "heron")),
                         hash(version("2.0.0", "heron")))
        self.assertLess(version("1.9", "heron"), version("1.10", "heron"))
        self.assertLess(version("1.2.3.4", "heron"),
                        version("1.2.3.4.5", "heron"))
        self.assertLess(version("1.2.3.4", "heron"),
                        version("1.2.3.4.1", "heron"))
        chain = ("1.0.dev0", "1.0a0", "1.0b0", "1.0rc0", "1.0",
                 "1.0.post0")
        for older, newer in zip(chain, chain[1:]):
            self.assertLess(version(older, "heron"),
                            version(newer, "heron"),
                            (older, newer))
        for prefix in ("1.0a", "1.0b", "1.0rc", "1.0.dev", "1.0.post"):
            self.assertLess(version(prefix + "2", "heron"),
                            version(prefix + "10", "heron"))
        self.assertLess(version("1.0.post9", "heron"),
                        version("1.1.dev0", "heron"))
        self.assertLess(version("1.0a9", "heron"),
                        version("1.0.1.dev0", "heron"))

    def test_crane_versions(self):
        valid = (
            "1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0.0",
            "01.002-0003", "1.2-~", "1:2.3.4+foo~bar-baz", "1..2",
            "1.2-" + "a" * 60,
        )
        for text in valid:
            key = version(text, "crane")
            hash(key)
        invalid = (
            "", "a1.2", "-1.2", "1.2-", "1.2_3", "1:2:3", "1.2-3-4",
            "1.2--3", "1.3.1234567890", "1234567890.1", ":1.2",
            "1.2-1234567890", "1234567890:0.1", "1.2\n",
            "1." + "0a" * 35,
        )
        for text in invalid:
            with self.assertRaises(Error, msg=repr(text)) as caught:
                version(text, "crane")
            self.assertEqual(caught.exception.status, 422)
        self.assertLess(version("0.9", "crane"), version("2:0.1", "crane"))
        self.assertLess(version("2:999", "crane"), version("10:0", "crane"))
        self.assertEqual(version("1.2", "crane"), version("1.2-0", "crane"))
        self.assertEqual(version("1.010", "crane"), version("1.10", "crane"))
        self.assertEqual(version("01.2", "crane"), version("1.2", "crane"))
        self.assertEqual(version("1.0a", "crane"), version("1.0a0", "crane"))
        self.assertEqual(hash(version("1.2", "crane")),
                         hash(version("1.2-0", "crane")))
        self.assertLess(version("1.2-2", "crane"), version("1.2-10", "crane"))
        self.assertLess(version("1.2-9", "crane"), version("1.3-0", "crane"))
        self.assertLess(version("1.2-1a", "crane"), version("1.2-1b", "crane"))
        self.assertLess(version("1.0~", "crane"), version("1.0", "crane"))
        self.assertLess(version("1.0", "crane"), version("1.0a", "crane"))
        self.assertLess(version("1.0a", "crane"), version("1.0.", "crane"))
        self.assertLess(version("1.0.", "crane"), version("1.0+", "crane"))
        self.assertLess(version("1.0~", "crane"), version("1.0a", "crane"))
        self.assertLess(version("1.0~~a", "crane"), version("1.0~a", "crane"))
        self.assertLess(version("1.0alpha", "crane"),
                        version("1.0beta", "crane"))
        self.assertLess(version("1.0~rc1", "crane"), version("1.0", "crane"))

    def test_ecosystem_body_validation(self):
        valid_releases = (
            {"package": "libz", "version": "1.2.3", "day": 0},
            {"ecosystem": "plain", "package": "libz",
             "version": "1.2.3", "day": 0},
            {"ecosystem": "wren", "package": "libz",
             "version": "1.4.0-rc.2+exp.7", "day": 3},
            {"ecosystem": "heron", "package": "libz",
             "version": "1!0.3rc1", "day": 3},
            {"ecosystem": "crane", "package": "libz",
             "version": "2:0.9~rc1-1", "day": 3},
        )
        for body in valid_releases:
            self.assertIsNone(validate("releases", body))
        for ecosystem in (None, "", "rust", "Plain", "PLAIN", "wren ", 1):
            self.assertValidationError("releases", {
                "ecosystem": ecosystem, "package": "libz",
                "version": "1.0.0", "day": 0,
            })
        for ecosystem, text in (
            ("plain", "1.4.0-rc.2"), ("plain", "2.0"),
            ("wren", "1.4"), ("wren", "2.0"),
            ("wren", "1.4.0-rc.02"), ("heron", "1.2-3"),
            ("heron", "2.0alpha"), ("crane", "a1.2"),
            ("crane", "1.2-3-4"),
        ):
            self.assertValidationError("releases", {
                "ecosystem": ecosystem, "package": "libz",
                "version": text, "day": 0,
            })

        valid_advisories = (
            {
                "advisory_id": "A1", "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0-rc.1",
                            "fixed": "1.0.0"}],
                "severity": 10, "likelihood": 10, "day": 0,
            },
            {
                "advisory_id": "A2", "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0.dev0",
                            "fixed": "1.0a0"}],
                "severity": 10, "likelihood": 10, "day": 0,
            },
            {
                "advisory_id": "A3", "ecosystem": "crane",
                "package": "libz",
                "ranges": [{"introduced": "1.0~rc1-1",
                            "fixed": "1.0-0"}],
                "severity": 10, "likelihood": 10, "day": 0,
            },
        )
        for body in valid_advisories:
            self.assertIsNone(validate("advisories", body))
        for ecosystem, start, end in (
            ("plain", "1.0.0-rc.1", "1.0.0"),
            ("wren", "2.0", "3.0.0"),
            ("wren", "1.0.0", "1.0.0+build"),
            ("heron", "1.2-3", "2.0"),
            ("heron", "2.0", "2.0.0"),
            ("crane", "a1.2", "2.0"),
            ("crane", "1.2", "1.2-0"),
        ):
            self.assertValidationError("advisories", {
                "advisory_id": "A1", "ecosystem": ecosystem,
                "package": "libz",
                "ranges": [{"introduced": start, "fixed": end}],
                "severity": 10, "likelihood": 10, "day": 0,
            })
        self.assertValidationError("advisories", {
            "advisory_id": "A1", "ecosystem": "rust", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 10, "likelihood": 10, "day": 0,
        })

        mixed_scan = {
            "day": 4,
            "packages": [
                {"ecosystem": "wren", "package": "libz",
                 "version": "1.4.0-rc.2+exp.7"},
                {"ecosystem": "heron", "package": "libz",
                 "version": "1!0.3rc1"},
                {"ecosystem": "crane", "package": "libz",
                 "version": "2:0.9~rc1-1"},
                {"package": "libz", "version": "1.2.3"},
            ],
        }
        self.assertIsNone(validate("scans", mixed_scan))
        self.assertValidationError("scans", {
            "day": 4,
            "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz",
                 "version": "1.0.0"},
            ],
        })
        self.assertValidationError("scans", {
            "day": 4,
            "packages": [
                {"ecosystem": "wren", "package": "libz",
                 "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz",
                 "version": "1.0.1"},
            ],
        })
        self.assertValidationError("scans", {
            "day": 4,
            "packages": [
                {"ecosystem": "rust", "package": "libz",
                 "version": "1.0.0"},
            ],
        })
        for ecosystem, text in (
            ("plain", "2.0"), ("wren", "1.4"), ("heron", "1.2-3"),
            ("crane", "a1.2"),
        ):
            self.assertValidationError("scans", {
                "day": 4,
                "packages": [{"ecosystem": ecosystem, "package": "libz",
                              "version": text}],
            })

    def test_yank_and_freeze_validation(self):
        valid_yanks = (
            {"package": "libz", "version": "1.2.3", "day": 0},
            {"ecosystem": "heron", "package": "libz",
             "version": "2.0.0", "day": 9},
            {"ecosystem": "wren", "package": "libz",
             "version": "1.0.0-rc.1+build", "day": 1},
            {"ecosystem": "crane", "package": "libz",
             "version": "2:0.9~rc1-1", "day": 1},
        )
        for body in valid_yanks:
            self.assertIsNone(validate("yanks", body))
        for body in (
            {}, {"package": "libz", "version": "1.0.0"},
            {"package": "libz", "day": 0},
            {"version": "1.0.0", "day": 0},
            {"package": "libz", "version": "1.0.0", "day": -1},
            {"package": "libz", "version": "1.0.0", "day": True},
            {"package": "Libz", "version": "1.0.0", "day": 0},
            {"package": "libz", "version": "1.0", "day": 0},
            {"ecosystem": "rust", "package": "libz",
             "version": "1.0.0", "day": 0},
            {"ecosystem": "heron", "package": "libz",
             "version": "1.2-3", "day": 0},
            {"ecosystem": None, "package": "libz",
             "version": "1.0.0", "day": 0},
            {"package": "libz", "version": "1.0.0", "day": 0,
             "extra": 1},
        ):
            self.assertValidationError("yanks", body)

        valid_freezes = (
            {"deployment_id": "d1", "from": 12, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": 10, "until": 10, "day": 10},
            {"deployment_id": "d1", "from": 0, "until": 999, "day": 0},
        )
        for body in valid_freezes:
            self.assertIsNone(validate("freezes", body))
        for body in (
            {"deployment_id": "d1", "from": 12, "until": 15},
            {"deployment_id": "d1", "from": 12, "day": 10},
            {"deployment_id": "d1", "until": 15, "day": 10},
            {"from": 12, "until": 15, "day": 10},
            {"deployment_id": "bad id", "from": 12, "until": 15,
             "day": 10},
            {"deployment_id": "", "from": 12, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": 9, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": 16, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": -1, "until": 15, "day": 0},
            {"deployment_id": "d1", "from": 12, "until": -1, "day": 0},
            {"deployment_id": "d1", "from": True, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": 12, "until": 15, "day": True},
            {"deployment_id": "d1", "from": 12.0, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": 12, "until": 15,
             "day": 10, "extra": 1},
        ):
            self.assertValidationError("freezes", body)

    def test_release_requires_validation(self):
        valid = (
            {"package": "app", "version": "1.2.3", "day": 0},
            {"package": "app", "version": "1.2.3", "day": 0,
             "requires": []},
            {"ecosystem": "wren", "package": "app",
             "version": "2.1.0", "day": 3,
             "requires": [{"package": "libz",
                           "range": {"introduced": "1.2.0",
                                     "fixed": "2.0.0"}}]},
            {"ecosystem": "heron", "package": "app",
             "version": "2.0", "day": 3,
             "requires": [{"package": "libz",
                           "range": {"introduced": "1.0.dev0",
                                     "fixed": None}}]},
            {"ecosystem": "crane", "package": "app",
             "version": "1.2", "day": 3,
             "requires": [{"package": "zeta",
                           "range": {"introduced": "1.2-0",
                                     "fixed": None}},
                          {"package": "libz",
                           "range": {"introduced": None,
                                     "fixed": "2.0"}}]},
            {"package": "app", "version": "1.2.3", "day": 0,
             "requires": [
                 {"package": "p%d" % i,
                  "range": {"introduced": None, "fixed": None}}
                 for i in range(10)
             ]},
        )
        for body in valid:
            self.assertIsNone(validate("releases", body))
        base = {"package": "app", "version": "1.0.0", "day": 0}
        bads = [
            {"requires": None},
            {"requires": {}},
            {"requires": [None]},
            {"requires": [{"package": "libz"}]},
            {"requires": [{"range": {"introduced": None, "fixed": None}}]},
            {"requires": [{"package": "libz",
                           "range": {"introduced": None, "fixed": None},
                           "extra": 1}]},
            {"requires": [{"package": "libz",
                           "range": {"introduced": None, "fixed": None},
                           "ecosystem": "wren"}]},
            {"requires": [{"package": "app",
                           "range": {"introduced": None, "fixed": None}}]},
            {"requires": [{"package": "Libz",
                           "range": {"introduced": None, "fixed": None}}]},
            {"requires": [{"package": "libz",
                           "range": {"introduced": "1.0.0",
                                     "fixed": "1.0.0"}}]},
            {"requires": [{"package": "libz",
                           "range": {"introduced": "2.0.0",
                                     "fixed": "1.0.0"}}]},
            {"requires": [{"package": "libz",
                           "range": {"introduced": "1.0",
                                     "fixed": "2.0.0"}}]},
            {"requires": [{"package": "libz",
                           "range": {"introduced": "01.0.0",
                                     "fixed": "2.0.0"}}]},
            {"requires": [{"package": "libz",
                           "range": {"introduced": "1.0.0"}}]},
            {"requires": [{"package": "libz",
                           "range": {"introduced": "1.0.0",
                                     "fixed": "2.0.0", "extra": 1}}]},
            {"requires": [
                {"package": "libz",
                 "range": {"introduced": None, "fixed": None}},
                {"package": "libz",
                 "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
            ]},
            {"requires": [
                {"package": "p%d" % i,
                 "range": {"introduced": None, "fixed": None}}
                for i in range(11)
            ]},
        ]
        for extra in bads:
            body = dict(base)
            body.update(extra)
            self.assertValidationError("releases", body)
        # Range bounds follow the release ecosystem, including alias equality.
        for eco, text, req_range in (
            ("wren", "2.0", {"introduced": None, "fixed": None}),
            ("wren", "2.0.0", {"introduced": "1.0.0",
                               "fixed": "1.0.0+build"}),
            ("heron", "2.0", {"introduced": "2.0",
                              "fixed": "2.0.0"}),
            ("heron", "2.0", {"introduced": "1.2-3",
                              "fixed": "2.0"}),
            ("crane", "1.2", {"introduced": "a1.2",
                              "fixed": "2.0"}),
            ("crane", "1.2", {"introduced": "1.2",
                              "fixed": "1.2-0"}),
            ("plain", "1.0.0", {"introduced": "1.0.0-rc.1",
                                "fixed": "1.0.0"}),
        ):
            self.assertValidationError("releases", {
                "ecosystem": eco, "package": "app", "version": text,
                "day": 0,
                "requires": [{"package": "libz", "range": req_range}],
            })
        # Yanks do not take requires.
        self.assertValidationError("yanks", {
            "package": "libz", "version": "1.0.0", "day": 0,
            "requires": [],
        })

    def test_stage4_request_validation(self):
        # Amendments: at least one of ranges/severity, bounds in advisory ecosystem.
        for body, eco in (
            ({"day": 12, "ranges": [
                {"introduced": "1.0.0", "fixed": "1.3.0"}],
              "severity": 85}, "plain"),
            ({"day": 12, "severity": 0}, "plain"),
            ({"day": 12, "severity": 100}, "wren"),
            ({"day": 12, "ranges": [
                {"introduced": "1.0.0-rc.1", "fixed": "1.0.0"}]},
             "wren"),
            ({"day": 12, "ranges": [
                {"introduced": "1.0.dev0", "fixed": "1.0a0"}]},
             "heron"),
            ({"day": 12, "ranges": [
                {"introduced": "1.0~rc1-1", "fixed": "1.0-0"}]},
             "crane"),
        ):
            self.assertIsNone(validate("amendments", body, eco))
        for body, eco in (
            ({"day": 12}, "plain"),
            ({"day": 12, "likelihood": 5}, "plain"),
            ({"day": 12, "severity": -1}, "plain"),
            ({"day": 12, "severity": 101}, "plain"),
            ({"day": 12, "severity": True}, "plain"),
            ({"day": 12, "ranges": []}, "plain"),
            ({"day": 12, "ranges": [
                {"introduced": "1.0.0", "fixed": "1.0.0"}]}, "plain"),
            ({"day": 12, "ranges": [
                {"introduced": "1.0", "fixed": "2.0.0"}]}, "plain"),
            ({"day": 12, "ranges": [
                {"introduced": "1.0.0", "fixed": "1.0.0+build"}]}, "wren"),
            ({"day": 12, "ranges": [
                {"introduced": "2.0", "fixed": "2.0.0"}]}, "heron"),
            ({"day": -1, "severity": 50}, "plain"),
            ({"day": 12, "severity": 50, "extra": 1}, "plain"),
            ({"day": 12, "ranges": "x"}, "plain"),
        ):
            with self.assertRaises(Error) as caught:
                validate("amendments", body, eco)
            self.assertEqual((caught.exception.status, caught.exception.code),
                             (422, "validation_failed"), (body, eco))

        self.assertIsNone(validate("withdrawal", {"day": 0}))
        self.assertIsNone(validate("withdrawal", {"day": 99}))
        for body in (
            {}, {"day": -1}, {"day": True}, {"day": 1.0},
            {"day": 0, "severity": 10}, {"day": 0, "extra": 1},
        ):
            self.assertValidationError("withdrawal", body)

        self.assertIsNone(validate("acceptances", {
            "deployment_id": "d1", "advisory_id": "A1",
            "until": 40, "day": 12,
        }))
        self.assertIsNone(validate("acceptances", {
            "deployment_id": "d1", "advisory_id": "A1",
            "until": 0, "day": 0,
        }))
        for body in (
            {"deployment_id": "d1", "advisory_id": "A1", "day": 12},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 40},
            {"advisory_id": "A1", "until": 40, "day": 12},
            {"deployment_id": "d1", "until": 40, "day": 12},
            {"deployment_id": "bad id", "advisory_id": "A1",
             "until": 40, "day": 12},
            {"deployment_id": "d1", "advisory_id": "", "until": 40,
             "day": 12},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 11,
             "day": 12},
            {"deployment_id": "d1", "advisory_id": "A1", "until": -1,
             "day": 0},
            {"deployment_id": "d1", "advisory_id": "A1", "until": True,
             "day": 0},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 40,
             "day": -1},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 40,
             "day": 12, "extra": 1},
        ):
            self.assertValidationError("acceptances", body)

        for body in (
            {"day": 30, "since": 24},
            {"day": 0, "since": 0},
            {"day": 30, "since": 30},
        ):
            self.assertIsNone(validate("exploited", body))
        for body in (
            {"day": 30, "since": -1},
            {"day": 30, "since": 31},
            {"day": 30, "since": True},
            {"day": 30, "since": 24.0},
            {"day": 30, "since": "24"},
            {"day": 30, "since": None},
            {"day": 30, "extra": 1},
            {"since": 24},
        ):
            self.assertValidationError("exploited", body)

class DomainTests(unittest.TestCase):
    def setUp(self):
        self.s = empty_state()
        add_deployment(self.s, "d1", team_id="t1", criticality=3)
        add_deployment(self.s, "d2", team_id="t2", criticality=2)

    def release(self, package, text, day=0, ecosystem=None, requires=None):
        body = {"package": package, "version": text, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        if requires is not None:
            body["requires"] = requires
        return domain.apply(self.s, "releases", None, body)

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
        return domain.apply(self.s, "advisories", None, body)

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
        return domain.apply(self.s, "scans", deployment_id, {
            "day": day,
            "packages": items,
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
            "release": {
                "ecosystem": "plain", "package": "libz",
                "version": "1.0.0", "day": 2, "requires": [],
            },
        })
        self.release("libz", "1.2.0", day=3)
        self.assertEqual(self.s["releases"][("plain", "libz")],
                         {"1.0.0": 2, "1.2.0": 3})
        result["release"]["day"] = 99
        self.assertEqual(
            self.s["releases"][("plain", "libz")]["1.0.0"], 2)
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
                "ecosystem": "plain",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 75,
                "likelihood": 120,
                "published_day": 3,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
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
            {"ecosystem": "plain", "package": "alpha", "version": "2.0.0"},
            {"ecosystem": "plain", "package": "mid", "version": "3.0.0"},
            {"ecosystem": "plain", "package": "zeta", "version": "1.0.0"},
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
            "ecosystem": "plain",
            "package": "libz",
            "version": "1.0.0",
            "opened_day": 2,
            "fix_by": 92,
            "exploited": False,
            "overdue": False,
            "accepted_until": None,
            "via": ["libz"],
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

    def test_exposure_filters_helper_and_precedence(self):
        self.assertEqual(domain.exposure_filters(None),
                         (None, None, 100, None))
        self.assertEqual(domain.exposure_filters({}),
                         (None, None, 100, None))
        self.assertEqual(domain.exposure_filters({
            "deployment_id": ["d1"], "ecosystem": ["wren"],
            "limit": ["050"], "after": ["d1/A1"],
        }), ("d1", "wren", 50, ("d1", "A1")))
        self.assertEqual(domain.exposure_filters({
            "limit": ["000500"]})[2], 500)
        for query in (
            None, {"limit": ["0"]}, {"limit": ["501"]},
            {"limit": ["abc"]}, {"limit": [""]}, {"limit": ["9" * 5000]},
            {"after": ["d1"]}, {"after": ["d1/"]}, {"after": [""]},
            {"deployment_id": ["bad id"]}, {"ecosystem": ["rust"]},
            {"unknown": ["1"]}, {"limit": ["1", "2"]},
        ):
            if query is None:
                continue
            with self.assertRaises(Error, msg=repr(query)) as caught:
                domain.exposure_filters(query)
            self.assertEqual((caught.exception.status, caught.exception.code),
                             (422, "validation_failed"))
        with self.assertRaises(Error) as caught:
            domain.exposure_filters({"limit": ["0"], "after": ["bad"]})
        self.assertIn("limit", str(caught.exception))
        with self.assertRaises(Error) as caught:
            domain.exposure_filters({"limit": ["1"], "after": ["bad"]})
        self.assertIn("after", str(caught.exception))
        with self.assertRaises(Error) as caught:
            domain.exposure_filters([])
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (422, "validation_failed"))
        self._seed_exposures()
        from unittest import mock
        original = domain.exposure_filters
        calls = []
        def counted(query):
            calls.append(query)
            return original(query)
        with mock.patch("domain.exposure_filters", side_effect=counted):
            result = domain.exposures(self.s, None, {"limit": ["2"]})
        self.assertEqual(calls, [{"limit": ["2"]}])
        self.assertEqual(len(result["exposures"]), 2)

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
            {"ecosystem": ["rust"]}, {"ecosystem": [""]},
            {"ecosystem": ["PLAIN"]}, {"ecosystem": ["plain", "wren"]},
            {"limit": ["9" * 5000]}, {"limit": ["1" + "0" * 5000]},
            {"unknown": ["1"]}, {"": ["1"]},
        ):
            with self.assertRaises(Error, msg=repr(query)) as caught:
                domain.exposures(self.s, None, query)
            self.assertEqual((caught.exception.status, caught.exception.code),
                             (422, "validation_failed"), repr(query))
        for query in ({}, {"limit": ["1"]}, {"limit": ["500"]},
                      {"after": ["missing/A1"]},
                      {"ecosystem": ["plain"]}, {"ecosystem": ["wren"]},
                      {"deployment_id": ["d1"], "limit": ["4"]}):
            domain.exposures(self.s, None, query)

    def test_exposures_default_limit_is_100(self):
        self.s = empty_state()
        for i in range(105):
            dep_id = "d%03d" % i
            add_deployment(self.s, dep_id, team_id="t1")
            self.s["deployments"][dep_id]["packages"] = [
                {"ecosystem": "plain", "package": "libz",
                 "version": "1.0.0"}]
        self.s["advisories"]["A1"] = {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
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
            "deployment_id": "d1", "ecosystem": "plain",
            "package": "libz", "version": "1.2.0",
        }])
        self.assertEqual(self.s, before)
        record = domain.deployment(self.s, "d1")
        self.assertEqual(record["packages"], [{
            "ecosystem": "plain", "package": "libz",
            "version": "1.0.0",
        }])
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

    def test_ecosystems_separate_packages_and_advice(self):
        self.release("libz", "1.0.0", 0, ecosystem="plain")
        self.release("libz", "1.0.0+build", 0, ecosystem="wren")
        self.release("libz", "2.0", 0, ecosystem="heron")
        self.release("libz", "1.2", 0, ecosystem="crane")
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            self.release("libz", "1.0.0", 1, ecosystem="wren")
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "already_released"))
        self.assertEqual(self.s, before)
        result = self.scan("d1", [
            ("wren", "libz", "1.0.0"),
            ("plain", "libz", "1.0.0"),
            ("heron", "libz", "2.0.0"),
            ("crane", "libz", "1.2-0"),
        ], 1)
        self.assertEqual(result["deployment"]["packages"], [
            {"ecosystem": "crane", "package": "libz", "version": "1.2-0"},
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ])
        self.advisory(
            "Aw", ecosystem="wren", ranges=[
                {"introduced": "1.0.0-rc.1", "fixed": None}], day=1)
        self.advisory(
            "Ap", ecosystem="plain", ranges=[
                {"introduced": "0.9.0", "fixed": "1.1.0"}], day=1)
        self.advisory(
            "Ah", ecosystem="heron", ranges=[
                {"introduced": "0.0", "fixed": "9.0"}], day=1)
        self.assertEqual(set(self.s["open"]), {
            ("d1", "Aw"), ("d1", "Ap"), ("d1", "Ah")})
        result = domain.exposures(self.s, "t1", {})
        by_adv = {row["advisory_id"]: row for row in result["exposures"]}
        self.assertEqual(by_adv["Aw"]["ecosystem"], "wren")
        self.assertEqual(by_adv["Aw"]["version"], "1.0.0")
        self.assertEqual(by_adv["Ap"]["version"], "1.0.0")
        self.assertEqual(by_adv["Ah"]["ecosystem"], "heron")
        self.assertEqual(by_adv["Ah"]["version"], "2.0.0")

    def test_versions_written_alias_and_exposure_update(self):
        self.release("libz", "1.0.0+build", 0, ecosystem="wren")
        self.release("libz", "1.1.0", 0, ecosystem="wren")
        self.scan("d1", [("wren", "libz", "1.0.0")], 1)
        result = self.advisory(
            "Aw", ecosystem="wren", day=1,
            ranges=[{"introduced": "0.9.0", "fixed": "1.1.0+build"}])
        self.assertEqual(result["advisory"]["ranges"][0]["fixed"],
                         "1.1.0+build")
        self.assertEqual(self.s["releases"][("wren", "libz")],
                         {"1.0.0+build": 0, "1.1.0": 0})
        row = domain.exposures(self.s, "t1", {})["exposures"][0]
        self.assertEqual((row["version"], row["opened_day"], row["fix_by"]),
                         ("1.0.0", 1, 31))
        self.scan("d1", [("wren", "libz", "1.0.0+other")], 2)
        row = domain.exposures(self.s, "t1", {})["exposures"][0]
        self.assertEqual((row["version"], row["opened_day"], row["fix_by"]),
                         ("1.0.0+other", 1, 31))
        self.assertEqual(
            domain.deployment(self.s, "d1")["packages"][0]["version"],
            "1.0.0+other")
        self.scan("d1", [("wren", "libz", "1.1.0")], 3)
        self.assertNotIn(("d1", "Aw"), self.s["open"])
        self.scan("d1", [("wren", "libz", "1.0.0+x")], 4)
        row = domain.exposures(self.s, "t1", {})["exposures"][0]
        self.assertEqual((row["version"], row["opened_day"], row["fix_by"]),
                         ("1.0.0+x", 4, 34))

    def test_yanks(self):
        self.release("libz", "2.0", 0, ecosystem="heron")
        self.release("libz", "2.0.0", 0, ecosystem="wren")
        result = domain.apply(self.s, "yanks", "", {
            "ecosystem": "heron", "package": "libz",
            "version": "2.0.0", "day": 5,
        })
        self.assertEqual(result, {
            "yank": {
                "ecosystem": "heron", "package": "libz",
                "version": "2.0", "day": 5,
            },
        })
        self.assertIn(("heron", "libz", "2.0"), self.s["yanked"])
        self.assertNotIn(("wren", "libz", "2.0.0"), self.s["yanked"])
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "yanks", "", {
                "ecosystem": "heron", "package": "libz",
                "version": "2.0", "day": 6,
            })
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "already_yanked"))
        self.assertEqual(self.s, before)
        for eco, pkg, text in (
            ("heron", "libz", "2.1"), ("plain", "libz", "2.0.0"),
            ("heron", "other", "2.0"),
        ):
            before = copy.deepcopy(self.s)
            with self.assertRaises(Error) as caught:
                domain.apply(self.s, "yanks", "", {
                    "ecosystem": eco, "package": pkg,
                    "version": text, "day": 6,
                })
            self.assertEqual(
                (caught.exception.status, caught.exception.code),
                (409, "unknown_release"), (eco, pkg, text))
            self.assertEqual(self.s, before)
        self.scan("d1", [("heron", "libz", "2.0.0")], 7)
        self.advisory(
            "Ah", ecosystem="heron", ranges=[
                {"introduced": "0.0", "fixed": "3.0"}], day=7)
        row = domain.exposures(self.s, "t1", {})["exposures"][0]
        self.assertEqual((row["ecosystem"], row["version"]), ("heron", "2.0.0"))
        summary_before = domain.summary(self.s)
        result = domain.apply(self.s, "yanks", "", {
            "ecosystem": "wren", "package": "libz",
            "version": "2.0.0", "day": 8,
        })
        self.assertEqual(result["yank"]["version"], "2.0.0")
        self.assertIn(("wren", "libz", "2.0.0"), self.s["yanked"])
        self.s["day"] = 8
        self.assertEqual(domain.summary(self.s)["open_exposures"],
                         summary_before["open_exposures"])

    def test_freezes(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.advisory("A1", day=1)
        result = domain.apply(self.s, "freezes", "", {
            "deployment_id": "d1", "from": 12, "until": 15, "day": 10,
        })
        self.assertEqual(result, {
            "freeze": {
                "deployment_id": "d1", "from": 12,
                "until": 15, "day": 10,
            },
        })
        self.assertEqual(self.s["freezes"]["d1"], [(12, 15)])
        domain.apply(self.s, "freezes", "", {
            "deployment_id": "d1", "from": 14, "until": 20, "day": 10,
        })
        self.assertEqual(self.s["freezes"]["d1"], [(12, 15), (14, 20)])
        self.assertEqual(self.s["freezes"]["d2"], [])
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "freezes", "", {
                "deployment_id": "missing", "from": 12,
                "until": 15, "day": 10,
            })
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))
        self.assertEqual(self.s, before)
        self.assertEqual(len(domain.exposures(self.s, "t1", {})["exposures"]),
                         1)
        self.assertEqual(domain.summary(self.s)["open_exposures"], 1)

    def test_exposures_ecosystem_filter(self):
        add_deployment(self.s, "d3", team_id="t1")
        self.release("libz", "1.0.0", 0, ecosystem="plain")
        self.release("libz", "1.0.0", 0, ecosystem="wren")
        self.release("libz", "1.0.0", 0, ecosystem="heron")
        self.release("libz", "1.2", 0, ecosystem="crane")
        self.scan("d1", [
            ("plain", "libz", "1.0.0"),
            ("wren", "libz", "1.0.0"),
            ("heron", "libz", "1.0.0"),
        ], 1)
        self.scan("d2", [
            ("wren", "libz", "1.0.0"),
            ("crane", "libz", "1.2"),
        ], 1)
        self.scan("d3", [("plain", "libz", "1.0.0")], 1)
        for eco, aid in (("plain", "A1"), ("wren", "A2"),
                         ("heron", "A3"), ("crane", "A4")):
            self.advisory(
                aid, ecosystem=eco, day=1,
                ranges=[{"introduced": None, "fixed": None}])
        self.s["day"] = 1
        all_rows = domain.exposures(self.s, None, {})["exposures"]
        self.assertEqual(len(all_rows), 6)
        wren = domain.exposures(self.s, None, {"ecosystem": ["wren"]})
        self.assertEqual(
            [(r["deployment_id"], r["advisory_id"], r["ecosystem"])
             for r in wren["exposures"]],
            [("d1", "A2", "wren"), ("d2", "A2", "wren")])
        self.assertFalse(wren["has_more"])
        page = domain.exposures(
            self.s, None, {"ecosystem": ["wren"], "limit": ["1"]})
        self.assertEqual([r["deployment_id"] for r in page["exposures"]],
                         ["d1"])
        self.assertTrue(page["has_more"])
        next_page = domain.exposures(
            self.s, None, {"ecosystem": ["wren"], "limit": ["1"],
                           "after": ["d1/A2"]})
        self.assertEqual([r["deployment_id"] for r in next_page["exposures"]],
                         ["d2"])
        self.assertFalse(next_page["has_more"])
        after_nonmatch = domain.exposures(
            self.s, None, {"ecosystem": ["wren"], "after": ["d1/A1"]})
        self.assertEqual(
            [r["deployment_id"] for r in after_nonmatch["exposures"]],
            ["d1", "d2"])
        self.assertEqual(
            domain.exposures(self.s, "t1", {"ecosystem": ["plain"]}),
            {"exposures": [
                next(r for r in all_rows
                     if r["deployment_id"] == "d1"
                     and r["advisory_id"] == "A1"),
                next(r for r in all_rows
                     if r["deployment_id"] == "d3"
                     and r["advisory_id"] == "A1"),
            ], "has_more": False})
        self.assertEqual(
            domain.exposures(self.s, "t2", {
                "ecosystem": ["plain"], "limit": ["1"]}),
            {"exposures": [], "has_more": False})
        crane = domain.exposures(
            self.s, "t2", {"ecosystem": ["crane"]})["exposures"]
        self.assertEqual(len(crane), 1)
        self.assertEqual(crane[0]["version"], "1.2")
        with self.assertRaises(Error) as caught:
            domain.exposures(self.s, None, {
                "deployment_id": ["missing"], "ecosystem": ["rust"]})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (422, "validation_failed"))


    def test_release_requires_storage_and_response(self):
        requires = [{
            "package": "libz",
            "range": {"introduced": "1.2.0", "fixed": "2.0.0"},
        }]
        body = {
            "ecosystem": "wren", "package": "app", "version": "2.1.0",
            "day": 3, "requires": requires,
        }
        snapshot = copy.deepcopy(body)
        result = domain.apply(self.s, "releases", None, body)
        self.assertEqual(body, snapshot)
        self.assertEqual(result["release"]["requires"], requires)
        self.assertIsNone(validate("releases", body))
        key = ("wren", "app", version("2.1.0", "wren"))
        self.assertEqual(self.s["requirements"][key], requires)
        self.assertEqual(self.s["requirements"][("wren", "app",
                         version("2.1.0+build", "wren"))], requires)
        result["release"]["requires"][0]["range"]["fixed"] = "9.9.9"
        self.assertEqual(
            self.s["requirements"][key][0]["range"]["fixed"], "2.0.0")
        plain = domain.apply(self.s, "releases", None, {
            "package": "plainpkg", "version": "1.0.0", "day": 4,
        })
        self.assertEqual(plain["release"]["requires"], [])
        self.assertEqual(
            self.s["requirements"][("plain", "plainpkg",
                                    version("1.0.0", "plain"))], [])
        empty = domain.apply(self.s, "releases", None, {
            "package": "emptyreq", "version": "1.0.0", "day": 4,
            "requires": [],
        })
        self.assertEqual(empty["release"]["requires"], [])

    def test_dependencies_origins_gate(self):
        s = {"requirements": {}}
        record = {"packages": []}
        self.assertEqual(dependencies.origins(s, record), {})
        one = {"packages": [{"ecosystem": "plain", "package": "libz",
                             "version": "1.0.0"}]}
        self.assertEqual(dependencies.origins(s, one),
                         {("plain", "libz"): ["libz"]})

        req = lambda pkg, start=None, fixed=None: {
            "package": pkg,
            "range": {"introduced": start, "fixed": fixed},
        }
        s = {"requirements": {
            ("plain", "app", version("1.0.0", "plain")): [
                req("libz", "1.0.0", "2.0.0")],
            ("plain", "worker", version("1.0.0", "plain")): [
                req("libz", "9.0.0", None)],
            ("plain", "zeta", version("1.0.0", "plain")): [
                req("libz", None, None)],
        }}
        record = {"packages": [
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "worker",
             "version": "1.0.0"},
            {"ecosystem": "plain", "package": "zeta", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "app", "version": "1.0.0"},
        ]}
        result = dependencies.origins(s, record)
        self.assertEqual(result, {
            ("plain", "libz"): ["app", "worker", "zeta"],
            ("plain", "app"): ["app"],
            ("plain", "worker"): ["worker"],
            ("plain", "zeta"): ["zeta"],
        })
        reversed_record = {"packages": list(reversed(record["packages"]))}
        self.assertEqual(dependencies.origins(s, reversed_record), result)

        # Requirements naming missing packages are ignored; installed packages
        # without incoming edges remain top-level; failed ranges still make edges.
        s2 = {"requirements": {
            ("plain", "app", version("1.0.0", "plain")): [
                req("missing", None, None)],
            ("plain", "worker", version("1.0.0", "plain")): [
                req("libz", "1.0.0", "1.0.0")],
        }}
        record2 = {"packages": [
            {"ecosystem": "plain", "package": "app", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "worker",
             "version": "1.0.0"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
        ]}
        self.assertEqual(dependencies.origins(s2, record2), {
            ("plain", "app"): ["app"],
            ("plain", "worker"): ["worker"],
            ("plain", "libz"): ["worker"],
        })

        # A pure cycle has no top-level reachability; a cycle reachable from a
        # top-level package inherits that top-level origin.
        cycle_req = {
            ("plain", "a", version("1.0.0", "plain")): [
                req("b", None, None)],
            ("plain", "b", version("1.0.0", "plain")): [
                req("a", None, None)],
        }
        cycle_record = {"packages": [
            {"ecosystem": "plain", "package": "a", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "b", "version": "1.0.0"},
        ]}
        self.assertEqual(
            dependencies.origins({"requirements": cycle_req}, cycle_record),
            {("plain", "a"): [], ("plain", "b"): []})
        rooted = dict(cycle_req)
        rooted[("plain", "root", version("1.0.0", "plain"))] = [
            req("a", None, None)]
        rooted_record = {"packages": cycle_record["packages"] + [
            {"ecosystem": "plain", "package": "root", "version": "1.0.0"}]}
        self.assertEqual(
            dependencies.origins({"requirements": rooted}, rooted_record), {
                ("plain", "a"): ["root"],
                ("plain", "b"): ["root"],
                ("plain", "root"): ["root"],
            })

        # Requirements stay within their ecosystem, and aliases resolve to the
        # canonical requirement key.
        s3 = {"requirements": {
            ("wren", "app", version("1.0.0+build", "wren")): [
                req("libz", None, None)],
            ("crane", "app", version("1.2-0", "crane")): [
                req("libz", None, None), req("worker", None, None)],
            ("heron", "top", version("2.0", "heron")): [
                req("libz", None, None)],
        }}
        record3 = {"packages": [
            {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "crane", "package": "app", "version": "1.2"},
            {"ecosystem": "crane", "package": "libz", "version": "1.2"},
            {"ecosystem": "crane", "package": "worker", "version": "1.2"},
            {"ecosystem": "heron", "package": "top", "version": "2.0.0"},
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
        ]}
        result3 = dependencies.origins(s3, record3)
        self.assertEqual(result3[("wren", "libz")], ["app"])
        self.assertEqual(result3[("wren", "app")], ["app"])
        self.assertEqual(result3[("crane", "libz")], ["app"])
        self.assertEqual(result3[("crane", "worker")], ["app"])
        self.assertEqual(result3[("heron", "libz")], ["top"])

    def test_exposures_include_via_and_cache_origins(self):
        self.release("libz", "1.0.0", 0)
        self.release("app", "1.0.0", 0, requires=[
            {"package": "libz",
             "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        self.release("worker", "1.0.0", 0, requires=[
            {"package": "libz",
             "range": {"introduced": "9.0.0", "fixed": None}}])
        self.scan("d1", [
            ("libz", "1.0.0"), ("worker", "1.0.0"), ("app", "1.0.0"),
        ], 1)
        self.advisory("A1", day=1)
        self.advisory("A2", day=1)
        self.s["day"] = 1
        from unittest import mock
        original = dependencies.origins
        calls = []
        def counted(state, record):
            calls.append(record["deployment_id"])
            return original(state, record)
        with mock.patch("domain.dependencies.origins", side_effect=counted):
            result = domain.exposures(self.s, None, {})
        self.assertEqual(calls, ["d1"])
        self.assertEqual(len(result["exposures"]), 2)
        self.assertEqual(result["exposures"][0]["via"], ["app", "worker"])
        self.assertEqual(calls, ["d1"])
        self.assertIs(domain.dependencies.origins, original)
        # A pure cycle yields an empty via list.
        self.release("cyca", "1.0.0", 0, requires=[
            {"package": "cycb", "range": {"introduced": None,
                                          "fixed": None}}])
        self.release("cycb", "1.0.0", 0, requires=[
            {"package": "cyca", "range": {"introduced": None,
                                          "fixed": None}}])
        self.scan("d2", [("cyca", "1.0.0"), ("cycb", "1.0.0")], 2)
        self.advisory("Acyc", package="cyca", day=2,
                      ranges=[{"introduced": None, "fixed": None}])
        rows = domain.exposures(self.s, "t2", {})["exposures"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["via"], [])


    def apply_action(self, action, ident, body):
        result = domain.apply(self.s, action, ident, body)
        self.s["day"] = max(self.s["day"], body["day"])
        return result

    def test_amendments_and_withdrawal_live(self):
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.1.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.scan("d2", [("libz", "1.1.0")], 1)
        self.advisory("A1", day=2, severity=75, ranges=[
            {"introduced": "1.0.0", "fixed": "1.2.0"}])
        self.s["day"] = 2
        self.assertEqual(set(self.s["open"]), {("d1", "A1"), ("d2", "A1")})
        result = self.apply_action("amendments", "A1", {
            "day": 3, "ranges": [
                {"introduced": "1.0.0", "fixed": "1.1.0"}],
        })
        self.assertEqual(result["advisory"]["amended_day"], 3)
        self.assertEqual(result["advisory"]["withdrawn_day"], None)
        self.assertEqual(result["advisory"]["ranges"], [
            {"introduced": "1.0.0", "fixed": "1.1.0"}])
        self.assertEqual(result["advisory"]["severity"], 75)
        self.assertEqual(set(self.s["open"]), {("d1", "A1")})
        self.assertEqual(self.s["open"][("d1", "A1")],
                         {"opened_day": 2, "fix_by": 32})
        result = self.apply_action("amendments", "A1", {"day": 4,
                                                        "severity": 95})
        self.assertEqual(result["advisory"]["severity"], 95)
        self.assertEqual(result["advisory"]["amended_day"], 4)
        self.assertEqual(self.s["open"][("d1", "A1")],
                         {"opened_day": 2, "fix_by": 9})
        self.s["day"] = 4
        row = domain.exposures(self.s, "t1", {})["exposures"][0]
        self.assertEqual((row["fix_by"], row["overdue"],
                          row["accepted_until"]), (9, False, None))
        self.assertEqual(domain.summary(self.s)["risk"], 3 * 95)
        self.s["day"] = 10
        row = domain.exposures(self.s, "t1", {})["exposures"][0]
        self.assertTrue(row["overdue"])
        self.assertEqual(domain.summary(self.s)["risk"], 3 * 95 * 5)
        result = self.apply_action("amendments", "A1", {
            "day": 11, "ranges": [
                {"introduced": "2.0.0", "fixed": "3.0.0"}],
            "severity": 50,
        })
        self.assertEqual(set(self.s["open"]), set())
        self.assertEqual(result["advisory"]["amended_day"], 11)
        result = self.apply_action("amendments", "A1", {
            "day": 12, "ranges": [
                {"introduced": "1.0.0", "fixed": "1.2.0"}],
        })
        self.assertEqual(self.s["open"][("d1", "A1")],
                         {"opened_day": 12, "fix_by": 102})
        self.assertEqual(result["advisory"]["amended_day"], 12)
        result = self.apply_action("withdrawal", "A1", {"day": 13})
        self.assertEqual(result["advisory"]["withdrawn_day"], 13)
        self.assertEqual(result["advisory"]["amended_day"], 12)
        self.assertEqual(self.s["open"], {})
        before = copy.deepcopy(self.s)
        for action, body in (
            ("amendments", {"day": 14, "severity": 50}),
            ("withdrawal", {"day": 14}),
            ("exploited", {"day": 14}),
        ):
            with self.assertRaises(Error) as caught:
                domain.apply(self.s, action, "A1", body)
            self.assertEqual(
                (caught.exception.status, caught.exception.code),
                (409, "withdrawn"), action)
            self.assertEqual(self.s, before)
        for action, body in (
            ("amendments", {"day": 14, "severity": 50}),
            ("withdrawal", {"day": 14}),
        ):
            with self.assertRaises(Error) as caught:
                domain.apply(self.s, action, "missing", body)
            self.assertEqual(
                (caught.exception.status, caught.exception.code),
                (404, "not_found"), action)

    def test_exploited_since_live_and_errors(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.advisory("A1", day=4, severity=90, ranges=[
            {"introduced": None, "fixed": None}])
        self.s["day"] = 4
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "exploited", "A1",
                         {"day": 10, "since": 2})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "before_publication"))
        self.assertEqual(self.s, before)
        result = self.apply_action("exploited", "A1",
                                   {"day": 10, "since": 4})
        self.assertEqual(result["advisory"]["exploited_day"], 4)
        self.assertEqual(self.s["advisories"]["A1"]["exploited_day"], 4)
        self.assertEqual(domain.summary(self.s)["exploited_open"], 1)
        self.assertEqual(domain.summary(self.s)["risk"], 3 * 90 * 10)
        row = domain.exposures(self.s, "t1", {})["exposures"][0]
        self.assertTrue(row["exploited"])
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "exploited", "A1", {"day": 11})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "already_exploited"))
        self.assertEqual(self.s, before)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "exploited", "missing", {"day": 11})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))
        self.release("other", "1.0.0", 0)
        self.scan("d2", [("other", "1.0.0")], 1)
        self.advisory("A2", package="other", day=11, severity=50, ranges=[
            {"introduced": None, "fixed": None}])
        result = self.apply_action("exploited", "A2", {"day": 12})
        self.assertEqual(result["advisory"]["exploited_day"], 12)
        self.assertEqual(self.apply_action("withdrawal", "A2",
                                           {"day": 13})["advisory"]
                         ["withdrawn_day"], 13)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "exploited", "A2", {"day": 13})
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "withdrawn"))

    def test_acceptances_and_accepted_risk(self):
        s = {"acceptances": {}}
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 5), None)
        s["acceptances"][("d1", "A1")] = [(12, 40), (50, 60), (20, 30)]
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 11), None)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 12), 40)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 19), 40)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 20), 40)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 30), 40)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 40), 40)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 41), None)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 49), None)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 50), 60)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 60), 60)
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 61), None)
        s["acceptances"][("d1", "A1")] = [(12, 40), (20, 60)]
        self.assertEqual(domain.accepted_until(s, "d1", "A1", 25), 60)
        self.assertEqual(domain.accepted_until({}, "d1", "A1", 0), None)
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.advisory("A1", day=1, severity=75, ranges=[
            {"introduced": None, "fixed": None}])
        self.s["day"] = 1
        before = copy.deepcopy(self.s)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "acceptances", "", {
                "deployment_id": "missing", "advisory_id": "A1",
                "until": 40, "day": 12,
            })
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (404, "not_found"))
        self.assertEqual(self.s, before)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "acceptances", "", {
                "deployment_id": "d1", "advisory_id": "unknown",
                "until": 40, "day": 12,
            })
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "not_exposed"))
        self.assertEqual(self.s, before)
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "acceptances", "", {
                "deployment_id": "d2", "advisory_id": "A1",
                "until": 40, "day": 12,
            })
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "not_exposed"))
        result = self.apply_action("acceptances", "", {
            "deployment_id": "d1", "advisory_id": "A1",
            "until": 40, "day": 12,
        })
        self.assertEqual(result, {
            "acceptance": {
                "deployment_id": "d1", "advisory_id": "A1",
                "from": 12, "until": 40,
            },
        })
        self.assertEqual(self.s["acceptances"][("d1", "A1")], [(12, 40)])
        self.s["day"] = 35
        row = domain.exposures(self.s, "t1", {})["exposures"][0]
        self.assertEqual(row["accepted_until"], 40)
        self.assertFalse(row["overdue"])
        self.assertEqual(row["fix_by"], 31)
        summary = domain.summary(self.s)
        self.assertEqual((summary["risk"], summary["overdue"]), (0, 0))
        self.s["day"] = 40
        self.assertEqual(domain.summary(self.s)["risk"], 0)
        self.s["day"] = 41
        row = domain.exposures(self.s, "t1", {})["exposures"][0]
        self.assertIsNone(row["accepted_until"])
        self.assertTrue(row["overdue"])
        self.assertEqual(domain.summary(self.s)["risk"], 3 * 75 * 5)
        self.assertEqual(domain.summary(self.s)["overdue"], 1)
        self.apply_action("acceptances", "", {
            "deployment_id": "d1", "advisory_id": "A1",
            "until": 60, "day": 42,
        })
        self.assertEqual(self.s["acceptances"][("d1", "A1")],
                         [(12, 40), (42, 60)])
        self.apply_action("withdrawal", "A1", {"day": 43})
        self.assertEqual(self.s["open"], {})
        with self.assertRaises(Error) as caught:
            domain.apply(self.s, "acceptances", "", {
                "deployment_id": "d1", "advisory_id": "A1",
                "until": 60, "day": 43,
            })
        self.assertEqual((caught.exception.status, caught.exception.code),
                         (409, "not_exposed"))

    def test_stage4_history_amendments_withdrawal_and_since(self):
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.2.0", 0)
        self.apply_action("advisories", None, {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 10, "day": 1,
        })
        self.apply_action("scans", "d1", {
            "day": 2,
            "packages": [{"package": "libz", "version": "1.0.0"}],
        })
        row2 = domain.exposures(domain.at(self.s, 2), "t1", {})["exposures"][0]
        self.assertEqual((row2["opened_day"], row2["fix_by"], row2["overdue"],
                          row2["exploited"]), (2, 32, False, False))
        self.assertEqual(domain.summary(domain.at(self.s, 2))["risk"], 3 * 75)
        # Severity amendment on day 5 changes fix_by on days read >= 5.
        self.apply_action("amendments", "A1", {"day": 5, "severity": 95,
                                               "ranges": [
            {"introduced": "1.0.0", "fixed": "1.2.0"}]})
        row4 = domain.exposures(domain.at(self.s, 4), "t1", {})["exposures"][0]
        self.assertEqual((row4["fix_by"], row4["overdue"]), (32, False))
        row5 = domain.exposures(domain.at(self.s, 5), "t1", {})["exposures"][0]
        self.assertEqual((row5["fix_by"], row5["overdue"]), (9, False))
        # Range amendment closes on day 6; next amendment reopens on day 7.
        self.apply_action("amendments", "A1", {"day": 6, "ranges": [
            {"introduced": "1.2.0", "fixed": "2.0.0"}]})
        self.assertEqual(domain.exposures(domain.at(self.s, 5), "t1", {})
                         ["exposures"][0]["opened_day"], 2)
        self.assertEqual(domain.exposures(domain.at(self.s, 6), "t1", {}),
                         {"exposures": [], "has_more": False})
        self.apply_action("amendments", "A1", {"day": 7, "ranges": [
            {"introduced": "1.0.0", "fixed": "1.2.0"}]})
        row7 = domain.exposures(domain.at(self.s, 7), "t1", {})["exposures"][0]
        self.assertEqual((row7["opened_day"], row7["fix_by"]),
                         (7, 14))
        # Exploit found late on day 8 with since day 3.
        self.apply_action("exploited", "A1", {"day": 8, "since": 3})
        self.assertFalse(domain.exposures(domain.at(self.s, 2), "t1", {})
                         ["exposures"][0]["exploited"])
        row3 = domain.exposures(domain.at(self.s, 3), "t1", {})["exposures"][0]
        self.assertTrue(row3["exploited"])
        self.assertEqual(domain.summary(domain.at(self.s, 3))["risk"],
                         3 * 75 * 10)
        self.assertEqual(domain.summary(domain.at(self.s, 5))["risk"],
                         3 * 95 * 10)
        self.assertEqual(domain.summary(domain.at(self.s, 7))["risk"],
                         3 * 95 * 10)
        self.apply_action("withdrawal", "A1", {"day": 9})
        self.assertEqual(len(domain.exposures(domain.at(self.s, 8), "t1", {})
                             ["exposures"]), 1)
        self.assertEqual(domain.exposures(domain.at(self.s, 9), "t1", {}),
                         {"exposures": [], "has_more": False})
        # Known=7 excludes the day-8 exploit flag; known=8 includes it.
        known7 = domain.at(self.s, 3, known=7)
        k7row = domain.exposures(known7, "t1", {})["exposures"][0]
        self.assertFalse(k7row["exploited"])
        self.assertEqual(domain.summary(known7)["exploited_open"], 0)
        self.assertEqual(domain.summary(known7)["risk"], 3 * 75)
        known8 = domain.at(self.s, 3, known=8)
        k8row = domain.exposures(known8, "t1", {})["exposures"][0]
        self.assertTrue(k8row["exploited"])
        self.assertEqual(k8row["fix_by"], 32)
        self.assertEqual(domain.summary(known8)["exploited_open"], 1)
        self.assertEqual(domain.summary(known8)["risk"], 3 * 75 * 10)

    def test_stage4_late_scan_correction_and_known(self):
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.1.0", 0)
        self.release("libz", "1.2.0", 0)
        self.apply_action("advisories", None, {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 10, "day": 1,
        })
        self.apply_action("scans", "d1", {
            "day": 2,
            "packages": [{"package": "libz", "version": "1.0.0"}],
        })
        self.apply_action("scans", "d1", {
            "day": 5,
            "packages": [{"package": "libz", "version": "1.2.0"}],
        })
        self.assertEqual(self.s["open"], {})
        self.assertEqual(self.s["deployments"]["d1"]["last_scan_day"], 5)
        result = domain.apply(self.s, "scans", "d1", {
            "day": 3,
            "packages": [{"package": "libz", "version": "1.1.0"}],
        })
        # d1 still runs the later day-5 scan now; response is latest deployment.
        self.assertEqual(result["deployment"]["last_scan_day"], 5)
        self.assertEqual(result["deployment"]["packages"][0]["version"], "1.2.0")
        self.assertEqual(self.s["deployments"]["d1"]["last_scan_day"], 5)
        self.assertEqual(self.s["open"], {})
        row3 = domain.exposures(domain.at(self.s, 3), "t1", {})["exposures"][0]
        self.assertEqual((row3["version"], row3["opened_day"], row3["fix_by"]),
                         ("1.1.0", 2, 32))
        row2 = domain.exposures(domain.at(self.s, 2), "t1", {})["exposures"][0]
        self.assertEqual(row2["version"], "1.0.0")
        self.assertEqual(domain.exposures(domain.at(self.s, 5), "t1", {}),
                         {"exposures": [], "has_more": False})
        # d2 has no later scan, so the late scan becomes its live scan.
        self.apply_action("scans", "d2", {
            "day": 2,
            "packages": [{"package": "libz", "version": "1.0.0"}],
        })
        result = self.apply_action("scans", "d2", {
            "day": 3,
            "packages": [{"package": "libz", "version": "1.1.0"}],
        })
        self.assertEqual(result["deployment"]["last_scan_day"], 3)
        self.assertEqual(result["deployment"]["packages"][0]["version"], "1.1.0")
        self.assertEqual(self.s["deployments"]["d2"]["last_scan_day"], 3)
        self.assertIn(("d2", "A1"), self.s["open"])
        row_live = next(r for r in domain.exposures(self.s, None, {})["exposures"]
                        if r["deployment_id"] == "d2")
        self.assertEqual(row_live["version"], "1.1.0")
        # Known excludes the late scan dated 3 accepted after the day-5 scan.
        view_know3 = domain.at(self.s, 3, known=4)
        dep = domain.deployment(view_know3, "d1")
        self.assertEqual((dep["last_scan_day"], dep["packages"][0]["version"]),
                         (2, "1.0.0"))
        view_know5 = domain.at(self.s, 3, known=5)
        dep = domain.deployment(view_know5, "d1")
        self.assertEqual(dep["last_scan_day"], 3)
        self.assertEqual(dep["packages"][0]["version"], "1.1.0")


    def test_withdrawn_advisory_does_not_open_on_later_scan(self):
        self.release("p", "1.0.0", 0)
        self.release("q", "1.0.0", 0)
        self.apply_action("advisories", None, {
            "advisory_id": "X", "package": "p",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 75, "likelihood": 10, "day": 0,
        })
        self.apply_action("withdrawal", "X", {"day": 1})
        self.apply_action("scans", "d1", {
            "day": 2,
            "packages": [{"package": "p", "version": "1.0.0"}],
        })
        self.assertEqual(self.s["open"], {})
        self.assertEqual(domain.summary(self.s)["open_exposures"], 0)
        for day in (0, 1, 2, 3):
            view = domain.at(self.s, day)
            self.assertEqual(
                domain.exposures(view, None, {})["exposures"], [], day)
            self.assertEqual(domain.summary(view)["open_exposures"], 0, day)
        # Withdrawal removes an open exposure and a later scan does not reopen it.
        self.apply_action("advisories", None, {
            "advisory_id": "Y", "package": "q",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 75, "likelihood": 10, "day": 3,
        })
        self.apply_action("scans", "d2", {
            "day": 3,
            "packages": [{"package": "q", "version": "1.0.0"}],
        })
        self.assertIn(("d2", "Y"), self.s["open"])
        self.apply_action("withdrawal", "Y", {"day": 4})
        self.assertNotIn(("d2", "Y"), self.s["open"])
        self.apply_action("scans", "d2", {
            "day": 5,
            "packages": [{"package": "q", "version": "1.0.0"}],
        })
        self.assertNotIn(("d2", "Y"), self.s["open"])
        self.assertEqual(len(domain.exposures(
            domain.at(self.s, 3), "t2", {})["exposures"]), 1)
        self.assertEqual(domain.exposures(
            domain.at(self.s, 4), "t2", {}), {"exposures": [], "has_more": False})
        self.assertEqual(domain.exposures(
            domain.at(self.s, 5), "t2", {}), {"exposures": [], "has_more": False})
        self.assertEqual(domain.summary(self.s)["open_exposures"], 0)



if __name__ == "__main__":
    unittest.main()
