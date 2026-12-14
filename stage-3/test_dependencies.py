"""Unit tests for Stage 3 dependency origin graph computation and release requires validation."""
import unittest

import dependencies
import validation


class DependenciesTests(unittest.TestCase):
    def _dep(self, packages):
        return {
            "deployment_id": "d1",
            "team_id": "t1",
            "criticality": 3,
            "windows": [0],
            "packages": packages,
            "last_scan_day": 1,
        }

    def test_empty_and_isolated_packages(self):
        self.assertEqual(dependencies.origins({"requirements": {}}, self._dep([])), {})
        dep = self._dep([
            {"ecosystem": "plain", "package": "alpha", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "beta", "version": "1.0.0"},
        ])
        self.assertEqual(
            dependencies.origins({}, dep),
            {
                ("plain", "alpha"): ["alpha"],
                ("wren", "beta"): ["beta"],
            },
        )

    def test_diamond_dag_and_transitive_reachability(self):
        # api -> mid -> libz, worker -> mid, api -> libz (two paths from api to libz)
        reqs = {
            ("wren", "api", validation.version("1.0.0", "wren")): [
                {"package": "mid", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
            ],
            ("wren", "worker", validation.version("1.0.0", "wren")): [
                {"package": "mid", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
            ],
            ("wren", "mid", validation.version("1.0.0", "wren")): [
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
            ],
        }
        dep = self._dep([
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "mid", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ])
        self.assertEqual(
            dependencies.origins({"requirements": reqs}, dep),
            {
                ("wren", "api"): ["api"],
                ("wren", "worker"): ["worker"],
                ("wren", "mid"): ["api", "worker"],
                ("wren", "libz"): ["api", "worker"],
            },
        )

    def test_cycles_pure_and_fed_by_top_level(self):
        # Pure cycle: a <-> b, plus downstream leaf c (b -> c) -> no top-level reaches any of them!
        reqs = {
            ("plain", "a", validation.version("1.0.0")): [
                {"package": "b", "range": {"introduced": None, "fixed": None}},
            ],
            ("plain", "b", validation.version("1.0.0")): [
                {"package": "a", "range": {"introduced": None, "fixed": None}},
                {"package": "c", "range": {"introduced": None, "fixed": None}},
            ],
        }
        dep = self._dep([
            {"ecosystem": "plain", "package": "a", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "b", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "c", "version": "1.0.0"},
        ])
        self.assertEqual(
            dependencies.origins({"requirements": reqs}, dep),
            {
                ("plain", "a"): [],
                ("plain", "b"): [],
                ("plain", "c"): [],
            },
        )

        # Now add top-level entry 'root' -> a: root reaches a, b, c without infinite loop.
        reqs[("plain", "root", validation.version("1.0.0"))] = [
            {"package": "a", "range": {"introduced": None, "fixed": None}},
        ]
        dep["packages"].append({"ecosystem": "plain", "package": "root", "version": "1.0.0"})
        self.assertEqual(
            dependencies.origins({"requirements": reqs}, dep),
            {
                ("plain", "root"): ["root"],
                ("plain", "a"): ["root"],
                ("plain", "b"): ["root"],
                ("plain", "c"): ["root"],
            },
        )

    def test_edges_hold_even_when_range_fails_and_missing_target_ignored(self):
        # api requires libz in [1.0, 2.0) AND missing-pkg; deployment runs libz 3.0 (range FAILS!) and no missing-pkg.
        reqs = {
            ("heron", "api", validation.version("2.0", "heron")): [
                {"package": "libz", "range": {"introduced": "1.0", "fixed": "2.0"}},
                {"package": "missing-pkg", "range": {"introduced": None, "fixed": None}},
            ],
        }
        # Scan reports alias '2.0.0' for api (matches canonical key for '2.0') and out-of-range '3.0' for libz.
        dep = self._dep([
            {"ecosystem": "heron", "package": "api", "version": "2.0.0"},
            {"ecosystem": "heron", "package": "libz", "version": "3.0"},
        ])
        self.assertEqual(
            dependencies.origins({"requirements": reqs}, dep),
            {
                ("heron", "api"): ["api"],
                ("heron", "libz"): ["api"],
            },
        )

    def test_cross_ecosystem_isolation(self):
        # wren app requires libz; crane libz is a completely separate package and stays top-level!
        reqs = {
            ("wren", "app", validation.version("1.0.0+b1", "wren")): [
                {"package": "libz", "range": {"introduced": None, "fixed": None}},
            ],
        }
        dep = self._dep([
            {"ecosystem": "wren", "package": "app", "version": "1.0.0+scan"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "crane", "package": "libz", "version": "1.0"},
        ])
        self.assertEqual(
            dependencies.origins({"requirements": reqs}, dep),
            {
                ("wren", "app"): ["app"],
                ("wren", "libz"): ["app"],
                ("crane", "libz"): ["libz"],
            },
        )

    def test_release_requires_validation_and_yanks_rejection(self):
        # Valid: 0 requirements and 10 requirements, cross-ecosystem range syntax.
        validation.validate(
            "releases",
            {"package": "app", "version": "1.0.0", "day": 0, "requires": []},
        )
        ten_reqs = [
            {"package": f"dep-{i}", "range": {"introduced": "1.0", "fixed": "2.0"}}
            for i in range(10)
        ]
        validation.validate(
            "releases",
            {
                "ecosystem": "heron",
                "package": "app",
                "version": "1.0",
                "day": 0,
                "requires": ten_reqs,
            },
        )

        # Invalid: 11 requirements, self-requirement, duplicate requirement, bad range, wrong ecosystem version, extra keys.
        bad_releases = [
            {
                "ecosystem": "heron",
                "package": "app",
                "version": "1.0",
                "day": 0,
                "requires": ten_reqs + [{"package": "dep-10", "range": {"introduced": None, "fixed": None}}],
            },
            {
                "package": "app",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "app", "range": {"introduced": None, "fixed": None}}],
            },
            {
                "package": "app",
                "version": "1.0.0",
                "day": 0,
                "requires": [
                    {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
                    {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}},
                ],
            },
            {
                "ecosystem": "heron",
                "package": "app",
                "version": "1.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "2.0", "fixed": "2.0.0"}}],
            },
            {
                "package": "app",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "1.0", "fixed": None}}],
            },
            {
                "package": "app",
                "version": "1.0.0",
                "day": 0,
                "requires": None,
            },
            {
                "package": "app",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"ecosystem": "plain", "package": "libz", "range": {"introduced": None, "fixed": None}}],
            },
        ]
        for bad in bad_releases:
            with self.assertRaises(validation.Error) as ctx:
                validation.validate("releases", bad)
            self.assertEqual(ctx.exception.status, 422)
            self.assertEqual(ctx.exception.code, "validation_failed")

        # Yanks must NOT accept 'requires'.
        with self.assertRaises(validation.Error) as ctx:
            validation.validate(
                "yanks",
                {"package": "app", "version": "1.0.0", "day": 1, "requires": []},
            )
        self.assertEqual(ctx.exception.status, 422)


if __name__ == "__main__":
    unittest.main()
