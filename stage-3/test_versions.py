"""Unit tests for Stage 2 ecosystem version parsing, ordering, and validation."""
import random
import unittest

import validation
import versions


def _ref_crane_cmp_part(a, b):
    """Independent reference comparator directly following the Stage 2 crane spec."""
    def split_runs(s):
        runs = []
        i = 0
        n = len(s)
        while i < n:
            j = i
            while j < n and not s[j].isdigit():
                j += 1
            runs.append(s[i:j])
            k = j
            while k < n and s[k].isdigit():
                k += 1
            runs.append(s[j:k])
            i = k
        return runs

    def char_rank(ch):
        if ch == "~":
            return -1
        if ch == ".":
            return 200
        if ch == "+":
            return 201
        return ord(ch)

    def cmp_nondigit(x, y):
        for i in range(max(len(x), len(y))):
            rx = char_rank(x[i]) if i < len(x) else 0
            ry = char_rank(y[i]) if i < len(y) else 0
            if rx != ry:
                return -1 if rx < ry else 1
        return 0

    ra, rb = split_runs(a), split_runs(b)
    m = max(len(ra), len(rb))
    for idx in range(m):
        xa = ra[idx] if idx < len(ra) else ""
        xb = rb[idx] if idx < len(rb) else ""
        if idx % 2 == 0:
            c = cmp_nondigit(xa, xb)
        else:
            na = int(xa) if xa else 0
            nb = int(xb) if xb else 0
            c = -1 if na < nb else (1 if na > nb else 0)
        if c != 0:
            return c
    return 0


class VersionTests(unittest.TestCase):
    def assertInvalid(self, text, ecosystem="plain"):
        with self.assertRaises(validation.Error) as ctx:
            validation.version(text, ecosystem)
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "validation_failed")

    def assertOrdered(self, ecosystem, ordered_versions):
        keys = [validation.version(v, ecosystem) for v in ordered_versions]
        for i in range(len(keys)):
            for j in range(i + 1, len(keys)):
                self.assertLess(
                    keys[i],
                    keys[j],
                    f"{ecosystem}: expected {ordered_versions[i]!r} < {ordered_versions[j]!r}",
                )
                self.assertGreater(keys[j], keys[i])
                self.assertNotEqual(keys[i], keys[j])

    def assertEquivalent(self, ecosystem, aliases):
        keys = [validation.version(v, ecosystem) for v in aliases]
        for a, ka in zip(aliases, keys):
            for b, kb in zip(aliases, keys):
                self.assertEqual(ka, kb, f"{ecosystem}: expected {a!r} == {b!r}")
                self.assertEqual(hash(ka), hash(kb), f"{ecosystem}: hash mismatch {a!r} vs {b!r}")
                self.assertFalse(ka < kb)
                self.assertFalse(kb < ka)

    def test_exports_and_ecosystem_validation(self):
        self.assertEqual(set(validation.ECOSYSTEMS), {"plain", "wren", "heron", "crane"})
        self.assertIs(validation.version, versions.version)
        self.assertIs(validation.Error, versions.Error)
        self.assertInvalid("1.0.0", "npm")
        self.assertInvalid("1.0.0", "")
        self.assertInvalid("1.0.0", None)
        self.assertInvalid("1.0.0", 123)
        self.assertInvalid(None, "plain")
        self.assertInvalid(123, "plain")
        self.assertInvalid("", "plain")

    def test_plain(self):
        self.assertEqual(validation.version("0.0.0"), (0, 0, 0))
        self.assertEqual(validation.version("1.10.2", "plain"), (1, 10, 2))
        self.assertEqual(
            validation.version("999999999.999999999.999999999", "plain"),
            (999999999, 999999999, 999999999),
        )
        self.assertOrdered("plain", ["0.0.0", "0.0.1", "0.1.0", "1.9.0", "1.10.0"])
        for bad in (
            "1.0",
            "1.0.0.0",
            "01.0.0",
            "1.00.0",
            "1000000000.0.0",
            "1.0.0-rc1",
            "1.0.0+build",
            "1.0.0\n",
            " 1.0.0",
        ):
            self.assertInvalid(bad, "plain")

    def test_wren_order_and_rules(self):
        # Numeric prerelease identifiers are NEWER than alphanumeric ones in wren!
        self.assertOrdered(
            "wren",
            [
                "1.0.0-alpha",
                "1.0.0-alpha.0a",
                "1.0.0-alpha.1a",
                "1.0.0-alpha.beta",
                "1.0.0-alpha.0",
                "1.0.0-alpha.1",
                "1.0.0-alpha.2",
                "1.0.0-alpha.10",
                "1.0.0-beta",
                "1.0.0-rc.1",
                "1.0.0-rc.2",
                "1.0.0-rc.10",
                "1.0.0-z",
                "1.0.0-0",
                "1.0.0-1",
                "1.0.0-2",
                "1.0.0-10",
                "1.0.0",
                "1.0.1-alpha",
                "1.0.1",
            ],
        )
        # Note: in wren, "-" < "0" < "A" < "Z" < "a" < "z" for alphanumeric, and numeric > alphanumeric.
        self.assertOrdered(
            "wren",
            [
                "1.0.0--",
                "1.0.0-0a",
                "1.0.0-A",
                "1.0.0-Z",
                "1.0.0-a",
                "1.0.0-z",
                "1.0.0-0",
                "1.0.0-999999999",
                "1.0.0",
            ],
        )
        # Build metadata ignored for equality and hash.
        self.assertEquivalent(
            "wren",
            ["1.4.0", "1.4.0+exp.7", "1.4.0+001", "1.4.0+2026121401-abc"],
        )
        self.assertEquivalent(
            "wren",
            ["1.4.0-rc.2", "1.4.0-rc.2+exp.7", "1.4.0-rc.2+000000000000"],
        )
        # Length limit 64 inclusive vs 65 rejected.
        v64 = "1.0.0+" + ("a" * 58)
        self.assertEqual(len(v64), 64)
        self.assertEqual(validation.version(v64, "wren"), validation.version("1.0.0", "wren"))
        self.assertInvalid("1.0.0+" + ("a" * 59), "wren")

        for bad in (
            "1.0",
            "01.0.0",
            "1.0.0-",
            "1.0.0+",
            "1.0.0-a..b",
            "1.0.0-.a",
            "1.0.0-a.",
            "1.0.0+a..b",
            "1.0.0+a+b",
            "1.0.0-01",
            "1.0.0-00",
            "1.0.0-1000000000",
            "1.0.0-a_b",
            "1.0.0-a~b",
            "1.0.0\n",
        ):
            self.assertInvalid(bad, "wren")

    def test_heron_order_and_aliases(self):
        self.assertOrdered(
            "heron",
            [
                "0.9",
                "1.0.dev0",
                "1.0.dev2",
                "1.0.dev10",
                "1.0a0",
                "1.0a2",
                "1.0a10",
                "1.0b0",
                "1.0b1",
                "1.0rc0",
                "1.0rc1",
                "1.0",
                "1.0.post0",
                "1.0.post3",
                "1.0.post10",
                "1.0.0.0.1.dev0",
                "1.0.0.0.1",
                "1.1",
                "1!0.1.dev0",
                "1!0.1",
                "2!0",
            ],
        )
        self.assertEquivalent("heron", ["2", "2.0", "2.0.0", "2.0.0.0", "2.0.0.0.0", "0!2.0"])
        self.assertEquivalent("heron", ["0!1.2rc3", "1.2.0rc3", "1.2.0.0.0rc3"])
        self.assertEquivalent("heron", ["1.0.post0", "0!1.0.0.post0"])
        self.assertEquivalent("heron", ["1.0.dev0", "1.0.0.0.dev0"])

        for bad in (
            "",
            "01.0",
            "01!1.0",
            "1.2.3.4.5.6",
            "1.0a",
            "1.0a01",
            "1.0.a1",
            "1.0b00",
            "1.0rc1000000000",
            "1.0post1",
            "1.0dev1",
            "1.0.post1.dev1",
            "1.0a1.post1",
            "1.0-rc1",
            "1.0+local",
            "1!2!3.0",
            "!1.0",
            "1.0RC1",
            "1.0\n",
        ):
            self.assertInvalid(bad, "heron")

    def test_crane_order_aliases_and_fuzz(self):
        self.assertOrdered(
            "crane",
            [
                "0~~",
                "0~",
                "0~rc1",
                "0",
                "0a",
                "0.1",
                "1.0~~",
                "1.0~",
                "1.0~rc1",
                "1.0~rc2",
                "1.0~rc10",
                "1.0-~",
                "1.0-~1",
                "1.0",
                "1.0-1",
                "1.0-2",
                "1.0-10",
                "1.0-A",
                "1.0-Z",
                "1.0-a",
                "1.0-z",
                "1.0-.",
                "1.0-+",
                "1.0a~",
                "1.0a0~",
                "1.0a",
                "1.0a1",
                "1.0.0",
                "1.0+",
                "1.0+dfsg.1",
                "1.2-3",
                "1.10+dfsg.1",
                "1:0.1",
                "2:0.9~rc1-1",
            ],
        )
        self.assertEquivalent(
            "crane",
            ["1.0", "0:1.0", "01.00", "1.0-0", "0:01.00-00", "1.0-000000000"],
        )
        self.assertEquivalent("crane", ["1a", "1a0", "1a00"])
        self.assertEquivalent("crane", ["0", "00", "0:0-0", "000000000-000000000"])
        self.assertEquivalent("crane", ["1.0-~", "1.0-~0", "1.0-~00"])

        for bad in (
            "",
            "a1.0",
            "~1.0",
            ".1.0",
            ":1.0",
            "01:1.0",
            "1:2:3",
            "1.0-",
            "1.0-1-2",
            "1.0_1",
            "1.0000000000",
            "1.0-0000000000",
            "1000000000:1.0",
            "1." + ("a" * 63),  # length 65
            "1.0\n",
        ):
            self.assertInvalid(bad, "crane")

        # Fuzz test 250 random crane parts against independent spec comparator.
        rng = random.Random(2026)
        alphabet = ["0", "1", "2", "00", "01", "10", "a", "b", "A", "Z", ".", "+", "~", "~~"]
        parts = []
        for _ in range(80):
            first = rng.choice(["0", "1", "2", "00", "01", "10"])
            tail = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 5)))
            cand = first + tail
            if len(cand) <= 30:
                try:
                    k = validation.version(cand, "crane")
                    parts.append((cand, k))
                except validation.Error:
                    pass
        for a, ka in parts:
            for b, kb in parts:
                ref = _ref_crane_cmp_part(a, b)
                got = -1 if ka < kb else (1 if ka > kb else 0)
                self.assertEqual(got, ref, f"crane mismatch: {a!r} vs {b!r}")
                if ref == 0:
                    self.assertEqual(hash(ka), hash(kb))

    def test_stage2_request_validation(self):
        # Ecosystems on releases, advisories, scans, yanks.
        validation.validate("releases", {"package": "libz", "version": "1.0.0", "day": 0})
        validation.validate(
            "releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}
        )
        with self.assertRaises(validation.Error):
            validation.validate(
                "releases", {"ecosystem": "plain", "package": "libz", "version": "2.0", "day": 0}
            )
        with self.assertRaises(validation.Error):
            validation.validate(
                "releases", {"ecosystem": "unknown", "package": "libz", "version": "1.0.0", "day": 0}
            )

        # Advisory range with equal aliases in heron/wren/crane must be rejected (not strictly older).
        for eco, v1, v2 in (
            ("heron", "2.0", "2.0.0"),
            ("wren", "1.0.0+a", "1.0.0+b"),
            ("crane", "1.0-0", "0:01.00"),
        ):
            with self.assertRaises(validation.Error):
                validation.validate(
                    "advisories",
                    {
                        "advisory_id": "A1",
                        "ecosystem": eco,
                        "package": "libz",
                        "ranges": [{"introduced": v1, "fixed": v2}],
                        "severity": 50,
                        "likelihood": 100,
                        "day": 0,
                    },
                )

        # Scans allow same package name in different ecosystems, reject duplicate (eco, pkg).
        validation.validate(
            "scans",
            {
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.0~rc1"},
                    {"package": "libz", "version": "1.0.0"},
                ],
            },
        )
        with self.assertRaises(validation.Error):
            validation.validate(
                "scans",
                {
                    "day": 1,
                    "packages": [
                        {"package": "libz", "version": "1.0.0"},
                        {"ecosystem": "plain", "package": "libz", "version": "1.1.0"},
                    ],
                },
            )

        # Yanks validation.
        validation.validate("yanks", {"package": "libz", "version": "1.0.0", "day": 2})
        validation.validate(
            "yanks", {"ecosystem": "crane", "package": "libz", "version": "1:0.9~rc1-1", "day": 2}
        )
        with self.assertRaises(validation.Error):
            validation.validate("yanks", {"package": "libz", "version": "1.0.0", "day": 2, "x": 1})

        # Freezes validation.
        validation.validate("freezes", {"deployment_id": "d1", "from": 5, "until": 5, "day": 5})
        validation.validate("freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10})
        for bad in (
            {"deployment_id": "d1", "from": 9, "until": 15, "day": 10},
            {"deployment_id": "d1", "from": 12, "until": 11, "day": 10},
            {"deployment_id": "d1", "from": True, "until": 15, "day": 0},
            {"deployment_id": "bad/id", "from": 10, "until": 10, "day": 10},
            {"deployment_id": "d1", "from": 10, "until": 10, "day": 10, "extra": 1},
        ):
            with self.assertRaises(validation.Error):
                validation.validate("freezes", bad)


if __name__ == "__main__":
    unittest.main()
