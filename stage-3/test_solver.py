"""Compare simultaneous plans with complete enumeration on small fleets."""
import itertools
import random
import unittest

from planner import plan
from validation import version


def requirement(name, low=None, high=None):
    return {"package": name, "range": {"introduced": low, "fixed": high}}


def fleet(packages, rules, vulnerable, eco="plain", ids=("d",)):
    records = [{"ecosystem": eco, "package": name, "version": versions[0]}
               for name, versions in packages.items()]
    advisories = {name: {"advisory_id": name, "ecosystem": eco, "package": name,
                         "severity": 95, "likelihood": 0, "exploited_day": None,
                         "ranges": [{"introduced": None, "fixed": packages[name][1]}]}
                  for name in vulnerable}
    return {
        "deployments": {did: {"deployment_id": did, "packages": records,
                              "windows": [0], "criticality": 3} for did in ids},
        "advisories": advisories,
        "open": {(did, name): {"opened_day": 0, "fix_by": 7}
                 for did in ids for name in vulnerable},
        "releases": {(eco, name): dict.fromkeys(versions, 0) for name, versions in packages.items()},
        "requirements": {(eco, name, version(v, eco)): needs for (name, v), needs in rules.items()},
        "yanked": set(), "freezes": {}
    }


class SolverTests(unittest.TestCase):
    def test_two_reverse_dependencies_and_middle_target(self):
        first, middle, last = "1.0.0", "1.1.0", "2.0.0"
        packages = {"p": [first, middle, last], "api": [first, last], "worker": [first, last]}
        rules = {("api", first): [requirement("p", None, middle)],
                 ("worker", first): [requirement("p", None, middle)],
                 ("api", last): [requirement("p", middle)],
                 ("worker", last): [requirement("p", middle, last)]}
        s = fleet(packages, rules, ["p"])
        self.assertEqual(plan(s, {"day": 0, "slots": 2})["upgrades"], [])
        upgrades = plan(s, {"day": 0, "slots": 3})["upgrades"]
        self.assertEqual({u["package"]: u["version"] for u in upgrades},
                         {"p": middle, "api": last, "worker": last})

    def test_mutual_upgrades_share_slots_and_respect_freeze_and_yank(self):
        packages = {"a": ["1", "2.0"], "b": ["1", "2.0"]}
        rules = {("a", "2.0"): [requirement("b", "2")],
                 ("b", "2.0"): [requirement("a", "2")]}
        s = fleet(packages, rules, ["a"], "heron", ("d1", "d2", "d3"))
        s["freezes"]["d3"] = [(0, 0)]
        upgrades = plan(s, {"day": 0, "slots": 2})["upgrades"]
        self.assertEqual({(x["deployment_id"], x["package"]) for x in upgrades},
                         set(itertools.product(["d1", "d2"], ["a", "b"])))
        s["yanked"].add(("heron", "b", "2.0"))
        self.assertEqual(plan(s, {"day": 0, "slots": 2})["upgrades"], [])

    def test_uninstalled_dependency_cannot_be_introduced(self):
        packages = {"p": ["1.0.0", "2.0.0"], "q": ["1.0.0", "2.0.0"]}
        rules = {("p", "2.0.0"): [requirement("missing")],
                 ("q", "1.0.0"): [requirement("unrelated")]}
        s = fleet(packages, rules, ["p"])
        self.assertEqual(plan(s, {"day": 0, "slots": 10})["upgrades"], [])
        del s["requirements"]["plain", "p", (2, 0, 0)]
        self.assertEqual(len(plan(s, {"day": 0, "slots": 1})["upgrades"]), 1)

    def test_long_chain_of_equivalent_choices(self):
        names = [f"p{i}" for i in range(30)]
        versions = ["1", "2", "3", "4"]
        rules = {(parent, v): [requirement(child, "2")]
                 for parent, child in zip(names, names[1:]) for v in versions[1:]}
        state = fleet(dict.fromkeys(names, versions), rules, ["p0"], "heron")
        self.assertEqual(plan(state, {"day": 0, "slots": 29})["upgrades"], [])
        self.assertEqual(len(plan(state, {"day": 0, "slots": 30})["upgrades"]), 30)

    def test_legal_and_maximal_against_enumeration(self):
        rng = random.Random(2026)
        names = ["a", "b", "c", "d"]
        versions = ["1.0.0", "2.0.0", "3.0.0"]
        packages = dict.fromkeys(names, versions)
        for trial in range(140):
            rules = {}
            for p, v in itertools.product(names, versions):
                needs = []
                for q in names + ["missing"]:
                    if q != p and rng.random() < 0.18:
                        low, high = rng.choice([(None, versions[1]), (versions[1], None),
                                                (versions[1], versions[2]), (None, None)])
                        needs.append(requirement(q, low, high))
                rules[p, v] = needs
            vulnerable = set(rng.sample(names, rng.randint(1, len(names))))
            s = fleet(packages, rules, vulnerable)
            slots = rng.randrange(5)
            for p in names:
                if rng.random() < .25:
                    s["yanked"].add(("plain", p, rng.choice(versions)))
            result = plan(s, {"day": 0, "slots": slots})["upgrades"]
            selected = {u["package"]: u["version"] for u in result}
            self.assertEqual(len(selected), len(result))
            self.assertLessEqual(len(result), slots)

            def legal(changes):
                after = {p: changes.get(p, versions[0]) for p in names}
                for p, v in after.items():
                    if p in changes and (v not in versions[1:] or ("plain", p, v) in s["yanked"]):
                        return False
                    for req in rules[p, v]:
                        q, bounds = req["package"], req["range"]
                        if p not in changes and q not in changes:
                            continue
                        if q not in after or (bounds["introduced"] and after[q] < bounds["introduced"]):
                            return False
                        if bounds["fixed"] and after[q] >= bounds["fixed"]:
                            return False
                return True

            self.assertTrue(legal(selected), (trial, selected))
            remaining = [p for p in names if p not in selected]
            for count in range(1, slots - len(selected) + 1):
                for subset in itertools.combinations(remaining, count):
                    if not vulnerable.intersection(subset):
                        continue
                    for values in itertools.product(versions[1:], repeat=count):
                        extended = {**selected, **dict(zip(subset, values))}
                        self.assertFalse(legal(extended), (trial, selected, extended))
