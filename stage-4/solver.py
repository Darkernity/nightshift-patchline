"""Find a dependency-compatible extension of a deployment's fixed upgrades.

All decisions are simultaneous. Unrelated broken requirements in the last
scan are allowed. A broken edge incident to a changed package forces its
other endpoint to change too. Branch only on these forced endpoints.
"""
from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache

from domain import accepted_until, contains
from validation import version

order = lru_cache(maxsize=16384)(version)


def inside(key, bounds):
    lo, hi = bounds
    return (lo is None or key >= lo) and (hi is None or key < hi)


class Catalog:
    def __init__(self, state, day):
        self.day = day
        self.state = state
        self.available = {}
        for (eco, name), versions in state["releases"].items():
            self.available[eco, name] = sorted(
                ((order(text, eco), text) for text in versions
                 if (eco, name, text) not in state["yanked"]), reverse=True)
        self.rules = {}
        boundaries = defaultdict(set)
        for release, needs in state["requirements"].items():
            if not needs:
                continue
            eco = release[0]
            self.rules[release] = {
                item["package"]: tuple(order(bound, eco) if bound else None
                                       for bound in (item["range"]["introduced"], item["range"]["fixed"]))
                for item in needs
            }
            for target, interval in self.rules[release].items():
                boundaries[eco, target].update(end for end in interval if end is not None)
        # For dependency feasibility, versions with identical outgoing rules
        # and the same position relative to every incoming bound are equivalent.
        # Keep costs and exposure closure separate when choosing representatives.
        self.classes = {}
        for (eco, name), versions in self.available.items():
            cuts = sorted(boundaries[eco, name])
            group = {}
            for key, text in versions:
                outgoing = self.rules.get((eco, name, key), {})
                signature = bisect_right(cuts, key), tuple(sorted(outgoing.items()))
                self.classes[eco, name, text] = group.setdefault(signature, len(group))
        self.advisories = defaultdict(list)
        for aid, adv in state["advisories"].items():
            if adv.get("withdrawn_day") is None:
                self.advisories[adv["ecosystem"], adv["package"]].append((aid, adv))


class Deployment:
    """One deployment and ecosystem. A package occurs at most once in a solution."""
    def __init__(self, catalog, did, eco, paid):
        self.catalog, self.did, self.eco, self.paid = catalog, did, eco, paid
        self.current = {p["package"]: order(p["version"], eco)
                        for p in catalog.state["deployments"][did]["packages"] if p["ecosystem"] == eco}
        self.incoming = defaultdict(list)
        for parent, key in self.current.items():
            for child, bounds in self.needs(parent, key).items():
                self.incoming[child].append((parent, bounds))
        self.fixed = {}

    def needs(self, name, key):
        return self.catalog.rules.get((self.eco, name, key), {})

    def options(self, name, budget, preferred=None, advisories=()):
        choices = {}
        for key, text in self.catalog.available[self.eco, name]:
            if key <= self.current[name]:
                break
            cost = int(self.eco == "plain" or (self.eco, name, text) not in self.paid)
            if cost > budget:
                continue
            group = self.catalog.classes[self.eco, name, text], cost
            if group in choices and text != preferred:
                continue
            if preferred is not None and text != preferred:
                if not any(not contains(adv, text) for adv in advisories):
                    continue
            choices[group] = cost, key, text
        return choices.values()

    def repair(self, changes, budget):
        """Return an extension satisfying every touched edge, or None."""
        forced = set()
        bounds = defaultdict(list)
        for name, (key, _) in changes.items():
            # Requirements of the candidate release replace its old ones.
            for child, interval in self.needs(name, key).items():
                if child not in self.current:
                    return None
                if child in changes:
                    if not inside(changes[child][0], interval):
                        return None
                else:
                    bounds[child].append(interval)
                    if not inside(self.current[child], interval):
                        forced.add(child)
            # A parent that stays put must accept the new version.
            for parent, interval in self.incoming[name]:
                if parent not in changes and not inside(key, interval):
                    forced.add(parent)
        if not forced:
            return changes.copy()

        # Prefer the most constrained variable. Slot costs are additive here
        # because every candidate within a deployment names a different package.
        cheapest = 0
        choice = None
        for name in sorted(forced):
            options = []
            for cost, key, text in self.options(name, budget):
                if not all(inside(key, b) for b in bounds[name]):
                    continue
                if any(child not in self.current or
                       (child in changes and not inside(changes[child][0], b))
                       for child, b in self.needs(name, key).items()):
                    continue
                options.append((cost, key, text))
            if not options:
                return None
            cheapest += min(item[0] for item in options)
            if cheapest > budget:
                return None
            if choice is None or len(options) < len(choice[1]):
                choice = name, options

        name, options = choice
        for cost, key, text in sorted(options, key=lambda option: option[0]):
            changes[name] = key, text
            solution = self.repair(changes, budget - cost)
            del changes[name]
            if solution is not None:
                return solution
        return None

    def extend(self, name, preferred, budget):
        if name in self.fixed:
            return []
        advisories = [adv for aid, adv in self.catalog.advisories[self.eco, name]
                      if (self.did, aid) in self.catalog.state["open"] and
                      accepted_until(self.catalog.state, self.did, aid, self.catalog.day) is None]
        options = sorted(self.options(name, budget, preferred, advisories),
                         key=lambda o: (o[0], o[2] != preferred))
        # First try a single additional slot, then allow a joint upgrade.
        for limit in ([1, budget] if budget > 1 else [budget]):
            for cost, key, text in options:
                changes = {**self.fixed, name: (key, text)}
                answer = self.repair(changes, limit - cost)
                if answer is not None:
                    additions = [(p, answer[p][1]) for p in sorted(answer.keys() - self.fixed.keys())]
                    self.fixed = answer
                    return additions
        return []


def resolve(state, slots, ranked, day):
    catalog = Catalog(state, day)
    paid, deployments, upgrades = set(), {}, []
    for _, _, eco, name, preferred, ids in ranked:
        for did in ids:
            if len(paid) == slots and eco == "plain":
                continue
            if (did, eco) not in deployments:
                deployments[did, eco] = Deployment(catalog, did, eco, paid)
            solver = deployments[did, eco]
            for package, text in solver.extend(name, preferred, slots - len(paid)):
                slot = (eco, package, text)
                paid.add(slot + (did,) if eco == "plain" else slot)
                upgrades.append({"deployment_id": did, "ecosystem": eco,
                                 "package": package, "version": text})
    return upgrades
