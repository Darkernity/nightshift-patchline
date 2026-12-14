"""Choose a released upgrade using the change in expected exposure cost."""
from bisect import bisect_left
from collections import defaultdict
from functools import lru_cache

from validation import version
from domain import accepted_until
from solver import resolve

number = lru_cache(maxsize=8192)(version)


def targets(releases, advisories, ecosystem='plain'):
    """Walk newest first, recording only entries to and exits from ranges.

    Reference counts collapse overlapping ranges of one advisory. Every
    version between two changes has the same effect, so keep the newest.
    """
    def order(text):
        return number(text, ecosystem)

    versions = sorted(releases, key=order)
    if not versions:
        return []
    keys = list(map(order, versions))
    changes = defaultdict(list)
    for name, advisory in advisories.items():
        for interval in advisory["ranges"]:
            start, end = interval["introduced"], interval["fixed"]
            lo = bisect_left(keys, order(start)) if start else 0
            hi = bisect_left(keys, order(end)) if end else len(keys)
            if lo < hi:
                changes[hi - 1].append((name, 1))
                if lo:
                    changes[lo - 1].append((name, -1))
    active = defaultdict(int)
    choices = []
    for pos in sorted(set(changes) | {len(keys) - 1}, reverse=True):
        deltas = []
        for name, delta in changes[pos]:
            active[name] += delta
            if not active[name]:
                del active[name]
                deltas.append((name, -1))
            elif active[name] == 1 and delta > 0:
                deltas.append((name, 1))
        choices.append((keys[pos], versions[pos], deltas))
        if not active:
            break
    return choices


def choose(base, choices, current, weights):
    # Start as though all open exposures close, then adjust that total
    # once per range boundary instead of rescoring each advisory at each release.
    best = None
    gained, closed, added = sum(weights.values()), len(weights), 0
    for key, text, deltas in choices:
        if key <= current:
            break
        for aid, direction in deltas:
            if aid in weights:
                gained -= direction * weights[aid]
                closed -= direction
            else:
                added += direction * base[aid]
        if closed:
            score = (gained - added, gained, closed, key, text)
            if best is None or score > best:
                best = score
    return best


def cost(advisory, day, deadline=None):
    # Scaled by 1000. Include the chance of exploitation and the impending
    # overdue penalty over the next maintenance week, using integer arithmetic.
    likelihood = 1000 if advisory["exploited_day"] is not None else advisory["likelihood"]
    late_days = min(7, max(0, day + 6 - deadline)) if deadline is not None else 0
    return advisory["severity"] * (1000 + 9 * likelihood) * (7 + 4 * late_days)


def package(record):
    return record.get("ecosystem", "plain"), record["package"]


def eligible(state, did, day):
    return (day % 7 in state["deployments"][did]["windows"]
            and not any(start <= day <= end for start, end in state.get("freezes", {}).get(did, ())))


def candidates(state, day):
    by_package = defaultdict(dict)
    for aid, advisory in state["advisories"].items():
        if advisory.get("withdrawn_day") is None:
            by_package[package(advisory)][aid] = advisory
    runs = {}
    for did, dep in state["deployments"].items():
        if eligible(state, did, day):
            runs[did] = {package(p): number(p["version"], package(p)[0]) for p in dep["packages"]}

    groups = defaultdict(dict)
    for (did, aid), exposure in state["open"].items():
        if did in runs and accepted_until(state, did, aid, day) is None:
            adv = state["advisories"][aid]
            groups[did, package(adv)][aid] = cost(adv, day, exposure["fix_by"])

    options = {}
    for (did, pkg), weights in groups.items():
        eco, name = pkg
        if pkg not in options:
            advisories = by_package[pkg]
            base = {k: cost(v, day) for k, v in advisories.items()}
            releases = [text for text in state["releases"][pkg]
                        if (eco, name, text) not in state.get("yanked", ())]
            options[pkg] = (base, targets(releases, advisories, eco))
        base, choices = options[pkg]
        best = choose(base, choices, runs[did][pkg], weights)
        if best:
            dep = state["deployments"][did]
            gap = min((w - day - 1) % 7 + 1 for w in dep["windows"])
            priority = best[0] * dep["criticality"] * (6 + gap)
            yield priority, did, eco, name, best[-1]


def plan(state, body):
    day, slots = body["day"], body["slots"]
    upgrades = []
    if slots:
        # A single canonical release text represents each equivalent version.
        # Group best per-deployment choices before taking the highest-value slots.
        batches = defaultdict(list)
        for priority, did, eco, name, target in candidates(state, day):
            key = (eco, name, target, did if eco == "plain" else "")
            batches[key].append((priority, did))
        ranked = []
        for (eco, name, target, _), members in batches.items():
            priority = sum(value for value, _ in members)
            ids = sorted(did for _, did in members)
            ranked.append((-priority, ids[0], eco, name, target, ids))
        ranked.sort()
        if any(state.get("requirements", {}).values()):
            return {**body, "upgrades": resolve(state, slots, ranked, day)}
        for _, _, eco, name, target, ids in ranked[:slots]:
            upgrades.extend({"deployment_id": did, "ecosystem": eco,
                             "package": name, "version": target} for did in ids)
    return {**body, "upgrades": upgrades}
