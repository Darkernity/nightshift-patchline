"""Choose a released upgrade using the change in expected exposure cost."""
from bisect import bisect_left
from collections import defaultdict
from functools import lru_cache

from validation import version

number = lru_cache(maxsize=8192)(version)


def targets(releases, advisories):
    """Keep only the newest version for each distinct exposure set.

    The set can only change at a range boundary. Sweeping those boundaries
    avoids a deployments x releases x advisories search on every plan.
    """
    versions = sorted(releases, key=number)
    keys = list(map(number, versions))
    changes = defaultdict(list)
    for name, advisory in advisories.items():
        for interval in advisory["ranges"]:
            start, end = interval["introduced"], interval["fixed"]
            lo = bisect_left(keys, number(start)) if start else 0
            hi = bisect_left(keys, number(end)) if end else len(keys)
            if lo < hi:
                changes[lo].append((name, 1))
                changes[hi].append((name, -1))
    active = defaultdict(int)
    choices = {}
    last = 0
    for pos in sorted(set(changes) | {len(keys)}):
        if pos > last:
            choices[frozenset(active)] = versions[pos - 1]
        for name, delta in changes[pos]:
            active[name] += delta
            if not active[name]:
                del active[name]
        last = pos
    return sorted(((number(v), v, risks) for risks, v in choices.items()), reverse=True)


def cost(advisory, day, deadline=None):
    # Scaled by 1000. Include the chance of exploitation and the impending
    # overdue penalty over the next maintenance week, using integer arithmetic.
    likelihood = 1000 if advisory["exploited_day"] is not None else advisory["likelihood"]
    late_days = min(7, max(0, day + 6 - deadline)) if deadline is not None else 0
    return advisory["severity"] * (1000 + 9 * likelihood) * (7 + 4 * late_days)


def plan(state, body):
    day, slots = body["day"], body["slots"]
    result = {**body, "upgrades": []}
    if not slots:
        return result
    by_package = defaultdict(dict)
    for aid, advisory in state["advisories"].items():
        by_package[advisory["package"]][aid] = advisory
    runs = {}
    groups = defaultdict(dict)
    for (did, aid), exposure in state["open"].items():
        dep = state["deployments"][did]
        if day % 7 not in dep["windows"]:
            continue
        if did not in runs:
            runs[did] = {p["package"]: number(p["version"]) for p in dep["packages"]}
        adv = state["advisories"][aid]
        groups[did, adv["package"]][aid] = cost(adv, day, exposure["fix_by"])

    options = {}
    ranked = []
    for (did, package), weights in groups.items():
        if package not in options:
            advisories = by_package[package]
            base = {k: cost(v, day) for k, v in advisories.items()}
            options[package] = (base, targets(state["releases"][package], advisories))
        base, choices = options[package]
        current = runs[did][package]
        best = None
        for key, text, affected in choices:
            if key <= current:
                break
            closed = weights.keys() - affected
            if not closed:
                continue
            gained = sum(weights[k] for k in closed)
            added = sum(base[k] for k in affected - weights.keys())
            score = (gained - added, gained, len(closed), key, text)
            if best is None or score > best:
                best = score
            if not affected:
                break
        if best:
            dep = state["deployments"][did]
            gap = min((w - day - 1) % 7 + 1 for w in dep["windows"])
            priority = best[0] * dep["criticality"] * (6 + gap)
            ranked.append((-priority, did, package, best[-1]))
    ranked.sort()
    result["upgrades"] = [
        {"deployment_id": did, "package": pkg, "version": target}
        for _, did, pkg, target in ranked[:slots]
    ]
    return result
