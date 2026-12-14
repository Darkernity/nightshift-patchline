"""History capture and as-of read views for the Exposure service (stage 3)."""
import copy
from bisect import insort


def _copy(value):
    return copy.deepcopy(value)


def _new_history(s):
    return {
        "base": _copy(s.get("deployments", {})),
        "days": {},
        "day_list": [],
        "version": 0,
    }


def _ensure(s):
    h = s.get("_history")
    if h is None:
        h = s.setdefault("_history", _new_history(s))
    return h


def ensure(s):
    _ensure(s)


def _day_entry(h, day):
    entry = h["days"].get(day)
    if entry is None:
        entry = {"deployments": {}, "exposures": {}}
        h["days"][day] = entry
        insort(h["day_list"], day)
    return entry


def record_deployment(s, day, deployment_id, record):
    h = _ensure(s)
    entry = _day_entry(h, day)
    entry["deployments"][deployment_id] = _copy(record)
    h["version"] += 1


def record_exposure(s, day, key, before, after):
    h = _ensure(s)
    entry = _day_entry(h, day)
    changes = entry["exposures"]
    previous = changes.get(key)
    if previous is None:
        before_copy = None if before is None else _copy(before)
    else:
        before_copy = previous["before"]
    after_copy = None if after is None else _copy(after)
    if before_copy == after_copy:
        changes.pop(key, None)
    else:
        changes[key] = {"before": before_copy, "after": after_copy}
    h["version"] += 1


def at(s, day):
    h = s.get("_history")
    if h is not None:
        if h.get("view_day") == day and h.get("view_version") == h["version"]:
            return h["view"]
    view = {
        "day": day,
        "_as_of": day,
        "releases": s.get("releases", {}),
        "requirements": s.get("requirements", {}),
        "advisories": s.get("advisories", {}),
        "yanked": s.get("yanked", set()),
        "freezes": s.get("freezes", {}),
        "deployments": {},
        "open": {},
    }
    if h is None:
        view["deployments"] = _copy(s.get("deployments", {}))
        view["open"] = _copy(s.get("open", {}))
        return view
    deployments = dict(h["base"])
    open_exposures = {}
    for event_day in h["day_list"]:
        if event_day > day:
            break
        entry = h["days"][event_day]
        if entry["deployments"]:
            deployments.update(entry["deployments"])
        for key, pair in entry["exposures"].items():
            after = pair["after"]
            if after is None:
                open_exposures.pop(key, None)
            else:
                open_exposures[key] = after
    view["deployments"] = deployments
    view["open"] = open_exposures
    h["view"] = view
    h["view_day"] = day
    h["view_version"] = h["version"]
    return view
