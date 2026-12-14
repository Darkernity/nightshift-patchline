"""Domain operations for the Exposure service (stage 1)."""
import copy
import re
from bisect import bisect_left, bisect_right, insort
from functools import lru_cache

from validation import Error, check, version, valid_id

_QUERY_KEYS = ("deployment_id", "limit", "after")
_LIMIT_RE = re.compile(r"[0-9]+\Z")
_parse_version = lru_cache(maxsize=65536)(version)


def _copy(value):
    return copy.deepcopy(value)


def _fix_by(severity, opened_day):
    if severity >= 90:
        span = 7
    elif severity >= 70:
        span = 30
    elif severity >= 40:
        span = 90
    else:
        span = 180
    return opened_day + span


def _dep_packages(s, deployment_id):
    cache = s.get("_dep_pkg")
    if cache is None:
        cache = {}
        s["_dep_pkg"] = cache
    mapping = cache.get(deployment_id)
    if mapping is None:
        mapping = {
            item["package"]: item["version"]
            for item in s["deployments"][deployment_id]["packages"]
        }
        cache[deployment_id] = mapping
    return mapping


def _advisory_index(s):
    cache = s.get("_adv_by_pkg")
    if cache is None:
        cache = {}
        for advisory_id, advisory in s["advisories"].items():
            cache.setdefault(advisory["package"], []).append(advisory_id)
        s["_adv_by_pkg"] = cache
    return cache


def _open_index(s):
    cache = s.get("_open_by_dep")
    if cache is None:
        cache = {}
        for deployment_id, advisory_id in s["open"]:
            cache.setdefault(deployment_id, []).append(advisory_id)
        for ids in cache.values():
            ids.sort()
        s["_open_by_dep"] = cache
    return cache


def _summary_changed(s):
    s.pop("_summary_cache", None)


def _record_open(s, deployment_id, advisory_id, day):
    advisory = s["advisories"][advisory_id]
    s["open"][(deployment_id, advisory_id)] = {
        "opened_day": day,
        "fix_by": _fix_by(advisory["severity"], day),
    }
    cache = s.get("_open_by_dep")
    if cache is not None:
        ids = cache.setdefault(deployment_id, [])
        position = bisect_left(ids, advisory_id)
        if position == len(ids) or ids[position] != advisory_id:
            insort(ids, advisory_id)
    _summary_changed(s)


def _record_close(s, deployment_id, advisory_id):
    del s["open"][(deployment_id, advisory_id)]
    cache = s.get("_open_by_dep")
    if cache is not None:
        ids = cache.get(deployment_id)
        if ids is not None:
            position = bisect_left(ids, advisory_id)
            if position < len(ids) and ids[position] == advisory_id:
                ids.pop(position)
            if not ids:
                del cache[deployment_id]
    _summary_changed(s)


def contains(advisory, version_text):
    """Return True when version_text lies in at least one range of advisory."""
    candidate = _parse_version(version_text)
    for interval in advisory["ranges"]:
        introduced = interval.get("introduced")
        fixed = interval.get("fixed")
        if introduced is not None and candidate < _parse_version(introduced):
            continue
        if fixed is not None and candidate >= _parse_version(fixed):
            continue
        return True
    return False


def _apply_releases(s, ident, body):
    package = body["package"]
    version_text = body["version"]
    day = body["day"]
    package_releases = s["releases"].get(package)
    if package_releases is not None and version_text in package_releases:
        raise Error(409, "already_released", "release already exists")
    s["releases"].setdefault(package, {})[version_text] = day
    return {
        "release": {
            "package": package,
            "version": version_text,
            "day": day,
        }
    }


def _apply_advisories(s, ident, body):
    advisory_id = body["advisory_id"]
    if advisory_id in s["advisories"]:
        raise Error(409, "already_exists", "advisory already exists")
    day = body["day"]
    record = {
        "advisory_id": advisory_id,
        "package": body["package"],
        "ranges": [
            {"introduced": item["introduced"], "fixed": item["fixed"]}
            for item in body["ranges"]
        ],
        "severity": body["severity"],
        "likelihood": body["likelihood"],
        "published_day": day,
        "exploited_day": None,
    }
    s["advisories"][advisory_id] = record
    package_index = s.get("_adv_by_pkg")
    if package_index is not None:
        package_index.setdefault(record["package"], []).append(advisory_id)
    for deployment_id in s["deployments"]:
        ran = _dep_packages(s, deployment_id).get(record["package"])
        if ran is not None and contains(record, ran):
            _record_open(s, deployment_id, advisory_id, day)
    return {"advisory": _copy(record)}


def _apply_exploited(s, ident, body):
    advisory = s["advisories"].get(ident)
    if advisory is None:
        raise Error(404, "not_found", "advisory not found")
    if advisory["exploited_day"] is not None:
        raise Error(409, "already_exploited", "advisory already exploited")
    advisory["exploited_day"] = body["day"]
    _summary_changed(s)
    return {"advisory": _copy(advisory)}


def _apply_scans(s, ident, body):
    deployment = s["deployments"].get(ident)
    if deployment is None:
        raise Error(404, "not_found", "deployment not found")
    day = body["day"]
    packages = body["packages"]
    seen = set()
    for item in packages:
        package = item["package"]
        if package in seen:
            raise Error(422, "validation_failed", "duplicate package in scan")
        seen.add(package)
    for item in packages:
        package = item["package"]
        version_text = item["version"]
        released = s["releases"].get(package)
        if released is None or version_text not in released:
            raise Error(409, "unknown_release", "package version was not released")

    old_versions = dict(_dep_packages(s, ident))
    new_versions = {item["package"]: item["version"] for item in packages}
    changed_packages = [
        package for package in set(old_versions) | set(new_versions)
        if old_versions.get(package) != new_versions.get(package)
    ]
    deployment["packages"] = [
        {"package": item["package"], "version": item["version"]}
        for item in sorted(packages, key=lambda entry: entry["package"])
    ]
    deployment["last_scan_day"] = day
    if s.get("_dep_pkg") is not None:
        s["_dep_pkg"][ident] = new_versions

    if changed_packages:
        advisories = s["advisories"]
        package_index = _advisory_index(s)
        for package in changed_packages:
            version_text = new_versions.get(package)
            for advisory_id in package_index.get(package, ()):
                advisory = advisories[advisory_id]
                holds = (
                    version_text is not None
                    and contains(advisory, version_text)
                )
                key = (ident, advisory_id)
                if holds and key not in s["open"]:
                    _record_open(s, ident, advisory_id, day)
                elif not holds and key in s["open"]:
                    _record_close(s, ident, advisory_id)
    return {"deployment": _copy(deployment)}


def _apply_changes(s, ident, body):
    deployment = s["deployments"].get(ident)
    if deployment is None:
        raise Error(404, "not_found", "deployment not found")
    if "criticality" in body:
        deployment["criticality"] = body["criticality"]
    if "windows" in body:
        deployment["windows"] = list(body["windows"])
    _summary_changed(s)
    return {"deployment": _copy(deployment)}


def apply(s, action, ident, body):
    if action == "releases":
        return _apply_releases(s, ident, body)
    if action == "advisories":
        return _apply_advisories(s, ident, body)
    if action == "exploited":
        return _apply_exploited(s, ident, body)
    if action == "scans":
        return _apply_scans(s, ident, body)
    if action == "changes":
        return _apply_changes(s, ident, body)
    raise ValueError("unknown action: %r" % (action,))


def deployment(s, ident):
    record = s["deployments"].get(ident)
    if record is None:
        raise Error(404, "not_found", "deployment not found")
    return _copy(record)


def _query_value(query, key):
    values = query[key]
    if not isinstance(values, list) or len(values) != 1:
        raise Error(422, "validation_failed", "invalid query parameter " + key)
    value = values[0]
    if not isinstance(value, str):
        raise Error(422, "validation_failed", "invalid query parameter " + key)
    return value


def exposures(s, team, query):
    if query is None:
        query = {}
    if not isinstance(query, dict):
        raise Error(422, "validation_failed", "invalid query")
    for key in query:
        if key not in _QUERY_KEYS:
            raise Error(422, "validation_failed", "unknown query parameter")

    deployment_filter = None
    if "deployment_id" in query:
        deployment_filter = _query_value(query, "deployment_id")
        if not valid_id(deployment_filter):
            raise Error(422, "validation_failed", "invalid deployment_id")

    limit = 100
    if "limit" in query:
        raw = _query_value(query, "limit")
        if not _LIMIT_RE.fullmatch(raw):
            raise Error(422, "validation_failed", "invalid limit")
        digits = raw.lstrip("0")
        if len(digits) > 3:
            raise Error(422, "validation_failed", "invalid limit")
        limit = int(digits) if digits else 0
        if limit < 1 or limit > 500:
            raise Error(422, "validation_failed", "invalid limit")

    after_key = None
    if "after" in query:
        raw = _query_value(query, "after")
        parts = raw.split("/")
        if len(parts) != 2 or not valid_id(parts[0]) or not valid_id(parts[1]):
            raise Error(422, "validation_failed", "invalid after cursor")
        after_key = (parts[0], parts[1])

    if deployment_filter is not None:
        record = s["deployments"].get(deployment_filter)
        if record is None:
            raise Error(404, "not_found", "deployment not found")
        if team is not None and record["team_id"] != team:
            raise Error(404, "not_found", "deployment not found")

    open_index = _open_index(s)
    if deployment_filter is not None:
        if deployment_filter in open_index:
            deployment_ids = [deployment_filter]
        else:
            deployment_ids = []
    elif team is None:
        deployment_ids = sorted(open_index)
    else:
        deployments = s["deployments"]
        deployment_ids = sorted(
            deployment_id for deployment_id in open_index
            if deployments[deployment_id]["team_id"] == team
        )

    day = s["day"]
    rows = []
    has_more = False
    for deployment_id in deployment_ids:
        if after_key is not None and deployment_id < after_key[0]:
            continue
        advisory_ids = open_index[deployment_id]
        if after_key is not None and deployment_id == after_key[0]:
            start = bisect_right(advisory_ids, after_key[1])
        else:
            start = 0
        if start >= len(advisory_ids):
            continue
        packages = _dep_packages(s, deployment_id)
        for advisory_id in advisory_ids[start:]:
            advisory = s["advisories"][advisory_id]
            version_text = packages.get(advisory["package"])
            if version_text is None:
                continue
            if len(rows) >= limit:
                has_more = True
                break
            exposure = s["open"][(deployment_id, advisory_id)]
            fix_by = exposure["fix_by"]
            rows.append({
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "package": advisory["package"],
                "version": version_text,
                "opened_day": exposure["opened_day"],
                "fix_by": fix_by,
                "exploited": advisory["exploited_day"] is not None,
                "overdue": day > fix_by,
            })
        if has_more:
            break
    return {"exposures": rows, "has_more": has_more}


def summary(s):
    day = s["day"]
    cache = s.get("_summary_cache")
    if cache is not None and cache["day"] == day:
        return dict(cache["value"])
    open_exposures = 0
    overdue = 0
    exploited_open = 0
    risk = 0
    deployments = s["deployments"]
    advisories = s["advisories"]
    for (deployment_id, advisory_id), exposure in s["open"].items():
        record = deployments.get(deployment_id)
        advisory = advisories.get(advisory_id)
        if record is None or advisory is None:
            continue
        open_exposures += 1
        fix_by = exposure["fix_by"]
        is_overdue = day > fix_by
        exploited_day = advisory["exploited_day"]
        exploited = exploited_day is not None
        if is_overdue:
            overdue += 1
        if exploited:
            exploited_open += 1
        weight = record["criticality"] * advisory["severity"]
        if exploited and exploited_day <= day:
            weight *= 10
        if is_overdue:
            weight *= 5
        risk += weight
    value = {
        "day": day,
        "open_exposures": open_exposures,
        "overdue": overdue,
        "exploited_open": exploited_open,
        "risk": risk,
    }
    s["_summary_cache"] = {"day": day, "value": value}
    return dict(value)
