"""Domain operations for the Exposure service (stage 1)."""
import copy
import re

from validation import Error, check, version, valid_id

_QUERY_KEYS = ("deployment_id", "limit", "after")
_LIMIT_RE = re.compile(r"[0-9]+\Z")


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


def _run_version(deployment, package):
    for item in deployment["packages"]:
        if item["package"] == package:
            return item["version"]
    return None


def contains(advisory, version_text):
    """Return True when version_text lies in at least one range of advisory."""
    candidate = version(version_text)
    for interval in advisory["ranges"]:
        introduced = interval.get("introduced")
        fixed = interval.get("fixed")
        if introduced is not None and candidate < version(introduced):
            continue
        if fixed is not None and candidate >= version(fixed):
            continue
        return True
    return False


def _open_exposure(s, deployment_id, advisory_id, day):
    advisory = s["advisories"][advisory_id]
    s["open"][(deployment_id, advisory_id)] = {
        "opened_day": day,
        "fix_by": _fix_by(advisory["severity"], day),
    }


def _recompute_deployment(s, deployment_id, day):
    deployment = s["deployments"][deployment_id]
    for advisory_id, advisory in s["advisories"].items():
        ran = _run_version(deployment, advisory["package"])
        holds = ran is not None and contains(advisory, ran)
        key = (deployment_id, advisory_id)
        if holds and key not in s["open"]:
            _open_exposure(s, deployment_id, advisory_id, day)
        elif not holds and key in s["open"]:
            del s["open"][key]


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
    for deployment_id, deployment in s["deployments"].items():
        ran = _run_version(deployment, record["package"])
        if ran is not None and contains(record, ran):
            _open_exposure(s, deployment_id, advisory_id, day)
    return {"advisory": _copy(record)}


def _apply_exploited(s, ident, body):
    advisory = s["advisories"].get(ident)
    if advisory is None:
        raise Error(404, "not_found", "advisory not found")
    if advisory["exploited_day"] is not None:
        raise Error(409, "already_exploited", "advisory already exploited")
    advisory["exploited_day"] = body["day"]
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
    replacement = [
        {"package": item["package"], "version": item["version"]}
        for item in sorted(packages, key=lambda entry: entry["package"])
    ]
    deployment["packages"] = replacement
    deployment["last_scan_day"] = day
    _recompute_deployment(s, ident, day)
    return {"deployment": _copy(deployment)}


def _apply_changes(s, ident, body):
    deployment = s["deployments"].get(ident)
    if deployment is None:
        raise Error(404, "not_found", "deployment not found")
    if "criticality" in body:
        deployment["criticality"] = body["criticality"]
    if "windows" in body:
        deployment["windows"] = list(body["windows"])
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
        raw = _query_value(query, "deployment_id")
        if not valid_id(raw):
            raise Error(422, "validation_failed", "invalid deployment_id")
        record = s["deployments"].get(raw)
        if record is None:
            raise Error(404, "not_found", "deployment not found")
        if team is not None and record["team_id"] != team:
            raise Error(404, "not_found", "deployment not found")
        deployment_filter = raw

    limit = 100
    if "limit" in query:
        raw = _query_value(query, "limit")
        if not _LIMIT_RE.fullmatch(raw):
            raise Error(422, "validation_failed", "invalid limit")
        limit = int(raw)
        if limit < 1 or limit > 500:
            raise Error(422, "validation_failed", "invalid limit")

    after_key = None
    if "after" in query:
        raw = _query_value(query, "after")
        parts = raw.split("/")
        if len(parts) != 2 or not valid_id(parts[0]) or not valid_id(parts[1]):
            raise Error(422, "validation_failed", "invalid after cursor")
        after_key = (parts[0], parts[1])

    day = s["day"]
    rows = []
    for (deployment_id, advisory_id), exposure in s["open"].items():
        record = s["deployments"].get(deployment_id)
        if record is None:
            continue
        if team is not None and record["team_id"] != team:
            continue
        if deployment_filter is not None and deployment_id != deployment_filter:
            continue
        advisory = s["advisories"][advisory_id]
        version_text = _run_version(record, advisory["package"])
        if version_text is None:
            continue
        key = (deployment_id, advisory_id)
        if after_key is not None and key <= after_key:
            continue
        fix_by = exposure["fix_by"]
        rows.append((
            key,
            {
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "package": advisory["package"],
                "version": version_text,
                "opened_day": exposure["opened_day"],
                "fix_by": fix_by,
                "exploited": advisory["exploited_day"] is not None,
                "overdue": day > fix_by,
            },
        ))
    rows.sort(key=lambda entry: entry[0])
    page = rows[:limit]
    has_more = len(rows) > limit
    return {
        "exposures": [item for _, item in page],
        "has_more": has_more,
    }


def summary(s):
    day = s["day"]
    open_exposures = 0
    overdue = 0
    exploited_open = 0
    risk = 0
    for (deployment_id, advisory_id), exposure in s["open"].items():
        record = s["deployments"].get(deployment_id)
        advisory = s["advisories"].get(advisory_id)
        if record is None or advisory is None:
            continue
        open_exposures += 1
        fix_by = exposure["fix_by"]
        is_overdue = day > fix_by
        exploited = advisory["exploited_day"] is not None
        if is_overdue:
            overdue += 1
        if exploited:
            exploited_open += 1
        weight = record["criticality"] * advisory["severity"]
        if exploited and advisory["exploited_day"] <= day:
            weight *= 10
        if is_overdue:
            weight *= 5
        risk += weight
    return {
        "day": day,
        "open_exposures": open_exposures,
        "overdue": overdue,
        "exploited_open": exploited_open,
        "risk": risk,
    }
