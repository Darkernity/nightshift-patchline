"""Domain operations for the Exposure service (stage 2)."""
import copy
import re
from bisect import bisect_left, bisect_right, insort
from functools import lru_cache

import dependencies
import history
from validation import Error, check, version, valid_id

_QUERY_KEYS = ("deployment_id", "limit", "after", "ecosystem")
_LIMIT_RE = re.compile(r"[0-9]+\Z")
_ECOSYSTEMS = frozenset(("plain", "wren", "heron", "crane"))


@lru_cache(maxsize=65536)
def _ver(text, ecosystem):
    return version(text, ecosystem)


def _copy(value):
    return copy.deepcopy(value)


def _eco(body):
    return body.get("ecosystem", "plain")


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
            (item.get("ecosystem", "plain"), item["package"]): item["version"]
            for item in s["deployments"][deployment_id]["packages"]
        }
        cache[deployment_id] = mapping
    return mapping


def _build_advisory_index(s):
    cache = {}
    for advisory_id, advisory in s["advisories"].items():
        package_key = (advisory.get("ecosystem", "plain"), advisory["package"])
        cache.setdefault(package_key, []).append(advisory_id)
    return cache


def _advisory_index(s):
    cache = s.get("_adv_by_pkg")
    if cache is None:
        cache = _build_advisory_index(s)
        s["_adv_by_pkg"] = cache
    return cache


def _build_release_index(s):
    cache = {}
    for (ecosystem, package), versions in s["releases"].items():
        bucket = cache.setdefault((ecosystem, package), {})
        for text in versions:
            bucket[_ver(text, ecosystem)] = text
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
    key = (deployment_id, advisory_id)
    record = {
        "opened_day": day,
        "fix_by": _fix_by(advisory["severity"], day),
    }
    s["open"][key] = record
    cache = s.get("_open_by_dep")
    if cache is not None:
        ids = cache.setdefault(deployment_id, [])
        position = bisect_left(ids, advisory_id)
        if position == len(ids) or ids[position] != advisory_id:
            insort(ids, advisory_id)
    _summary_changed(s)


def _record_close(s, deployment_id, advisory_id, day):
    key = (deployment_id, advisory_id)
    if key in s["open"]:
        del s["open"][key]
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
    ecosystem = advisory.get("ecosystem", "plain")
    candidate = _ver(version_text, ecosystem)
    for interval in advisory["ranges"]:
        introduced = interval.get("introduced")
        fixed = interval.get("fixed")
        if introduced is not None and candidate < _ver(introduced, ecosystem):
            continue
        if fixed is not None and candidate >= _ver(fixed, ecosystem):
            continue
        return True
    return False


def _apply_releases(s, ident, body):
    ecosystem = _eco(body)
    package = body["package"]
    version_text = body["version"]
    day = body["day"]
    package_key = (ecosystem, package)
    version_key = _ver(version_text, ecosystem)
    cache = s.get("_release_keys")
    pending = cache is None
    if pending:
        cache = _build_release_index(s)
    bucket = cache.get(package_key, {})
    if version_key in bucket:
        raise Error(409, "already_released", "release already exists")
    requires = [
        {
            "package": item["package"],
            "range": {
                "introduced": item["range"]["introduced"],
                "fixed": item["range"]["fixed"],
            },
        }
        for item in body.get("requires", [])
    ]
    if pending:
        s["_release_keys"] = cache
    cache.setdefault(package_key, {})[version_key] = version_text
    s["releases"].setdefault(package_key, {})[version_text] = day
    s.setdefault("requirements", {})[
        (ecosystem, package, version_key)
    ] = _copy(requires)
    return {
        "release": {
            "ecosystem": ecosystem,
            "package": package,
            "version": version_text,
            "day": day,
            "requires": _copy(requires),
        }
    }


def _apply_advisories(s, ident, body):
    advisory_id = body["advisory_id"]
    if advisory_id in s["advisories"]:
        raise Error(409, "already_exists", "advisory already exists")
    day = body["day"]
    ecosystem = _eco(body)
    package = body["package"]
    record = {
        "advisory_id": advisory_id,
        "ecosystem": ecosystem,
        "package": package,
        "ranges": [
            {"introduced": item["introduced"], "fixed": item["fixed"]}
            for item in body["ranges"]
        ],
        "severity": body["severity"],
        "likelihood": body["likelihood"],
        "published_day": day,
        "exploited_day": None,
        "amended_day": None,
        "withdrawn_day": None,
    }
    history.ensure(s)
    s["advisories"][advisory_id] = record
    package_index = s.get("_adv_by_pkg")
    if package_index is not None:
        package_index.setdefault((ecosystem, package), []).append(advisory_id)
    for deployment_id in s["deployments"]:
        ran = _dep_packages(s, deployment_id).get((ecosystem, package))
        if ran is not None and contains(record, ran):
            _record_open(s, deployment_id, advisory_id, day)
    history.record(s, "advisories", ident, body)
    return {"advisory": _copy(record)}


def _apply_exploited(s, ident, body):
    advisory = s["advisories"].get(ident)
    if advisory is None:
        raise Error(404, "not_found", "advisory not found")
    if advisory.get("withdrawn_day") is not None:
        raise Error(409, "withdrawn", "advisory was withdrawn")
    if advisory["exploited_day"] is not None:
        raise Error(409, "already_exploited", "advisory already exploited")
    since = body.get("since")
    if since is not None and since < advisory["published_day"]:
        raise Error(409, "before_publication",
                    "exploitation cannot predate publication")
    history.ensure(s)
    advisory["exploited_day"] = body["day"] if since is None else since
    _summary_changed(s)
    history.record(s, "exploited", ident, body)
    return {"advisory": _copy(advisory)}


def _apply_amendments(s, ident, body):
    advisory = s["advisories"].get(ident)
    if advisory is None:
        raise Error(404, "not_found", "advisory not found")
    if advisory.get("withdrawn_day") is not None:
        raise Error(409, "withdrawn", "advisory was withdrawn")
    day = body["day"]
    history.ensure(s)
    if "ranges" in body:
        advisory["ranges"] = [
            {"introduced": item["introduced"], "fixed": item["fixed"]}
            for item in body["ranges"]
        ]
    if "severity" in body:
        advisory["severity"] = body["severity"]
    advisory["amended_day"] = day
    _refresh_advisory_live(s, ident, day)
    _summary_changed(s)
    history.record(s, "amendments", ident, body)
    return {"advisory": _copy(advisory)}


def _apply_withdrawal(s, ident, body):
    advisory = s["advisories"].get(ident)
    if advisory is None:
        raise Error(404, "not_found", "advisory not found")
    if advisory.get("withdrawn_day") is not None:
        raise Error(409, "withdrawn", "advisory was withdrawn")
    day = body["day"]
    history.ensure(s)
    advisory["withdrawn_day"] = day
    for deployment_id, advisory_id in list(s["open"]):
        if advisory_id == ident:
            _record_close(s, deployment_id, advisory_id, day)
    _summary_changed(s)
    history.record(s, "withdrawal", ident, body)
    return {"advisory": _copy(advisory)}


def _apply_acceptances(s, ident, body):
    deployment_id = body["deployment_id"]
    advisory_id = body["advisory_id"]
    day = body["day"]
    until = body["until"]
    if deployment_id not in s["deployments"]:
        raise Error(404, "not_found", "deployment not found")
    if (deployment_id, advisory_id) not in s["open"]:
        raise Error(409, "not_exposed",
                    "deployment has no open exposure to advisory")
    history.ensure(s)
    acceptances = s.get("acceptances")
    if acceptances is None:
        acceptances = {}
        s["acceptances"] = acceptances
    acceptances.setdefault(
        (deployment_id, advisory_id), []).append((day, until))
    _summary_changed(s)
    history.record(s, "acceptances", ident, body)
    return {
        "acceptance": {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "from": day,
            "until": until,
        }
    }


def _apply_scans(s, ident, body):
    deployment = s["deployments"].get(ident)
    if deployment is None:
        raise Error(404, "not_found", "deployment not found")
    day = body["day"]
    packages = body["packages"]
    seen = set()
    for item in packages:
        package_key = (item.get("ecosystem", "plain"), item["package"])
        if package_key in seen:
            raise Error(422, "validation_failed", "duplicate package in scan")
        seen.add(package_key)

    cache = s.get("_release_keys")
    pending = cache is None
    if pending:
        cache = _build_release_index(s)
    for item in packages:
        ecosystem = item.get("ecosystem", "plain")
        package_key = (ecosystem, item["package"])
        released = cache.get(package_key, {})
        if _ver(item["version"], ecosystem) not in released:
            raise Error(409, "unknown_release", "package version was not released")

    old_versions = dict(_dep_packages(s, ident))
    new_versions = {
        (item.get("ecosystem", "plain"), item["package"]): item["version"]
        for item in packages
    }
    changed_packages = [
        package_key for package_key in set(old_versions) | set(new_versions)
        if old_versions.get(package_key) != new_versions.get(package_key)
    ]
    if pending:
        s["_release_keys"] = cache
    history.ensure(s)
    deployment["packages"] = [
        {
            "ecosystem": item.get("ecosystem", "plain"),
            "package": item["package"],
            "version": item["version"],
        }
        for item in sorted(
            packages,
            key=lambda entry: (
                entry.get("ecosystem", "plain"),
                entry["package"],
            ),
        )
    ]
    deployment["last_scan_day"] = day
    if s.get("_dep_pkg") is not None:
        s["_dep_pkg"][ident] = new_versions

    if changed_packages:
        advisories = s["advisories"]
        package_index = _advisory_index(s)
        for package_key in changed_packages:
            version_text = new_versions.get(package_key)
            for advisory_id in package_index.get(package_key, ()):
                advisory = advisories[advisory_id]
                holds = (
                    advisory.get("withdrawn_day") is None
                    and version_text is not None
                    and contains(advisory, version_text)
                )
                key = (ident, advisory_id)
                if holds and key not in s["open"]:
                    _record_open(s, ident, advisory_id, day)
                elif not holds and key in s["open"]:
                    _record_close(s, ident, advisory_id, day)
    history.record(s, "scans", ident, body)
    s.pop("_open_by_dep", None)
    s.pop("_dep_pkg", None)
    s.pop("_summary_cache", None)
    return {"deployment": _copy(s["deployments"][ident])}


def _apply_changes(s, ident, body):
    deployment = s["deployments"].get(ident)
    if deployment is None:
        raise Error(404, "not_found", "deployment not found")
    day = body["day"]
    history.ensure(s)
    if "criticality" in body:
        deployment["criticality"] = body["criticality"]
    if "windows" in body:
        deployment["windows"] = list(body["windows"])
    _summary_changed(s)
    history.record(s, "changes", ident, body)
    return {"deployment": _copy(deployment)}


def _apply_yanks(s, ident, body):
    ecosystem = _eco(body)
    package = body["package"]
    version_text = body["version"]
    day = body["day"]
    package_key = (ecosystem, package)
    cache = s.get("_release_keys")
    pending = cache is None
    if pending:
        cache = _build_release_index(s)
    released = cache.get(package_key, {}).get(_ver(version_text, ecosystem))
    if released is None:
        raise Error(409, "unknown_release", "package version was not released")
    triple = (ecosystem, package, released)
    yanked = s.get("yanked")
    if yanked is not None and triple in yanked:
        raise Error(409, "already_yanked", "release already yanked")
    if pending:
        s["_release_keys"] = cache
    if yanked is None:
        yanked = set()
        s["yanked"] = yanked
    yanked.add(triple)
    return {
        "yank": {
            "ecosystem": ecosystem,
            "package": package,
            "version": released,
            "day": day,
        }
    }


def _apply_freezes(s, ident, body):
    deployment_id = body["deployment_id"]
    if deployment_id not in s["deployments"]:
        raise Error(404, "not_found", "deployment not found")
    from_day = body["from"]
    until_day = body["until"]
    day = body["day"]
    freezes = s.get("freezes")
    if freezes is None:
        freezes = {}
        s["freezes"] = freezes
    freezes.setdefault(deployment_id, []).append((from_day, until_day))
    return {
        "freeze": {
            "deployment_id": deployment_id,
            "from": from_day,
            "until": until_day,
            "day": day,
        }
    }


def apply(s, action, ident, body):
    if action == "releases":
        return _apply_releases(s, ident, body)
    if action == "advisories":
        return _apply_advisories(s, ident, body)
    if action == "exploited":
        return _apply_exploited(s, ident, body)
    if action == "amendments":
        return _apply_amendments(s, ident, body)
    if action == "withdrawal":
        return _apply_withdrawal(s, ident, body)
    if action == "acceptances":
        return _apply_acceptances(s, ident, body)
    if action == "scans":
        return _apply_scans(s, ident, body)
    if action == "changes":
        return _apply_changes(s, ident, body)
    if action == "yanks":
        return _apply_yanks(s, ident, body)
    if action == "freezes":
        return _apply_freezes(s, ident, body)
    raise ValueError("unknown action: %r" % (action,))


def at(s, day, known=None):
    return history.at(s, day, known)


def accepted_until(s, deployment_id, advisory_id, day):
    acceptances = s.get("acceptances") or {}
    best = None
    for start, until in acceptances.get((deployment_id, advisory_id), ()):
        if start <= day <= until and (best is None or until > best):
            best = until
    return best


def _refresh_advisory_live(s, advisory_id, day):
    advisory = s["advisories"][advisory_id]
    ecosystem = advisory.get("ecosystem", "plain")
    package_key = (ecosystem, advisory["package"])
    withdrawn = advisory.get("withdrawn_day") is not None
    for deployment_id in s["deployments"]:
        version_text = _dep_packages(s, deployment_id).get(package_key)
        holds = (
            not withdrawn
            and version_text is not None
            and contains(advisory, version_text)
        )
        key = (deployment_id, advisory_id)
        if holds:
            if key in s["open"]:
                s["open"][key]["fix_by"] = _fix_by(
                    advisory["severity"], s["open"][key]["opened_day"])
            else:
                _record_open(s, deployment_id, advisory_id, day)
        elif key in s["open"]:
            _record_close(s, deployment_id, advisory_id, day)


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


def exposure_filters(query):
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

    ecosystem_filter = None
    if "ecosystem" in query:
        ecosystem_filter = _query_value(query, "ecosystem")
        if ecosystem_filter not in _ECOSYSTEMS:
            raise Error(422, "validation_failed", "invalid ecosystem")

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

    return deployment_filter, ecosystem_filter, limit, after_key


def exposures(s, team, query):
    deployment_filter, ecosystem_filter, limit, after_key = exposure_filters(
        query)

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
    cutoff = s.get("_as_of")
    deployments = s["deployments"]
    origins_cache = {}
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
        origins = origins_cache.get(deployment_id)
        if origins is None:
            origins = dependencies.origins(
                s, deployments[deployment_id])
            origins_cache[deployment_id] = origins
        for advisory_id in advisory_ids[start:]:
            advisory = s["advisories"][advisory_id]
            ecosystem = advisory.get("ecosystem", "plain")
            if ecosystem_filter is not None and ecosystem != ecosystem_filter:
                continue
            package_key = (ecosystem, advisory["package"])
            version_text = packages.get(package_key)
            if version_text is None:
                continue
            if len(rows) >= limit:
                has_more = True
                break
            exposure = s["open"][(deployment_id, advisory_id)]
            fix_by = _fix_by(advisory["severity"], exposure["opened_day"])
            accepted = accepted_until(
                s, deployment_id, advisory_id, day)
            exploited_day = advisory["exploited_day"]
            exploited = (
                exploited_day is not None
                and (cutoff is None or exploited_day <= cutoff)
            )
            rows.append({
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "ecosystem": ecosystem,
                "package": advisory["package"],
                "version": version_text,
                "opened_day": exposure["opened_day"],
                "fix_by": fix_by,
                "exploited": exploited,
                "overdue": (accepted is None) and day > fix_by,
                "accepted_until": accepted,
                "via": list(origins.get(package_key, ())),
            })
        if has_more:
            break
    return {"exposures": rows, "has_more": has_more}


def summary(s):
    day = s["day"]
    cutoff = s.get("_as_of")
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
        fix_by = _fix_by(advisory["severity"], exposure["opened_day"])
        accepted = accepted_until(
            s, deployment_id, advisory_id, day)
        is_overdue = accepted is None and day > fix_by
        exploited_day = advisory["exploited_day"]
        exploited = (
            exploited_day is not None
            and (cutoff is None or exploited_day <= cutoff)
        )
        if is_overdue:
            overdue += 1
        if exploited:
            exploited_open += 1
        if accepted is not None:
            continue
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
