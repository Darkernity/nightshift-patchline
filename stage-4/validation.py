"""Request and primitive validation for Exposure Stage 3."""
import re

from versions import ECOSYSTEMS, Error, check, version

_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}", re.ASCII)
_PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}", re.ASCII)

_ROLES = frozenset(("feed", "scanner"))
_ECOSYSTEM_SET = frozenset(ECOSYSTEMS)


def valid_id(text):
    """Return True if text is a valid team, deployment, or advisory id."""
    return isinstance(text, str) and _ID_RE.fullmatch(text) is not None


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _check_int(value, low=None, high=None):
    check(_is_int(value))
    if low is not None:
        check(value >= low)
    if high is not None:
        check(value <= high)


def _check_day(value):
    _check_int(value, low=0)


def _check_package(value):
    check(isinstance(value, str) and _PACKAGE_RE.fullmatch(value) is not None)


def _check_ecosystem(obj):
    if "ecosystem" not in obj:
        return "plain"
    eco = obj["ecosystem"]
    check(isinstance(eco, str) and eco in _ECOSYSTEM_SET, "invalid ecosystem")
    return eco


def _check_token(value):
    check(isinstance(value, str) and len(value) > 0)


def _check_exact_keys(obj, expected):
    check(isinstance(obj, dict))
    check(set(obj.keys()) == expected)


def _check_keys_with_optional(obj, required, optional):
    check(isinstance(obj, dict))
    keys = set(obj.keys())
    check(required <= keys and keys <= (required | optional))


def _check_criticality(value):
    _check_int(value, low=1, high=5)


def _check_windows(value):
    check(isinstance(value, list) and len(value) > 0)
    seen = set()
    for day in value:
        _check_int(day, low=0, high=6)
        check(day not in seen)
        seen.add(day)


def _check_range(obj, ecosystem):
    _check_exact_keys(obj, {"introduced", "fixed"})
    intro = obj["introduced"]
    fixed = obj["fixed"]
    v_intro = None if intro is None else version(intro, ecosystem)
    v_fixed = None if fixed is None else version(fixed, ecosystem)
    if v_intro is not None and v_fixed is not None:
        check(v_intro < v_fixed)


def _check_requires(value, release_package, ecosystem):
    check(isinstance(value, list) and len(value) <= 10)
    seen = set()
    for req in value:
        _check_exact_keys(req, {"package", "range"})
        pkg = req["package"]
        _check_package(pkg)
        check(pkg != release_package)
        check(pkg not in seen)
        seen.add(pkg)
        _check_range(req["range"], ecosystem)


def _validate_reset(body):
    _check_exact_keys(
        body,
        {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
    )
    tokens = set()
    for key in ("feed_token", "scanner_token", "ops_token"):
        tok = body[key]
        _check_token(tok)
        check(tok not in tokens)
        tokens.add(tok)

    teams = body["teams"]
    check(isinstance(teams, list))
    team_ids = set()
    for team in teams:
        _check_exact_keys(team, {"team_id", "token"})
        tid = team["team_id"]
        check(valid_id(tid))
        check(tid not in team_ids)
        team_ids.add(tid)
        tok = team["token"]
        _check_token(tok)
        check(tok not in tokens)
        tokens.add(tok)

    deployments = body["deployments"]
    check(isinstance(deployments, list))
    dep_ids = set()
    for dep in deployments:
        _check_exact_keys(dep, {"deployment_id", "team_id", "criticality", "windows"})
        did = dep["deployment_id"]
        check(valid_id(did))
        check(did not in dep_ids)
        dep_ids.add(did)
        tid = dep["team_id"]
        check(valid_id(tid))
        check(tid in team_ids)
        _check_criticality(dep["criticality"])
        _check_windows(dep["windows"])


def _validate_tokens(body):
    check(isinstance(body, dict))
    keys = set(body.keys())
    if keys == {"role", "token", "day"}:
        check(isinstance(body["role"], str) and body["role"] in _ROLES)
    elif keys == {"team_id", "token", "day"}:
        check(valid_id(body["team_id"]))
    else:
        check(False)
    _check_token(body["token"])
    _check_day(body["day"])


def _validate_releases(body):
    _check_keys_with_optional(
        body,
        {"package", "version", "day"},
        {"ecosystem", "requires"},
    )
    eco = _check_ecosystem(body)
    pkg = body["package"]
    _check_package(pkg)
    version(body["version"], eco)
    _check_day(body["day"])
    if "requires" in body:
        _check_requires(body["requires"], pkg, eco)


def _validate_advisories(body):
    _check_keys_with_optional(
        body,
        {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
        {"ecosystem"},
    )
    eco = _check_ecosystem(body)
    check(valid_id(body["advisory_id"]))
    _check_package(body["package"])
    ranges = body["ranges"]
    check(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
    for item in ranges:
        _check_range(item, eco)
    _check_int(body["severity"], low=0, high=100)
    _check_int(body["likelihood"], low=0, high=1000)
    _check_day(body["day"])


def _validate_exploited(body):
    _check_keys_with_optional(body, {"day"}, {"since"})
    _check_day(body["day"])
    if "since" in body:
        _check_int(body["since"], low=0, high=body["day"])


def _validate_amendments(body, ecosystem):
    _check_keys_with_optional(body, {"day"}, {"severity", "ranges"})
    _check_day(body["day"])
    check("ranges" in body or "severity" in body)
    if "severity" in body:
        _check_int(body["severity"], low=0, high=100)
    if "ranges" in body:
        ranges = body["ranges"]
        check(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
        for item in ranges:
            _check_range(item, ecosystem)


def _validate_withdrawal(body):
    _check_exact_keys(body, {"day"})
    _check_day(body["day"])


def _validate_acceptances(body):
    _check_exact_keys(body, {"deployment_id", "advisory_id", "day", "until"})
    check(valid_id(body["deployment_id"]) and valid_id(body["advisory_id"]))
    _check_day(body["day"])
    _check_int(body["until"], low=body["day"])


def _validate_scans(body):
    _check_exact_keys(body, {"day", "packages"})
    _check_day(body["day"])
    packages = body["packages"]
    check(isinstance(packages, list))
    seen = set()
    for item in packages:
        _check_keys_with_optional(item, {"package", "version"}, {"ecosystem"})
        eco = _check_ecosystem(item)
        pkg = item["package"]
        _check_package(pkg)
        pair = (eco, pkg)
        check(pair not in seen)
        seen.add(pair)
        version(item["version"], eco)


def _validate_changes(body):
    check(isinstance(body, dict))
    keys = set(body.keys())
    check(keys <= {"day", "criticality", "windows"})
    check("day" in keys)
    check("criticality" in keys or "windows" in keys)
    _check_day(body["day"])
    if "criticality" in keys:
        _check_criticality(body["criticality"])
    if "windows" in keys:
        _check_windows(body["windows"])


def _validate_plans(body):
    _check_exact_keys(body, {"day", "slots"})
    _check_day(body["day"])
    _check_int(body["slots"], low=0, high=1000)


def _validate_yanks(body):
    _check_keys_with_optional(body, {"package", "version", "day"}, {"ecosystem"})
    eco = _check_ecosystem(body)
    _check_package(body["package"])
    version(body["version"], eco)
    _check_day(body["day"])


def _validate_freezes(body):
    _check_exact_keys(body, {"deployment_id", "from", "until", "day"})
    check(valid_id(body["deployment_id"]))
    _check_day(body["day"])
    _check_day(body["from"])
    _check_day(body["until"])
    check(body["from"] >= body["day"])
    check(body["until"] >= body["from"])


_VALIDATORS = {
    "reset": _validate_reset,
    "tokens": _validate_tokens,
    "releases": _validate_releases,
    "advisories": _validate_advisories,
    "exploited": _validate_exploited,
    "withdrawal": _validate_withdrawal,
    "acceptances": _validate_acceptances,
    "scans": _validate_scans,
    "changes": _validate_changes,
    "plans": _validate_plans,
    "yanks": _validate_yanks,
    "freezes": _validate_freezes,
}


def validate(action, body, ecosystem='plain'):
    """Validate the request body shape and static constraints for action."""
    if action == "amendments":
        return _validate_amendments(body, ecosystem)
    validator = _VALIDATORS.get(action)
    if validator is None:
        raise ValueError(f"unknown validation action: {action!r}")
    validator(body)
