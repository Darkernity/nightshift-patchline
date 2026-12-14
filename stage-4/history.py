"""Two-time (valid-time as_of, transaction-time known) history for Exposure Stage 4."""
from bisect import insort
from collections import OrderedDict, defaultdict
import copy
from functools import lru_cache

from validation import version

_MAX_CACHE_VIEWS = 8
_MAX_CACHE_OPEN = 100000


def _copy(value):
    return copy.deepcopy(value)


@lru_cache(maxsize=65536)
def _ver(text, ecosystem):
    return version(text, ecosystem)


def _compile_ranges(ranges, ecosystem):
    return tuple(
        (
            None if r["introduced"] is None else _ver(r["introduced"], ecosystem),
            None if r["fixed"] is None else _ver(r["fixed"], ecosystem),
        )
        for r in ranges
    )


def _in_compiled(compiled_ranges, ver_key):
    for lo, hi in compiled_ranges:
        if lo is not None and ver_key < lo:
            continue
        if hi is not None and ver_key >= hi:
            continue
        return True
    return False


def _domain_fix_by():
    import domain
    return domain._fix_by


def _new_history(s):
    return {
        "base": _copy(s.get("deployments", {})),
        "seq": 0,
        "version": 0,
        "scans": defaultdict(list),
        "changes": defaultdict(list),
        "advisories": {},
        "adv_by_pkg": defaultdict(list),
        "acceptances": defaultdict(list),
        "view_cache": OrderedDict(),
        "view_cache_open": 0,
    }


def _ensure(s):
    h = s.get("_history")
    if h is None:
        h = s.setdefault("_history", _new_history(s))
    return h


def ensure(s):
    """Ensure base deployment snapshot and history structures exist before mutation."""
    _ensure(s)


def _advisory_state_at(adv_entry, day, effective_known):
    """Return (advisory_dict, filtered_timeline, compiled_cur_ranges, range_changes) or Nones."""
    aid, eco, pkg, pub_day, pub_seq, pub_known, likelihood = adv_entry["meta"]
    if pub_day > day or pub_known > effective_known:
        return None, None, None, 0
    timeline = []
    cur_ranges = None
    cur_compiled = None
    cur_sev = None
    amended_day = None
    withdrawn_day = None
    range_changes = 0
    for ev in adv_entry["timeline"]:
        ev_day, ev_seq, ev_known, kind, ranges, compiled, sev = ev
        if ev_day > day or ev_known > effective_known:
            continue
        timeline.append(ev)
        if kind == "publish":
            cur_ranges = ranges
            cur_compiled = compiled
            cur_sev = sev
            range_changes += 1
        elif kind == "amend":
            if ranges is not None:
                cur_ranges = ranges
                cur_compiled = compiled
                range_changes += 1
            if sev is not None:
                cur_sev = sev
            amended_day = ev_day
        elif kind == "withdraw":
            withdrawn_day = ev_day
    exp = adv_entry["exploited"]
    exploited_day = None
    if exp is not None:
        exp_known, since = exp
        if exp_known <= effective_known and since <= day:
            exploited_day = since
    record = {
        "advisory_id": aid,
        "ecosystem": eco,
        "package": pkg,
        "ranges": _copy(cur_ranges) if cur_ranges is not None else [],
        "severity": cur_sev,
        "likelihood": likelihood,
        "published_day": pub_day,
        "exploited_day": exploited_day,
        "amended_day": amended_day,
        "withdrawn_day": withdrawn_day,
    }
    return record, timeline, cur_compiled, range_changes


def _build_pkg_series(dep_scans, pkg_key):
    """Compress dep_scans for pkg_key into transitions (day, seq, ver_text_or_None) + last index per value."""
    series = []
    last_idx = {}
    prev_ver = _SENTINEL
    for ev_day, ev_seq, _, _, pkg_map in dep_scans:
        ver_text = pkg_map.get(pkg_key)
        if ver_text != prev_ver:
            idx = len(series)
            series.append((ev_day, ev_seq, ver_text))
            last_idx[ver_text] = idx
            prev_ver = ver_text
    return series, last_idx


_SENTINEL = object()


def _eval_pair_from_series(
    pkg_series,
    last_idx,
    adv_record,
    adv_timeline,
    cur_compiled,
    range_changes,
    fix_by_fn,
    ver_match_cache,
):
    """Evaluate open exposure for one (deployment, advisory) using compressed per-package transitions."""
    if adv_record["withdrawn_day"] is not None:
        return None
    last_ver = pkg_series[-1][2]
    if last_ver is None:
        return None

    aid = adv_record["advisory_id"]
    eco = adv_record["ecosystem"]

    # Check whether the final installed version is covered (cached per (aid, ver_text)).
    mkey = (aid, last_ver)
    matched = ver_match_cache.get(mkey)
    if matched is None:
        matched = _in_compiled(cur_compiled, _ver(last_ver, eco))
        ver_match_cache[mkey] = matched
    if not matched:
        return None

    # Fast exact path when ranges never changed after publication (incl. severity-only amendments):
    # find latest scan index with a non-matching version in O(|distinct versions of pkg on dep|).
    if range_changes == 1:
        pub_day = adv_timeline[0][0]
        bad_idx = -1
        for ver_text, idx in last_idx.items():
            if idx <= bad_idx:
                continue
            if ver_text is None:
                bad_idx = idx
            else:
                ck = (aid, ver_text)
                ok = ver_match_cache.get(ck)
                if ok is None:
                    ok = _in_compiled(cur_compiled, _ver(ver_text, eco))
                    ver_match_cache[ck] = ok
                if not ok:
                    bad_idx = idx
        start_day = pkg_series[bad_idx + 1][0]
        opened_day = pub_day if pub_day > start_day else start_day
        return {
            "opened_day": opened_day,
            "fix_by": fix_by_fn(adv_record["severity"], opened_day),
        }

    # General exact two-pointer merge for amended advisories.
    si = 0
    ai = 0
    ns = len(pkg_series)
    na = len(adv_timeline)
    cur_ver_key = None
    cur_comp = None
    cur_sev = None
    cur_active = False
    opened_day = None

    while si < ns or ai < na:
        use_scan = (
            ai >= na
            or (si < ns and (pkg_series[si][0], pkg_series[si][1]) < (adv_timeline[ai][0], adv_timeline[ai][1]))
        )
        if use_scan:
            ev_day, _, ver_text = pkg_series[si]
            si += 1
            cur_ver_key = None if ver_text is None else _ver(ver_text, eco)
        else:
            ev_day, _, _, kind, ranges, compiled, sev = adv_timeline[ai]
            ai += 1
            if kind == "publish":
                cur_comp = compiled
                cur_sev = sev
                cur_active = True
            elif kind == "amend":
                if compiled is not None:
                    cur_comp = compiled
                if sev is not None:
                    cur_sev = sev
            elif kind == "withdraw":
                cur_active = False

        holds = (
            cur_active
            and cur_ver_key is not None
            and _in_compiled(cur_comp, cur_ver_key)
        )
        if holds:
            if opened_day is None:
                opened_day = ev_day
        else:
            opened_day = None

    if opened_day is None:
        return None
    return {
        "opened_day": opened_day,
        "fix_by": fix_by_fn(cur_sev, opened_day),
    }


def _recompute_live_deployment(s, h, ident, live_day):
    """Correct live s['deployments'][ident] and live s['open'] for ident after a late scan."""
    fix_by_fn = _domain_fix_by()
    dep_scans = h["scans"][ident]
    latest_day, _, _, latest_pkg_list, latest_pkg_map = dep_scans[-1]
    dep = s["deployments"][ident]
    dep["packages"] = _copy(latest_pkg_list)
    dep["last_scan_day"] = latest_day

    stale_keys = [key for key in s["open"] if key[0] == ident]
    for key in stale_keys:
        del s["open"][key]

    ver_match_cache = {}
    for pkg_key in latest_pkg_map:
        adv_ids = h["adv_by_pkg"].get(pkg_key)
        if not adv_ids:
            continue
        pkg_series, last_idx = _build_pkg_series(dep_scans, pkg_key)
        for aid in adv_ids:
            adv_entry = h["advisories"][aid]
            adv_rec, adv_tl, cur_compiled, range_changes = _advisory_state_at(
                adv_entry, live_day, live_day
            )
            if adv_rec is None:
                continue
            exp = _eval_pair_from_series(
                pkg_series,
                last_idx,
                adv_rec,
                adv_tl,
                cur_compiled,
                range_changes,
                fix_by_fn,
                ver_match_cache,
            )
            if exp is not None:
                s["open"][(ident, aid)] = exp

    s.pop("_open_by_dep", None)
    s.pop("_dep_pkg", None)
    s.pop("_summary_cache", None)


def record(s, action, ident, body):
    """Record a successful domain mutation in two-time history and repair live state for late scans."""
    h = _ensure(s)
    prev_high = s["day"]
    ev_day = body["day"]
    known_day = max(prev_high, ev_day)
    seq = h["seq"]
    h["seq"] = seq + 1

    if action == "scans":
        pkg_list = [
            {
                "ecosystem": item.get("ecosystem", "plain"),
                "package": item["package"],
                "version": item["version"],
            }
            for item in sorted(
                body["packages"],
                key=lambda entry: (entry.get("ecosystem", "plain"), entry["package"]),
            )
        ]
        pkg_map = {(item["ecosystem"], item["package"]): item["version"] for item in pkg_list}
        dep_scans = h["scans"][ident]
        was_before_existing = bool(dep_scans) and ev_day < dep_scans[-1][0]
        insort(dep_scans, (ev_day, seq, known_day, pkg_list, pkg_map))
        if ev_day < prev_high or was_before_existing:
            _recompute_live_deployment(s, h, ident, known_day)

    elif action == "changes":
        crit = body.get("criticality")
        wins = list(body["windows"]) if "windows" in body else None
        h["changes"][ident].append((ev_day, seq, known_day, crit, wins))

    elif action == "advisories":
        aid = body["advisory_id"]
        eco = body.get("ecosystem", "plain")
        pkg = body["package"]
        ranges = [
            {"introduced": item["introduced"], "fixed": item["fixed"]}
            for item in body["ranges"]
        ]
        compiled = _compile_ranges(ranges, eco)
        sev = body["severity"]
        lik = body["likelihood"]
        h["advisories"][aid] = {
            "meta": (aid, eco, pkg, ev_day, seq, known_day, lik),
            "timeline": [(ev_day, seq, known_day, "publish", ranges, compiled, sev)],
            "exploited": None,
        }
        h["adv_by_pkg"][(eco, pkg)].append(aid)

    elif action == "exploited":
        since = body.get("since", ev_day)
        adv_entry = h["advisories"].get(ident)
        if adv_entry is not None:
            adv_entry["exploited"] = (known_day, since)

    elif action == "amendments":
        adv_entry = h["advisories"].get(ident)
        if adv_entry is not None:
            eco = adv_entry["meta"][1]
            if "ranges" in body:
                ranges = [
                    {"introduced": item["introduced"], "fixed": item["fixed"]}
                    for item in body["ranges"]
                ]
                compiled = _compile_ranges(ranges, eco)
            else:
                ranges = None
                compiled = None
            sev = body.get("severity")
            adv_entry["timeline"].append((ev_day, seq, known_day, "amend", ranges, compiled, sev))

    elif action == "withdrawal":
        adv_entry = h["advisories"].get(ident)
        if adv_entry is not None:
            adv_entry["timeline"].append((ev_day, seq, known_day, "withdraw", None, None, None))

    elif action == "acceptances":
        key = (body["deployment_id"], body["advisory_id"])
        h["acceptances"][key].append((known_day, ev_day, body["until"]))

    h["version"] += 1
    h["view_cache"].clear()
    h["view_cache_open"] = 0


def _cache_put(h, cache_key, view):
    cache = h["view_cache"]
    open_count = len(view["open"])
    while cache and (
        len(cache) >= _MAX_CACHE_VIEWS
        or h["view_cache_open"] + open_count > _MAX_CACHE_OPEN
    ):
        _, evicted = cache.popitem(last=False)
        h["view_cache_open"] -= len(evicted["open"])
    cache[cache_key] = view
    h["view_cache_open"] += open_count


def at(s, day, known=None):
    """Return a read-only state view as of valid-time day and transaction-time known."""
    h = s.get("_history")
    effective_known = s["day"] if known is None else known
    if h is None:
        return {
            "day": day,
            "_as_of": day,
            "_known": effective_known,
            "releases": s.get("releases", {}),
            "requirements": s.get("requirements", {}),
            "advisories": _copy(s.get("advisories", {})),
            "yanked": s.get("yanked", set()),
            "freezes": s.get("freezes", {}),
            "acceptances": s.get("acceptances", {}),
            "deployments": _copy(s.get("deployments", {})),
            "open": _copy(s.get("open", {})),
        }

    cache_key = (day, effective_known)
    cached = h["view_cache"].get(cache_key)
    if cached is not None:
        h["view_cache"].move_to_end(cache_key)
        return cached

    fix_by_fn = _domain_fix_by()

    # 1. Reconstruct advisories as of (day, effective_known).
    advisories = {}
    active_adv_by_pkg = defaultdict(list)
    for aid, adv_entry in h["advisories"].items():
        adv_rec, adv_tl, cur_compiled, range_changes = _advisory_state_at(
            adv_entry, day, effective_known
        )
        if adv_rec is None:
            continue
        advisories[aid] = adv_rec
        if adv_rec["withdrawn_day"] is None:
            active_adv_by_pkg[(adv_rec["ecosystem"], adv_rec["package"])].append(
                (aid, adv_rec, adv_tl, cur_compiled, range_changes)
            )

    # 2. Reconstruct deployments and open exposures as of (day, effective_known).
    deployments = {}
    open_exposures = {}
    base_deps = h["base"]
    all_scans = h["scans"]
    all_changes = h["changes"]
    ver_match_cache = {}

    for did, base_dep in base_deps.items():
        crit = base_dep["criticality"]
        wins = list(base_dep["windows"])
        for ev_day, _, ev_known, c_val, w_val in all_changes.get(did, ()):
            if ev_day <= day and ev_known <= effective_known:
                if c_val is not None:
                    crit = c_val
                if w_val is not None:
                    wins = list(w_val)

        dep_scans = [
            ev for ev in all_scans.get(did, ())
            if ev[0] <= day and ev[2] <= effective_known
        ]
        if dep_scans:
            latest_day, _, _, latest_pkg_list, latest_pkg_map = dep_scans[-1]
            deployments[did] = {
                "deployment_id": base_dep["deployment_id"],
                "team_id": base_dep["team_id"],
                "criticality": crit,
                "windows": wins,
                "packages": _copy(latest_pkg_list),
                "last_scan_day": latest_day,
            }
            for pkg_key in latest_pkg_map:
                candidates = active_adv_by_pkg.get(pkg_key)
                if not candidates:
                    continue
                pkg_series, last_idx = _build_pkg_series(dep_scans, pkg_key)
                for aid, adv_rec, adv_tl, cur_compiled, range_changes in candidates:
                    exp = _eval_pair_from_series(
                        pkg_series,
                        last_idx,
                        adv_rec,
                        adv_tl,
                        cur_compiled,
                        range_changes,
                        fix_by_fn,
                        ver_match_cache,
                    )
                    if exp is not None:
                        open_exposures[(did, aid)] = exp
        else:
            deployments[did] = {
                "deployment_id": base_dep["deployment_id"],
                "team_id": base_dep["team_id"],
                "criticality": crit,
                "windows": wins,
                "packages": [],
                "last_scan_day": None,
            }

    # 3. Filter acceptances by transaction-time known.
    if known is None:
        acceptances = s.get("acceptances", {})
    else:
        acceptances = {}
        for key, intervals in h["acceptances"].items():
            visible = [(f, u) for k_day, f, u in intervals if k_day <= effective_known]
            if visible:
                acceptances[key] = visible

    view = {
        "day": day,
        "_as_of": day,
        "_known": effective_known,
        "releases": s.get("releases", {}),
        "requirements": s.get("requirements", {}),
        "advisories": advisories,
        "yanked": s.get("yanked", set()),
        "freezes": s.get("freezes", {}),
        "acceptances": acceptances,
        "deployments": deployments,
        "open": open_exposures,
    }
    _cache_put(h, cache_key, view)
    return view
