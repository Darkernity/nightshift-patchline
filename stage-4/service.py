"""Serialized commands, immutable retry results and a durable SQLite journal."""
import hashlib
import json
import re
import sqlite3
import threading
from urllib.parse import parse_qs, unquote, urlsplit

import domain
from planner import plan
from validation import Error, check, validate


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def unique_object(items):
    data = dict(items)
    check(len(data) == len(items))
    return data


def decode(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=lambda _: check(False))
    except (ValueError, RecursionError):
        raise Error(422, "validation_failed") from None


def failure(exc):
    return exc.status, encode({"error": {"code": exc.code, "message": exc.message or exc.code}})


# A role is a permanent caller identity. Tokens may change without moving keys.
WRITERS = {"tokens": "ops", "releases": "feed", "advisories": "feed",
           "exploited": "feed", "scans": "scanner", "changes": "ops", "plans": "ops",
           "yanks": "feed", "freezes": ("ops", "team"), "acceptances": ("ops", "team"),
           "amendments": "feed", "withdrawal": "feed"}
READERS = {"deployment": ("team", "ops"), "advisory": ("ops",),
           "exposures": ("team", "ops"), "summary": ("ops",)}
ROUTES = [
    ("GET", r"/deployments/([^/]+)", "deployment"),
    ("GET", r"/advisories/([^/]+)", "advisory"),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited"),
    ("POST", r"/advisories/([^/]+)/amendments", "amendments"),
    ("POST", r"/advisories/([^/]+)/withdrawal", "withdrawal"),
    ("POST", r"/deployments/([^/]+)/scans", "scans"),
    ("POST", r"/deployments/([^/]+)/changes", "changes"),
]


def route(method, path):
    name = path[1:]
    if method == "POST" and name in ("tokens", "advisories", "releases", "plans", "yanks", "freezes", "acceptances"):
        return name, ""
    if method == "GET" and name in ("exposures", "summary"):
        return name, ""
    for verb, pattern, action in ROUTES:
        if verb == method and (m := re.fullmatch(pattern, path)):
            return action, m[1]
    raise Error(404, "not_found")


def check_path(state, action, ident, team=None):
    if action in ("deployment", "scans", "changes"):
        dep = state["deployments"].get(ident)
        if dep is None or (team is not None and dep["team_id"] != team):
            raise Error(404, "not_found")
    if action in ("advisory", "exploited", "amendments", "withdrawal") and ident not in state["advisories"]:
        raise Error(404, "not_found")


def initial(seed=None):
    callers = {}
    deployments = {}
    if seed is not None:
        callers = {r: seed[r + "_token"] for r in ("feed", "scanner", "ops")}
        callers.update({"team:" + t["team_id"]: t["token"] for t in seed["teams"]})
        deployments = {d["deployment_id"]: {**d, "packages": [], "last_scan_day": None}
                       for d in seed["deployments"]}
    return {"day": 0, "callers": callers, "active": {v: k for k, v in callers.items()},
            "used": set(callers.values()), "deployments": deployments,
            "releases": {}, "advisories": {}, "open": {}, "plans": set(),
            "yanked": set(), "freezes": {}, "requirements": {}, "acceptances": {},
            "known_floor": 0}


def rotate(s, body):
    caller = body.get("role") or "team:" + body["team_id"]
    if caller not in s["callers"]:
        raise Error(404, "not_found")
    token = body["token"]
    if token in s["used"]:
        raise Error(409, "token_taken")
    del s["active"][s["callers"][caller]]
    s["active"][token] = caller
    s["callers"][caller] = token
    s["used"].add(token)
    return {"token": {k: v for k, v in body.items() if k != "token"}}


def permitted(action, role):
    allowed = WRITERS[action]
    return role in allowed if isinstance(allowed, tuple) else role == allowed


def validate_write(s, action, ident, body):
    eco = s["advisories"][ident]["ecosystem"] if action == "amendments" else "plain"
    validate(action, body, eco)


def execute(s, action, ident, body, caller, legacy=False):
    """All state-dependent refusals precede mutation. Day advances on success only."""
    earliest = s["day"]
    if action == "scans" and not legacy:
        earliest = max(s["known_floor"], earliest - 14)
    if body["day"] < earliest:
        raise Error(409, "stale_time")
    if action in ("freezes", "acceptances"):
        check_path(s, "deployment", body["deployment_id"], caller.partition(":")[2] or None)
    if action == "tokens":
        result = rotate(s, body)
    elif action == "plans":
        if body["day"] in s["plans"]:
            raise Error(409, "already_planned")
        result = {"plan": plan(s, body)}
        s["plans"].add(body["day"])
    else:
        result = domain.apply(s, action, ident, body)
    s["day"] = max(s["day"], body["day"])
    return (201 if action in ("releases", "advisories", "plans", "freezes", "acceptances") else 200), result


def outcome(s, action, ident, body, caller, legacy=False):
    try:
        status, value = execute(s, action, ident, body, caller, legacy)
        return status, encode(value)
    except Error as exc:
        return failure(exc)


def legacy_shape(value):
    """A retry of a pre-upgrade request returns the pre-upgrade representation."""
    if isinstance(value, list):
        return [legacy_shape(item) for item in value]
    if isinstance(value, dict):
        return {k: legacy_shape(v) for k, v in value.items()
                if not (k == "ecosystem" and v == "plain")}
    return value


def compatible(expected, reply, schema):
    """Match receipts from any earlier representation in an imported prefix."""
    if expected == reply and schema == 4:
        return True
    value = json.loads(expected)
    if "advisory" in value:
        advisory = value["advisory"]
        for field in ("withdrawn_day", "amended_day"):
            if advisory.pop(field, None) is not None:
                return False
    if schema >= 3 and encode(value) == reply:
        return True
    if "release" in value:
        if value["release"].get("requires"):
            return False
        value["release"].pop("requires", None)
    if schema != 1 and encode(value) == reply:
        return True
    return encode(legacy_shape(value)) == reply


def replay(rows, verify=False, schema=4, prefix=0, known_floor=0):
    """Rebuild all projections without making responses visible during recovery."""
    s = initial()
    for index, (caller, key, action, ident, payload, status, reply) in enumerate(rows):
        legacy = index < prefix
        if not legacy:
            s["known_floor"] = known_floor
        if not verify and status >= 400:
            continue
        body = json.loads(payload)
        if verify:
            check(type(status) is int and type(ident) is str and type(reply) is str)
            check(encode(body) == payload)
        if action == "reset":
            if verify:
                check(index == 0 and (caller, key, ident, status, reply) == ("", "", "", 204, ""))
                validate("reset", body)
            s = initial(body)
        elif verify:
            check(index > 0 and caller in s["callers"] and permitted(action, caller.partition(":")[0]))
            check(type(key) is str and 1 <= len(key) <= 200)
            if schema < 3 and action == "releases":
                check("requires" not in body)
            if schema == 1:
                check(action not in ("yanks", "freezes") and legacy_shape(body) == body)
                check("ecosystem" not in body and all("ecosystem" not in p for p in body.get("packages", [])))
            if legacy:
                check(action not in ("acceptances", "amendments", "withdrawal"))
                check(action != "exploited" or "since" not in body)
            check(bool(ident) == (action in ("scans", "changes", "exploited", "amendments", "withdrawal")))
            check_path(s, action, ident)
            validate_write(s, action, ident, body)
            actual, expected = outcome(s, action, ident, body, caller, legacy)
            check(actual == status)
            check(compatible(expected, reply, min(3, schema)) if legacy else expected == reply)
        elif action == "plans":
            # Plans never install anything. Their exact responses stay in SQLite.
            s["day"] = body["day"]
            s["plans"].add(s["day"])
        else:
            execute(s, action, ident, body, caller, legacy)
    s["known_floor"] = known_floor
    return s


COLUMNS = "caller, key, action, ident, payload, status, reply"
READ_ALL = f"SELECT {COLUMNS} FROM events ORDER BY seq"
INSERT = f"INSERT INTO events ({COLUMNS}) VALUES (?,?,?,?,?,?,?)"
FORMAT = "exposure-4"


def snapshot_digest(events, floor, known_floor=None, prefix=0):
    header = str(floor) if known_floor is None else encode([floor, known_floor, prefix])
    return hashlib.sha256((header + "\n" + events).encode()).hexdigest()


def read_day(query, floor, latest, name="as_of"):
    if name not in query:
        return latest
    values = query.pop(name)
    check(len(values) == 1 and re.fullmatch(r"[0-9]+", values[0]))
    digits = values[0].lstrip("0") or "0"
    check(len(digits) <= len(str(latest)))
    day = int(digits)
    check(floor <= day <= latest)
    return day


class Service:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS events (
            seq INTEGER PRIMARY KEY, caller TEXT, key TEXT, action TEXT, ident TEXT,
            payload TEXT, status INTEGER, reply TEXT, UNIQUE(caller, key))""")
        self.db.execute("CREATE TABLE IF NOT EXISTS transfer (floor TEXT, known_floor TEXT, prefix INTEGER)")
        self.recover()

    def recover(self):
        row = self.db.execute("SELECT floor, known_floor, prefix FROM transfer").fetchone()
        self.floor, known_floor, self.prefix = map(int, row or (0, 0, 0))
        self.state = replay(self.db.execute(READ_ALL), prefix=self.prefix, known_floor=known_floor)

    def replace(self, rows, state, floor=0, prefix=0):
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.executemany(INSERT, rows)
            self.db.execute("DELETE FROM transfer")
            self.db.execute("INSERT INTO transfer VALUES (?, ?, ?)",
                            (str(floor), str(state["known_floor"]), prefix))
        self.floor, self.prefix = floor, prefix
        self.state = state
        return 204, ""

    def export(self):
        events = encode(self.db.execute(READ_ALL).fetchall())
        cutoff = self.state["known_floor"]
        digest = snapshot_digest(events, self.floor, cutoff, self.prefix)
        meta = {"format": FORMAT, "sha256": digest, "floor": self.floor,
                "known_floor": cutoff, "prefix": self.prefix}
        return 200, encode(meta)[:-1] + ',"events":' + events + '}'

    def restore(self, doc):
        try:
            check(type(doc) is dict and type(doc["events"]) is list)
            schema = {"exposure-1": 1, "exposure-2": 2, "exposure-3": 3, FORMAT: 4}[doc["format"]]
            required = {"format", "events", "sha256"}
            if schema >= 3:
                required.add("floor")
            if schema >= 4:
                required.update(("known_floor", "prefix"))
            check(set(doc) == required)
            rows = doc["events"]
            floor, cutoff = doc.get("floor", 0), doc.get("known_floor", 0)
            prefix = doc.get("prefix", len(rows))
            check(type(prefix) is int and 0 <= prefix <= len(rows))
            check(type(floor) is int and floor >= 0 and type(cutoff) is int and cutoff >= 0)
            events = encode(rows)
            digest = (snapshot_digest(events, floor, doc.get("known_floor"), prefix) if schema >= 3
                      else hashlib.sha256(events.encode()).hexdigest())
            check(digest == doc["sha256"])
            state = replay(rows, verify=True, schema=schema, prefix=prefix, known_floor=cutoff)
            if schema == 2:
                floor = state["day"]
            if schema == 3:
                state["known_floor"] = state["day"]
            check(max(floor, cutoff) <= state["day"])
            return self.replace(rows, state, floor, prefix)
        except (Error, ValueError, TypeError, KeyError, AttributeError, IndexError,
                RecursionError, sqlite3.IntegrityError):
            raise Error(422, "validation_failed") from None

    def handle(self, method, target, auth="", key="", raw=b""):
        with self.lock:
            try:
                return self.dispatch(method, target, auth, key, raw)
            except Error as exc:
                return failure(exc)
            except Exception:
                # A failed durable write must not leave an uncommitted projection.
                self.db.rollback()
                self.recover()
                raise

    def dispatch(self, method, target, auth, key, raw):
        url = urlsplit(target)
        path = unquote(url.path)
        if (method, path) == ("GET", "/health"):
            return 200, '{"status":"ok"}'
        if (method, path) == ("GET", "/_test/export"):
            return self.export()
        if (method, path) == ("POST", "/_test/import"):
            return self.restore(decode(raw))
        if (method, path) == ("POST", "/_test/reset"):
            seed = decode(raw)
            validate("reset", seed)
            return self.replace([("", "", "reset", "", encode(seed), 204, "")], initial(seed))

        s = self.state
        scheme, _, token = auth.partition(" ")
        caller = s["active"].get(token)
        if scheme.lower() != "bearer" or caller is None:
            raise Error(401, "unauthenticated")
        role, _, team = caller.partition(":")
        action, ident = route(method, path)
        allowed = role in READERS[action] if method == "GET" else permitted(action, role)
        if not allowed:
            raise Error(403, "forbidden")
        check_path(s, action, ident, team or None)
        if method == "GET":
            query = parse_qs(url.query, keep_blank_values=True)
            if action == "exposures" and ("as_of" in query or "known" in query):
                # Pagination errors have precedence over an invalid historical day.
                domain.exposure_filters({k: v for k, v in query.items() if k not in ("as_of", "known")})
            if action in ("deployment", "summary", "exposures"):
                historical = "as_of" in query
                day = read_day(query, self.floor, s["day"])
                if "known" in query:
                    check(action != "deployment" and historical)
                known = read_day(query, max(day, s["known_floor"]), s["day"], "known")
                if day != s["day"]:
                    s = domain.at(s, day, known)
            if action == "advisory":
                result = {"advisory": s["advisories"][ident]}
            elif action == "deployment":
                result = {"deployment": domain.deployment(s, ident)}
            elif action == "summary":
                result = domain.summary(s)
            else:
                result = domain.exposures(s, team or None, query)
            return 200, encode(result)

        body = decode(raw)
        check(1 <= len(key) <= 200)
        validate_write(s, action, ident, body)
        payload = encode(body)
        previous = self.db.execute(
            "SELECT action, ident, payload, status, reply FROM events WHERE caller=? AND key=?",
            (caller, key)).fetchone()
        if previous:
            if previous[:3] != (action, ident, payload):
                raise Error(409, "idempotency_key_reuse")
            return previous[3:]
        status, reply = outcome(s, action, ident, body, caller)
        with self.db:
            self.db.execute(INSERT, (caller, key, action, ident, payload, status, reply))
        return status, reply
