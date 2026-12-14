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
           "yanks": "feed", "freezes": ("ops", "team")}
READERS = {"deployment": ("team", "ops"), "advisory": ("ops",),
           "exposures": ("team", "ops"), "summary": ("ops",)}
ROUTES = [
    ("GET", r"/deployments/([^/]+)", "deployment"),
    ("GET", r"/advisories/([^/]+)", "advisory"),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited"),
    ("POST", r"/deployments/([^/]+)/scans", "scans"),
    ("POST", r"/deployments/([^/]+)/changes", "changes"),
]


def route(method, path):
    name = path[1:]
    if method == "POST" and name in ("tokens", "advisories", "releases", "plans", "yanks", "freezes"):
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
    if action in ("advisory", "exploited") and ident not in state["advisories"]:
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
            "yanked": set(), "freezes": {}, "requirements": {}}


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


def execute(s, action, ident, body, caller):
    """All state-dependent refusals precede mutation. Day advances on success only."""
    if body["day"] < s["day"]:
        raise Error(409, "stale_time")
    if action == "freezes":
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
    s["day"] = body["day"]
    return (201 if action in ("releases", "advisories", "plans", "freezes") else 200), result


def outcome(s, action, ident, body, caller):
    try:
        status, value = execute(s, action, ident, body, caller)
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
    """Old release receipts lacked requires. Stage 1 also omitted ecosystem."""
    if expected == reply and schema >= 3:
        return True
    value = json.loads(expected)
    if "release" in value:
        if value["release"].get("requires"):
            return False
        value["release"].pop("requires", None)
    if schema != 1 and encode(value) == reply:
        return True
    return encode(legacy_shape(value)) == reply


def replay(rows, verify=False, schema=3):
    """Rebuild all projections without making responses visible during recovery."""
    s = initial()
    for index, (caller, key, action, ident, payload, status, reply) in enumerate(rows):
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
            check(bool(ident) == (action in ("scans", "changes", "exploited")))
            check_path(s, action, ident)
            validate(action, body)
            actual, expected = outcome(s, action, ident, body, caller)
            check(actual == status)
            check(compatible(expected, reply, schema))
        elif action == "plans":
            # Plans never install anything. Their exact responses stay in SQLite.
            s["day"] = body["day"]
            s["plans"].add(s["day"])
        else:
            execute(s, action, ident, body, caller)
    return s


COLUMNS = "caller, key, action, ident, payload, status, reply"
READ_ALL = f"SELECT {COLUMNS} FROM events ORDER BY seq"
INSERT = f"INSERT INTO events ({COLUMNS}) VALUES (?,?,?,?,?,?,?)"
FORMAT = "exposure-3"


def snapshot_digest(events, floor):
    return hashlib.sha256((str(floor) + "\n" + events).encode()).hexdigest()


def read_day(query, floor, latest):
    if "as_of" not in query:
        return latest
    values = query.pop("as_of")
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
        self.db.execute("CREATE TABLE IF NOT EXISTS history_floor (day TEXT)")
        row = self.db.execute("SELECT day FROM history_floor").fetchone()
        self.floor = int(row[0]) if row else 0
        self.state = replay(self.db.execute(READ_ALL))

    def replace(self, rows, state, floor=0):
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.executemany(INSERT, rows)
            self.db.execute("DELETE FROM history_floor")
            self.db.execute("INSERT INTO history_floor VALUES (?)", (str(floor),))
        self.floor = floor
        self.state = state
        return 204, ""

    def export(self):
        events = encode(self.db.execute(READ_ALL).fetchall())
        digest = snapshot_digest(events, self.floor)
        meta = {"format": FORMAT, "sha256": digest, "floor": self.floor}
        return 200, encode(meta)[:-1] + ',"events":' + events + '}'

    def restore(self, doc):
        try:
            check(type(doc) is dict and type(doc["events"]) is list)
            schema = {"exposure-1": 1, "exposure-2": 2, FORMAT: 3}[doc["format"]]
            required = {"format", "events", "sha256"}
            check(set(doc) == (required | {"floor"} if schema >= 3 else required))
            rows = doc["events"]
            floor = doc.get("floor", 0)
            check(type(floor) is int and floor >= 0)
            events = encode(rows)
            digest = (snapshot_digest(events, floor) if schema >= 3
                      else hashlib.sha256(events.encode()).hexdigest())
            check(digest == doc["sha256"])
            state = replay(rows, verify=True, schema=schema)
            if schema == 2:
                floor = state["day"]
            check(floor <= state["day"])
            return self.replace(rows, state, floor)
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
                self.state = replay(self.db.execute(READ_ALL))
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
            if action == "exposures" and "as_of" in query:
                # Pagination errors have precedence over an invalid historical day.
                domain.exposure_filters({k: v for k, v in query.items() if k != "as_of"})
            if action in ("deployment", "summary", "exposures"):
                day = read_day(query, self.floor, s["day"])
                if day != s["day"]:
                    s = domain.at(s, day)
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
        validate(action, body)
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
