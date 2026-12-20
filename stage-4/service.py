import hashlib
import json
import sqlite3
from threading import RLock

from state import State, route, conflict
from validation import APIError, fields, invalid, mutation_body, require, reset_body


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")


def decode(raw):
    def object_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            invalid("Duplicate JSON field")
        return result

    def reject_constant(value):
        invalid("Non-finite JSON number")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                          parse_constant=reject_constant)
    except (ValueError, RecursionError):
        invalid("Malformed JSON")


def outcome(state, action, target, body, caller, restored_plan=None, strict_time=False):
    try:
        return state.prepare(action, target, body, caller, restored_plan, strict_time)
    except APIError as error:
        return error.status, error.body, None


def apply_event(state, event, change):
    if change is not None:
        state.accept(event["body"]["day"], change)
    state.responses[tuple(event["caller"]), event["key"]] = event


def valid_key(key):
    return type(key) is str and 1 <= len(key) <= 200


def add_plain_ecosystem(value):
    if isinstance(value, list):
        return [add_plain_ecosystem(item) for item in value]
    if isinstance(value, dict):
        extended = {key: add_plain_ecosystem(item) for key, item in value.items()}
        if "package" in extended:
            extended["ecosystem"] = "plain"
        return extended
    return value


def restore(reset, events, history_floor=0, receipt_floor=0):
    if reset is not None:
        reset_body(reset)
    require(type(events) is list, "Invalid journal")
    state = State(reset)
    require(type(receipt_floor) is int and receipt_floor >= 0, "Invalid receipt floor")
    state.receipt_floor = receipt_floor
    for event in events:
        fields(event, ("caller", "key", "path", "body", "status", "response"),
               ("legacy", "pre_requirements", "pre_revisions"))
        require("legacy" not in event or event["legacy"] is True, "Invalid legacy event")
        require("pre_requirements" not in event or event["pre_requirements"] is True, "Invalid prior event")
        require("pre_revisions" not in event or event["pre_revisions"] is True, "Invalid revision marker")
        caller = event["caller"]
        require(type(caller) is list and len(caller) == 2 and
                all(type(part) is str for part in caller), "Invalid journal caller")
        caller = tuple(caller)
        key = event["key"]
        require(caller in state.tokens and valid_key(key) and (caller, key) not in state.responses,
                "Invalid journal request")
        path = event["path"]
        require(type(path) is str, "Invalid journal path")
        action, roles, target = route("POST", path)
        require(caller[0] in roles, "Invalid journal role")
        state.check_target(action, target, caller)
        body = event["body"]
        advisory = state.advisories.get(target)
        mutation_body(action, body, advisory["ecosystem"] if advisory else None)
        expected = event["response"]
        if event.get("legacy"):
            expected = add_plain_ecosystem(expected)
        if action == "release" and event["status"] == 201 and (
                event.get("legacy") or event.get("pre_requirements")):
            fields(expected, ("release",))
            require(type(expected["release"]) is dict, "Invalid historical release")
            expected = {"release": dict(expected["release"], requires=[])}
        if action in ("advisory", "exploited") and event["status"] in (200, 201) and event.get("pre_revisions"):
            fields(expected, ("advisory",))
            require(type(expected["advisory"]) is dict, "Invalid historical advisory")
            expected = {"advisory": dict(expected["advisory"], amended_day=None, withdrawn_day=None)}
        saved = expected if action == "plan" and event["status"] == 201 else None
        if saved is not None:
            fields(saved, ("plan",))
            fields(saved["plan"], ("day", "slots", "upgrades"))
            require(type(saved["plan"]["upgrades"]) is list, "Invalid journal plan")
        status, response, change = outcome(state, action, target, body, caller, saved,
                                           strict_time=event.get("pre_revisions", False))
        require(status == event["status"] and encode(response) == encode(expected),
                "Invalid journal response")
        apply_event(state, event, change)
    require(type(history_floor) is int and 0 <= history_floor <= state.day, "Invalid history floor")
    require(receipt_floor <= state.day, "Invalid receipt floor")
    state.history_floor = history_floor
    return state


class Service:
    def __init__(self, path):
        self.lock = RLock()
        self.database = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.database.execute("PRAGMA journal_mode = WAL")
        self.database.execute("PRAGMA synchronous = FULL")
        self.database.execute("CREATE TABLE IF NOT EXISTS initial (body BLOB NOT NULL)")
        self.database.execute("CREATE TABLE IF NOT EXISTS journal (event BLOB NOT NULL)")
        self.database.execute("CREATE TABLE IF NOT EXISTS history_floor (day BLOB NOT NULL)")
        row = self.database.execute("SELECT body FROM initial").fetchone()
        self.reset = decode(row[0]) if row else None
        self.events = [decode(event) for event, in
                       self.database.execute("SELECT event FROM journal ORDER BY rowid")]
        row = self.database.execute("SELECT day FROM history_floor").fetchone()
        self.state = restore(self.reset, self.events, *(decode(row[0]) if row else (0, 0)))

    def replace(self, reset, events, state):
        database = self.database
        database.execute("BEGIN IMMEDIATE")
        try:
            database.execute("DELETE FROM initial")
            database.execute("DELETE FROM journal")
            database.execute("DELETE FROM history_floor")
            database.execute("INSERT INTO initial VALUES (?)", (encode(reset),))
            database.executemany("INSERT INTO journal VALUES (?)", ((encode(event),) for event in events))
            database.execute("INSERT INTO history_floor VALUES (?)",
                             (encode([state.history_floor, state.receipt_floor]),))
            database.execute("COMMIT")
        except BaseException:
            if database.in_transaction:
                database.execute("ROLLBACK")
            raise
        self.reset = reset
        self.events = events
        self.state = state

    def export(self):
        snapshot = {"format": "exposure-stage-4", "reset": self.reset, "journal": self.events,
                    "history_floor": self.state.history_floor, "receipt_floor": self.state.receipt_floor}
        encoded = encode(snapshot)
        digest = hashlib.sha256(encoded).hexdigest().encode("ascii")
        return b'{"sha256":"' + digest + b'","snapshot":' + encoded + b"}"

    def import_snapshot(self, data):
        fields(data, ("snapshot", "sha256"))
        snapshot = data["snapshot"]
        fields(snapshot, ("format", "reset", "journal"), ("history_floor", "receipt_floor"))
        format_name = snapshot["format"]
        require(format_name in ("exposure-stage-1", "exposure-stage-2", "exposure-stage-3", "exposure-stage-4") and
                hashlib.sha256(encode(snapshot)).hexdigest() == data["sha256"],
                "Invalid snapshot")
        require(("history_floor" in snapshot) == (format_name in ("exposure-stage-3", "exposure-stage-4")) and
                ("receipt_floor" in snapshot) == (format_name == "exposure-stage-4"),
                "Invalid snapshot history floor")
        reset = snapshot["reset"]
        events = snapshot["journal"]
        if format_name == "exposure-stage-1":
            require(type(events) is list and all(type(event) is dict and "legacy" not in event
                                                 for event in events), "Invalid Stage 1 journal")
            events = [dict(event, legacy=True) for event in events]
        elif format_name == "exposure-stage-2":
            require(type(events) is list and all(type(event) is dict and "pre_requirements" not in event
                                                 for event in events), "Invalid Stage 2 journal")
            events = [dict(event, pre_requirements=True) for event in events]
        if format_name != "exposure-stage-4":
            require(type(events) is list and all(type(event) is dict and "pre_revisions" not in event
                                                 for event in events), "Invalid prior journal")
            events = [dict(event, pre_revisions=True) for event in events]
        try:
            state = restore(reset, events, snapshot.get("history_floor", 0), snapshot.get("receipt_floor", 0))
        except APIError:
            invalid("Invalid snapshot journal")
        if format_name == "exposure-stage-2":
            state.history_floor = state.day
        if format_name == "exposure-stage-3":
            state.receipt_floor = state.day
        self.replace(reset, events, state)

    def handle(self, method, path, query, authorization, key, raw):
        if method == "GET" and path == "/health":
            return 200, encode({"status": "ok"})
        with self.lock:
            if method == "GET" and path == "/_test/export":
                return 200, self.export()
            status, body = self.dispatch(method, path, query, authorization, key, raw)
            return status, b"" if body is None else encode(body)

    def dispatch(self, method, path, query, authorization, key, raw):
        if method == "POST" and path == "/_test/reset":
            body = decode(raw)
            reset_body(body)
            self.replace(body, [], State(body))
            return 204, None
        if method == "POST" and path == "/_test/import":
            self.import_snapshot(decode(raw))
            return 204, None

        state = self.state
        scheme, _, credential = authorization.partition(" ")
        caller = state.callers.get(credential) if scheme.lower() == "bearer" else None
        if caller is None:
            raise APIError(401, "unauthenticated", "A recognized bearer token is required")
        action, roles, target = route(method, path)
        if caller[0] not in roles:
            raise APIError(403, "forbidden", "Caller cannot access this operation")
        state.check_target(action, target, caller)
        if method == "GET":
            return 200, state.read(action, target, caller, query)
        body = decode(raw)
        advisory = state.advisories.get(target)
        mutation_body(action, body, advisory["ecosystem"] if advisory else None)
        require(valid_key(key), "An Idempotency-Key of 1 to 200 characters is required")
        previous = state.responses.get((caller, key))
        if previous is not None:
            if previous["path"] != path or previous["body"] != body:
                conflict("idempotency_key_reuse", "Key was used for a different request")
            return previous["status"], previous["response"]

        status, response, change = outcome(state, action, target, body, caller)
        event = {"caller": list(caller), "key": key, "path": path, "body": body,
                 "status": status, "response": response}
        self.database.execute("INSERT INTO journal VALUES (?)", (encode(event),))
        apply_event(state, event, change)
        self.events.append(event)
        return status, response
