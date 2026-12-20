import re
from collections import defaultdict
from urllib.parse import parse_qs

from history import History
from requirements import range_keys, via_packages, within
from summary import Summary
from validation import APIError, ID, invalid, matches, package_key
from versions import ECOSYSTEMS, version_key


def conflict(code, message):
    raise APIError(409, code, message)


def not_found():
    raise APIError(404, "not_found", "Resource not found")


def fix_period(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


ROUTES = [
    ("POST", r"/releases", "release", ("feed",)),
    ("POST", r"/yanks", "yank", ("feed",)),
    ("POST", r"/freezes", "freeze", ("ops", "team")),
    ("POST", r"/advisories", "advisory", ("feed",)),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited", ("feed",)),
    ("GET", r"/advisories/([^/]+)", "read_advisory", ("ops",)),
    ("POST", r"/deployments/([^/]+)/scans", "scan", ("scanner",)),
    ("POST", r"/deployments/([^/]+)/changes", "change", ("ops",)),
    ("GET", r"/deployments/([^/]+)", "read_deployment", ("ops", "team")),
    ("GET", r"/exposures", "exposures", ("ops", "team")),
    ("GET", r"/summary", "summary", ("ops",)),
    ("POST", r"/plans", "plan", ("ops",)),
    ("POST", r"/tokens", "token", ("ops",)),
]
ROUTES = [(method, re.compile(pattern), action, roles) for method, pattern, action, roles in ROUTES]


def route(method, path):
    for verb, pattern, action, roles in ROUTES:
        if verb == method and (match := pattern.fullmatch(path)):
            return action, roles, match[1] if match.lastindex else None
    not_found()


class State:
    def __init__(self, reset):
        self.day = 0
        self.history_floor = 0
        self.history = History()
        self.summaries = Summary()
        self.callers = {}
        self.tokens = {}
        self.used_tokens = set()
        self.deployments = {}
        self.releases = defaultdict(dict)
        self.available_releases = defaultdict(dict)
        self.requirements = defaultdict(dict)
        self.freezes = defaultdict(list)
        self.advisories = {}
        self.advisory_ids_by_ecosystem = defaultdict(set)
        self.ranges_by_package = defaultdict(dict)
        self.open_by_deployment = {}
        self.plans = {}
        self.responses = {}
        if reset is not None:
            for role in ("feed", "scanner", "ops"):
                self.set_token((role, ""), reset[role + "_token"])
            for team in reset["teams"]:
                self.set_token(("team", team["team_id"]), team["token"])
            for deployment in reset["deployments"]:
                deployment_id = deployment["deployment_id"]
                self.record_deployment(dict(deployment, packages=[], last_scan_day=None))
                self.open_by_deployment[deployment_id] = {}

    def set_token(self, caller, token):
        old = self.tokens.get(caller)
        if old is not None:
            del self.callers[old]
        self.callers[token] = caller
        self.tokens[caller] = token
        self.used_tokens.add(token)

    def deployment(self, deployment_id, caller):
        deployment = self.deployments.get(deployment_id)
        if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
            not_found()
        return deployment

    def check_target(self, action, target, caller):
        if action in ("scan", "change", "read_deployment"):
            self.deployment(target, caller)
        elif action in ("exploited", "read_advisory") and target not in self.advisories:
            not_found()

    @staticmethod
    def affected(version, ranges):
        return any(within(version, start, end) for start, end in ranges)

    def publish_advisory(self, advisory):
        aid = advisory["advisory_id"]
        package = package_key(advisory)
        ecosystem = package[0]
        ranges = [range_keys(ecosystem, item) for item in advisory["ranges"]]
        self.advisories[aid] = advisory
        self.advisory_ids_by_ecosystem[ecosystem].add(aid)
        self.ranges_by_package[package][aid] = ranges
        for deployment_id, deployment in self.deployments.items():
            for installed in deployment["packages"]:
                if package_key(installed) == package:
                    if self.affected(version_key(ecosystem, installed["version"]), ranges):
                        day = advisory["published_day"]
                        self.open_by_deployment[deployment_id][aid] = day
                        self.history.toggled(deployment_id, aid)
                        self.exposure_delta(deployment_id, aid, day, day, 1)
                    break

    def record_scan(self, deployment):
        deployment_id = deployment["deployment_id"]
        previous = self.open_by_deployment[deployment_id]
        opened = {}
        for installed in deployment["packages"]:
            package = package_key(installed)
            version = version_key(package[0], installed["version"])
            for aid, ranges in self.ranges_by_package.get(package, {}).items():
                if self.affected(version, ranges):
                    opened[aid] = previous.get(aid, deployment["last_scan_day"])
        day = deployment["last_scan_day"]
        for aid in previous.keys() - opened.keys():
            self.history.toggled(deployment_id, aid)
            self.exposure_delta(deployment_id, aid, previous[aid], day, -1)
        for aid in opened.keys() - previous.keys():
            self.history.toggled(deployment_id, aid)
            self.exposure_delta(deployment_id, aid, day, day, 1)
        self.open_by_deployment[deployment_id] = opened
        self.record_deployment(deployment)

    def record_deployment(self, deployment):
        deployment_id = deployment["deployment_id"]
        self.deployments[deployment_id] = deployment
        self.history.record(deployment)

    def exposure_delta(self, did, aid, opened, day, direction):
        advisory = self.advisories[aid]
        flagged = advisory["exploited_day"] is not None
        severity = advisory["severity"]
        weight = self.deployments[did]["criticality"] * severity * (10 if flagged else 1)
        self.summaries.record(day, opened + fix_period(severity), direction,
                              direction * flagged, direction * weight)

    def flag_advisory(self, aid, advisory):
        self.advisories[aid] = advisory
        severity = advisory["severity"]
        day = advisory["exploited_day"]
        for did, exposures in self.open_by_deployment.items():
            if aid in exposures:
                extra_weight = 9 * self.deployments[did]["criticality"] * severity
                self.summaries.record(day, exposures[aid] + fix_period(severity),
                                      exploited_change=1, weight_change=extra_weight)

    def change_deployment(self, day, deployment):
        did = deployment["deployment_id"]
        criticality_delta = deployment["criticality"] - self.deployments[did]["criticality"]
        if criticality_delta:
            for aid, opened in self.open_by_deployment[did].items():
                advisory = self.advisories[aid]
                severity = advisory["severity"]
                factor = 10 if advisory["exploited_day"] is not None else 1
                self.summaries.record(day, opened + fix_period(severity),
                                      weight_change=criticality_delta * severity * factor)
        self.record_deployment(deployment)

    def as_of(self, parameters):
        value = self.query_value(parameters, "as_of")
        if value is None:
            return self.day
        if not matches(value, r"[0-9]+"):
            invalid("Invalid as_of day")
        try:
            day = int(value)
        except ValueError:
            invalid("Invalid as_of day")
        if not self.history_floor <= day <= self.day:
            invalid("as_of day is outside the available history")
        return day

    def exposure_page(self, caller, query):
        parameters = parse_qs(query, keep_blank_values=True)
        deployment_id = self.query_value(parameters, "deployment_id")
        if deployment_id is not None:
            self.deployment(deployment_id, caller)
        limit = self.query_value(parameters, "limit", "100")
        after = self.query_value(parameters, "after")
        ecosystem = self.query_value(parameters, "ecosystem")
        if ecosystem is not None and ecosystem not in ECOSYSTEMS:
            invalid("Invalid ecosystem")
        if not matches(limit, r"[0-9]+") or len(limit.lstrip("0")) > 3:
            invalid("Invalid limit")
        limit = int(limit.lstrip("0") or "0")
        if not 1 <= limit <= 500:
            invalid("Invalid limit")
        cursor = ("", "")
        if after is not None:
            cursor = tuple(after.split("/"))
            if len(cursor) != 2 or not all(matches(part, ID) for part in cursor):
                invalid("Invalid exposure cursor")
        day = self.as_of(parameters)
        ordinal = None if day == self.day else self.history.ordinal(day)
        entries = []
        advisory_ids = None if ecosystem is None else self.advisory_ids_by_ecosystem.get(ecosystem, ())
        if advisory_ids is not None and not advisory_ids:
            return {"exposures": entries, "has_more": False}
        targets = [deployment_id] if deployment_id is not None else sorted(self.deployments)
        for did in targets:
            if did < cursor[0]:
                continue
            deployment = self.deployment_at(did, ordinal)
            if caller[0] == "team" and deployment["team_id"] != caller[1]:
                continue
            versions = {package_key(item): item["version"] for item in deployment["packages"]}
            via = None
            for aid, opened_day in sorted(self.open_at(did, ordinal, advisory_ids)):
                if (did, aid) <= cursor:
                    continue
                advisory = self.advisories[aid]
                package = package_key(advisory)
                if len(entries) == limit:
                    return {"exposures": entries, "has_more": True}
                if via is None:
                    installed = {key: version_key(key[0], text) for key, text in versions.items()}
                    via = via_packages(installed, self.requirements)
                fix_by = opened_day + fix_period(advisory["severity"])
                exploited_day = advisory["exploited_day"]
                entries.append({
                    "deployment_id": did, "advisory_id": aid, "ecosystem": package[0], "package": package[1],
                    "version": versions[package], "opened_day": opened_day, "fix_by": fix_by,
                    "via": via[package], "exploited": exploited_day is not None and exploited_day <= day,
                    "overdue": day > fix_by,
                })
        return {"exposures": entries, "has_more": False}

    @staticmethod
    def query_value(parameters, name, default=None):
        values = parameters.get(name)
        if values is None:
            return default
        if len(values) != 1:
            invalid("Duplicate query parameter")
        return values[0]

    def accept(self, day, change):
        self.history.advance(day)
        change()
        self.day = day

    def deployment_at(self, did, ordinal):
        if ordinal is None:
            return self.deployments[did]
        return self.history.deployment_at(did, ordinal)

    def open_at(self, did, ordinal, advisory_ids=None):
        if ordinal is None:
            exposures = self.open_by_deployment[did]
            if advisory_ids is None:
                return exposures.items()
            return ((aid, exposures[aid]) for aid in exposures.keys() & advisory_ids)
        return self.history.open_at(did, ordinal, advisory_ids)

    def read(self, action, target, caller, query):
        if action == "read_advisory":
            return {"advisory": self.advisories[target]}
        if action == "exposures":
            return self.exposure_page(caller, query)
        day = self.as_of(parse_qs(query, keep_blank_values=True))
        if action == "read_deployment":
            ordinal = None if day == self.day else self.history.ordinal(day)
            return {"deployment": self.deployment_at(target, ordinal)}
        return self.summaries.at(day)

    def prepare(self, action, target, body, caller, restored_plan=None):
        """Return the response and a mutation that can be applied after the journal commits."""
        day = body["day"]
        if day < self.day:
            conflict("stale_time", "Day precedes the highest accepted day")
        if action in ("release", "yank"):
            package = package_key(body)
            key = version_key(package[0], body["version"])
            original = self.releases.get(package, {}).get(key)
            record = dict(body, ecosystem=package[0])
            if action == "yank":
                if original is None:
                    conflict("unknown_release", "Yank names an unknown release")
                if key not in self.available_releases[package]:
                    conflict("already_yanked", "Release has already been yanked")
                record["version"] = original
                return 200, {"yank": record}, lambda: self.available_releases[package].pop(key)
            if original is not None:
                conflict("already_released", "Version is already released")
            record["requires"] = body.get("requires", [])
            return 201, {"release": record}, lambda: self.record_release(package, key, record)
        if action == "freeze":
            did = body["deployment_id"]
            self.deployment(did, caller)
            return 201, {"freeze": body}, lambda: self.freezes[did].append((body["from"], body["until"]))
        if action == "advisory":
            aid = body["advisory_id"]
            if aid in self.advisories:
                conflict("already_exists", "Advisory already exists")
            advisory = {key: value for key, value in body.items() if key != "day"}
            advisory.update(ecosystem=package_key(body)[0], published_day=day, exploited_day=None)
            return 201, {"advisory": advisory}, lambda: self.publish_advisory(advisory)
        if action == "exploited":
            advisory = self.advisories[target]
            if advisory["exploited_day"] is not None:
                conflict("already_exploited", "Advisory is already flagged")
            advisory = dict(advisory, exploited_day=day)
            return 200, {"advisory": advisory}, lambda: self.flag_advisory(target, advisory)
        if action == "scan":
            packages = []
            for item in body["packages"]:
                package = package_key(item)
                if version_key(package[0], item["version"]) not in self.releases.get(package, {}):
                    conflict("unknown_release", "Scan names an unknown release")
                packages.append(dict(item, ecosystem=package[0]))
            deployment = dict(self.deployments[target], last_scan_day=day,
                              packages=sorted(packages, key=package_key))
            return 200, {"deployment": deployment}, lambda: self.record_scan(deployment)
        if action == "change":
            settings = {key: value for key, value in body.items() if key != "day"}
            deployment = dict(self.deployments[target], **settings)
            return 200, {"deployment": deployment}, lambda: self.change_deployment(day, deployment)
        if action == "token":
            if "team_id" in body:
                recipient = ("team", body["team_id"])
                if recipient not in self.tokens:
                    not_found()
            else:
                recipient = (body["role"], "")
            token = body["token"]
            if token in self.used_tokens:
                conflict("token_taken", "Token has already been used")
            result = {"team_id": recipient[1]} if recipient[0] == "team" else {"role": recipient[0]}
            result["day"] = day
            return 200, {"token": result}, lambda: self.set_token(recipient, token)
        if day in self.plans:
            conflict("already_planned", "A plan already exists for that day")
        slots = body["slots"]
        if restored_plan is None:
            from planner import choose_upgrades

            eligible = {did: deployment for did, deployment in self.deployments.items()
                        if day % 7 in deployment["windows"] and
                        not any(start <= day <= end for start, end in self.freezes.get(did, ()))}
            upgrades = choose_upgrades(day, slots, eligible, self.available_releases,
                                       self.advisories, self.open_by_deployment, self.requirements) if slots else []
        else:
            upgrades = restored_plan["plan"]["upgrades"]
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        return 201, {"plan": plan}, lambda: self.plans.update({day: plan})

    def record_release(self, package, key, record):
        text = record["version"]
        self.releases[package][key] = text
        self.available_releases[package][key] = text
        ecosystem = package[0]
        if record["requires"]:
            self.requirements[package][key] = tuple(
                ((ecosystem, item["package"]), *range_keys(ecosystem, item["range"]))
                for item in record["requires"]
            )
