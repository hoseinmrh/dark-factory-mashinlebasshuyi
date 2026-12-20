import re
from collections import defaultdict
from urllib.parse import parse_qs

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
        self.cached_summary = None
        self.callers = {}
        self.tokens = {}
        self.used_tokens = set()
        self.deployments = {}
        self.releases = defaultdict(dict)
        self.available_releases = defaultdict(dict)
        self.freezes = defaultdict(list)
        self.advisories = {}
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
                self.deployments[deployment_id] = dict(deployment, packages=[], last_scan_day=None)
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
        return any((start is None or start <= version) and (end is None or version < end)
                   for start, end in ranges)

    def publish_advisory(self, advisory):
        aid = advisory["advisory_id"]
        package = package_key(advisory)
        ecosystem = package[0]
        ranges = [
            (None if item["introduced"] is None else version_key(ecosystem, item["introduced"]),
             None if item["fixed"] is None else version_key(ecosystem, item["fixed"]))
            for item in advisory["ranges"]
        ]
        self.advisories[aid] = advisory
        self.ranges_by_package[package][aid] = ranges
        for deployment_id, deployment in self.deployments.items():
            for installed in deployment["packages"]:
                if package_key(installed) == package:
                    if self.affected(version_key(ecosystem, installed["version"]), ranges):
                        self.open_by_deployment[deployment_id][aid] = advisory["published_day"]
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
        self.open_by_deployment[deployment_id] = opened
        self.deployments[deployment_id] = deployment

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
        entries = []
        targets = [deployment_id] if deployment_id is not None else sorted(self.deployments)
        for did in targets:
            if did < cursor[0]:
                continue
            deployment = self.deployments[did]
            if caller[0] == "team" and deployment["team_id"] != caller[1]:
                continue
            versions = {package_key(item): item["version"] for item in deployment["packages"]}
            exposures = self.open_by_deployment[did]
            for aid in sorted(exposures):
                if (did, aid) <= cursor:
                    continue
                advisory = self.advisories[aid]
                package = package_key(advisory)
                if ecosystem is not None and package[0] != ecosystem:
                    continue
                if len(entries) == limit:
                    return {"exposures": entries, "has_more": True}
                opened_day = exposures[aid]
                fix_by = opened_day + fix_period(advisory["severity"])
                entries.append({
                    "deployment_id": did, "advisory_id": aid, "ecosystem": package[0], "package": package[1],
                    "version": versions[package], "opened_day": opened_day, "fix_by": fix_by,
                    "exploited": advisory["exploited_day"] is not None, "overdue": self.day > fix_by,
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

    def accept(self, action, day, change):
        change()
        if day != self.day or action in ("advisory", "exploited", "scan", "change"):
            self.cached_summary = None
        self.day = day

    def summary(self):
        if self.cached_summary is None:
            self.cached_summary = self.compute_summary()
        return self.cached_summary

    def compute_summary(self):
        open_count = overdue = exploited = risk = 0
        advisory_weights = {
            aid: (a["severity"] * (10 if a["exploited_day"] is not None else 1),
                  fix_period(a["severity"]), a["exploited_day"] is not None)
            for aid, a in self.advisories.items()
        }
        for did, exposures in self.open_by_deployment.items():
            open_count += len(exposures)
            subtotal = 0
            for aid, opened in exposures.items():
                weight, period, flagged = advisory_weights[aid]
                late = self.day > opened + period
                overdue += late
                exploited += flagged
                subtotal += weight * (5 if late else 1)
            risk += subtotal * self.deployments[did]["criticality"]
        return {"day": self.day, "open_exposures": open_count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def read(self, action, target, caller, query):
        if action == "read_deployment":
            return {"deployment": self.deployments[target]}
        if action == "read_advisory":
            return {"advisory": self.advisories[target]}
        if action == "exposures":
            return self.exposure_page(caller, query)
        return self.summary()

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
            return 201, {"release": record}, lambda: self.record_release(package, key, body["version"])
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
            return 200, {"advisory": advisory}, lambda: self.advisories.update({target: advisory})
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
            return 200, {"deployment": deployment}, lambda: self.deployments.update({target: deployment})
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
                                       self.advisories, self.open_by_deployment) if slots else []
        else:
            upgrades = restored_plan["plan"]["upgrades"]
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        return 201, {"plan": plan}, lambda: self.plans.update({day: plan})

    def record_release(self, package, key, text):
        self.releases[package][key] = text
        self.available_releases[package][key] = text
