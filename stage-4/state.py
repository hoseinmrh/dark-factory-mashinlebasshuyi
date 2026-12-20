import re
from collections import defaultdict
from urllib.parse import parse_qs

from history import Acceptances, AdvisoryHistory, DeploymentHistory, ExposureHistory, build_transitions
from requirements import range_keys, via_packages, within
from summary import Segment, Summary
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
    ("POST", r"/acceptances", "acceptance", ("ops", "team")),
    ("POST", r"/advisories", "advisory", ("feed",)),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited", ("feed",)),
    ("POST", r"/advisories/([^/]+)/amendments", "amendment", ("feed",)),
    ("POST", r"/advisories/([^/]+)/withdrawal", "withdrawal", ("feed",)),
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
        self.receipt_floor = 0
        self.sequence = 0
        self.receipt = 0
        self.deployment_history = {}
        self.advisory_history = {}
        self.acceptances = Acceptances()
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
                self.deployment_history[deployment_id] = DeploymentHistory(deployment)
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
        elif action in ("exploited", "amendment", "withdrawal", "read_advisory") and target not in self.advisories:
            not_found()

    @staticmethod
    def affected(version, ranges):
        return any(within(version, start, end) for start, end in ranges)

    def update_advisory(self, advisory, first=False):
        aid = advisory["advisory_id"]
        package = package_key(advisory)
        ecosystem = package[0]
        withdrawn = advisory["withdrawn_day"]
        ranges = [] if withdrawn is not None else [range_keys(ecosystem, item) for item in advisory["ranges"]]
        self.advisories[aid] = advisory
        self.advisory_ids_by_ecosystem[ecosystem].add(aid)
        self.ranges_by_package[package][aid] = ranges
        moment = (self.receipt, self.sequence)
        if first:
            self.advisory_history[aid] = AdvisoryHistory(moment, advisory, ranges)
        else:
            self.advisory_history[aid].record(moment, advisory, ranges)
        for did, history in self.deployment_history.items():
            version = history.installed.get(package)
            affected = version is not None and self.affected(version, ranges)
            was_open = aid in self.open_by_deployment[did]
            if affected != was_open:
                self.toggle(did, aid, self.receipt)
            elif affected:
                self.reindex(did, aid)

    def record_scan(self, did, day, packages, installed):
        history = self.deployment_history[did]
        earlier = history.scan_at(day, self.receipt)
        previous = earlier[3] if earlier else {}
        history.record_scan((day, self.sequence), self.receipt, packages, installed)
        self.deployments[did] = history.deployment_at(self.receipt, self.receipt)
        for package in previous.keys() | installed.keys():
            before, after = previous.get(package), installed.get(package)
            if before == after:
                continue
            for aid, ranges in self.ranges_by_package.get(package, {}).items():
                if day < self.receipt:
                    transitions = build_transitions(history.scans, self.advisory_history[aid], package)
                    self.replace_exposure(did, aid, transitions, day)
                elif (after is not None and self.affected(after, ranges)) != (
                        aid in self.open_by_deployment[did]):
                    self.toggle(did, aid, day)

    def toggle(self, did, aid, day):
        timeline = self.deployment_history[did].exposures.get(aid)
        self.replace_exposure(did, aid, [*(timeline.transitions if timeline else ()), day], day)

    def replace_exposure(self, did, aid, transitions, effective_day):
        exposures = self.deployment_history[did].exposures
        if not transitions and aid not in exposures:
            return
        if aid not in exposures:
            exposures[aid] = ExposureHistory()
        timeline = exposures[aid]
        if timeline.replace(transitions, effective_day, self.receipt):
            if len(transitions) % 2:
                self.open_by_deployment[did][aid] = transitions[-1]
            else:
                self.open_by_deployment[did].pop(aid, None)
            self.reindex(did, aid)

    def reindex(self, did, aid):
        history = self.deployment_history[did]
        timeline = history.exposures[aid]
        advisory = self.advisory_history[aid]
        acceptances = self.acceptances.periods(did, aid)
        changes = {moment[0] for moment, _, _ in advisory.versions}
        changes.update(day for day, _ in history.settings)
        if advisory.exploited_day is not None:
            changes.add(advisory.exploited_day)
        for start, end in acceptances:
            changes.update((start, end + 1))
        contributions = []
        transitions = timeline.transitions
        for i in range(0, len(transitions), 2):
            opened = transitions[i]
            end = transitions[i + 1] if i + 1 < len(transitions) else None
            if end == opened:
                continue
            starts = [opened, *sorted(day for day in changes if day > opened and (end is None or day < end))]
            for start, stop in zip(starts, [*starts[1:], end]):
                current = advisory.at(start)
                severity = current["severity"]
                flagged = advisory.exploited_at(start, self.receipt)
                accepted = self.acceptances.until(did, aid, start) is not None
                criticality = history.settings_at(start)["criticality"]
                risk = 0 if accepted else severity * criticality * (10 if flagged else 1)
                contributions.append(Segment(start, stop, opened + fix_period(severity), risk, flagged, accepted))
        updated = tuple(contributions)
        self.summaries.replace(self.receipt, timeline.contributions, updated)
        timeline.contributions = updated

    def flag_advisory(self, aid, advisory):
        self.advisories[aid] = advisory
        revisions = self.advisory_history[aid]
        revisions.exploited_day = advisory["exploited_day"]
        revisions.exploit_receipt = self.receipt
        for did, history in self.deployment_history.items():
            if aid in history.exposures:
                self.reindex(did, aid)

    def change_deployment(self, day, deployment):
        did = deployment["deployment_id"]
        history = self.deployment_history[did]
        changed = deployment["criticality"] != self.deployments[did]["criticality"]
        settings = {key: value for key, value in deployment.items() if key not in ("packages", "last_scan_day")}
        history.record_settings(day, settings)
        self.deployments[did] = deployment
        if changed:
            for aid in self.open_by_deployment[did]:
                self.reindex(did, aid)

    def accept_risk(self, did, aid, day, until):
        self.acceptances.add(did, aid, day, until)
        self.reindex(did, aid)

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

    def known(self, parameters, day):
        value = self.query_value(parameters, "known")
        if value is None:
            return self.day
        if "as_of" not in parameters or not matches(value, r"[0-9]+"):
            invalid("Invalid known day")
        try:
            known = int(value)
        except ValueError:
            invalid("Invalid known day")
        if not max(day, self.receipt_floor) <= known <= self.day:
            invalid("known day is outside the available history")
        return known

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
        known = self.known(parameters, day)
        entries = []
        advisory_ids = None if ecosystem is None else self.advisory_ids_by_ecosystem.get(ecosystem, ())
        if advisory_ids is not None and not advisory_ids:
            return {"exposures": entries, "has_more": False}
        if self.summaries.at(day, known, self.day)["open_exposures"] == 0:
            return {"exposures": entries, "has_more": False}
        targets = [deployment_id] if deployment_id is not None else sorted(self.deployments)
        for did in targets:
            if did < cursor[0]:
                continue
            deployment = self.deployment_at(did, day, known)
            if caller[0] == "team" and deployment["team_id"] != caller[1]:
                continue
            versions = {package_key(item): item["version"] for item in deployment["packages"]}
            via = None
            for aid, opened_day in sorted(self.open_at(did, day, known, advisory_ids)):
                if (did, aid) <= cursor:
                    continue
                revisions = self.advisory_history[aid]
                advisory = revisions.at(day)
                package = package_key(advisory)
                if len(entries) == limit:
                    return {"exposures": entries, "has_more": True}
                if via is None:
                    installed = {key: version_key(key[0], text) for key, text in versions.items()}
                    via = via_packages(installed, self.requirements)
                fix_by = opened_day + fix_period(advisory["severity"])
                accepted = self.acceptances.until(did, aid, day)
                entries.append({
                    "deployment_id": did, "advisory_id": aid, "ecosystem": package[0], "package": package[1],
                    "version": versions[package], "opened_day": opened_day, "fix_by": fix_by,
                    "via": via[package], "exploited": revisions.exploited_at(day, known),
                    "overdue": accepted is None and day > fix_by, "accepted_until": accepted,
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
        self.receipt = max(self.day, day)
        self.sequence += 1
        change()
        self.day = self.receipt

    def deployment_at(self, did, day, known):
        if day == self.day:
            return self.deployments[did]
        return self.deployment_history[did].deployment_at(day, known)

    def open_at(self, did, day, known, advisory_ids=None):
        if day == self.day:
            exposures = self.open_by_deployment[did]
            if advisory_ids is None:
                return exposures.items()
            return ((aid, exposures[aid]) for aid in exposures.keys() & advisory_ids)
        return self.deployment_history[did].open_at(day, known, advisory_ids)

    def read(self, action, target, caller, query):
        if action == "read_advisory":
            return {"advisory": self.advisories[target]}
        if action == "exposures":
            return self.exposure_page(caller, query)
        parameters = parse_qs(query, keep_blank_values=True)
        day = self.as_of(parameters)
        if action == "read_deployment":
            return {"deployment": self.deployment_at(target, day, self.day)}
        known = self.known(parameters, day)
        return self.summaries.at(day, known, self.day)

    def prepare(self, action, target, body, caller, restored_plan=None, strict_time=False):
        """Return the response and a mutation that can be applied after the journal commits."""
        day = body["day"]
        minimum = max(self.receipt_floor, self.day - 14) if action == "scan" and not strict_time else self.day
        if day < minimum:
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
        if action == "acceptance":
            did, aid, until = body["deployment_id"], body["advisory_id"], body["until"]
            self.deployment(did, caller)
            if aid not in self.open_by_deployment[did]:
                conflict("not_exposed", "Deployment has no open exposure to this advisory")
            acceptance = {"deployment_id": did, "advisory_id": aid, "from": day, "until": until}
            return 201, {"acceptance": acceptance}, lambda: self.accept_risk(did, aid, day, until)
        if action == "advisory":
            aid = body["advisory_id"]
            if aid in self.advisories:
                conflict("already_exists", "Advisory already exists")
            advisory = {key: value for key, value in body.items() if key != "day"}
            advisory.update(ecosystem=package_key(body)[0], published_day=day, exploited_day=None,
                            amended_day=None, withdrawn_day=None)
            return 201, {"advisory": advisory}, lambda: self.update_advisory(advisory, first=True)
        if action in ("exploited", "amendment", "withdrawal"):
            advisory = self.advisories[target]
            if advisory["withdrawn_day"] is not None:
                conflict("withdrawn", "Advisory has been withdrawn")
            if action == "exploited":
                if advisory["exploited_day"] is not None:
                    conflict("already_exploited", "Advisory is already flagged")
                since = body.get("since", day)
                if since < advisory["published_day"]:
                    conflict("before_publication", "Exploitation precedes advisory publication")
                advisory = dict(advisory, exploited_day=since)
                return 200, {"advisory": advisory}, lambda: self.flag_advisory(target, advisory)
            if action == "amendment":
                fields = {key: value for key, value in body.items() if key != "day"}
                advisory = dict(advisory, amended_day=day, **fields)
            else:
                advisory = dict(advisory, withdrawn_day=day)
            return 200, {"advisory": advisory}, lambda: self.update_advisory(advisory)
        if action == "scan":
            packages = []
            installed = {}
            for item in body["packages"]:
                package = package_key(item)
                key = version_key(package[0], item["version"])
                if key not in self.releases.get(package, {}):
                    conflict("unknown_release", "Scan names an unknown release")
                packages.append(dict(item, ecosystem=package[0]))
                installed[package] = key
            packages.sort(key=package_key)
            deployment = self.deployments[target]
            latest = deployment["last_scan_day"]
            if latest is None or day >= latest:
                deployment = dict(deployment, last_scan_day=day, packages=packages)
            return 200, {"deployment": deployment}, lambda: self.record_scan(target, day, packages, installed)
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
            advisories = {aid: advisory for aid, advisory in self.advisories.items()
                          if advisory["withdrawn_day"] is None}
            accepted = {did: self.acceptances.active(did, day) for did in eligible}
            upgrades = choose_upgrades(day, slots, eligible, self.available_releases, advisories,
                                       self.open_by_deployment, self.requirements, accepted) if slots else []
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
