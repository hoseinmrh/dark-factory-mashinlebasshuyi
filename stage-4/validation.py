import re

from versions import ECOSYSTEMS, version_key, version_parts


class APIError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.body = {"error": {"code": code, "message": message}}


def invalid(message):
    raise APIError(422, "validation_failed", message)


def require(condition, message):
    if not condition:
        invalid(message)


def fields(value, required, optional=()):
    require(type(value) is dict, "Expected an object")
    keys = value.keys()
    require(set(required) <= keys <= set(required) | set(optional), "Invalid object fields")


def integer(value, minimum, maximum=None):
    require(type(value) is int and value >= minimum and (maximum is None or value <= maximum),
            "Integer outside allowed range")


def matches(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


ID = r"[A-Za-z0-9_.:-]{1,64}"
PACKAGE = r"[a-z0-9][a-z0-9-]{0,63}"


def token(value):
    require(type(value) is str and bool(value), "Expected a non-empty token")


def package_key(record):
    ecosystem = record.get("ecosystem", "plain")
    require(ecosystem in ECOSYSTEMS, "Invalid ecosystem")
    return ecosystem, record["package"]


def version(ecosystem, value):
    require(type(value) is str, "Invalid version")
    try:
        return version_key(ecosystem, value)
    except ValueError:
        invalid("Invalid version")


def range_bounds(ecosystem, bounds):
    fields(bounds, ("introduced", "fixed"))
    start = None if bounds["introduced"] is None else version(ecosystem, bounds["introduced"])
    end = None if bounds["fixed"] is None else version(ecosystem, bounds["fixed"])
    require(start is None or end is None or start < end, "Invalid range order")


def release_requirements(ecosystem, package, requirements):
    require(type(requirements) is list and len(requirements) <= 10, "Invalid release requirements")
    seen = {package}
    for requirement in requirements:
        fields(requirement, ("package", "range"))
        name = requirement["package"]
        require(matches(name, PACKAGE) and name not in seen, "Invalid or duplicate requirement package")
        seen.add(name)
        range_bounds(ecosystem, requirement["range"])


def deployment_settings(value):
    if "criticality" in value:
        integer(value["criticality"], 1, 5)
    if "windows" in value:
        windows = value["windows"]
        require(type(windows) is list and 1 <= len(windows) <= 7, "Invalid windows")
        for day in windows:
            integer(day, 0, 6)
        require(len(set(windows)) == len(windows), "Duplicate window")


def reset_body(body):
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    require(type(body["teams"]) is list and type(body["deployments"]) is list,
            "Expected teams and deployments lists")
    tokens = set()
    for role in ("feed", "scanner", "ops"):
        value = body[role + "_token"]
        token(value)
        tokens.add(value)
    require(len(tokens) == 3, "Duplicate token")
    teams = set()
    for team in body["teams"]:
        fields(team, ("team_id", "token"))
        team_id = team["team_id"]
        value = team["token"]
        require(matches(team_id, ID) and team_id not in teams, "Invalid or duplicate team ID")
        token(value)
        require(value not in tokens, "Duplicate token")
        tokens.add(value)
        teams.add(team_id)
    deployments = set()
    for deployment in body["deployments"]:
        fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_id = deployment["deployment_id"]
        team_id = deployment["team_id"]
        require(matches(deployment_id, ID) and deployment_id not in deployments,
                "Invalid or duplicate deployment ID")
        require(matches(team_id, ID) and team_id in teams, "Unknown team")
        deployment_settings(deployment)
        deployments.add(deployment_id)


def mutation_body(action, body, advisory_ecosystem=None):
    required = {
        "release": ("package", "version"),
        "yank": ("package", "version"),
        "freeze": ("deployment_id", "from", "until"),
        "acceptance": ("deployment_id", "advisory_id", "until"),
        "advisory": ("advisory_id", "package", "ranges", "severity", "likelihood"),
        "exploited": (),
        "amendment": (),
        "withdrawal": (),
        "scan": ("packages",),
        "change": (),
        "plan": ("slots",),
        "token": ("token",),
    }
    optional = {"change": ("criticality", "windows"), "token": ("team_id", "role"),
                "release": ("ecosystem", "requires"), "yank": ("ecosystem",), "advisory": ("ecosystem",),
                "amendment": ("severity", "ranges"), "exploited": ("since",)}
    fields(body, ("day", *required[action]), optional.get(action, ()))
    integer(body["day"], 0)
    if "package" in body:
        require(matches(body["package"], PACKAGE), "Invalid package name")
        ecosystem, _ = package_key(body)
    if action in ("release", "yank"):
        version(ecosystem, body["version"])
        if action == "release":
            release_requirements(ecosystem, body["package"], body.get("requires", []))
    elif action == "freeze":
        require(matches(body["deployment_id"], ID), "Invalid deployment ID")
        integer(body["from"], body["day"])
        integer(body["until"], body["from"])
    elif action == "acceptance":
        require(matches(body["deployment_id"], ID) and matches(body["advisory_id"], ID), "Invalid ID")
        integer(body["until"], body["day"])
    elif action in ("advisory", "amendment"):
        if action == "advisory":
            require(matches(body["advisory_id"], ID), "Invalid advisory ID")
            integer(body["likelihood"], 0, 1000)
        else:
            require(len(body) > 1, "Expected an advisory change")
            ecosystem = advisory_ecosystem
        if "severity" in body:
            integer(body["severity"], 0, 100)
        if "ranges" in body:
            ranges = body["ranges"]
            require(type(ranges) is list and 1 <= len(ranges) <= 10, "Invalid ranges")
            for bounds in ranges:
                range_bounds(ecosystem, bounds)
    elif action == "exploited" and "since" in body:
        integer(body["since"], 0, body["day"])
    elif action == "scan":
        require(type(body["packages"]) is list, "Expected a packages list")
        packages = set()
        for installed in body["packages"]:
            fields(installed, ("package", "version"), ("ecosystem",))
            require(matches(installed["package"], PACKAGE), "Invalid package name")
            key = package_key(installed)
            require(key not in packages, "Duplicate package")
            version(key[0], installed["version"])
            packages.add(key)
    elif action == "change":
        require(len(body) > 1, "Expected a deployment setting")
        deployment_settings(body)
    elif action == "plan":
        integer(body["slots"], 0, 1000)
    elif action == "token":
        require(len(body) == 3, "Expected one token recipient")
        if "team_id" in body:
            require(matches(body["team_id"], ID), "Invalid team ID")
        else:
            require(body["role"] in ("feed", "scanner"), "Invalid role")
        token(body["token"])
