"""Effective-day timelines with cutoffs by the day evidence was received."""
from bisect import bisect_right, insort_right
from collections import defaultdict
from dataclasses import dataclass, field
from heapq import merge

from requirements import covers


@dataclass(slots=True)
class ExposureHistory:
    transitions: list = field(default_factory=list)
    revisions: list = field(default_factory=list)
    contributions: tuple = ()

    def replace(self, transitions, effective_day, receipt):
        if self.transitions == transitions:
            return False
        if effective_day < receipt and (not self.revisions or self.revisions[-1][0] != receipt):
            self.revisions.append((receipt, self.transitions))
        self.transitions = transitions
        return True

    def opened_at(self, day, known):
        index = bisect_right(self.revisions, known, key=lambda revision: revision[0])
        events = self.revisions[index][1] if index < len(self.revisions) else self.transitions
        end = bisect_right(events, day)
        return events[end - 1] if end % 2 else None


class DeploymentHistory:
    def __init__(self, initial):
        self.settings = [(0, initial)]
        self.criticality = ((0, initial["criticality"]),)
        self.scans = []
        self.exposures = {}
        self.installed = {}

    def record_settings(self, day, settings):
        if self.criticality[-1][1] != settings["criticality"]:
            previous = self.criticality[:-1] if self.criticality[-1][0] == day else self.criticality
            self.criticality = (*previous, (day, settings["criticality"]))
        if self.settings[-1][0] == day:
            self.settings[-1] = day, settings
        else:
            self.settings.append((day, settings))

    def record_scan(self, moment, receipt, packages, installed):
        insort_right(self.scans, (moment, receipt, packages, installed), key=lambda scan: scan[0])
        self.installed = self.scans[-1][3]

    def scan_at(self, day, known):
        index = bisect_right(self.scans, day, key=lambda scan: scan[0][0])
        for i in range(index - 1, -1, -1):
            scan = self.scans[i]
            if scan[1] <= known:
                return scan
        return None

    def settings_at(self, day):
        return self.settings[bisect_right(self.settings, day, key=lambda item: item[0]) - 1][1]

    def deployment_at(self, day, known):
        scan = self.scan_at(day, known)
        return dict(self.settings_at(day), packages=scan[2] if scan else [],
                    last_scan_day=scan[0][0] if scan else None)

    def open_at(self, day, known, advisory_ids=None):
        keys = self.exposures.keys() if advisory_ids is None else self.exposures.keys() & advisory_ids
        for aid in keys:
            opened = self.exposures[aid].opened_at(day, known)
            if opened is not None:
                yield aid, opened


class AdvisoryHistory:
    def __init__(self, moment, advisory, ranges):
        self.versions = [(moment, advisory, ranges)]
        self.severity = ((moment[0], advisory["severity"]),)
        self.exploit_receipt = None
        self.exploited_day = None

    def record(self, moment, advisory, ranges):
        self.versions.append((moment, advisory, ranges))
        day, severity = moment[0], advisory["severity"]
        if self.severity[-1][1] != severity:
            previous = self.severity[:-1] if self.severity[-1][0] == day else self.severity
            self.severity = (*previous, (day, severity))

    def at(self, day):
        index = bisect_right(self.versions, day, key=lambda version: version[0][0])
        return self.versions[index - 1][1] if index else None

    def exploited_at(self, day, known):
        return self.exploit_receipt is not None and self.exploit_receipt <= known and self.exploited_day <= day


def build_transitions(scans, advisory, package):
    """Reconstruct one exposure from release coverage and observed package versions."""
    inventory = ((moment, True, installed.get(package)) for moment, _, _, installed in scans)
    coverage = ((moment, False, ranges) for moment, _, ranges in advisory.versions)
    version = None
    ranges = ()
    exposed = False
    transitions = []
    for (day, _), is_scan, value in merge(inventory, coverage):
        if is_scan:
            version = value
        else:
            ranges = value
        now = covers(ranges, version)
        if exposed != now:
            transitions.append(day)
            exposed = now
    return transitions


class Acceptances:
    def __init__(self):
        self.by_deployment = defaultdict(dict)

    def add(self, did, aid, day, until):
        self.by_deployment[did].setdefault(aid, []).append((day, until))

    def periods(self, did, aid):
        return self.by_deployment.get(did, {}).get(aid, ())

    def until(self, did, aid, day):
        return max((end for start, end in self.periods(did, aid) if start <= day <= end), default=None)

    def active(self, did, day):
        result = {}
        for aid in self.by_deployment.get(did, {}):
            until = self.until(did, aid, day)
            if until is not None:
                result[aid] = until
        return result
