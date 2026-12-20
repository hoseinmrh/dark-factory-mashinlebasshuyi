"""Temporal indexes rebuilt from the same committed journal as current state."""
from array import array
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class DeploymentHistory:
    days: list = field(default_factory=list)
    records: list = field(default_factory=list)
    transitions: dict = field(default_factory=dict)

    def record(self, ordinal, deployment):
        if self.days and self.days[-1] == ordinal:
            self.records[-1] = deployment
        else:
            self.days.append(ordinal)
            self.records.append(deployment)

    def deployment_at(self, ordinal):
        return self.records[bisect_right(self.days, ordinal) - 1]

    def toggled(self, aid, ordinal):
        if aid not in self.transitions:
            self.transitions[aid] = array("I")
        self.transitions[aid].append(ordinal)

    def open_at(self, ordinal, days, advisory_ids=None):
        matching = self.transitions.keys()
        if advisory_ids is not None:
            matching = matching & advisory_ids
        for aid in matching:
            transitions = self.transitions[aid]
            end = bisect_right(transitions, ordinal)
            if end % 2:
                yield aid, days[transitions[end - 1]]


class History:
    def __init__(self):
        self.days = [0]
        self.deployments = defaultdict(DeploymentHistory)

    @property
    def latest(self):
        return len(self.days) - 1

    def advance(self, day):
        if day > self.days[-1]:
            self.days.append(day)

    def ordinal(self, day):
        return bisect_right(self.days, day) - 1

    def record(self, deployment):
        self.deployments[deployment["deployment_id"]].record(self.latest, deployment)

    def toggled(self, did, aid):
        self.deployments[did].toggled(aid, self.latest)

    def deployment_at(self, did, ordinal):
        return self.deployments[did].deployment_at(ordinal)

    def open_at(self, did, ordinal, advisory_ids=None):
        return self.deployments[did].open_at(ordinal, self.days, advisory_ids)
