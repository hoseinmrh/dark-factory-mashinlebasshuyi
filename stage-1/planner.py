"""Choose one upgrade per deployment/package by loss avoided until its next window.

Assume the reported fleet and flags stay current until then. Exact future slots
and releases are unknown. All scores are integers and valid only for this call.

One daily slot, with a second deployment that must wait a week if skipped.
The weekly fix avoids 420 loss, versus 90 for the daily fix. Skip the middle
release that would introduce an even higher-weight exposure.

>>> deps = {d: dict(windows=w, criticality=1, packages=[dict(package=p, version='1.0.0')])
...         for d, w, p in [('a', list(range(7)), 'x'), ('b', [0], 'y')]}
>>> rel = {'x': ['1.0.0', '2.0.0'], 'y': ['1.0.0', '2.0.0', '3.0.0']}
>>> def advisory(p, severity, low, high):
...     return dict(package=p, severity=severity, exploited_day=None,
...                 ranges=[dict(introduced=low, fixed=high)])
>>> adv = {'A': advisory('x', 90, None, '2.0.0'), 'B': advisory('y', 60, None, '2.0.0'),
...        'C': advisory('y', 95, '2.0.0', '3.0.0')}
>>> opened = {'a': {'A': 0}, 'b': {'B': 0}}
>>> choose_upgrades(0, 1, deps, rel, adv, opened)
[{'deployment_id': 'b', 'package': 'y', 'version': '3.0.0'}]
>>> choose_upgrades(1, 2, deps, rel, adv, opened)
[{'deployment_id': 'a', 'package': 'x', 'version': '2.0.0'}]
"""

from bisect import bisect_left
from collections import defaultdict
from itertools import accumulate

from state import fix_period
from validation import version_parts


def _spans(keys, ranges):
    """Union of affected releases as disjoint half-open index intervals."""
    intervals = []
    for bounds in ranges:
        start, end = bounds["introduced"], bounds["fixed"]
        left = 0 if start is None else bisect_left(keys, version_parts(start))
        right = len(keys) if end is None else bisect_left(keys, version_parts(end))
        if left < right:
            intervals.append((left, right))
    spans = []
    for left, right in sorted(intervals):
        if spans and left <= spans[-1][1]:
            spans[-1] = spans[-1][0], max(right, spans[-1][1])
        else:
            spans.append((left, right))
    return spans


class _Package:
    """Shared current-day cost of every release before overdue penalties."""

    def __init__(self, releases, advisories):
        self.versions = sorted(releases, key=version_parts)
        keys = [version_parts(v) for v in self.versions]
        self.index = {v: i for i, v in enumerate(self.versions)}
        self.effects = {}
        delta = [0] * (len(keys) + 1)
        for aid, advisory in advisories:
            spans = _spans(keys, advisory["ranges"])
            base = advisory["severity"] * (10 if advisory["exploited_day"] is not None else 1)
            mask = 0
            for left, right in spans:
                delta[left] += base
                delta[right] -= base
                mask |= (1 << right) - (1 << left)
            self.effects[aid] = base, mask, spans
        self.cost = list(accumulate(delta))[:-1]

    def best(self, current, opened, day, horizon):
        """Return (net avoided loss, target version), or None if no fix exists."""
        first = self.index[current] + 1
        size = len(self.versions)
        if first == size:
            return None

        # A legal fix breaks at least one currently open advisory, including
        # zero-severity ones. Keep that test separate from the loss calculation.
        unchanged = (1 << size) - 1
        extra = [0] * (size + 1)
        before = 0
        for aid, fix_by in opened:
            base, affected, spans = self.effects[aid]
            unchanged &= affected
            overdue_days = min(horizon, max(0, day + horizon - 1 - fix_by))
            penalty = 4 * base * overdue_days
            before += base * horizon + penalty
            if penalty:
                for left, right in spans:
                    extra[left] += penalty
                    extra[right] -= penalty

        # A new exposure cannot be overdue within seven days. An exposure
        # that remains open retains its own original deadline.
        best = None
        penalty = sum(extra[:first])
        for i in range(first, size):
            penalty += extra[i]
            if unchanged & (1 << i):
                continue
            gain = before - self.cost[i] * horizon - penalty
            if best is None or gain >= best[0]:
                best = gain, self.versions[i]  # prefer newer releases on a tie
        return best


def choose_upgrades(day, slots, deployments, releases, advisories, open_by_deployment):
    """Rank fixes without mutating state. Even nonpositive fixes can be required."""
    if not slots:
        return []
    by_package = defaultdict(list)
    periods = {}
    for aid, advisory in advisories.items():
        by_package[advisory["package"]].append((aid, advisory))
        periods[aid] = fix_period(advisory["severity"])

    packages = {}
    choices = []
    for did, dep in deployments.items():
        if day % 7 not in dep["windows"]:
            continue
        horizon = min((w - day - 1) % 7 + 1 for w in dep["windows"])
        groups = defaultdict(list)
        for aid, opened in open_by_deployment[did].items():
            groups[advisories[aid]["package"]].append((aid, opened + periods[aid]))
        for item in dep["packages"]:
            name = item["package"]
            if name not in groups:
                continue
            if name not in packages:
                packages[name] = _Package(releases[name], by_package[name])
            best = packages[name].best(item["version"], groups[name], day, horizon)
            if best is not None:
                gain, version = best
                choices.append((-gain * dep["criticality"], did, name, version))

    choices.sort()
    return [dict(deployment_id=did, package=name, version=version)
            for _, did, name, version in choices[:slots]]
