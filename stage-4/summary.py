"""Sparse effective-day totals, indexed separately for each receipt cutoff."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import lru_cache
from operator import add


ZERO = (0, 0, 0, 0)


def fix_period(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def accumulate(target, day, value):
    target[day] = tuple(map(add, target.get(day, ZERO), value))


@dataclass(frozen=True, slots=True)
class Segment:
    start: int
    end: int | None
    due: int
    weight: int
    exploited: bool
    accepted: bool

    def apply(self, target, sign):
        begin = (sign, 0, sign * self.exploited, sign * self.weight)
        accumulate(target, self.start, begin)
        if self.end is not None:
            accumulate(target, self.end, tuple(-value for value in begin))
        overdue = max(self.start, self.due + 1)
        if not self.accepted and (self.end is None or overdue < self.end):
            accumulate(target, overdue, (0, sign, 0, 4 * sign * self.weight))
            if self.end is not None:
                accumulate(target, self.end, (0, -sign, 0, -4 * sign * self.weight))


@lru_cache(maxsize=16384)
def exposure_segments(transitions, severity, criticality, since, acceptances):
    """Share identical contribution histories across advisory and deployment IDs."""
    changes = {day for day, _ in severity}
    changes.update(day for day, _ in criticality)
    if since is not None:
        changes.add(since)
    for start, end in acceptances:
        changes.update((start, end + 1))
    days = sorted(changes)
    segments = []
    for i in range(0, len(transitions), 2):
        opened = transitions[i]
        end = transitions[i + 1] if i + 1 < len(transitions) else None
        if opened == end:
            continue
        left = bisect_right(days, opened)
        right = len(days) if end is None else bisect_left(days, end)
        starts = [opened, *days[left:right]]
        for start, stop in zip(starts, [*starts[1:], end]):
            level = severity[bisect_right(severity, start, key=lambda item: item[0]) - 1][1]
            impact = criticality[bisect_right(criticality, start, key=lambda item: item[0]) - 1][1]
            flagged = since is not None and since <= start
            accepted = any(first <= start <= last for first, last in acceptances)
            weight = 0 if accepted else level * impact * (10 if flagged else 1)
            segments.append(Segment(start, stop, opened + fix_period(level), weight, flagged, accepted))
    return tuple(segments)


class Summary:
    def __init__(self):
        self.changes = {}
        self.by_receipt = defaultdict(dict)
        self.cutoffs = {}
        self.current_index = None
        self.pending = Counter()
        self.receipt = 0

    def replace(self, receipt, previous, current):
        if previous == current:
            return
        if receipt != self.receipt or len(self.pending) >= 4096:
            self.flush()
        self.receipt = receipt
        self.pending.subtract(previous)
        self.pending.update(current)
        self.current_index = None

    def flush(self):
        if not self.pending:
            return
        delta = self.by_receipt[self.receipt]
        for segment, count in self.pending.items():
            if count:
                segment.apply(delta, count)
                segment.apply(self.changes, count)
        self.pending.clear()

    @staticmethod
    def index(changes):
        days = sorted(changes)
        prefix = []
        total = ZERO
        for day in days:
            total = tuple(map(add, total, changes[day]))
            prefix.append(total)
        return days, prefix

    def at(self, day, known, latest):
        self.flush()
        if known == latest:
            if self.current_index is None:
                self.current_index = self.index(self.changes)
            days, prefix = self.current_index
        else:
            if known not in self.cutoffs:
                combined = {}
                for receipt, changes in self.by_receipt.items():
                    if receipt > known:
                        break
                    for effective_day, value in changes.items():
                        accumulate(combined, effective_day, value)
                if len(self.cutoffs) >= 180:
                    self.cutoffs.pop(next(iter(self.cutoffs)))
                self.cutoffs[known] = self.index(combined)
            days, prefix = self.cutoffs[known]
        index = bisect_right(days, day) - 1
        opened, overdue, exploited, risk = prefix[index] if index >= 0 else ZERO
        return {"day": day, "open_exposures": opened, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
