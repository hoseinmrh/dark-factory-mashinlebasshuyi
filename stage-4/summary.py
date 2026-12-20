"""Sparse effective-day totals, indexed separately for each receipt cutoff."""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from operator import add


ZERO = (0, 0, 0, 0)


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


class Summary:
    def __init__(self):
        self.changes = {}
        self.by_receipt = defaultdict(dict)
        self.cutoffs = {}
        self.current_index = None

    def replace(self, receipt, previous, current):
        if previous == current:
            return
        delta = self.by_receipt[receipt]
        for segments, sign in ((previous, -1), (current, 1)):
            for segment in segments:
                segment.apply(delta, sign)
                segment.apply(self.changes, sign)
        self.current_index = None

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
