"""Fleet totals indexed by the day each contribution starts or ends."""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass


@dataclass(slots=True)
class Totals:
    open_count: int = 0
    overdue: int = 0
    exploited: int = 0
    risk: int = 0

    def __add__(self, other):
        return Totals(self.open_count + other.open_count, self.overdue + other.overdue,
                      self.exploited + other.exploited, self.risk + other.risk)


class Summary:
    def __init__(self):
        self.changes = defaultdict(Totals)
        self.days = []
        self.prefix = []
        self.dirty = False

    def record(self, day, fix_by, open_change=0, exploited_change=0, weight_change=0):
        if not (open_change or exploited_change or weight_change):
            return
        current = self.changes[day]
        current.open_count += open_change
        current.exploited += exploited_change
        current.risk += weight_change

        # A late exposure contributes its normal weight plus a fourfold surcharge.
        # Applying a negative change also cancels a late contribution scheduled in the future.
        if open_change or weight_change:
            late = self.changes[max(day, fix_by + 1)]
            late.overdue += open_change
            late.risk += 4 * weight_change
        self.dirty = True

    def at(self, day):
        if self.dirty:
            self.days = sorted(self.changes)
            self.prefix = []
            total = Totals()
            for next_day in self.days:
                total += self.changes[next_day]
                self.prefix.append(total)
            self.dirty = False
        index = bisect_right(self.days, day) - 1
        total = self.prefix[index] if index >= 0 else Totals()
        return {"day": day, "open_exposures": total.open_count, "overdue": total.overdue,
                "exploited_open": total.exploited, "risk": total.risk}
