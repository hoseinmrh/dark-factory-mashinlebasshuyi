"""Rank candidate upgrades by loss avoided through the next weekly window.

Stage 2 replaces one charge per upgrade with one per shared version, except
for plain. Reuse an existing group when it helps, but spend another slot to
improve a member's target when that is the most valuable remaining split.
Current flags and windows are known. Future capacity and releases are not.

An eligible pair runs 1 and 3. Shared 4 opens a new exposure of weight 20
on each, still better than spending the only slot on 1 -> 2 (loss 80).
Given a second slot, split off the first deployment for a total loss of 20.

>>> def dep(v):
...     item = dict(ecosystem='heron', package='p', version=v)
...     return dict(windows=list(range(7)), criticality=1, packages=[item])
>>> deployments = {'a': dep('1.0'), 'b': dep('3.0')}
>>> def advisory(severity, low, high):
...     return dict(ecosystem='heron', package='p', severity=severity,
...                 exploited_day=None, ranges=[dict(introduced=low, fixed=high)])
>>> adv = {'A': advisory(90, None, '2'), 'B': advisory(80, '3', '4'),
...        'C': advisory(20, '4', None)}
>>> opened = {'a': {'A': 0}, 'b': {'B': 0}}
>>> def targets(slots, versions):
...     rel = {('heron', 'p'): {version_key('heron', v): v for v in versions}}
...     return [(x['deployment_id'], x['version']) for x in
...             choose_upgrades(0, slots, deployments, rel, adv, opened)]
>>> targets(1, ['1', '2', '3', '4.0'])
[('a', '4.0'), ('b', '4.0')]
>>> targets(2, ['1', '2', '3', '4.0'])
[('a', '2'), ('b', '4.0')]
>>> targets(2, ['2', '3'])
[('a', '2')]

A support upgrade is required even if its own exposure cannot be fixed.

>>> x, y = ('heron', 'x'), ('heron', 'y')
>>> v2 = version_key('heron', '2')
>>> req = {x: {v2: ((y, v2, None),)}}
>>> rel = {p: {version_key('heron', v): v for v in ['1', '2']} for p in (x, y)}
>>> d = dep('1')
>>> d['packages'] = [dict(ecosystem='heron', package=p, version='1') for p in ('x', 'y')]
>>> adv = {p: dict(advisory(90, None, end), package=p) for p, end in [('x', '2'), ('y', None)]}
>>> plan = choose_upgrades(0, 2, {'d': d}, rel, adv, {'d': {'x': 0, 'y': 0}}, req)
>>> [(row['package'], row['version']) for row in plan]
[('x', '2'), ('y', '2')]
"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from fractions import Fraction
from itertools import accumulate

from dependency_solver import Catalog
from state import fix_period
from validation import package_key
from versions import version_key


def _overdue_days(day, horizon, fix_by):
    """Only days strictly after fix_by contribute the overdue penalty.

    >>> [_overdue_days(10, 3, due) for due in (0, 9, 10, 11, 12, 99)]
    [3, 3, 2, 1, 0, 0]
    """
    if fix_by < day:
        return horizon
    return max(0, day + horizon - 1 - fix_by)


def _spans(ecosystem, keys, ranges):
    """Union of affected releases as disjoint half-open index intervals."""
    intervals = []
    for bounds in ranges:
        start, end = bounds["introduced"], bounds["fixed"]
        left = 0 if start is None else bisect_left(keys, version_key(ecosystem, start))
        right = len(keys) if end is None else bisect_left(keys, version_key(ecosystem, end))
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

    def __init__(self, ecosystem, releases, advisories):
        self.keys = keys = sorted(releases)
        self.versions = [releases[key] for key in keys]
        self.effects = {}
        delta = [0] * (len(keys) + 1)
        for aid, advisory in advisories:
            spans = _spans(ecosystem, keys, advisory["ranges"])
            base = advisory["severity"] * (10 if advisory["exploited_day"] is not None else 1)
            mask = 0
            for left, right in spans:
                delta[left] += base
                delta[right] -= base
                mask |= (1 << right) - (1 << left)
            self.effects[aid] = base, mask, spans
        self.cost = list(accumulate(delta))[:-1]

    def score(self, current, opened, horizon, criticality):
        # The installed version can be yanked or spelled differently.
        first = bisect_right(self.keys, current)
        size = len(self.versions)
        if first == size:
            return None

        # A legal fix breaks at least one currently open advisory, including
        # zero-severity ones. Keep that test separate from the loss calculation.
        unchanged = (1 << size) - 1
        extra = [0] * (size + 1)
        before = 0
        for aid, overdue_days in opened:
            base, affected, spans = self.effects[aid]
            unchanged &= affected
            penalty = 4 * base * overdue_days
            before += base * horizon + penalty
            if penalty:
                for left, right in spans:
                    extra[left] += penalty
                    extra[right] -= penalty

        # A new exposure cannot be overdue within seven days. An exposure
        # that remains open retains its own original deadline.
        gains = [None] * size
        best = None
        penalty = sum(extra[:first])
        for i in range(first, size):
            penalty += extra[i]
            if unchanged & (1 << i):
                continue
            gains[i] = (before - self.cost[i] * horizon - penalty) * criticality
            if best is None or gains[i] >= gains[best]:
                best = i  # prefer newer releases on a tie
        if best is not None:
            return gains, best
        return None


def _offers(package, versions, rows):
    """Price a shared target first, then improvements over that assignment.

    Each row contains every feasible target's gain and its best target.
    The second pass considers only each deployment's best alternative,
    bounding work even when many slots are available.
    """
    if package[0] == "plain":
        for did, (gains, best) in rows.items():
            yield gains[best], 0, package, versions[best], [did]
        return

    total = [0] * len(versions)
    for gains, _ in rows.values():
        for i, gain in enumerate(gains):
            if gain is not None and gain > 0:
                total[i] += gain

    shared = max(range(len(total)), key=lambda i: (total[i], i))
    members = []
    splits = defaultdict(list)
    residual = defaultdict(int)
    for did, (gains, best) in rows.items():
        if gains[best] <= 0:
            # Only take a non-improving action if capacity remains.
            yield gains[best], 2, package, versions[best], [did]
            continue
        covered = gains[shared]
        if covered is not None and covered > 0:
            members.append(did)
            if gains[best] == covered:
                continue
        else:
            covered = 0
        splits[best].append(did)
        residual[best] += gains[best] - covered
    if members:
        yield total[shared], 0, package, versions[shared], members
    for target, group in splits.items():
        yield residual[target], 1, package, versions[target], group


def _select(offers, slots):
    # A split can empty a previously selected group and free its slot.
    assigned = {}
    counts = defaultdict(int)
    for gain, phase, package, target, members in sorted(
            offers, key=lambda offer: (-offer[0], *offer[1:])):
        if len(counts) == slots:
            break
        for did in members:
            key = did, package
            if key in assigned:
                previous = assigned[key]
                counts[previous] -= 1
                if not counts[previous]:
                    del counts[previous]
            slot = package, target, did if package[0] == "plain" else None
            counts[slot] += 1
            assigned[key] = slot

    return [dict(deployment_id=did, ecosystem=eco, package=name, version=slot[1])
            for (did, (eco, name)), slot in sorted(assigned.items())]


def choose_upgrades(day, slots, deployments, releases, advisories, open_by_deployment,
                    requirements=None):
    """State supplies eligible deployments and non-yanked releases only."""
    if not slots:
        return []
    by_package = defaultdict(list)
    periods = {}
    for aid, advisory in advisories.items():
        by_package[package_key(advisory)].append((aid, advisory))
        periods[aid] = fix_period(advisory["severity"])

    candidates = defaultdict(list)
    for did, dep in deployments.items():
        horizon = min((w - day - 1) % 7 + 1 for w in dep["windows"])
        opened = defaultdict(list)
        for aid, start in open_by_deployment[did].items():
            penalty_days = _overdue_days(day, horizon, start + periods[aid])
            opened[package_key(advisories[aid])].append((aid, penalty_days))
        for item in dep["packages"]:
            package = package_key(item)
            if package in opened and releases.get(package):
                current = version_key(package[0], item["version"])
                signature = current, tuple(opened[package]), horizon, dep["criticality"]
                candidates[package].append((did, signature))

    offers = []
    catalogs = {}
    scores = {}
    for package, participants in candidates.items():
        catalog = _Package(package[0], releases[package], by_package[package])
        # Share scores within this package and call. Different opening days
        # have the same effect if they yield the same overdue days per advisory.
        cache = {}
        rows = {}
        for did, signature in participants:
            if signature not in cache:
                cache[signature] = catalog.score(*signature)
            if cache[signature] is not None:
                rows[did] = cache[signature]
        if requirements:
            # A package with no direct fix may still be needed by another.
            catalogs[package] = catalog
            scores.update(((did, package), row) for did, row in rows.items())
        if rows:
            offers.extend(_offers(package, catalog.versions, rows))
    proposal = _select(offers, slots)
    if not requirements or not proposal:
        return proposal
    return _compatible_plan(day, slots, deployments, releases, requirements, by_package,
                            candidates, catalogs, scores, proposal)


def _compatible_plan(day, slots, deployments, releases, requirements, by_package,
                     candidates, catalogs, scores, proposal):
    """Use the ordinary grouped plan if legal. Otherwise rank feasible bundles."""
    installed = {
        did: {package_key(item): version_key(item["ecosystem"], item["version"])
              for item in dep["packages"]}
        for did, dep in deployments.items()
    }
    graph = Catalog(releases, requirements, installed.values())
    layouts = {}
    reused = {}
    for did, scan in installed.items():
        key = tuple(sorted(scan.items()))
        if key not in reused:
            reused[key] = graph.layout(scan)
        layouts[did] = reused[key]

    preferred = defaultdict(dict)
    for row in proposal:
        p = package_key(row)
        preferred[row["deployment_id"]][p] = graph.bit[p][version_key(p[0], row["version"])]
    if all(layouts[d].compatible(changes) for d, changes in preferred.items()):
        return proposal

    # For support upgrades that close nothing, each currently open advisory
    # stays open with the same penalty. Only newly introduced risk matters.
    base = {}
    for p, participants in candidates.items():
        for did, (_, opened, _, _) in participants:
            base[did, p] = sum(catalogs[p].effects[a][0] for a, _ in opened)

    def gain(did, p, bit):
        if p not in catalogs:
            catalogs[p] = _Package(p[0], releases[p], by_package[p])
        catalog = catalogs[p]
        i = bisect_left(catalog.keys, graph.version(p, bit))
        row = scores.get((did, p))
        if row is not None and row[0][i] is not None:
            return row[0][i]
        dep = deployments[did]
        horizon = min((w - day - 1) % 7 + 1 for w in dep["windows"])
        return (base.get((did, p), 0) - catalog.cost[i]) * horizon * dep["criticality"]

    # Probe one feasible closure per root, trying the grouped preference first.
    # Cache identical scans and domains, never a feasibility verdict from a
    # different assignment or slot budget.
    cache = {}
    masks = {}
    roots = []
    bundles = defaultdict(dict)
    for (did, p), (gains, best) in scores.items():
        layout = layouts[did]
        catalog = catalogs[p]
        signature = p, tuple(gains)
        if signature not in masks:
            masks[signature] = sum(graph.bit[p][key] for i, key in enumerate(catalog.keys)
                                   if gains[i] is not None)
        fixes = masks[signature]
        target = preferred[did].get(p, graph.bit[p][catalog.keys[best]])
        trial = layout, p, fixes, target
        if trial not in cache:
            cache[trial] = layout.solve(p, fixes, target, slots, {}, {})
        bundle = cache[trial]
        if bundle is None:
            continue
        roots.append((did, p, fixes, target))
        group = (did if p[0] == "plain" else "", tuple(sorted(bundle.items())))
        bundles[group][did] = sum(gain(did, q, bit) for q, bit in bundle.items())

    committed = defaultdict(dict)
    free = defaultdict(int)
    left = slots

    def commit(did, changes):
        nonlocal left
        for p, bit in changes.items():
            if not (free[p] & bit):
                left -= 1
            if p[0] != "plain":
                free[p] |= bit
            committed[did][p] = bit

    def rank(group):
        savings = sum(max(value, 0) for value in bundles[group].values())
        return -Fraction(savings, len(group[1])), group

    for group in sorted(bundles, key=rank):
        for did, value in bundles[group].items():
            if value <= 0:
                continue
            locked = committed[did]
            if any(p in locked and locked[p] != bit for p, bit in group[1]):
                continue
            extra = {p: bit for p, bit in group[1] if p not in locked}
            if extra and sum(not (bit & free[p]) for p, bit in extra.items()) <= left:
                if layouts[did].compatible(locked | extra):
                    commit(did, extra)

    # Rule 4 also covers non-positive fixes and unpreferred targets. A single
    # complete pass suffices. Any witness left at the end could have been
    # added earlier along with all later changes to its own deployment, paying
    # at most the slots consumed by the intervening plans plus the final slack.
    for did, p, fixes, target in roots:
        if p in committed[did] or (not left and not fixes & free[p]):
            continue
        extra = layouts[did].solve(p, fixes, target, left, free, committed[did])
        if extra and (left or sum(gain(did, q, bit) for q, bit in extra.items()) > 0):
            commit(did, extra)

    return [dict(deployment_id=did, ecosystem=p[0], package=p[1],
                 version=releases[p][graph.version(p, bit)])
            for did, changes in sorted(committed.items()) for p, bit in sorted(changes.items())]
