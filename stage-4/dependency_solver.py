"""Exact feasibility of simultaneous upgrades, local to one planning request.

Each package has a bit per canonical release, including a yanked release if
installed. Only strictly newer non-yanked versions enter upgrade domains.
An assignment activates both its outgoing requirements and the requirements
on it. Two unchanged neighbors may disagree without blocking other upgrades.

>>> app, lib = ('plain', 'app'), ('plain', 'lib')
>>> releases = {app: {2: '2'}, lib: {1: '1', 2: '2', 3: '3'}}
>>> requires = {app: {1: ((lib, None, 2),), 2: ((lib, 2, 3),)},
...             lib: {2: ((app, 2, None),), 3: ((app, 2, None),)}}
>>> installed = {app: 1, lib: 1}  # app 1 is installed but yanked
>>> graph = Catalog(releases, requires, [installed])
>>> layout = graph.layout(installed)
>>> choices = graph.bit[lib][2] | graph.bit[lib][3]
>>> layout.solve(lib, choices, graph.bit[lib][3], 1, {}, {}) is None
True
>>> answer = layout.solve(lib, choices, graph.bit[lib][3], 2, {}, {})
>>> {p[1]: graph.version(p, bit) for p, bit in sorted(answer.items())}
{'app': 2, 'lib': 2}

Already-paid shared upgrades need no additional slots. If the installed
client allows one of the fixes, the client can also stay put.

>>> layout.solve(lib, choices, 0, 0, answer, {}) == answer
True
>>> flexible = Catalog(releases, {app: {1: ((lib, None, 3),)}}, [installed])
>>> flexible.layout(installed).solve(lib, choices, 0, 1, {}, {}) == {lib: choices & -choices}
True
"""

from bisect import bisect_left
from collections import defaultdict


class Catalog:
    """Compile both directions of each version constraint once per plan."""

    def __init__(self, releases, requirements, installations):
        keys = {p: set(versions) for p, versions in releases.items()}
        for installed in installations:
            for p, v in installed.items():
                keys.setdefault(p, set()).add(v)
        self.keys = {p: sorted(versions) for p, versions in keys.items()}
        self.bit = {p: {v: 1 << i for i, v in enumerate(versions)}
                    for p, versions in self.keys.items()}
        self.available = {p: sum(self.bit[p][v] for v in table)
                          for p, table in releases.items()}
        self.needs = defaultdict(dict)
        self.links = {p: [{} for _ in versions] for p, versions in self.keys.items()}

        # Transpose forward ranges using a sweep. At each target version,
        # reject exactly the client versions with an unsatisfied requirement.
        for p, records in requirements.items():
            events = defaultdict(lambda: defaultdict(int))
            for v, rules in records.items():
                bit = self.bit.get(p, {}).get(v)
                if bit is None:  # neither installed nor available
                    continue
                for q, low, high in rules:
                    self.needs[p][q] = self.needs[p].get(q, 0) | bit
                    if q not in self.keys:
                        continue
                    targets = self.keys[q]
                    start = 0 if low is None else bisect_left(targets, low)
                    end = len(targets) if high is None else bisect_left(targets, high)
                    self._restrict(p, bit.bit_length() - 1, q, (1 << end) - (1 << start))
                    events[q][start] ^= bit
                    events[q][end] ^= bit
            for q, changes in events.items():
                allowed = ((1 << len(self.keys[p])) - 1) ^ self.needs[p][q]
                for i in range(len(self.keys[q])):
                    allowed ^= changes.get(i, 0)
                    self._restrict(q, i, p, allowed)

    def _restrict(self, p, index, q, allowed):
        neighbors = self.links[p][index]
        neighbors[q] = neighbors.get(q, allowed) & allowed

    def version(self, p, bit):
        return self.keys[p][bit.bit_length() - 1]

    def layout(self, installed):
        return Layout(self, installed)


class Layout:
    """One installed package set, shared by deployments with identical scans."""

    def __init__(self, graph, installed):
        self.graph = graph
        self.current = {}
        self.initial = {}
        for p, v in installed.items():
            current = graph.bit[p][v]
            self.current[p] = current
            newer = graph.available.get(p, 0) & -(current << 1)
            for q, needs_q in graph.needs.get(p, {}).items():
                if q not in installed:
                    newer &= ~needs_q
            self.initial[p] = current | newer

        # If keeping p rules out *every* upgrade of q, moving q forces p
        # to move too. This implication also holds through cycles.
        self.forces = defaultdict(set)
        for p, current in self.current.items():
            for q, allowed in graph.links[p][current.bit_length() - 1].items():
                if q in self.current and not (self.initial[q] & ~self.current[q] & allowed):
                    self.forces[q].add(p)

    def _minimum_slots(self, root, free, locked):
        forced = {root}
        stack = [root]
        while stack:
            for neighbor in self.forces.get(stack.pop(), ()):
                if neighbor not in forced:
                    forced.add(neighbor)
                    stack.append(neighbor)
        return sum(not (self.initial[p] & ~self.current[p] & free.get(p, 0))
                   for p in forced if p not in locked)

    def compatible(self, updates):
        """Check a complete proposal, including reverse edges from unchanged clients."""
        for p, bit in updates.items():
            if not bit & self.initial[p]:
                return False
            for q, allowed in self.graph.links[p][bit.bit_length() - 1].items():
                if q in self.current and not allowed & updates.get(q, self.current[q]):
                    return False
        return True

    def solve(self, root, fixes, preferred, budget, free, locked):
        """Find a feasible addition or prove no witness for this root fits.

        A solution requires changing the root and every neighbor that can
        no longer stay put. Enumerate only those forced changes. If none
        remain, all other packages can keep their installed versions.
        """
        domains = self.initial.copy()
        domains.update(locked)
        domains[root] &= fixes
        if not domains[root] or root in locked:
            return None
        if self._minimum_slots(root, free, locked) > budget:
            return None
        chosen = {}
        failed = set()

        def search(remaining, pending, left):
            if not pending:
                return chosen.copy()

            # Each distinct forced package needs a slot unless an already
            # paid target survives. The plain ecosystem has no free targets.
            required = sum(not (remaining[p] & free.get(p, 0)) for p in pending)
            if required > left:
                return None
            p = min(pending, key=lambda x: (remaining[x].bit_count(), x))
            options = remaining[p]
            paid = options & free.get(p, 0)
            if required == left and paid:
                options = paid

            # Equivalent partial assignments have the same residual domains.
            # The cache is bounded in size only, never a search cutoff.
            residual = tuple(0 if q in chosen else mask for q, mask in remaining.items())
            state = left, frozenset(pending), residual
            if state in failed:
                return None
            while options:
                priority = (preferred & options if p == root else 0) or (paid & options) or options
                bit = 1 << (priority.bit_length() - 1)
                options ^= bit
                narrowed = remaining.copy()
                narrowed[p] = bit
                todo = pending - {p}
                chosen[p] = bit
                for q, allowed in self.graph.links[p][bit.bit_length() - 1].items():
                    if q not in narrowed:
                        continue
                    narrowed[q] &= allowed
                    if not narrowed[q]:
                        break
                    if not narrowed[q] & self.current[q] and q not in chosen and q not in locked:
                        todo.add(q)
                else:
                    answer = search(narrowed, todo, left - int(not bit & paid))
                    if answer is not None:
                        return answer
                del chosen[p]
            if len(failed) < 4096:
                failed.add(state)
            return None

        return search(domains, {root}, budget)
