"""Read canonical requirement bounds and trace installed dependency paths."""
from functools import lru_cache

from versions import version_key


def range_keys(ecosystem, bounds):
    start, end = bounds["introduced"], bounds["fixed"]
    return (None if start is None else version_key(ecosystem, start),
            None if end is None else version_key(ecosystem, end))


def within(version, start, end):
    return (start is None or start <= version) and (end is None or version < end)


@lru_cache(maxsize=32768)
def covers(ranges, version):
    return version is not None and any(within(version, *bounds) for bounds in ranges)


def via_packages(installed, requirements):
    edges = {
        package: tuple(target for target, _, _ in requirements.get(package, {}).get(version, ())
                       if target in installed)
        for package, version in installed.items()
    }
    has_parent = {child for children in edges.values() for child in children}
    roots_by_package = {package: [] for package in installed}
    for root in sorted(installed.keys() - has_parent):
        pending = [root]
        visited = set()
        while pending:
            package = pending.pop()
            if package in visited:
                continue
            visited.add(package)
            roots_by_package[package].append(root[1])
            pending.extend(edges[package])
    return roots_by_package
