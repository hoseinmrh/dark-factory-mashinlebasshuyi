"""Canonical, hashable sort keys for the four supported version grammars."""
import re
from functools import lru_cache


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
TRIPLE = rf"{NUMBER}\.{NUMBER}\.{NUMBER}"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PLAIN = re.compile(TRIPLE)
WREN = re.compile(rf"({TRIPLE})(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
                   rf"(?:(a|b|rc|\.post|\.dev)({NUMBER}))?")
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
HERON_SUFFIX = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
CRANE_SYMBOL = {"~": 0, ".": 130, "+": 131}
END_RUN = ((1,), 0)


def version_parts(text):
    return tuple(map(int, text.split(".")))


def wren_identifier(identifier):
    if identifier.isdigit():
        if not re.fullmatch(NUMBER, identifier):
            raise ValueError("Invalid numeric pre-release identifier")
        return 1, int(identifier)
    return 0, identifier


def crane_part(text):
    parts = []
    for symbols, digits in re.findall(r"([^0-9]*)([0-9]*)", text):
        if not symbols and not digits:
            break
        if len(digits) > 9:
            raise ValueError("Crane digit run is too long")
        order = tuple(CRANE_SYMBOL.get(symbol, ord(symbol)) for symbol in symbols)
        parts.append(((*order, 1), int(digits or "0")))
    return (*parts, END_RUN)


@lru_cache(maxsize=16384)
def version_key(ecosystem, text):
    if not isinstance(text, str) or len(text) > 64:
        raise ValueError("Invalid version text")
    if ecosystem == "plain" and PLAIN.fullmatch(text):
        return version_parts(text)
    if ecosystem == "wren" and (match := WREN.fullmatch(text)):
        core, pre = match.groups()
        names = () if pre is None else tuple(wren_identifier(part) for part in pre.split("."))
        return version_parts(core), pre is None, names
    if ecosystem == "heron" and (match := HERON.fullmatch(text)):
        epoch, release, suffix, serial = match.groups()
        parts = version_parts(release)
        return int(epoch or "0"), parts + (0,) * (5 - len(parts)), HERON_SUFFIX[suffix], int(serial or "0")
    if ecosystem == "crane" and (match := CRANE.fullmatch(text)):
        epoch, upstream, revision = match.groups()
        return int(epoch or "0"), crane_part(upstream), crane_part(revision or "0")
    raise ValueError("Invalid version text")
