"""Version parsing and canonical comparison keys for Exposure Stage 2."""
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
_ECOSYSTEM_SET = frozenset(ECOSYSTEMS)

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(rf"({_NUM})\.({_NUM})\.({_NUM})", re.ASCII)
_WREN_RE = re.compile(
    rf"({_NUM})\.({_NUM})\.({_NUM})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?",
    re.ASCII,
)
_NUM_RE = re.compile(_NUM, re.ASCII)
_DIGITS_RE = re.compile(r"[0-9]+", re.ASCII)

_HERON_RE = re.compile(
    rf"(?:({_NUM})!)?({_NUM}(?:\.{_NUM}){{0,4}})(?:(a|b|rc|\.post|\.dev)({_NUM}))?",
    re.ASCII,
)
_HERON_SUFFIX_RANK = {
    ".dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    ".post": 5,
}

_CRANE_RE = re.compile(
    rf"(?:({_NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?",
    re.ASCII,
)
_CRANE_RANK = {"~": -1, ".": 200, "+": 201}
for _code in range(ord("A"), ord("Z") + 1):
    _CRANE_RANK[chr(_code)] = _code
for _code in range(ord("a"), ord("z") + 1):
    _CRANE_RANK[chr(_code)] = _code


class Error(Exception):
    """Structured API error mapped to an HTTP status and error code."""

    def __init__(self, status, code, message=None):
        self.status = status
        self.code = code
        self.message = code.replace("_", " ") if message is None else message
        super().__init__(self.message)


def check(condition, message=None):
    """Raise 422 validation_failed when condition is falsy."""
    if not condition:
        raise Error(422, "validation_failed", message)


def _parse_plain(text):
    match = _PLAIN_RE.fullmatch(text)
    check(match is not None, "invalid version")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _parse_wren(text):
    match = _WREN_RE.fullmatch(text)
    check(match is not None, "invalid version")
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    prerelease = match.group(4)
    if prerelease is None:
        return (major, minor, patch, 1, ())
    encoded = []
    for ident in prerelease.split("."):
        if _DIGITS_RE.fullmatch(ident):
            check(_NUM_RE.fullmatch(ident) is not None, "invalid version")
            encoded.append((1, int(ident)))
        else:
            encoded.append((0, ident))
    return (major, minor, patch, 0, tuple(encoded))


def _parse_heron(text):
    match = _HERON_RE.fullmatch(text)
    check(match is not None, "invalid version")
    epoch = int(match.group(1)) if match.group(1) is not None else 0
    parts = [int(p) for p in match.group(2).split(".")]
    while len(parts) < 5:
        parts.append(0)
    suffix_kind = match.group(3)
    suffix_num = int(match.group(4)) if match.group(4) is not None else 0
    return (epoch, tuple(parts), _HERON_SUFFIX_RANK[suffix_kind], suffix_num)


def _parse_crane_part(part):
    pairs = []
    i = 0
    length = len(part)
    while i < length:
        start = i
        while i < length and not ("0" <= part[i] <= "9"):
            i += 1
        non_digits = tuple(_CRANE_RANK[ch] for ch in part[start:i]) + (0,)
        dstart = i
        while i < length and "0" <= part[i] <= "9":
            i += 1
        dlen = i - dstart
        check(dlen <= 9, "invalid version")
        num = int(part[dstart:i]) if dlen else 0
        pairs.append((non_digits, num))
    pairs.append(((0,), 0))
    return tuple(pairs)


def _parse_crane(text):
    match = _CRANE_RE.fullmatch(text)
    check(match is not None, "invalid version")
    epoch = int(match.group(1)) if match.group(1) is not None else 0
    upstream = _parse_crane_part(match.group(2))
    rev_text = match.group(3) if match.group(3) is not None else "0"
    revision = _parse_crane_part(rev_text)
    return (epoch, upstream, revision)


_PARSERS = {
    "plain": _parse_plain,
    "wren": _parse_wren,
    "heron": _parse_heron,
    "crane": _parse_crane,
}


def version(text, ecosystem="plain"):
    """Validate text as a version in ecosystem and return a canonical comparable hashable key."""
    check(isinstance(ecosystem, str) and ecosystem in _ECOSYSTEM_SET, "invalid ecosystem")
    check(isinstance(text, str) and 1 <= len(text) <= 64, "invalid version")
    return _PARSERS[ecosystem](text)
