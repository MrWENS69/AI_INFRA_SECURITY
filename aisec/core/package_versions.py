"""How package managers order versions: rpm, dpkg and apk.

Used to compare an installed package with the one an advisory ships, and to name the highest of several fixes.
rpm and dpkg: each comparison follows the package manager's own algorithm and is checked against the tool itself
in the tests (``rpm`` and ``dpkg --compare-versions``, where they are installed) and on verdicts recorded from
them. apk: written from Alpine's specification of a version (apk-package(5)), checked when it was written against
the comparisons of apk-tools' own test data, and checked against ``apk version -t`` and ``apk version -c``
themselves by the CI, in the official Alpine image (tests/test_package_versions.py).
"""
from __future__ import annotations

import re
from functools import cmp_to_key
from typing import Callable

_SEGMENT = re.compile(r"\d+|[a-zA-Z]+|~|\^")


def rpm_vercmp(a: str, b: str) -> int:
    """rpm's comparison of two version (or release) strings: -1, 0 or 1. Digits compare as numbers, letters as
    text, a number beats a word, ``~`` sorts before anything (a pre-release) and ``^`` after the same string
    without it (a snapshot); separators only split."""
    one, two = _SEGMENT.findall(a), _SEGMENT.findall(b)
    while one or two:
        x, y = (one[0] if one else ""), (two[0] if two else "")
        if x == "~" or y == "~":
            if x != "~":
                return 1
            if y != "~":
                return -1
        elif x == "^" or y == "^":
            if not x:
                return -1
            if not y:
                return 1
            if x != "^":
                return 1
            if y != "^":
                return -1
        elif not x or not y:
            return 1 if x else -1
        elif x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1
        elif x.isdigit():
            if int(x) != int(y):
                return 1 if int(x) > int(y) else -1
        elif x != y:
            return 1 if x > y else -1
        one, two = one[1:], two[1:]
    return 0


def evr(text: str) -> tuple[int, str, str]:
    """(epoch, version, release) of an rpm ``[epoch:]version[-release]``."""
    epoch, _, rest = text.rpartition(":")
    version, _, release = rest.partition("-")
    return (int(epoch) if epoch.isdigit() else 0), version, release


def rpm_newer(one: tuple[int, str, str], two: tuple[int, str, str]) -> bool:
    """Is the first (epoch, version, release) newer than the second, as rpm orders them?"""
    if one[0] != two[0]:
        return one[0] > two[0]
    return (rpm_vercmp(one[1], two[1]) or rpm_vercmp(one[2], two[2])) > 0


def shown(e: tuple[int, str, str]) -> str:
    """An (epoch, version, release) as it is written: the epoch only when there is one."""
    return (f"{e[0]}:" if e[0] else "") + e[1] + (f"-{e[2]}" if e[2] else "")


def rpm_compare(a: str, b: str) -> int:
    """-1, 0 or 1 for two rpm ``[epoch:]version[-release]`` strings."""
    one, two = evr(a), evr(b)
    return 1 if rpm_newer(one, two) else -1 if rpm_newer(two, one) else 0


def _digit(c: str) -> bool:
    return "0" <= c <= "9"


def _deb_order(c: str) -> int:
    """dpkg's weight of a character outside a number: ``~`` before the end of the string, letters before the rest."""
    if not c or _digit(c):
        return 0
    if c.isascii() and c.isalpha():
        return ord(c)
    return -1 if c == "~" else ord(c) + 256


def _deb_part(a: str, b: str) -> int:
    """dpkg's comparison of two upstream versions or two revisions: text and numbers in turn."""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not _digit(a[i])) or (j < len(b) and not _digit(b[j])):
            x, y = _deb_order(a[i] if i < len(a) else ""), _deb_order(b[j] if j < len(b) else "")
            if x != y:
                return 1 if x > y else -1
            i, j = i + 1, j + 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first = 0
        while i < len(a) and j < len(b) and _digit(a[i]) and _digit(b[j]):
            first = first or (ord(a[i]) - ord(b[j]))
            i, j = i + 1, j + 1
        if i < len(a) and _digit(a[i]):
            return 1
        if j < len(b) and _digit(b[j]):
            return -1
        if first:
            return 1 if first > 0 else -1
    return 0


def _deb_split(text: str) -> tuple[int, str, str]:
    """(epoch, upstream version, revision) of a Debian version: the revision is what follows the last hyphen."""
    epoch, colon, rest = text.partition(":")
    if not colon or not epoch.isdigit():
        epoch, rest = "0", text
    upstream, hyphen, revision = rest.rpartition("-")
    return int(epoch), (upstream if hyphen else rest), (revision if hyphen else "")


def deb_compare(a: str, b: str) -> int:
    """-1, 0 or 1 for two Debian versions, as ``dpkg --compare-versions`` orders them."""
    one, two = _deb_split(a), _deb_split(b)
    if one[0] != two[0]:
        return 1 if one[0] > two[0] else -1
    return _deb_part(one[1], two[1]) or _deb_part(one[2], two[2])


# Alpine, apk-package(5): number{.number}...{letter}{_suffix{number}}...{~hash}{-r#}. The parts of a version, in the
# order they may appear, and "The list of valid suffixes (and their sorting order)": "" stands for no suffix.
_INITIAL, _NUMBER, _LETTER, _SUFFIX, _SUFFIX_NUMBER, _HASH, _BUILD, _END, _INVALID = range(9)
APK_SUFFIXES = ("alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p")
_RELEASED = APK_SUFFIXES.index("")
_APK_NEXT = re.compile(r"(?P<letter>[a-z])|(?P<dot>\.?)(?P<number>[0-9]+)|_(?P<suffix>[a-z]+)|~(?P<hash>[0-9a-f]+)|-r(?P<build>[0-9]+)")


def _apk_parts(text: str):
    """The parts of an Alpine version, one (kind, value) at a time; what does not follow the specification ends
    the version with an invalid part."""
    first = re.match(r"[0-9]+", text)
    if not first:
        yield _INVALID, None
        return
    yield _INITIAL, int(first[0])
    last, rest = _INITIAL, text[first.end():]
    while rest:
        m = _APK_NEXT.match(rest)
        kind, value = _INVALID, None
        if m and m["letter"]:
            if last <= _NUMBER:
                kind, value = _LETTER, m["letter"]
        elif m and m["number"]:
            if last <= _NUMBER and m["dot"]:
                kind, value = _NUMBER, m["number"]          # kept as written: a leading zero changes the comparison
            elif last == _SUFFIX and not m["dot"]:
                kind, value = _SUFFIX_NUMBER, int(m["number"])
        elif m and m["suffix"]:
            if last <= _SUFFIX_NUMBER and m["suffix"] in APK_SUFFIXES:
                kind, value = _SUFFIX, APK_SUFFIXES.index(m["suffix"])
        elif m and m["hash"]:
            if last < _HASH:
                kind, value = _HASH, m["hash"]
        elif m and m["build"]:
            if last < _BUILD:
                kind, value = _BUILD, int(m["build"])
        yield kind, value
        if kind == _INVALID:
            return
        last, rest = kind, rest[m.end():]
    yield _END, None


def apk_valid(text: str) -> bool:
    """Is this a version as Alpine specifies them?"""
    return all(kind != _INVALID for kind, _ in _apk_parts(text))


def apk_compare(a: str, b: str) -> int:
    """-1, 0 or 1 for two Alpine versions. Parts are compared in turn: numbers as numbers (a number after a dot
    that starts with a zero, as text), suffixes in Alpine's sorting order. When one version goes on after the
    other ends, it is the higher one, unless it goes on with a pre-release suffix (alpha, beta, pre, rc)."""
    for (ka, va), (kb, vb) in zip(_apk_parts(a), _apk_parts(b)):
        if ka != kb:
            if ka == _SUFFIX and va < _RELEASED:
                return -1
            if kb == _SUFFIX and vb < _RELEASED:
                return 1
            return -1 if ka > kb else 1
        if ka >= _END:
            return 0
        if ka == _NUMBER and va[0] != "0" and vb[0] != "0":
            va, vb = int(va), int(vb)
        if va != vb:
            return 1 if va > vb else -1
    return 0


# the package manager of a host inventory -> its comparison
COMPARE: dict[str, Callable[[str, str], int]] = {"rpm": rpm_compare, "dpkg": deb_compare, "apk": apk_compare}


def highest(versions: list[str], manager: str) -> str:
    """The highest of several versions of a package, as its package manager orders them. Raises KeyError for a
    package manager that has no comparison here."""
    return max(versions, key=cmp_to_key(COMPARE[manager]))
