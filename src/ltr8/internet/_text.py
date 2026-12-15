"""
The text that a read is given: the range of it that ``pos`` and ``endpos`` name, as a plain ``str``,
and its length in octets of UTF-8, asked as "more than" and "fewer than".

A ``str`` subclass is read by ``str``'s own methods and never by its own, which may be anything: a
subclass such as ``markupsafe.Markup`` otherwise has its own text in a message, and one whose
``__len__`` lies makes a boolean read raise.
"""

import sys
from collections.abc import Callable
from operator import index
from typing import Any

from ._errors import (
    Fail,
    InternetConstraintError,
    InternetSyntaxError,
    constraint_of,
    message_of,
)


def span(text: str, pos: int, endpos: int) -> tuple[int, int]:
    """
    The range of ``text`` that ``pos`` and ``endpos`` give, each held to the text as ``re`` holds
    it. Where ``endpos`` is before ``pos`` the range is empty, at ``pos``.
    """
    if not isinstance(text, str):
        raise TypeError(f"the text must be a str, not {type(text).__name__}")
    size = str.__len__(text)
    start = min(max(index(pos), 0), size)
    return start, max(min(index(endpos), size), start)


def part(text: str, start: int, end: int) -> str:
    """
    The range as a plain ``str``: the text itself where it is a ``str`` and whole, and otherwise a
    copy of the range alone, the one copy that a read makes.
    """
    if type(text) is str and start == 0 and end == len(text):
        return text
    return str.__getitem__(text, slice(start, end))


def is_longer_than(text: str, start: int, end: int, limit: int) -> bool:
    """Whether ``text[start:end]`` is of more than ``limit`` octets, copying none of the rest."""
    size = end - start
    if size > limit:
        # Each code point is one octet at least.
        return True
    if size * 4 <= limit or str.isascii(text):
        return False
    return _octets(text, start, end) > limit


def is_shorter_than(text: str, start: int, end: int, least: int) -> bool:
    """Whether ``text[start:end]`` is of fewer than ``least`` octets."""
    size = end - start
    if size >= least:
        return False
    if size * 4 < least:
        # Each code point is four octets at most.
        return True
    if str.isascii(text):
        return True
    return _octets(text, start, end) < least


def _octets(text: str, start: int, end: int) -> int:
    # The range is no longer than the limit being tested, which is 65,536 at the most.
    return len(str.__getitem__(text, slice(start, end)).encode("utf-8", "surrogatepass"))


def refusal[E: InternetSyntaxError[Any]](kind: type[E], fail: Fail, base: int) -> E:
    """The error of a scan's refusal, its index counted from the start of the text passed."""
    at = None if fail.index is None else fail.index + base
    return kind(message_of(kind, fail.reason, at), fail.reason, at)


def read[T, E: InternetSyntaxError[Any]](
    text: str,
    pos: int,
    endpos: int,
    scan: Callable[[str], T | Fail],
    kind: type[E],
) -> T:
    """
    What ``scan`` reads of the range, or the refusal ``kind`` that it gives, raised here, outside
    any ``except`` block, so that no ``__context__`` holds the text.
    """
    start, end = span(text, pos, endpos)
    answer = scan(part(text, start, end))
    if isinstance(answer, Fail):
        raise refusal(kind, answer, start)
    return answer


def read_limited[T, E: InternetSyntaxError[Any], C: InternetConstraintError](
    text: str,
    pos: int,
    endpos: int,
    limits: tuple[int, int],
    scan: Callable[[str], T | Fail],
    kind: type[E],
    constraint: type[C],
) -> T:
    """
    As ``read``, once the range is held to ``(least, most)`` octets of UTF-8, which is judged
    before any character of it is read, a least before a most, and copies no part of it.
    """
    start, end = span(text, pos, endpos)
    least, most = limits
    if is_shorter_than(text, start, end, least):
        raise constraint_of(constraint, "MIN_LENGTH")
    if is_longer_than(text, start, end, most):
        raise constraint_of(constraint, "MAX_LENGTH")
    answer = scan(part(text, start, end))
    if isinstance(answer, Fail):
        raise refusal(kind, answer, start)
    return answer


# What ``pos`` and ``endpos`` are where none is given.
WHOLE = sys.maxsize
