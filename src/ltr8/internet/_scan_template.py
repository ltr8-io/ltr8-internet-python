"""
The scan of a URI Template over a plain ``str``: RFC 6570 section 2's ``URI-Template``, Level 4's
grammar, as section 2 asks of a processor of any level. It is read from the left: a literal
character, a ``%`` and two hexadecimal digits, or an expression. An expression runs from its ``{``
to the first ``}`` after it, which is found before its content is judged.
"""

import re
from dataclasses import dataclass

from ._errors import Fail
from ._ranges import IPRIVATE, UCSCHAR
from ._scan_address import DIGITS, HEX

_UNRESERVED = r"A-Za-z0-9\-._~"
# Section 2.1's literals among ASCII, a "%" apart, and every character of ucschar and iprivate.
_LITERALS = re.compile(r"[!#$&()*+,\-./0-9:;=?@A-Z\[\]_a-z~" + UCSCHAR + IPRIVATE + "]*")
_NOT_ASCII = re.compile("[^\x00-\x7f]")
_VARCHARS = re.compile("[A-Za-z0-9_]*")
_LEVEL_TWO = "+#"
_LEVEL_THREE = "./;?&"
_RESERVED_OPERATORS = "=,!@|"


@dataclass(frozen=True, slots=True)
class Template:
    """A template read: the lowest level that holds it, and the names in order of first use."""

    level: int
    variables: tuple[str, ...]


def scan_template(s: str) -> Template | Fail:
    """The template read from the left, as far as its first fault."""
    level = 1
    names: dict[str, None] = {}
    at = 0
    size = len(s)
    while at < size:
        at = _LITERALS.match(s, at).end()  # type: ignore[union-attr]
        if at == size:
            break
        c = s[at]
        if c == "{":
            close = s.find("}", at + 1)
            if close < 0:
                return Fail("UNCLOSED_EXPRESSION", at)
            judged = _scan_expression(s, at + 1, close)
            if isinstance(judged, Fail):
                return judged
            level = max(level, judged[0])
            names.update(dict.fromkeys(judged[1]))
            at = close + 1
        elif c == "%":
            if at + 2 >= size or s[at + 1] not in HEX or s[at + 2] not in HEX:
                return Fail("PERCENT_ENCODING", at)
            at += 3
        elif c < "\x80":
            return Fail("LITERAL", at)
        else:
            return Fail("NOT_UCSCHAR", at)
    return Template(level, tuple(names))


def _scan_expression(s: str, start: int, end: int) -> tuple[int, list[str]] | Fail:
    """The expression over ``s[start:end]``: its level and its names, or the refusal."""
    level = 1
    at = start
    first = s[at] if at < end else "}"
    if first in _LEVEL_TWO:
        level, at = 2, at + 1
    elif first in _LEVEL_THREE:
        level, at = 3, at + 1
    elif first in _RESERVED_OPERATORS:
        return Fail("RESERVED_OPERATOR", at)
    names: list[str] = []
    while True:
        begin = at
        dot = -1
        # Whether a name's character is wanted: at its start and after a point.
        needs = True
        while at < end:
            c = s[at]
            if c == "%":
                if at + 2 >= end or s[at + 1] not in HEX or s[at + 2] not in HEX:
                    return Fail("PERCENT_ENCODING", at)
                at += 3
            elif c == ".":
                if needs:
                    return Fail("VARIABLE_NAME", at)
                dot = at
                at += 1
                needs = True
                continue
            else:
                run = _VARCHARS.match(s, at, end).end()  # type: ignore[union-attr]
                if run == at:
                    break
                at = run
            needs = False
        if at == begin:
            return Fail("VARIABLE_NAME", at)
        if needs:
            return Fail("VARIABLE_NAME", dot)
        names.append(s[begin:at])
        modified = False
        if at < end and s[at] == ":":
            modified = True
            at += 1
            if at == end or s[at] not in DIGITS or s[at] == "0":
                return Fail("MODIFIER", at)
            at += 1
            more = 0
            while at < end and more < 3 and s[at] in DIGITS:
                at += 1
                more += 1
        elif at < end and s[at] == "*":
            modified = True
            at += 1
        if modified:
            level = 4
        if at == end:
            return (max(level, 3) if len(names) > 1 else level), names
        if s[at] != ",":
            return Fail("MODIFIER" if modified else "VARIABLE_NAME", at)
        at += 1
