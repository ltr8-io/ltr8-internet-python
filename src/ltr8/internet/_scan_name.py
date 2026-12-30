"""
The scan of a host name and of a host over a plain ``str``, from ``start`` to ``end``: the name's
two forms or the refusal. A label is judged by RFC 1123's LDH syntax or by IDNA2008, and a label
past 63 characters is refused before any character of it is judged, so that no check that takes
time in the square of a label reads more than 63.
"""

import re
import unicodedata
from dataclasses import dataclass
from types import MappingProxyType

from ltr8.unicode_identifier import is_normalized

from . import _punycode
from ._errors import Fail
from ._idna import bidi_violation, character_violation, has_right_to_left
from ._scan_address import DIGITS, scan_ipv4, scan_ipv6

_FOLD = MappingProxyType({code: code + 32 for code in range(65, 91)})
_NOT_LDH = re.compile("[^a-z0-9-]")
_LONGEST_LABEL = 63
# A label with a character beyond ASCII is at least ``xn--`` and a Punycode of an octet a character.
_LONGEST_U_LABEL = 59
_LONGEST_NAME = 253


@dataclass(frozen=True, slots=True)
class Name:
    """A host name read: each label as an A-label, and as a U-label, both in lower case."""

    ascii: str
    unicode: str


def _problem_of_u_label(label: str) -> tuple[str, int] | None:
    """RFC 5891 section 5.4's checks of a U-label, in their order: the reason and where."""
    if not is_normalized("NFC", label):
        return "NOT_NFC", 0
    if len(label) >= 4 and label[2] == label[3] == "-":
        return "RESERVED_HYPHENS", 2
    if label[0] == "-" or label[-1] == "-":
        return "LABEL_HYPHEN", 0 if label[0] == "-" else len(label) - 1
    if unicodedata.category(label[0]).startswith("M"):
        return "LEADING_COMBINING_MARK", 0
    found = character_violation(label)
    return None if found is None else ("CHARACTER_NOT_PERMITTED", found)


def _problem_of_ldh(label: str) -> tuple[str, int] | None:
    """RFC 1123's and RFC 5890 section 2.3.1's checks of a label of ASCII, in their order."""
    bad = _NOT_LDH.search(label)
    if bad is not None:
        return "LABEL_CHARACTER", bad.start()
    if label[0] == "-" or label[-1] == "-":
        return "LABEL_HYPHEN", 0 if label[0] == "-" else len(label) - 1
    if len(label) >= 4 and label[2] == label[3] == "-":
        return "RESERVED_HYPHENS", 2
    return None


def scan_host_name(s: str, start: int, end: int, *, refuse_idn: bool = False) -> Name | Fail:
    """
    The whole text judged first, then each label from the left, then the name. ``NAME_TOO_LONG``
    comes after every label, so that a fault later in the text is the one reported, and a name
    already known to be too long keeps no label. Under ``refuse_idn`` a label that is
    internationalized is refused first of its checks but its size, and IDNA's rules never judge it.
    """
    if start == end:
        return Fail("EMPTY", start)
    percent = s.find("%", start, end)
    if percent >= 0:
        return Fail("PERCENT_ENCODED", percent)
    if s[end - 1] == ".":
        return Fail("TRAILING_DOT", end - 1)
    as_ascii: list[str] = []
    as_unicode: list[str] = []
    total = 0
    last_label_start = start
    last_first = ""
    right_to_left = False
    # Where the first label that breaks RFC 5893's rule begins, which only a name that reads right
    # to left is refused for, and which a later label may make so.
    first_breaking: int | None = None
    at = start
    while True:
        dot = s.find(".", at, end)
        stop = end if dot < 0 else dot
        if stop == at:
            return Fail("EMPTY_LABEL", at)
        if stop - at > _LONGEST_LABEL:
            return Fail("LABEL_TOO_LONG", at)
        written = s[at:stop]
        label = written.lower() if written.isascii() else written.translate(_FOLD)
        if label.isascii():
            if label.startswith("xn--"):
                # Folded to lower case, so that ``XN--`` is one too.
                if refuse_idn:
                    return Fail("INTERNATIONALIZED_LABEL", at)
                u_label = _decode_a_label(label[4:], at)
                if isinstance(u_label, Fail):
                    return u_label
                a_label = label
            else:
                problem = _problem_of_ldh(label)
                if problem is not None:
                    return Fail(problem[0], at + problem[1])
                u_label = a_label = label
        else:
            # The size alone tells first: past 59 characters no label beyond ASCII is short enough
            # as an A-label. A lone surrogate, and each maximal subpart of octets, is beyond ASCII.
            if len(label) > _LONGEST_U_LABEL:
                return Fail("LABEL_TOO_LONG", at)
            if refuse_idn:
                return Fail("INTERNATIONALIZED_LABEL", at)
            problem = _problem_of_u_label(label)
            if problem is not None:
                return Fail(problem[0], at + problem[1])
            encoded = _punycode.encode(label)
            if encoded is None:
                raise AssertionError("an integer of a label of 59 characters passed 2^31 - 1")
            u_label = label
            a_label = "xn--" + encoded
            if len(a_label) > _LONGEST_LABEL:
                return Fail("LABEL_TOO_LONG", at)
        last_label_start = at
        last_first = u_label[0]
        if first_breaking is None and _breaks_bidi_rule(u_label):
            first_breaking = at
        if not right_to_left and not u_label.isascii() and has_right_to_left(u_label):
            right_to_left = True
        # Once the name is past 253 octets it stays so, and no label is kept.
        total += len(a_label) + (at > start)
        if total <= _LONGEST_NAME:
            as_ascii.append(a_label)
            as_unicode.append(u_label)
        if dot < 0:
            break
        at = dot + 1
    if unicodedata.category(last_first) == "Nd":
        return Fail("LAST_LABEL_DIGIT", last_label_start)
    if right_to_left and first_breaking is not None:
        return Fail("BIDI_RULE", first_breaking)
    if total > _LONGEST_NAME:
        return Fail("NAME_TOO_LONG", None)
    return Name(".".join(as_ascii), ".".join(as_unicode))


def _breaks_bidi_rule(label: str) -> bool:
    # A label of ASCII is a label of letters, digits and hyphens, none of which ends it but a
    # letter or a digit: it breaks the rule where it begins with a digit.
    if label.isascii():
        return label[0] in DIGITS
    return bidi_violation(label) is not None


def _decode_a_label(rest: str, at: int) -> str | Fail:
    """The U-label that an A-label's Punycode stands for, or the refusal at the label's start."""
    # RFC 3492 section 6.2 consumes the delimiter only after a basic code point, so a ``-`` that is
    # first and alone is a digit, which it is not.
    decoded = _punycode.decode(rest)
    if isinstance(decoded, Fail) or decoded.isascii():
        return Fail("NOT_AN_A_LABEL", at)
    problem = _problem_of_u_label(decoded)
    if problem is not None:
        return Fail(problem[0], at)
    if _punycode.encode(decoded) != rest:
        return Fail("NOT_AN_A_LABEL", at)
    return decoded


def scan_host(s: str, start: int, end: int, *, refuse_idn: bool = False) -> Name | bytes | Fail:
    """
    A host: an IPv6 address, bracketed or bare, where the text begins ``[`` or holds ``:``; an IPv4
    address; digits and points that are no IPv4 address, refused; and a host name. The octets of an
    address are 4 or 16. ``refuse_idn`` is a host name's, which a host and port hands on.
    """
    if (start < end and s[start] == "[") or s.find(":", start, end) >= 0:
        percent = s.find("%", start, end)
        if percent >= 0:
            return Fail("ZONE_IDENTIFIER", percent)
        if s[start] != "[":
            found = scan_ipv6(s, start, end)
            return Fail("NOT_IPV6", found.index) if isinstance(found, Fail) else found
        if s[end - 1] == "]":
            found = scan_ipv6(s, start + 1, end - 1)
            if not isinstance(found, Fail):
                return found
        close = s.find("]", start, end)
        found = scan_ipv6(s, start + 1, end if close < 0 else close)
        if isinstance(found, Fail):
            return Fail("NOT_IPV6", found.index)
        return Fail("NOT_IPV6", end if close < 0 else close + 1)
    quad = scan_ipv4(s, start, end)
    if not isinstance(quad, Fail):
        return quad
    if start < end and _digits_and_points(s, start, end):
        return Fail("NOT_IPV4", quad.index)
    return scan_host_name(s, start, end, refuse_idn=refuse_idn)


def _digits_and_points(s: str, start: int, end: int) -> bool:
    # A loop and no generator: a quiet read makes no exception, and a generator left early is
    # closed by one.
    for i in range(start, end):  # noqa: SIM110
        if s[i] != "." and s[i] not in DIGITS:
            return False
    return True
