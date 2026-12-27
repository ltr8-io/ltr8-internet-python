"""
IDNA2008's judgement of one label: RFC 5892's derived property of each code point and the contexts
of its Appendix A, and RFC 5893's Bidi rule. The library carries no table of Unicode. Each property
is the host's version of it, asked of ltr8-unicode-identifier or ``unicodedata``, and a code point
that the host leaves unassigned is ``UNASSIGNED`` whatever any table lists. What RFC 5892 itself
fixes is here: its exceptions, the three blocks of section 2.4, the old Hangul Jamo of section 2.9
and the noncharacters.
"""

import unicodedata
from collections.abc import Mapping
from types import MappingProxyType
from typing import Literal, TypeAlias

from ltr8.unicode_identifier import (
    is_default_ignorable,
    is_virama,
    is_whitespace,
    joining_type,
    normalize,
    script_of,
)

IdnaProperty: TypeAlias = Literal["PVALID", "CONTEXTJ", "CONTEXTO", "DISALLOWED", "UNASSIGNED"]

# RFC 5892 section 2.6, Exceptions.
_EXCEPTIONS: Mapping[int, IdnaProperty] = MappingProxyType(
    {
        **dict.fromkeys((0x00DF, 0x03C2, 0x06FD, 0x06FE, 0x0F0B, 0x3007), "PVALID"),
        **dict.fromkeys(
            (
                0x00B7,
                0x0375,
                0x05F3,
                0x05F4,
                0x30FB,
                *range(0x0660, 0x066A),
                *range(0x06F0, 0x06FA),
            ),
            "CONTEXTO",
        ),
        **dict.fromkeys(
            (0x0640, 0x07FA, 0x302E, 0x302F, *range(0x3031, 0x3036), 0x303B), "DISALLOWED"
        ),
    }
)
# Section 2.4, IgnorableBlocks, and section 2.9, OldHangulJamo (Hangul_Syllable_Type L, V and T).
_IGNORABLE_BLOCKS = ((0x20D0, 0x20FF), (0x1D100, 0x1D1FF), (0x1D200, 0x1D24F))
_OLD_HANGUL_JAMO = ((0x1100, 0x11FF), (0xA960, 0xA97C), (0xD7B0, 0xD7C6), (0xD7CB, 0xD7FB))
_LETTER_DIGITS = frozenset({"Ll", "Lu", "Lo", "Nd", "Lm", "Mn", "Mc"})
ZWNJ = 0x200C
ZWJ = 0x200D


# Each search below is a loop and no generator: a generator left early is closed by an exception,
# and a quiet read makes none.


def _in(code: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    for low, high in ranges:  # noqa: SIM110
        if low <= code <= high:
            return True
    return False


def _any_of(label: str, low: int, high: int) -> bool:
    for c in label:  # noqa: SIM110
        if low <= ord(c) <= high:
            return True
    return False


def _noncharacter(code: int) -> bool:
    return 0xFDD0 <= code <= 0xFDEF or code & 0xFFFE == 0xFFFE


def property_of(character: str) -> IdnaProperty:
    """RFC 5892 section 3's algorithm for one character, its steps in its order."""
    code = ord(character)
    if "a" <= character <= "z" or "0" <= character <= "9" or character == "-":
        return "PVALID"
    if code in _EXCEPTIONS:
        return _EXCEPTIONS[code]
    if 0xD800 <= code <= 0xDFFF:
        return "DISALLOWED"
    category = unicodedata.category(character)
    if category == "Cn" and not _noncharacter(code):
        return "UNASSIGNED"
    if code in (ZWNJ, ZWJ):
        return "CONTEXTJ"
    # NFKC_Casefold changes the code points that RFC 5892's Unstable does, and removes the default
    # ignorables, which the next step disallows as well.
    if normalize("NFKC_CASEFOLD", character) != character:
        return "DISALLOWED"
    if is_default_ignorable(character) or is_whitespace(character) or _noncharacter(code):
        return "DISALLOWED"
    if _in(code, _IGNORABLE_BLOCKS) or _in(code, _OLD_HANGUL_JAMO):
        return "DISALLOWED"
    return "PVALID" if category in _LETTER_DIGITS else "DISALLOWED"


def _joins_left(character: str) -> bool:
    return joining_type(character) in ("DUAL_JOINING", "LEFT_JOINING")


def _joins_right(character: str) -> bool:
    return joining_type(character) in ("DUAL_JOINING", "RIGHT_JOINING")


class _Facts:
    """What a rule asks of the whole label, found at most once however many characters ask."""

    __slots__ = ("_arabic_indic", "_extended", "_kana")

    def __init__(self) -> None:
        self._kana: bool | None = None
        self._arabic_indic: bool | None = None
        self._extended: bool | None = None

    def kana(self, label: str) -> bool:
        if self._kana is None:
            self._kana = False
            for c in label:
                if script_of(c) in ("Hiragana", "Katakana", "Han"):
                    self._kana = True
                    break
        return self._kana

    def arabic_indic(self, label: str) -> bool:
        if self._arabic_indic is None:
            self._arabic_indic = _any_of(label, 0x0660, 0x0669)
        return self._arabic_indic

    def extended(self, label: str) -> bool:
        if self._extended is None:
            self._extended = _any_of(label, 0x06F0, 0x06F9)
        return self._extended


def _context_holds(label: str, at: int, facts: _Facts) -> bool:
    """RFC 5892 Appendix A's rule for the CONTEXTJ or CONTEXTO code point at ``at``."""
    code = ord(label[at])
    before = label[at - 1] if at > 0 else None
    after = label[at + 1] if at + 1 < len(label) else None
    if code in (ZWNJ, ZWJ):
        if before is not None and is_virama(before):
            return True
        if code == ZWJ:
            return False
        left = at - 1
        while left >= 0 and joining_type(label[left]) == "TRANSPARENT":
            left -= 1
        if left < 0 or not _joins_left(label[left]):
            return False
        right = at + 1
        while right < len(label) and joining_type(label[right]) == "TRANSPARENT":
            right += 1
        return right < len(label) and _joins_right(label[right])
    if code == 0x00B7:
        return before == "l" and after == "l"
    if code == 0x0375:
        return after is not None and script_of(after) == "Greek"
    if code in (0x05F3, 0x05F4):
        return before is not None and script_of(before) == "Hebrew"
    if code == 0x30FB:
        return facts.kana(label)
    if 0x0660 <= code <= 0x0669:
        return not facts.extended(label)
    if 0x06F0 <= code <= 0x06F9:
        return not facts.arabic_indic(label)
    raise AssertionError("a character that needs a contextual rule has none")


def character_violation(label: str) -> int | None:
    """The index of the first character of the label that RFC 5891 section 5.4 refuses, or None."""
    facts = _Facts()
    for at, character in enumerate(label):
        found = property_of(character)
        if found in ("DISALLOWED", "UNASSIGNED"):
            return at
        if found in ("CONTEXTJ", "CONTEXTO") and not _context_holds(label, at, facts):
            return at
    return None


_RIGHT_TO_LEFT = frozenset({"R", "AL", "AN"})
_RTL_ALLOWED = frozenset({"R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"})
_LTR_ALLOWED = frozenset({"L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"})


def has_right_to_left(label: str) -> bool:
    """Whether a character of the label has Bidi_Class R, AL or AN."""
    for c in label:  # noqa: SIM110
        if unicodedata.bidirectional(c) in _RIGHT_TO_LEFT:
            return True
    return False


def bidi_violation(label: str) -> int | None:
    """The first of the six conditions of RFC 5893 section 2 that the label breaks, or None."""
    classes = [unicodedata.bidirectional(c) for c in label]
    if not classes or classes[0] not in ("L", "R", "AL"):
        return 1
    end = len(classes)
    while end > 0 and classes[end - 1] == "NSM":
        end -= 1
    if classes[0] != "L":
        if not _RTL_ALLOWED.issuperset(classes):
            return 2
        if end == 0 or classes[end - 1] not in ("R", "AL", "EN", "AN"):
            return 3
        return 4 if "EN" in classes and "AN" in classes else None
    if not _LTR_ALLOWED.issuperset(classes):
        return 5
    return 6 if end == 0 or classes[end - 1] not in ("L", "EN") else None
