"""
A host name, a host, and the Punycode and IDNA2008 functions that judge one label. A name is judged
by RFC 1123 and RFC 5890 to RFC 5893, over the host's Unicode, with no table of the library's own.
"""

from ipaddress import IPv4Address, IPv6Address
from typing import Any, cast, final

from ._address import address_text
from ._errors import (
    Fail,
    PunycodeSyntaxError,
    punycode_limit,
    unwritable_of,
)
from ._frozen import Frozen, no_subclass, real
from ._idna import (
    bidi_violation,
    character_violation,
    has_right_to_left,
    property_of,
)
from ._punycode import LONGEST, decode, encode
from ._scan_name import Name, scan_host_name
from ._text import WHOLE, is_longer_than, read, scanned, span


@final
class HostName(Frozen):
    """
    A host name read: lower case, each label as an A-label or a U-label. It is immutable and
    hashable, and equal by its A-labels. It is made by the reads of ``HostNameFormat``,
    ``HostFormat`` and ``HostPortFormat``, and by nothing else. ``str(name)`` is the U-label text.

    Attributes:
        ascii: The name with each label an A-label, in lower case.
        unicode: The name with each label a U-label, in lower case.
    """

    __slots__ = ("_ascii", "_unicode")

    _ascii: str
    _unicode: str

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("a HostName is made by a read of a format, and by nothing else")

    @classmethod
    def _make(cls, name: Name) -> "HostName":
        made = object.__new__(cls)
        object.__setattr__(made, "_ascii", name.ascii)
        object.__setattr__(made, "_unicode", name.unicode)
        return made

    @property
    def ascii(self) -> str:
        """The name with each label an A-label, in lower case."""
        return self._ascii

    @property
    def unicode(self) -> str:
        """The name with each label a U-label, in lower case."""
        return self._unicode

    def __str__(self) -> str:
        return self._unicode

    def __repr__(self) -> str:
        # The read that makes it, as 1.0.0's ``HostName.parse(…)`` was: it evaluates to an equal
        # name, in the namespace of ``ltr8.internet``.
        return f"HostNameFormat.STANDARD.read({self._unicode!a})"

    def __eq__(self, other: object) -> bool:
        if type(other) is not HostName:
            return NotImplemented
        return self._ascii == other._ascii

    def __hash__(self) -> int:
        return hash((HostName, self._ascii))

    def __reduce__(self) -> tuple[Any, ...]:
        return _remake, (self._ascii,)


Host = HostName | IPv4Address | IPv6Address


def _remake(text: str) -> HostName:
    scanned = scan_host_name(text, 0, len(text))
    if isinstance(scanned, Fail):
        raise ValueError("the pickle holds no host name")
    return HostName._make(scanned)


def host_of(found: Name | bytes) -> Host:
    if isinstance(found, bytes):
        return IPv4Address(found) if len(found) == 4 else IPv6Address(found)
    return HostName._make(found)


def host_text(host: Host) -> str:
    """A host's text: a name as its U-labels, an address as ``address_text`` writes it."""
    if real(host, HostName):
        return host.unicode
    return address_text(cast(IPv4Address | IPv6Address, host))


def decode_punycode(text: str, /, pos: int = 0, endpos: int = WHOLE) -> str:
    """
    Decodes RFC 3492 Punycode, of 256 code points at most, as the section 6.2 procedure does.

    Raises:
        PunycodeSyntaxError: if the text is no Punycode.
        PunycodeLimitError: if the text is longer than 256 code points; ``index`` is where the
            range starts.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    start, end = span(text, pos, endpos)
    if is_longer_than(text, start, end, LONGEST):
        raise punycode_limit(start)
    return read(text, pos, endpos, decode, PunycodeSyntaxError)


def try_decode_punycode(text: str, /, pos: int = 0, endpos: int = WHOLE) -> str | None:
    """As ``decode_punycode``, with None in place of a refusal, and no exception made."""
    start, end = span(text, pos, endpos)
    if is_longer_than(text, start, end, LONGEST):
        return None
    return scanned(text, pos, endpos, decode)


def encode_punycode(text: str, /) -> str:
    """
    Encodes a text as RFC 3492 Punycode, of 256 code points at most.

    Raises:
        TypeError: if the argument is no ``str``.
        InternetTextError: if the text is of more than 256 code points, or is of fewer and its
            Punycode is of more than 256, which every read refuses as past its limit: ``reason``
            is ``'TOO_LONG'``; and if the text is of 256 code points or fewer and holds a lone
            surrogate, whose Punycode every read refuses for the code point it decodes to:
            ``reason`` is ``'CODE_POINT'``. The surrogate is judged before any of the text is
            encoded.
    """
    if not real(text, str):
        raise TypeError(f"the text must be a str, not {type(text).__name__}")
    plain = str.__getitem__(text, slice(None))
    if len(plain) > LONGEST:
        raise unwritable_of("TOO_LONG")
    if any(0xD800 <= ord(c) <= 0xDFFF for c in plain):
        raise unwritable_of("CODE_POINT")
    written = encode(plain)
    if written is None or len(written) > LONGEST:
        raise unwritable_of("TOO_LONG")
    return written


def idna_property(character: str, /) -> str:
    """
    RFC 5892's derived property of a code point, by the host's Unicode: ``'PVALID'``,
    ``'CONTEXTJ'``, ``'CONTEXTO'``, ``'DISALLOWED'`` or ``'UNASSIGNED'``.

    Raises:
        TypeError: if the argument is no ``str``.
        ValueError: if it is not one code point.
    """
    if not real(character, str):
        raise TypeError(f"the character must be a str, not {type(character).__name__}")
    plain = str.__getitem__(character, slice(None))
    if len(plain) != 1:
        raise ValueError("a character is one code point")
    return property_of(plain)


def idna_character_violation(label: str, /) -> int | None:
    """The index of the first character of a label that RFC 5891 section 5.4 refuses, or None."""
    return character_violation(_label(label))


def idna_has_right_to_left(label: str, /) -> bool:
    """Whether a character of the label has Bidi_Class R, AL or AN."""
    return has_right_to_left(_label(label))


def idna_bidi_violation(label: str, /) -> int | None:
    """The number, 1 to 6, of the first condition of RFC 5893 section 2 that the label breaks."""
    return bidi_violation(_label(label))


def _label(label: str) -> str:
    if not real(label, str):
        raise TypeError(f"the label must be a str, not {type(label).__name__}")
    return str.__getitem__(label, slice(None))
