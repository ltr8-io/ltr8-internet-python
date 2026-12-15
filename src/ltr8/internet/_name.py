"""
A host name, a host, and the Punycode and IDNA2008 functions that judge one label. A name is judged
by RFC 1123 and RFC 5890 to RFC 5893, over the host's Unicode, with no table of the library's own.
"""

from ipaddress import IPv4Address, IPv6Address
from typing import Any, cast, final

from ._address import address_text
from ._errors import (
    Constraint,
    Fail,
    HostNameConstraintError,
    HostSyntaxError,
    PunycodeSyntaxError,
    constraint_of,
    message_of,
)
from ._frozen import Frozen, Parser, flag, no_subclass
from ._idna import (
    bidi_violation,
    character_violation,
    has_right_to_left,
    property_of,
)
from ._punycode import LONGEST, decode, encode
from ._scan_name import Name, scan_host, scan_host_name
from ._text import WHOLE, is_longer_than, read, span


@final
class HostName(Frozen):
    """
    A host name read: lower case, each label as an A-label or a U-label. It is immutable and
    hashable, and equal by its A-labels. It is made by ``HostName.parse`` and the parsers, and by
    nothing else. ``str(name)`` is the U-label text.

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
        raise TypeError("a HostName is made by HostName.parse, and by nothing else")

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

    @classmethod
    def parse(cls, text: str, /, pos: int = 0, endpos: int = WHOLE) -> "HostName":
        """
        Reads a host name. A label is read as an LDH label, an A-label or a U-label, and ASCII's
        letters alone are folded to lower case.

        Raises:
            HostSyntaxError: if the text is no host name.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        return _DEFAULT.parse(text, pos, endpos)

    @classmethod
    def try_parse(cls, text: str, /, pos: int = 0, endpos: int = WHOLE) -> "HostName | None":
        """As ``parse``, with None in place of a refusal."""
        return _DEFAULT.try_parse(text, pos, endpos)

    @classmethod
    def is_valid(cls, text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
        """Whether ``parse`` reads the text, or the part of it."""
        return _DEFAULT.is_valid(text, pos, endpos)

    def __str__(self) -> str:
        return self._unicode

    def __repr__(self) -> str:
        return f"HostName.parse({self._unicode!a})"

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


def _name(s: str) -> Name | Fail:
    return scan_host_name(s, 0, len(s))


@final
class HostNameParser(Parser[HostName]):
    """
    Reads a host name as ``HostName.parse`` does, with an option. It is immutable, so it may be
    shared between threads.

    ``allow_idn=False`` refuses a name that holds an A-label or a U-label, after it is read. It is
    true where it is not set.

    Raises:
        TypeError: if ``allow_idn`` is no ``bool``.
    """

    __slots__ = ("_idn",)

    _idn: bool

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(self, *, allow_idn: bool | None = None) -> None:
        object.__setattr__(self, "_idn", flag("allow_idn", allow_idn, True))

    @property
    def allow_idn(self) -> bool:
        """Whether a name with an A-label or a U-label is admitted."""
        return self._idn

    def parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> HostName:
        """
        As ``HostName.parse`` reads, held to the option.

        Raises:
            HostSyntaxError: if the text is no host name.
            HostNameConstraintError: if the name is one that the option refuses.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        name = read(text, pos, endpos, _name, HostSyntaxError)
        if not self._idn and name.ascii != name.unicode:
            raise constraint_of(HostNameConstraintError, "ALLOW_IDN")
        return HostName._make(name)

    def violation(self, name: HostName, /) -> Constraint | None:
        """
        The option that the name breaks, ``'ALLOW_IDN'``, or None.

        Raises:
            TypeError: if the argument is no ``HostName``.
        """
        if not isinstance(name, HostName):
            raise TypeError(f"a HostName is wanted, not a {type(name).__name__}")
        return "ALLOW_IDN" if not self._idn and name.ascii != name.unicode else None

    def _key(self) -> tuple[Any, ...]:
        return (self._idn,)

    def _given(self) -> dict[str, Any]:
        return {} if self._idn else {"allow_idn": False}


_DEFAULT = HostNameParser()


def _host_of(found: Name | bytes) -> Host:
    if isinstance(found, bytes):
        return IPv4Address(found) if len(found) == 4 else IPv6Address(found)
    return HostName._make(found)


def _scan_host(s: str) -> Name | bytes | Fail:
    return scan_host(s, 0, len(s))


def parse_host(text: str, /, pos: int = 0, endpos: int = WHOLE) -> Host:
    """
    Reads a host: an IPv6 address, bracketed or bare, where the text begins ``[`` or holds ``:``;
    an IPv4 address; and otherwise a host name. A zone identifier is refused.

    Raises:
        HostSyntaxError: if the text is no host.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    return _host_of(cast(Name | bytes, read(text, pos, endpos, _scan_host, HostSyntaxError)))


def try_parse_host(text: str, /, pos: int = 0, endpos: int = WHOLE) -> Host | None:
    """As ``parse_host``, with None in place of a refusal."""
    try:
        return parse_host(text, pos, endpos)
    except HostSyntaxError:
        return None


def is_host(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_host`` reads the text, or the part of it."""
    return try_parse_host(text, pos, endpos) is not None


def host_text(host: Host, /) -> str:
    """
    Writes a host: a name as its U-labels, an address as ``address_text`` writes it.

    Raises:
        TypeError: if the argument is no host.
        ValueError: if it is an address with a zone identifier.
    """
    if isinstance(host, HostName):
        return host.unicode
    return address_text(host)


def decode_punycode(text: str, /, pos: int = 0, endpos: int = WHOLE) -> str:
    """
    Decodes RFC 3492 Punycode, of 256 code points at most, as the section 6.2 procedure does.

    Raises:
        PunycodeSyntaxError: if the text is no Punycode, or is longer than 256 code points.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    start, end = span(text, pos, endpos)
    if is_longer_than(text, start, end, LONGEST):
        message = message_of(PunycodeSyntaxError, "TOO_LONG", start)
        raise PunycodeSyntaxError(message, "TOO_LONG", start)
    return read(text, pos, endpos, decode, PunycodeSyntaxError)


def try_decode_punycode(text: str, /, pos: int = 0, endpos: int = WHOLE) -> str | None:
    """As ``decode_punycode``, with None in place of a refusal."""
    try:
        return decode_punycode(text, pos, endpos)
    except PunycodeSyntaxError:
        return None


def encode_punycode(text: str, /) -> str:
    """
    Encodes a text as RFC 3492 Punycode, of 256 code points at most.

    Raises:
        TypeError: if the argument is no ``str``.
        ValueError: if the text holds a lone surrogate, or is of more than 256 code points, or is
            of fewer and its Punycode is of more than 256.
    """
    if not isinstance(text, str):
        raise TypeError(f"the text must be a str, not {type(text).__name__}")
    plain = str.__getitem__(text, slice(None))
    if len(plain) > LONGEST:
        raise ValueError("the text is longer than 256 code points")
    if any(0xD800 <= ord(c) <= 0xDFFF for c in plain):
        raise ValueError("the text holds a lone surrogate")
    written = encode(plain)
    if written is None or len(written) > LONGEST:
        raise ValueError("the Punycode is longer than 256 code points")
    return written


def idna_property(character: str, /) -> str:
    """
    RFC 5892's derived property of a code point, by the host's Unicode: ``'PVALID'``,
    ``'CONTEXTJ'``, ``'CONTEXTO'``, ``'DISALLOWED'`` or ``'UNASSIGNED'``.

    Raises:
        TypeError: if the argument is no ``str``.
        ValueError: if it is not one code point.
    """
    if not isinstance(character, str):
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
    if not isinstance(label, str):
        raise TypeError(f"the label must be a str, not {type(label).__name__}")
    return str.__getitem__(label, slice(None))
